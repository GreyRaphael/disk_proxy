use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use log::{debug, error, info, warn};
use tokio::sync::{mpsc, watch};

use crate::disk_session::DiskSession;
use crate::disk_transport::{
    DiskReadError, DiskTransportConfig, DiskWriteError, SlotRingReader, SlotRingWriter,
};
use crate::protocol::{
    BatchEncodeError, CONFIG_SYNC_CONN_ID, Frame, MAX_BATCH_PAYLOAD_LEN, MAX_FRAME_PAYLOAD_LEN,
    MsgType, Role, next_conn_id,
};

const DATA_CHANNEL_CAP: usize = 1024;
const SLOT_CHANNEL_CAP: usize = 256;

/// Global inbound dispatch backlog cap before pausing ring reads so backpressure
/// propagates through the ACK sliding window to the remote sender with zero dropped frames.
const DISPATCH_BACKLOG_CAP: usize = 512;

/// Maximum CTRL frames packed into a single ring batch write.
const MAX_CTRL_BATCH_FRAMES: usize = 512;
/// Maximum consecutive ring batches read per blocking reader step.
const MAX_READ_BATCHES: usize = 4;
/// Minimum interval between routine `session.bin` validity checks (throttles background SMB I/O).
const SESSION_VALIDITY_CHECK_INTERVAL: Duration = Duration::from_millis(1000);
/// Hot activity window during which the reader uses `poll_interval` before relaxing to `idle_poll_interval`.
const READER_HOT_WINDOW: Duration = Duration::from_millis(200);

type ConnMap = Arc<RwLock<HashMap<u32, ConnSlot>>>;

/// Incoming peer-initiated tunnel connection reported to the local proxy accept loop.
pub struct UnhandledConn {
    pub(crate) conn_id: u32,
    pub(crate) target_addr: String,
}

/// Per-connection channel slot held in `ConnMap`.
struct ConnSlot {
    tx: mpsc::Sender<Frame>,
    rx: Option<mpsc::Receiver<Frame>>,
    cancel: watch::Sender<bool>,
}

/// Per-connection bounded dispatch backlog preventing one slow TCP consumer from head-of-line
/// blocking other multiplexed connections while preserving strict per-connection frame ordering.
struct DispatchBacklog {
    queues: HashMap<u32, VecDeque<Frame>>,
    total: usize,
}

impl DispatchBacklog {
    fn new() -> Self {
        Self {
            queues: HashMap::new(),
            total: 0,
        }
    }

    fn total(&self) -> usize {
        self.total
    }

    fn remove_conn(&mut self, conn_id: u32) {
        if let Some(stale) = self.queues.remove(&conn_id) {
            self.total -= stale.len();
        }
    }

    /// Route one frame under an existing `conn_map` read lock.
    fn route_with_map(&mut self, map: &HashMap<u32, ConnSlot>, frame: Frame) {
        let Some(slot) = map.get(&frame.conn_id) else {
            if frame.msg_type != MsgType::Fin && frame.msg_type != MsgType::Close {
                warn!(
                    "dropping frame for unknown connection: conn_id={}, msg_type={}",
                    frame.conn_id, frame.msg_type
                );
            }
            return;
        };
        if *slot.cancel.borrow() {
            // Connection already hard-cancelled by CLOSE; drop any trailing DATA/FIN.
            return;
        }
        if let Entry::Occupied(mut q) = self.queues.entry(frame.conn_id) {
            q.get_mut().push_back(frame);
            self.total += 1;
            return;
        }
        match slot.tx.try_send(frame) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(frame)) => {
                self.queues
                    .entry(frame.conn_id)
                    .or_default()
                    .push_back(frame);
                self.total += 1;
            }
            Err(mpsc::error::TrySendError::Closed(frame)) => {
                if frame.msg_type != MsgType::Fin && frame.msg_type != MsgType::Close {
                    warn!(
                        "connection channel closed, dropping frame: conn_id={}, msg_type={}",
                        frame.conn_id, frame.msg_type
                    );
                }
            }
        }
    }

    /// Attempt to deliver queued frames for all backlogged connections. Returns true if any frame moved.
    fn flush(&mut self, conn_map: &ConnMap) -> bool {
        if self.total == 0 {
            return false;
        }
        let map = conn_map.read().unwrap_or_else(|e| e.into_inner());
        self.flush_with_map(&map)
    }

    fn flush_with_map(&mut self, map: &HashMap<u32, ConnSlot>) -> bool {
        if self.total == 0 {
            return false;
        }
        let mut progressed = false;
        self.queues.retain(|&conn_id, queue| {
            let Some(slot) = map.get(&conn_id) else {
                self.total -= queue.len();
                debug!("connection unregistered, discarding queued frames conn_id={conn_id}");
                return false;
            };
            if *slot.cancel.borrow() {
                self.total -= queue.len();
                return false;
            }
            while let Some(frame) = queue.pop_front() {
                match slot.tx.try_send(frame) {
                    Ok(()) => {
                        self.total -= 1;
                        progressed = true;
                    }
                    Err(mpsc::error::TrySendError::Full(frame)) => {
                        queue.push_front(frame);
                        break;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        self.total -= 1;
                    }
                }
            }
            !queue.is_empty()
        });
        progressed
    }
}

fn is_ctrl_msg_type(msg_type: MsgType) -> bool {
    matches!(
        msg_type,
        MsgType::Connect | MsgType::Connected | MsgType::Close | MsgType::ConfigSync
    )
}

async fn wait_for_cancel(mut signal: watch::Receiver<bool>) {
    let _ = signal.wait_for(|cancelled| *cancelled).await;
}

fn shutdown_conns(conn_map: &RwLock<HashMap<u32, ConnSlot>>, shutdown: &watch::Sender<bool>) {
    shutdown.send_replace(true);
    let mut map = conn_map.write().unwrap_or_else(|e| e.into_inner());
    for (_, slot) in map.drain() {
        slot.cancel.send_replace(true);
    }
}

/// Writer-side staging buffers enforcing strict CTRL-before-DATA ordering and zero data loss.
struct WriterStaging {
    pending_ctrl: Vec<Frame>,
    pending_ctrl_bytes: usize,
    carry_ctrl: Option<Frame>,
    pending_data: Vec<Frame>,
    pending_data_bytes: usize,
    carry_data: Option<Frame>,
    data_deadline: Option<Instant>,
    effective_max_batch_bytes: usize,
    batch_window: Duration,
    ctrl_rx_closed: bool,
    data_rx_closed: bool,
}

impl WriterStaging {
    fn new(effective_max_batch_bytes: usize, batch_window: Duration) -> Self {
        Self {
            pending_ctrl: Vec::new(),
            pending_ctrl_bytes: 0,
            carry_ctrl: None,
            pending_data: Vec::new(),
            pending_data_bytes: 0,
            carry_data: None,
            data_deadline: None,
            effective_max_batch_bytes,
            batch_window,
            ctrl_rx_closed: false,
            data_rx_closed: false,
        }
    }

    /// Validate frame size and stage into `pending_ctrl` (or stash in `carry_ctrl` if batch full).
    fn stage_ctrl(&mut self, frame: Frame) {
        if frame.payload.len() > MAX_FRAME_PAYLOAD_LEN {
            warn!(
                "dropping oversized CTRL frame: conn_id={} msg_type={} ({}B > {}B)",
                frame.conn_id,
                frame.msg_type,
                frame.payload.len(),
                MAX_FRAME_PAYLOAD_LEN
            );
            return;
        }
        let flen = frame.encoded_len();
        if !self.pending_ctrl.is_empty()
            && (self.pending_ctrl.len() >= MAX_CTRL_BATCH_FRAMES
                || self.pending_ctrl_bytes.saturating_add(flen) > MAX_BATCH_PAYLOAD_LEN)
        {
            self.carry_ctrl = Some(frame);
        } else {
            self.pending_ctrl_bytes += flen;
            self.pending_ctrl.push(frame);
        }
    }

    /// Drain `carry_ctrl` and all immediately available frames from `rx_ctrl` into `pending_ctrl`.
    fn drain_ready_ctrl(&mut self, rx_ctrl: &mut mpsc::UnboundedReceiver<Frame>) {
        if let Some(frame) = self.carry_ctrl.take() {
            self.stage_ctrl(frame);
        }
        while self.carry_ctrl.is_none()
            && self.pending_ctrl.len() < MAX_CTRL_BATCH_FRAMES
            && !self.ctrl_rx_closed
        {
            match rx_ctrl.try_recv() {
                Ok(frame) => self.stage_ctrl(frame),
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    self.ctrl_rx_closed = true;
                    break;
                }
            }
        }
    }

    /// Validate frame size and stage into `pending_data` (or stash in `carry_data` if over byte cap).
    fn stage_data(&mut self, frame: Frame, max_bytes: usize, allow_oversize_first: bool) {
        if frame.payload.len() > MAX_FRAME_PAYLOAD_LEN {
            warn!(
                "dropping oversized DATA frame: conn_id={} msg_type={} ({}B > {}B)",
                frame.conn_id,
                frame.msg_type,
                frame.payload.len(),
                MAX_FRAME_PAYLOAD_LEN
            );
            return;
        }
        let flen = frame.encoded_len();
        let fits = self.pending_data_bytes.saturating_add(flen) <= max_bytes;
        if fits || (allow_oversize_first && self.pending_data.is_empty()) {
            if self.pending_data.is_empty() && self.data_deadline.is_none() {
                self.data_deadline = Some(Instant::now() + self.batch_window);
            }
            self.pending_data_bytes += flen;
            self.pending_data.push(frame);
        } else {
            self.carry_data = Some(frame);
        }
    }

    /// Drain `carry_data` and immediately available `rx_data` frames up to `max_bytes`.
    fn drain_ready_data(
        &mut self,
        rx_data: &mut mpsc::Receiver<Frame>,
        max_bytes: usize,
        allow_oversize_first: bool,
    ) {
        if let Some(frame) = self.carry_data.take() {
            self.stage_data(frame, max_bytes, allow_oversize_first);
        }
        while self.carry_data.is_none()
            && self.pending_data_bytes < max_bytes
            && !self.data_rx_closed
        {
            match rx_data.try_recv() {
                Ok(frame) => self.stage_data(frame, max_bytes, allow_oversize_first),
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    self.data_rx_closed = true;
                    break;
                }
            }
        }
    }

    /// Seal a batch ready to write, guaranteeing that ALL currently queued `CTRL` frames are
    /// drained via `try_recv` and prepended AHEAD of `pending_data` (or flushed alone first if
    /// CTRL itself fills the batch limit).
    fn seal_batch(&mut self, rx_ctrl: &mut mpsc::UnboundedReceiver<Frame>) -> Vec<Frame> {
        // Final ordering barrier: drain any CTRL enqueued before the DATA frames we already dequeued.
        self.drain_ready_ctrl(rx_ctrl);

        // If CTRL itself overflowed into `carry_ctrl` or combining would exceed MAX_BATCH_PAYLOAD_LEN,
        // flush CTRL alone first so all CTRL frames strictly precede `pending_data`.
        if self.carry_ctrl.is_some()
            || self
                .pending_ctrl_bytes
                .saturating_add(self.pending_data_bytes)
                > MAX_BATCH_PAYLOAD_LEN
        {
            self.pending_ctrl_bytes = 0;
            return std::mem::take(&mut self.pending_ctrl);
        }

        let mut batch = std::mem::take(&mut self.pending_ctrl);
        self.pending_ctrl_bytes = 0;
        batch.append(&mut self.pending_data);
        self.pending_data_bytes = 0;
        self.data_deadline = None;
        batch
    }
}

/// Result returned by a single blocking disk writer operation.
enum WriterOpResult {
    SessionInvalid,
    Result(Result<u64, DiskWriteError>),
}

/// Result returned by a single blocking disk reader step.
struct ReaderStepResult {
    session_valid: bool,
    batches: Vec<Vec<Frame>>,
    torn: bool,
    fatal_corrupt: Option<DiskReadError>,
    io_error: Option<io::Error>,
}

/// Tokio-driven async multiplexing engine over a unified single-ring disk/SMB session.
pub struct TunnelAsyncEngine {
    session: Arc<DiskSession>,
    tx_ctrl: mpsc::UnboundedSender<Frame>,
    tx_data: mpsc::Sender<Frame>,
    conn_map: ConnMap,
    shutdown: watch::Sender<bool>,
}

impl Drop for TunnelAsyncEngine {
    fn drop(&mut self) {
        self.shutdown_all_conns();
    }
}

impl TunnelAsyncEngine {
    /// Construct a new multiplexing engine with `session` and `transport_cfg`.
    pub fn new(
        session: DiskSession,
        transport_cfg: DiskTransportConfig,
    ) -> (Arc<Self>, mpsc::UnboundedReceiver<UnhandledConn>) {
        let (engine, unhandled_rx, _config_rx) = Self::build(session, transport_cfg, false);
        (engine, unhandled_rx)
    }

    /// Construct a new multiplexing engine and expose the control-plane `ConfigSync` receiver.
    pub fn new_with_config_channel(
        session: DiskSession,
        transport_cfg: DiskTransportConfig,
    ) -> (
        Arc<Self>,
        mpsc::UnboundedReceiver<UnhandledConn>,
        mpsc::UnboundedReceiver<Vec<u8>>,
    ) {
        let (engine, unhandled_rx, config_rx) = Self::build(session, transport_cfg, true);
        (
            engine,
            unhandled_rx,
            config_rx.expect("config_rx must be present when enabled"),
        )
    }

    fn build(
        session: DiskSession,
        transport_cfg: DiskTransportConfig,
        enable_config_channel: bool,
    ) -> (
        Arc<Self>,
        mpsc::UnboundedReceiver<UnhandledConn>,
        Option<mpsc::UnboundedReceiver<Vec<u8>>>,
    ) {
        let session = Arc::new(session);
        let (tx_ctrl, rx_ctrl) = mpsc::unbounded_channel::<Frame>();
        let (tx_data, rx_data) = mpsc::channel::<Frame>(DATA_CHANNEL_CAP);
        let (unhandled_tx, unhandled_rx) = mpsc::unbounded_channel::<UnhandledConn>();
        let (config_tx, config_rx) = if enable_config_channel {
            let (tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let conn_map = Arc::new(RwLock::new(HashMap::new()));
        let (shutdown, _) = watch::channel(false);

        let engine = Arc::new(Self {
            session: session.clone(),
            tx_ctrl,
            tx_data,
            conn_map: conn_map.clone(),
            shutdown: shutdown.clone(),
        });

        let session_w = session.clone();
        let cfg_w = transport_cfg.clone();
        let shutdown_w = shutdown.clone();
        let conn_map_w = conn_map.clone();
        tokio::spawn(async move {
            Self::writer_loop(session_w, cfg_w, rx_ctrl, rx_data, shutdown_w.subscribe()).await;
            shutdown_conns(&conn_map_w, &shutdown_w);
        });

        let conn_map_r = conn_map;
        let shutdown_r = shutdown;
        tokio::spawn(async move {
            Self::reader_loop(
                session,
                transport_cfg,
                conn_map_r.clone(),
                unhandled_tx,
                config_tx,
                shutdown_r.clone(),
            )
            .await;
            shutdown_conns(&conn_map_r, &shutdown_r);
        });

        (engine, unhandled_rx, config_rx)
    }

    /// Send a control-plane `MsgType::ConfigSync` frame.
    pub fn send_config_sync(&self, payload: Vec<u8>) -> Result<(), &'static str> {
        self.send_ctrl(Frame::new(
            CONFIG_SYNC_CONN_ID,
            MsgType::ConfigSync,
            payload,
        ))
    }

    /// Access the underlying `DiskSession`.
    pub fn session(&self) -> &Arc<DiskSession> {
        &self.session
    }

    fn new_conn_slot() -> (ConnSlot, mpsc::Receiver<Frame>) {
        let (tx, rx) = mpsc::channel::<Frame>(SLOT_CHANNEL_CAP);
        let (cancel, _) = watch::channel(false);
        (
            ConnSlot {
                tx,
                rx: None,
                cancel,
            },
            rx,
        )
    }

    /// Allocate an unused `conn_id` from `role`'s 31-bit partition and register its slot.
    pub(crate) fn allocate_conn(
        &self,
        counter: &AtomicU32,
        role: Role,
    ) -> (u32, mpsc::Receiver<Frame>) {
        let (slot, rx) = Self::new_conn_slot();
        let mut map = self.conn_map.write().unwrap_or_else(|e| e.into_inner());
        let mut conn_id = next_conn_id(counter, role);
        if *self.shutdown.borrow() {
            return (conn_id, rx);
        }
        while map.contains_key(&conn_id) {
            conn_id = next_conn_id(counter, role);
        }
        map.insert(conn_id, slot);
        (conn_id, rx)
    }

    /// Register an explicit `conn_id` slot (unit tests only).
    #[cfg(test)]
    pub(crate) fn register_conn(&self, conn_id: u32) -> mpsc::Receiver<Frame> {
        let (slot, rx) = Self::new_conn_slot();
        let mut map = self.conn_map.write().unwrap_or_else(|e| e.into_inner());
        if *self.shutdown.borrow() {
            return rx;
        }
        if let Some(old) = map.insert(conn_id, slot) {
            old.cancel.send_replace(true);
        }
        rx
    }

    /// Take the buffered receiver for a peer-initiated connection announced via `UnhandledConn`.
    pub(crate) fn accept_conn(&self, conn_id: u32) -> Option<mpsc::Receiver<Frame>> {
        let mut map = self.conn_map.write().unwrap_or_else(|e| e.into_inner());
        map.get_mut(&conn_id).and_then(|slot| slot.rx.take())
    }

    /// Unregister and cancel `conn_id`.
    pub(crate) fn unregister_conn(&self, conn_id: u32) {
        let mut map = self.conn_map.write().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = map.remove(&conn_id) {
            slot.cancel.send_replace(true);
        }
    }

    /// Number of currently active connection slots.
    pub fn conn_count(&self) -> usize {
        self.conn_map
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Cancel reader/writer loops and all active connections immediately.
    pub fn shutdown_all_conns(&self) {
        shutdown_conns(&self.conn_map, &self.shutdown);
    }

    /// Resolves when the engine shuts down.
    pub async fn cancelled(&self) {
        wait_for_cancel(self.shutdown.subscribe()).await;
    }

    /// Resolves when `conn_id` is cancelled or unregistered.
    pub(crate) async fn conn_cancelled(&self, conn_id: u32) {
        let signal = {
            let map = self.conn_map.read().unwrap_or_else(|e| e.into_inner());
            let Some(slot) = map.get(&conn_id) else {
                return;
            };
            slot.cancel.subscribe()
        };
        wait_for_cancel(signal).await;
    }

    /// Resolves when either the engine or `conn_id` is cancelled.
    pub(crate) async fn cancelled_or_conn(&self, conn_id: u32) {
        tokio::select! {
            biased;
            _ = self.cancelled() => {}
            _ = self.conn_cancelled(conn_id) => {}
        }
    }

    /// Enqueue a control-plane frame onto the unbounded CTRL channel.
    pub(crate) fn send_ctrl(&self, frame: Frame) -> Result<(), &'static str> {
        if *self.shutdown.borrow() {
            return Err("Engine closed (session reset)");
        }
        self.tx_ctrl.send(frame).map_err(|_| "Ctrl channel closed")
    }

    /// Enqueue a data-plane frame onto the bounded DATA channel (applies async backpressure).
    pub(crate) async fn send_data(&self, frame: Frame) -> Result<(), &'static str> {
        if *self.shutdown.borrow() {
            return Err("Engine closed (session reset)");
        }
        let frame = match self.tx_data.try_send(frame) {
            Ok(()) => return Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => return Err("Data channel closed"),
            Err(mpsc::error::TrySendError::Full(frame)) => frame,
        };
        tokio::select! {
            biased;
            _ = self.cancelled() => Err("Engine closed (session reset)"),
            result = self.tx_data.send(frame) => result.map_err(|_| "Data channel closed"),
        }
    }

    async fn check_session_valid_blocking(
        session: &Arc<DiskSession>,
        shutdown_rx: &watch::Receiver<bool>,
    ) -> Option<bool> {
        let session_bg = Arc::clone(session);
        let handle = tokio::task::spawn_blocking(move || session_bg.check_session_validity());
        tokio::select! {
            biased;
            _ = wait_for_cancel(shutdown_rx.clone()) => None,
            res = handle => match res {
                Ok(valid) => Some(valid),
                Err(err) => {
                    error!("session validity check task panicked: {err}");
                    Some(false)
                }
            }
        }
    }

    /// Async writer task: flushes CTRL immediately (coalescing immediately-ready DATA behind it),
    /// coalesces pure DATA up to `batch_window` or `max_batch_bytes`, prepends any newly arrived
    /// CTRL ahead of DATA right before sealing, and retains the entire sealed batch on `WindowFull`
    /// (guaranteeing ZERO data loss and strict CTRL-before-DATA + DATA/FIN FIFO ordering).
    async fn writer_loop(
        session: Arc<DiskSession>,
        transport_cfg: DiskTransportConfig,
        mut rx_ctrl: mpsc::UnboundedReceiver<Frame>,
        mut rx_data: mpsc::Receiver<Frame>,
        shutdown_rx: watch::Receiver<bool>,
    ) {
        info!(
            "Disk Async Writer Task started ({} gen={}, slots={}).",
            session.role,
            session.session_gen,
            session.slots()
        );

        let effective_max_batch_bytes = transport_cfg.max_batch_bytes.min(MAX_BATCH_PAYLOAD_LEN);
        let mut writer = Some(SlotRingWriter::with_slots(
            session.outbound_dir(),
            session.session_gen,
            transport_cfg.clone(),
            session.slots(),
        ));

        let mut staging = WriterStaging::new(effective_max_batch_bytes, transport_cfg.batch_window);
        let mut sealed_batch: Option<Vec<Frame>> = None;
        let mut retry_at: Option<Instant> = None;
        let mut last_validity_check = Instant::now();

        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            // A. If a sealed batch hit WindowFull or transient I/O error, wait until retry_at
            //    and retry the exact same batch untouched (ZERO data loss).
            if sealed_batch.is_some() {
                if let Some(deadline) = retry_at {
                    let now = Instant::now();
                    if now < deadline {
                        tokio::select! {
                            biased;
                            _ = wait_for_cancel(shutdown_rx.clone()) => break,
                            _ = tokio::time::sleep(deadline - now) => {}
                        }
                    }
                    retry_at = None;
                }
            } else {
                // B1. Drain all immediately available CTRL frames.
                staging.drain_ready_ctrl(&mut rx_ctrl);

                if !staging.pending_ctrl.is_empty() {
                    // Flush CTRL immediately (NO batch_window sleep!). Optionally coalesce any
                    // immediately-available DATA frames behind CTRL up to `effective_max_batch_bytes`.
                    let data_budget = staging
                        .effective_max_batch_bytes
                        .saturating_sub(staging.pending_ctrl_bytes);
                    if staging.carry_ctrl.is_none() && staging.pending_data_bytes < data_budget {
                        staging.drain_ready_data(&mut rx_data, data_budget, false);
                    }
                    sealed_batch = Some(staging.seal_batch(&mut rx_ctrl));
                } else {
                    // B2. No CTRL pending: drain ready DATA frames up to `effective_max_batch_bytes`.
                    staging.drain_ready_data(&mut rx_data, staging.effective_max_batch_bytes, true);

                    if !staging.pending_data.is_empty() {
                        // If a CTRL frame arrived while draining DATA, wake immediately without waiting.
                        let ctrl_ready = !rx_ctrl.is_empty() || staging.carry_ctrl.is_some();
                        let reached_cap = staging.carry_data.is_some()
                            || staging.pending_data_bytes >= staging.effective_max_batch_bytes;
                        let reached_deadline = staging.data_rx_closed
                            || staging.data_deadline.is_none_or(|d| Instant::now() >= d);

                        if ctrl_ready || reached_cap || reached_deadline {
                            sealed_batch = Some(staging.seal_batch(&mut rx_ctrl));
                        } else {
                            let deadline = staging
                                .data_deadline
                                .expect("deadline set for non-empty batch");
                            let wait_for = deadline.saturating_duration_since(Instant::now());
                            tokio::select! {
                                biased;
                                _ = wait_for_cancel(shutdown_rx.clone()) => break,
                                ctrl = rx_ctrl.recv(), if !staging.ctrl_rx_closed => {
                                    match ctrl {
                                        Some(frame) => staging.stage_ctrl(frame),
                                        None => staging.ctrl_rx_closed = true,
                                    }
                                }
                                data = rx_data.recv(), if !staging.data_rx_closed => {
                                    match data {
                                        Some(frame) => staging.stage_data(
                                            frame,
                                            staging.effective_max_batch_bytes,
                                            true,
                                        ),
                                        None => staging.data_rx_closed = true,
                                    }
                                }
                                _ = tokio::time::sleep(wait_for) => {}
                            }
                            continue;
                        }
                    } else {
                        // B3. Completely idle: exit if channels closed, else wait event-driven.
                        if staging.ctrl_rx_closed && staging.data_rx_closed {
                            break;
                        }
                        if last_validity_check.elapsed() >= SESSION_VALIDITY_CHECK_INTERVAL {
                            match Self::check_session_valid_blocking(&session, &shutdown_rx).await {
                                Some(true) => {
                                    last_validity_check = Instant::now();
                                }
                                Some(false) => {
                                    warn!("Writer loop: session invalidated while idle, exiting.");
                                    break;
                                }
                                None => break,
                            }
                        }

                        let next_check_in = SESSION_VALIDITY_CHECK_INTERVAL
                            .saturating_sub(last_validity_check.elapsed());
                        tokio::select! {
                            biased;
                            _ = wait_for_cancel(shutdown_rx.clone()) => break,
                            ctrl = rx_ctrl.recv(), if !staging.ctrl_rx_closed => {
                                match ctrl {
                                    Some(frame) => staging.stage_ctrl(frame),
                                    None => staging.ctrl_rx_closed = true,
                                }
                            }
                            data = rx_data.recv(), if !staging.data_rx_closed => {
                                match data {
                                    Some(frame) => staging.stage_data(
                                        frame,
                                        staging.effective_max_batch_bytes,
                                        true,
                                    ),
                                    None => staging.data_rx_closed = true,
                                }
                            }
                            _ = tokio::time::sleep(next_check_in) => {}
                        }
                        continue;
                    }
                }
            }

            // C. Publish `sealed_batch` via `SlotRingWriter::try_write_batch` on `spawn_blocking`.
            let Some(batch) = sealed_batch.take() else {
                continue;
            };
            if batch.is_empty() {
                continue;
            }

            let check_now = last_validity_check.elapsed() >= SESSION_VALIDITY_CHECK_INTERVAL;
            let mut w = writer.take().expect("writer must be present");
            let session_bg = Arc::clone(&session);

            let handle = tokio::task::spawn_blocking(move || {
                if check_now && !session_bg.check_session_validity() {
                    return (w, batch, WriterOpResult::SessionInvalid);
                }
                let res = w.try_write_batch(&batch);
                if let Err(DiskWriteError::Io(_)) = &res
                    && !session_bg.check_session_validity()
                {
                    return (w, batch, WriterOpResult::SessionInvalid);
                }
                (w, batch, WriterOpResult::Result(res))
            });

            let (w_back, mut batch_back, op_res) = tokio::select! {
                biased;
                _ = wait_for_cancel(shutdown_rx.clone()) => break,
                res = handle => match res {
                    Ok(tuple) => tuple,
                    Err(err) => {
                        error!("Writer loop: blocking write task panicked: {err}");
                        break;
                    }
                }
            };
            writer = Some(w_back);
            if check_now {
                last_validity_check = Instant::now();
            }

            match op_res {
                WriterOpResult::SessionInvalid => {
                    warn!("Writer loop: session invalidated or reset, exiting.");
                    break;
                }
                WriterOpResult::Result(Ok(_seq)) => {}
                WriterOpResult::Result(Err(DiskWriteError::WindowFull)) => {
                    // Retain the ENTIRE batch in memory (ZERO data loss!) and retry after poll_interval.
                    sealed_batch = Some(batch_back);
                    retry_at = Some(Instant::now() + transport_cfg.poll_interval);
                }
                WriterOpResult::Result(Err(DiskWriteError::Encode(
                    BatchEncodeError::FramePayloadTooLarge { frame_index, .. },
                ))) => {
                    warn!("Writer loop: dropping oversized frame at index {frame_index}");
                    if frame_index < batch_back.len() {
                        batch_back.remove(frame_index);
                    }
                    if !batch_back.is_empty() {
                        sealed_batch = Some(batch_back);
                    }
                }
                WriterOpResult::Result(Err(DiskWriteError::Encode(err))) => {
                    error!("Writer loop: fatal batch encode error: {err}");
                    break;
                }
                WriterOpResult::Result(Err(DiskWriteError::Io(err))) => {
                    warn!("Writer loop: transient write I/O error: {err}");
                    sealed_batch = Some(batch_back);
                    retry_at = Some(Instant::now() + transport_cfg.poll_interval);
                }
            }
        }
    }

    /// Signal fatal corruption to the remote endpoint respecting per-role file ownership:
    /// Host owns `session.bin` (`mark_resetting`), while Peer owns `hb_peer.bin` (`mark_peer_stopping`).
    fn signal_fatal_session_reset(session: &DiskSession) {
        if session.is_host() {
            let _ = session.mark_resetting();
        } else {
            let _ = session.mark_peer_stopping();
        }
    }

    /// Blocking helper executed on Tokio's blocking pool for one single-ring reader poll cycle.
    fn run_reader_step(
        reader: &mut SlotRingReader,
        session: &DiskSession,
        check_validity: bool,
        can_read: bool,
    ) -> ReaderStepResult {
        if check_validity && !session.check_session_validity() {
            return ReaderStepResult {
                session_valid: false,
                batches: Vec::new(),
                torn: false,
                fatal_corrupt: None,
                io_error: None,
            };
        }

        let mut batches = Vec::new();
        if can_read {
            for _ in 0..MAX_READ_BATCHES {
                match reader.try_read_batch() {
                    Ok(Some(frames)) => batches.push(frames),
                    Ok(None) => break,
                    Err(
                        err @ (DiskReadError::Corrupt { .. } | DiskReadError::SeqMismatch { .. }),
                    ) => {
                        Self::signal_fatal_session_reset(session);
                        return ReaderStepResult {
                            session_valid: true,
                            batches,
                            torn: false,
                            fatal_corrupt: Some(err),
                            io_error: None,
                        };
                    }
                    Err(DiskReadError::Io(io_err)) => {
                        let _ = reader.flush_ack_if_dirty();
                        let valid = session.check_session_validity();
                        return ReaderStepResult {
                            session_valid: valid,
                            batches,
                            torn: reader.is_torn(),
                            fatal_corrupt: None,
                            io_error: if valid { Some(io_err) } else { None },
                        };
                    }
                }
            }
        }

        // Promptly publish consumed ACKs at the end of every active step so the remote writer
        // never stalls waiting for a half-ring threshold.
        if let Err(io_err) = reader.flush_ack_if_dirty() {
            let valid = session.check_session_validity();
            return ReaderStepResult {
                session_valid: valid,
                batches,
                torn: reader.is_torn(),
                fatal_corrupt: None,
                io_error: if valid { Some(io_err) } else { None },
            };
        }

        ReaderStepResult {
            session_valid: true,
            batches,
            torn: reader.is_torn(),
            fatal_corrupt: None,
            io_error: None,
        }
    }

    /// Drain `buffered_data` into `backlog` while `backlog.total() < DISPATCH_BACKLOG_CAP`.
    fn drain_buffered_data(
        conn_map: &ConnMap,
        backlog: &mut DispatchBacklog,
        buffered_data: &mut VecDeque<Frame>,
    ) -> bool {
        if buffered_data.is_empty() || backlog.total() >= DISPATCH_BACKLOG_CAP {
            return false;
        }
        let mut progressed = false;
        let map = conn_map.read().unwrap_or_else(|e| e.into_inner());
        while backlog.total() < DISPATCH_BACKLOG_CAP {
            let Some(frame) = buffered_data.pop_front() else {
                break;
            };
            backlog.route_with_map(&map, frame);
            progressed = true;
        }
        if backlog.flush_with_map(&map) {
            progressed = true;
        }
        progressed
    }

    /// Async reader task: probes ONLY the next single ring slot, reads up to `MAX_READ_BATCHES`
    /// consecutive batches, classifies ALL CTRL frames before routing DATA/FIN per batch, and
    /// pauses reading new slots when `backlog >= DISPATCH_BACKLOG_CAP` (zero dropped frames!).
    async fn reader_loop(
        session: Arc<DiskSession>,
        transport_cfg: DiskTransportConfig,
        conn_map: ConnMap,
        unhandled_tx: mpsc::UnboundedSender<UnhandledConn>,
        config_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
        shutdown: watch::Sender<bool>,
    ) {
        info!(
            "Disk Async Reader Task started ({} gen={}, slots={}).",
            session.role,
            session.session_gen,
            session.slots()
        );
        let shutdown_rx = shutdown.subscribe();

        let mut reader = Some(SlotRingReader::with_slots(
            session.inbound_dir(),
            session.session_gen,
            transport_cfg.clone(),
            session.slots(),
        ));
        let mut backlog = DispatchBacklog::new();
        let mut buffered_data: VecDeque<Frame> = VecDeque::new();
        let mut last_validity_check = Instant::now();
        let mut last_active = Instant::now();

        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            let mut active = backlog.flush(&conn_map);
            if Self::drain_buffered_data(&conn_map, &mut backlog, &mut buffered_data) {
                active = true;
            }

            let check_validity = last_validity_check.elapsed() >= SESSION_VALIDITY_CHECK_INTERVAL;
            let can_read = buffered_data.is_empty() && backlog.total() < DISPATCH_BACKLOG_CAP;
            let need_disk_step = can_read
                || check_validity
                || reader.as_ref().is_some_and(SlotRingReader::has_unacked);

            let mut torn = false;
            let mut io_err_seen = false;

            if need_disk_step {
                let mut r = reader.take().expect("reader must be present");
                let session_bg = Arc::clone(&session);

                let handle = tokio::task::spawn_blocking(move || {
                    let res = Self::run_reader_step(&mut r, &session_bg, check_validity, can_read);
                    (r, res)
                });

                let (r_back, step) = tokio::select! {
                    biased;
                    _ = wait_for_cancel(shutdown_rx.clone()) => break,
                    res = handle => match res {
                        Ok(pair) => pair,
                        Err(err) => {
                            error!("Reader loop: blocking read task panicked: {err}");
                            break;
                        }
                    }
                };
                reader = Some(r_back);
                if check_validity {
                    last_validity_check = Instant::now();
                }

                if !step.session_valid {
                    warn!("Reader loop: session invalidated or reset, exiting.");
                    break;
                }

                if let Some(corrupt) = step.fatal_corrupt {
                    error!(
                        "Reader loop: batch corruption detected, signaled session reset and exiting: {corrupt}"
                    );
                    break;
                }

                torn = step.torn;

                for batch in step.batches {
                    active = true;
                    let mut batch_data = Vec::new();
                    // Classify ALL CTRL frames in this batch FIRST before routing any DATA/FIN.
                    for frame in batch {
                        if is_ctrl_msg_type(frame.msg_type) {
                            Self::classify_ctrl_frame(
                                &conn_map,
                                &unhandled_tx,
                                config_tx.as_ref(),
                                &mut backlog,
                                &mut buffered_data,
                                &shutdown,
                                frame,
                            );
                        } else {
                            batch_data.push(frame);
                        }
                    }
                    if !batch_data.is_empty() {
                        buffered_data.extend(batch_data);
                        let _ =
                            Self::drain_buffered_data(&conn_map, &mut backlog, &mut buffered_data);
                    }
                }

                if let Some(io_err) = step.io_error {
                    warn!("Reader loop: transient disk read I/O error: {io_err}");
                    io_err_seen = true;
                }
            }

            if active && !io_err_seen {
                last_active = Instant::now();
                tokio::task::yield_now().await;
            } else {
                if active {
                    last_active = Instant::now();
                }
                let wait_dur = if torn
                    || io_err_seen
                    || last_active.elapsed() < READER_HOT_WINDOW
                    || backlog.total() > 0
                    || !buffered_data.is_empty()
                {
                    transport_cfg.poll_interval
                } else {
                    transport_cfg.idle_poll_interval
                };
                tokio::select! {
                    biased;
                    _ = wait_for_cancel(shutdown_rx.clone()) => break,
                    _ = tokio::time::sleep(wait_dur) => {}
                }
            }
        }
    }

    /// Dispatch a single control-plane frame (`ConfigSync`, `Connect`, `Connected`, `Close`).
    fn classify_ctrl_frame(
        conn_map: &ConnMap,
        unhandled_tx: &mpsc::UnboundedSender<UnhandledConn>,
        config_tx: Option<&mpsc::UnboundedSender<Vec<u8>>>,
        backlog: &mut DispatchBacklog,
        buffered_data: &mut VecDeque<Frame>,
        shutdown: &watch::Sender<bool>,
        frame: Frame,
    ) {
        if frame.msg_type == MsgType::ConfigSync {
            if let Some(tx) = config_tx {
                let _ = tx.send(frame.payload.to_vec());
            }
            return;
        }
        if frame.msg_type == MsgType::Connect {
            let (tx_conn, rx_conn) = mpsc::channel::<Frame>(SLOT_CHANNEL_CAP);
            let (cancel, _) = watch::channel(false);

            let inserted = {
                let mut map = conn_map.write().unwrap_or_else(|e| e.into_inner());
                if *shutdown.borrow() {
                    return;
                }
                match map.entry(frame.conn_id) {
                    Entry::Occupied(_) => false,
                    Entry::Vacant(slot) => {
                        slot.insert(ConnSlot {
                            tx: tx_conn,
                            rx: Some(rx_conn),
                            cancel,
                        });
                        true
                    }
                }
            };
            if !inserted {
                warn!(
                    "dropping duplicate MsgType::Connect: conn_id={} already exists",
                    frame.conn_id
                );
                return;
            }

            // Defensively clear any leftover queued frames if conn_id was recycled.
            backlog.remove_conn(frame.conn_id);
            buffered_data.retain(|f| f.conn_id != frame.conn_id);
            let target_addr = String::from_utf8_lossy(&frame.payload).into_owned();

            if unhandled_tx
                .send(UnhandledConn {
                    conn_id: frame.conn_id,
                    target_addr,
                })
                .is_err()
            {
                let mut map = conn_map.write().unwrap_or_else(|e| e.into_inner());
                if let Some(slot) = map.remove(&frame.conn_id) {
                    slot.cancel.send_replace(true);
                }
            }
            return;
        }
        if frame.msg_type == MsgType::Close || frame.msg_type == MsgType::Connected {
            let map = conn_map.read().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = map.get(&frame.conn_id) {
                let close = frame.msg_type == MsgType::Close;
                let conn_id = frame.conn_id;
                if slot.tx.try_send(frame).is_err() || close {
                    slot.cancel.send_replace(true);
                }
                if close {
                    backlog.remove_conn(conn_id);
                    buffered_data.retain(|f| f.conn_id != conn_id);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::future::{Future, poll_fn};
    use std::path::{Path, PathBuf};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::task::Poll;

    use tokio::time::sleep;

    use super::*;
    use crate::disk_io;
    use crate::disk_transport::read_ack_file;
    use crate::protocol::{HOST_CONN_ID_BASE, PEER_CONN_ID_BASE, encode_batch};

    static TEST_ROOT_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempRoot {
        path: PathBuf,
    }

    impl TempRoot {
        fn new(tag: &str) -> Self {
            let seq = TEST_ROOT_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "disk_proxy_tunnel_{tag}_{}_{}",
                std::process::id(),
                seq
            ));
            fs::create_dir_all(&path).expect("create temp test root");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn fast_test_cfg() -> DiskTransportConfig {
        DiskTransportConfig {
            batch_window: Duration::from_millis(2),
            max_batch_bytes: 256 * 1024,
            poll_interval: Duration::from_millis(5),
            idle_poll_interval: Duration::from_millis(10),
            corrupt_grace: Duration::from_millis(80),
        }
    }

    async fn with_test_timeout(test: impl Future<Output = ()>) {
        tokio::time::timeout(Duration::from_secs(15), test)
            .await
            .expect("tunnel_async test timed out");
    }

    async fn wait_until(mut ready: impl FnMut() -> bool) {
        while !ready() {
            sleep(Duration::from_millis(5)).await;
        }
    }

    async fn assert_pending<F: Future>(mut future: Pin<&mut F>) {
        poll_fn(|cx| {
            assert!(future.as_mut().poll(cx).is_pending(), "expected pending");
            Poll::Ready(())
        })
        .await;
    }

    type EnginePair = (
        TempRoot,
        Arc<TunnelAsyncEngine>,
        mpsc::UnboundedReceiver<UnhandledConn>,
        Arc<TunnelAsyncEngine>,
        mpsc::UnboundedReceiver<UnhandledConn>,
    );

    fn engine_pair(tag: &str, cfg: DiskTransportConfig) -> EnginePair {
        engine_pair_with_slots(tag, cfg, crate::disk_transport::RING_SLOTS)
    }

    fn engine_pair_with_slots(tag: &str, cfg: DiskTransportConfig, slots: usize) -> EnginePair {
        let root = TempRoot::new(tag);
        let host_session = DiskSession::new_host_with_slots(
            root.path(),
            "default",
            "default",
            Duration::ZERO,
            slots,
        )
        .expect("Host session init failed");
        let peer_session =
            DiskSession::attach(root.path(), "default", "default", 0).expect("Peer attach failed");
        assert_eq!(peer_session.slots(), slots);
        let (host, host_unhandled) = TunnelAsyncEngine::new(host_session, cfg.clone());
        let (peer, peer_unhandled) = TunnelAsyncEngine::new(peer_session, cfg);
        (root, host, host_unhandled, peer, peer_unhandled)
    }

    #[tokio::test]
    async fn test_bidirectional_ctrl_data_integrity_and_fin_fifo() {
        with_test_timeout(async {
            let (_root, host, _host_unhandled, peer, mut peer_unhandled) =
                engine_pair("bidir_fin", fast_test_cfg());

            let counter = AtomicU32::new(HOST_CONN_ID_BASE);
            let (conn_id, mut host_rx) = host.allocate_conn(&counter, Role::Host);
            assert!((HOST_CONN_ID_BASE..PEER_CONN_ID_BASE).contains(&conn_id));

            host.send_ctrl(Frame::new(
                conn_id,
                MsgType::Connect,
                b"127.0.0.1:8080".to_vec(),
            ))
            .unwrap();

            let incoming = peer_unhandled.recv().await.expect("unhandled conn");
            assert_eq!(incoming.conn_id, conn_id);
            assert_eq!(incoming.target_addr, "127.0.0.1:8080");
            let mut peer_rx = peer.accept_conn(conn_id).expect("accept_conn");

            peer.send_ctrl(Frame::new(conn_id, MsgType::Connected, vec![]))
                .unwrap();
            let ack = host_rx.recv().await.expect("CONNECTED frame");
            assert_eq!(ack.msg_type, MsgType::Connected);

            // Stream 1 MiB across 32 KiB chunks followed by FIN in strict FIFO order.
            let total_size = 1024 * 1024;
            let chunk_size = 32 * 1024;
            let expected: Vec<u8> = (0..total_size).map(|i| (i % 251) as u8).collect();

            let recv_task = tokio::spawn(async move {
                let mut got = Vec::with_capacity(total_size);
                let mut saw_fin = false;
                while let Some(frame) = peer_rx.recv().await {
                    match frame.msg_type {
                        MsgType::Data => got.extend_from_slice(&frame.payload),
                        MsgType::Fin => {
                            saw_fin = true;
                            break;
                        }
                        other => panic!("unexpected frame type: {other}"),
                    }
                }
                (got, saw_fin)
            });

            let mut offset = 0;
            while offset < total_size {
                let end = (offset + chunk_size).min(total_size);
                host.send_data(Frame::new(
                    conn_id,
                    MsgType::Data,
                    expected[offset..end].to_vec(),
                ))
                .await
                .unwrap();
                offset = end;
            }
            host.send_data(Frame::new(conn_id, MsgType::Fin, vec![]))
                .await
                .unwrap();

            let (received, saw_fin) = recv_task.await.unwrap();
            assert!(saw_fin, "must observe FIN after all DATA");
            assert_eq!(received, expected);

            // Peer -> Host reverse data reply.
            peer.send_data(Frame::new(conn_id, MsgType::Data, b"peer-pong".to_vec()))
                .await
                .unwrap();
            let reply = host_rx.recv().await.expect("reverse DATA");
            assert_eq!(reply.msg_type, MsgType::Data);
            assert_eq!(reply.payload.as_ref(), b"peer-pong");
        })
        .await;
    }

    #[tokio::test]
    async fn test_config_sync_channel() {
        with_test_timeout(async {
            let root = TempRoot::new("config_sync");
            let host_session =
                DiskSession::new_host(root.path(), "default", "default", Duration::ZERO).unwrap();
            let peer_session = DiskSession::attach(root.path(), "default", "default", 0).unwrap();

            let cfg = fast_test_cfg();
            let (host, _host_unhandled) = TunnelAsyncEngine::new(host_session, cfg.clone());
            let (_peer, _peer_unhandled, mut config_rx) =
                TunnelAsyncEngine::new_with_config_channel(peer_session, cfg);

            let payload = br#"{"listen":"127.0.0.1:1080"}"#.to_vec();
            host.send_config_sync(payload.clone()).unwrap();

            let got = config_rx.recv().await.expect("config sync payload");
            assert_eq!(got, payload);
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_burst_connect_before_data_ordering() {
        with_test_timeout(async {
            let (_root, host, _host_unhandled, peer, mut peer_unhandled) =
                engine_pair("burst_connect", fast_test_cfg());

            let conn_count = 100u32;
            let mut host_rxs = Vec::with_capacity(conn_count as usize);
            for i in 0..conn_count {
                let conn_id = 1000 + i;
                host_rxs.push(host.register_conn(conn_id));
                host.send_ctrl(Frame::new(
                    conn_id,
                    MsgType::Connect,
                    format!("127.0.0.1:{}", 9000 + i).into_bytes(),
                ))
                .unwrap();
            }
            for i in 0..conn_count {
                let conn_id = 1000 + i;
                host.send_data(Frame::new(
                    conn_id,
                    MsgType::Data,
                    format!("first_packet_{conn_id}").into_bytes(),
                ))
                .await
                .unwrap();
            }

            for _ in 0..conn_count {
                let unhandled = peer_unhandled.recv().await.expect("unhandled conn");
                let conn_id = unhandled.conn_id;
                let mut rx = peer.accept_conn(conn_id).expect("accept_conn");
                let first = rx.recv().await.expect("first DATA frame");
                assert_eq!(first.msg_type, MsgType::Data);
                assert_eq!(
                    first.payload.as_ref(),
                    format!("first_packet_{conn_id}").as_bytes()
                );
            }
        })
        .await;
    }

    #[tokio::test]
    async fn test_single_batch_connect_and_data_ordering() {
        with_test_timeout(async {
            let root = TempRoot::new("single_batch_order");
            let host_session = DiskSession::new_host_with_slots(
                root.path(),
                "default",
                "default",
                Duration::ZERO,
                4,
            )
            .unwrap();
            let h2p = host_session.outbound_dir();

            // Write a single batch where DATA even appears before CONNECT on disk:
            // reader MUST classify ALL CTRL frames before routing any DATA/FIN in the batch!
            let conn_id = 777;
            let batch_raw = encode_batch(
                1,
                1,
                &[
                    Frame::new(conn_id, MsgType::Data, b"early-data-1".as_slice()),
                    Frame::new(conn_id, MsgType::Connect, b"127.0.0.1:7777".as_slice()),
                    Frame::new(conn_id, MsgType::Data, b"early-data-2".as_slice()),
                    Frame::new(conn_id, MsgType::Fin, &[][..]),
                ],
            )
            .unwrap();
            disk_io::write_in_place_writethrough(&disk_io::slot_path(&h2p, 0), &batch_raw).unwrap();

            let peer_session = DiskSession::attach(root.path(), "default", "default", 0).unwrap();
            let (peer, mut unhandled) = TunnelAsyncEngine::new(peer_session, fast_test_cfg());

            let incoming = unhandled.recv().await.expect("CONNECT classified first");
            assert_eq!(incoming.conn_id, conn_id);
            assert_eq!(incoming.target_addr, "127.0.0.1:7777");

            let mut rx = peer.accept_conn(conn_id).expect("accept_conn");
            assert_eq!(rx.recv().await.unwrap().payload.as_ref(), b"early-data-1");
            assert_eq!(rx.recv().await.unwrap().payload.as_ref(), b"early-data-2");
            assert_eq!(rx.recv().await.unwrap().msg_type, MsgType::Fin);
        })
        .await;
    }

    #[tokio::test]
    async fn test_backlog_backpressure_pauses_disk_reads_with_zero_data_loss() {
        with_test_timeout(async {
            let mut cfg = fast_test_cfg();
            cfg.max_batch_bytes = 2048;
            let (_root, host, _host_unhandled, peer, mut peer_unhandled) =
                engine_pair_with_slots("backlog_bp_zero_loss", cfg, 4);

            let slow_id = 42;
            let fast_id = 43;
            for conn_id in [slow_id, fast_id] {
                host.send_ctrl(Frame::new(
                    conn_id,
                    MsgType::Connect,
                    b"127.0.0.1:8080".to_vec(),
                ))
                .unwrap();
                assert_eq!(peer_unhandled.recv().await.unwrap().conn_id, conn_id);
            }
            let mut slow_rx = peer.accept_conn(slow_id).unwrap();
            let mut fast_rx = peer.accept_conn(fast_id).unwrap();

            // Push enough frames to saturate slow_rx (256) + DISPATCH_BACKLOG_CAP (512) + extra
            // batches on disk (exceeding the 4-slot ring!) so writer hits WindowFull too.
            let total_slow = SLOT_CHANNEL_CAP + DISPATCH_BACKLOG_CAP + 400;
            let host_sender = Arc::clone(&host);
            let send_task = tokio::spawn(async move {
                for i in 0..total_slow {
                    host_sender
                        .send_data(Frame::new(
                            slow_id,
                            MsgType::Data,
                            (i as u32).to_le_bytes().to_vec(),
                        ))
                        .await
                        .unwrap();
                }
                host_sender
                    .send_data(Frame::new(
                        fast_id,
                        MsgType::Data,
                        b"fast-after-bp".to_vec(),
                    ))
                    .await
                    .unwrap();
            });

            // Wait until slow_rx is full and reader backlog is saturated (disk reads paused).
            wait_until(|| slow_rx.len() == SLOT_CHANNEL_CAP).await;
            sleep(Duration::from_millis(50)).await;
            assert!(matches!(
                fast_rx.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));

            // Now drain slow_rx: EVERY SINGLE frame (0..total_slow) + fast_id frame MUST arrive
            // in exact order with ZERO data loss!
            for expected_i in 0..total_slow {
                let frame = slow_rx.recv().await.expect("slow_rx frame");
                assert_eq!(frame.msg_type, MsgType::Data);
                assert_eq!(frame.payload.as_ref(), &(expected_i as u32).to_le_bytes());
            }
            let fast_frame = fast_rx.recv().await.expect("fast_rx frame");
            assert_eq!(fast_frame.payload.as_ref(), b"fast-after-bp");

            send_task.await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn test_sliding_window_backpressure_retains_pending_batch_zero_loss() {
        with_test_timeout(async {
            let root = TempRoot::new("window_bp_zero_loss");
            let cfg = DiskTransportConfig {
                batch_window: Duration::from_millis(1),
                max_batch_bytes: 64,
                poll_interval: Duration::from_millis(5),
                idle_poll_interval: Duration::from_millis(10),
                corrupt_grace: Duration::from_secs(1),
            };
            let host_session = DiskSession::new_host_with_slots(
                root.path(),
                "default",
                "default",
                Duration::ZERO,
                4,
            )
            .unwrap();
            let outbound_dir = host_session.outbound_dir();

            // Start ONLY host engine (no peer reader yet): 4-slot ring fills and writer hits
            // WindowFull while retaining pending batches in memory.
            let (host, _host_unhandled) = TunnelAsyncEngine::new(host_session, cfg.clone());
            host.send_ctrl(Frame::new(7, MsgType::Connect, b"127.0.0.1:7777".to_vec()))
                .unwrap();
            for i in 0u32..10 {
                host.send_data(Frame::new(7, MsgType::Data, vec![(i + 10) as u8; 64]))
                    .await
                    .unwrap();
            }
            host.send_data(Frame::new(7, MsgType::Fin, vec![]))
                .await
                .unwrap();

            // Wait until all 4 ring slots (seq 1..=4) are populated and writer is paused on WindowFull.
            wait_until(|| {
                (0..4).all(|idx| {
                    disk_io::read_slot_batch_bytes(
                        &disk_io::slot_path(&outbound_dir, idx),
                        1,
                        (idx + 1) as u64,
                        4096,
                    )
                    .unwrap()
                    .is_some()
                })
            })
            .await;
            sleep(Duration::from_millis(30)).await;
            // Slot 0 must still hold unread seq 1 (NEVER overwritten while unacked!).
            let slot0_bytes =
                disk_io::read_slot_batch_bytes(&disk_io::slot_path(&outbound_dir, 0), 1, 1, 4096)
                    .unwrap()
                    .expect("slot 0 must retain unread batch seq 1");
            assert_eq!(
                crate::protocol::parse_batch_header(&slot0_bytes)
                    .unwrap()
                    .batch_seq,
                1
            );

            // Now attach peer reader: CONNECT + ALL 10 DATA frames + FIN must arrive with ZERO loss!
            let peer_session = DiskSession::attach(root.path(), "default", "default", 0).unwrap();
            let (peer, mut unhandled) = TunnelAsyncEngine::new(peer_session, cfg);
            assert_eq!(unhandled.recv().await.unwrap().conn_id, 7);
            let mut rx7 = peer.accept_conn(7).unwrap();
            for i in 0u32..10 {
                let frame = rx7.recv().await.expect("retained DATA frame");
                assert_eq!(frame.msg_type, MsgType::Data);
                assert_eq!(frame.payload.as_ref(), vec![(i + 10) as u8; 64].as_slice());
            }
            assert_eq!(rx7.recv().await.unwrap().msg_type, MsgType::Fin);
        })
        .await;
    }

    #[tokio::test]
    async fn test_ring_wraparound_more_than_slots_batches() {
        with_test_timeout(async {
            let cfg = DiskTransportConfig {
                batch_window: Duration::from_millis(1),
                max_batch_bytes: 32 * 1024,
                poll_interval: Duration::from_millis(5),
                idle_poll_interval: Duration::from_millis(10),
                corrupt_grace: Duration::from_secs(1),
            };
            // 4-slot ring: 1 MiB across 32 KiB chunks wraps the 4-slot ring >8 full revolutions!
            let (_root, host, _host_unhandled, peer, mut peer_unhandled) =
                engine_pair_with_slots("ring_wrap_4", cfg, 4);

            let counter = AtomicU32::new(HOST_CONN_ID_BASE);
            let (conn_id, mut host_rx) = host.allocate_conn(&counter, Role::Host);
            host.send_ctrl(Frame::new(
                conn_id,
                MsgType::Connect,
                b"127.0.0.1:9000".to_vec(),
            ))
            .unwrap();
            let incoming = peer_unhandled.recv().await.expect("CONNECT");
            assert_eq!(incoming.conn_id, conn_id);
            let mut peer_rx = peer.accept_conn(conn_id).unwrap();

            peer.send_ctrl(Frame::new(conn_id, MsgType::Connected, vec![]))
                .unwrap();
            assert_eq!(host_rx.recv().await.unwrap().msg_type, MsgType::Connected);

            let total_size = 1024 * 1024;
            let chunk_size = 32 * 1024;
            let expected: Vec<u8> = (0..total_size).map(|i| ((i * 7 + 3) % 251) as u8).collect();

            let recv_task = tokio::spawn(async move {
                let mut got = Vec::with_capacity(total_size);
                let mut saw_fin = false;
                while let Some(frame) = peer_rx.recv().await {
                    match frame.msg_type {
                        MsgType::Data => got.extend_from_slice(&frame.payload),
                        MsgType::Fin => {
                            saw_fin = true;
                            break;
                        }
                        other => panic!("unexpected frame: {other}"),
                    }
                }
                (got, saw_fin)
            });

            let mut offset = 0;
            while offset < total_size {
                let end = (offset + chunk_size).min(total_size);
                host.send_data(Frame::new(
                    conn_id,
                    MsgType::Data,
                    expected[offset..end].to_vec(),
                ))
                .await
                .unwrap();
                offset = end;
            }
            host.send_data(Frame::new(conn_id, MsgType::Fin, vec![]))
                .await
                .unwrap();

            let (received, saw_fin) = recv_task.await.unwrap();
            assert!(saw_fin);
            assert_eq!(received, expected);

            peer.send_data(Frame::new(
                conn_id,
                MsgType::Data,
                b"ring-reverse-ok".to_vec(),
            ))
            .await
            .unwrap();
            let reply = host_rx.recv().await.unwrap();
            assert_eq!(reply.payload.as_ref(), b"ring-reverse-ok");
        })
        .await;
    }

    #[tokio::test]
    async fn test_torn_read_recovery_without_dropping_batch() {
        with_test_timeout(async {
            let root = TempRoot::new("torn_read_recover");
            let host_session = DiskSession::new_host_with_slots(
                root.path(),
                "default",
                "default",
                Duration::ZERO,
                4,
            )
            .unwrap();
            let h2p = host_session.outbound_dir();

            let conn_id = 555u32;
            let valid_batch = encode_batch(
                1,
                1,
                &[
                    Frame::new(conn_id, MsgType::Connect, b"127.0.0.1:5555".as_slice()),
                    Frame::new(conn_id, MsgType::Data, b"recovered-after-torn".as_slice()),
                ],
            )
            .unwrap();
            let mut torn_batch = valid_batch.clone();
            *torn_batch.last_mut().unwrap() ^= 0xFF;

            disk_io::write_in_place_writethrough(&disk_io::slot_path(&h2p, 0), &torn_batch)
                .unwrap();

            let cfg = DiskTransportConfig {
                corrupt_grace: Duration::from_secs(1),
                batch_window: Duration::from_millis(2),
                poll_interval: Duration::from_millis(5),
                idle_poll_interval: Duration::from_millis(50),
                ..DiskTransportConfig::default()
            };
            let peer_session = DiskSession::attach(root.path(), "default", "default", 0).unwrap();
            let (peer, mut peer_unhandled) = TunnelAsyncEngine::new(peer_session, cfg);

            // While torn within corrupt_grace, slot 0 stays unread & unacked.
            sleep(Duration::from_millis(40)).await;
            assert!(matches!(
                peer_unhandled.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
            assert_eq!(read_ack_file(&h2p, 1).unwrap(), Some(0));

            // Writer finishes writing valid slot 0 -> recovers cleanly with ZERO loss!
            disk_io::write_in_place_writethrough(&disk_io::slot_path(&h2p, 0), &valid_batch)
                .unwrap();
            let incoming = peer_unhandled
                .recv()
                .await
                .expect("CONNECT after torn recovery");
            assert_eq!(incoming.conn_id, conn_id);
            let mut rx = peer.accept_conn(conn_id).expect("accept_conn");
            let frame = rx.recv().await.expect("DATA after torn recovery");
            assert_eq!(frame.payload.as_ref(), b"recovered-after-torn");
        })
        .await;
    }

    #[tokio::test]
    async fn test_session_reset_and_corrupt_batch_cancel_engine() {
        with_test_timeout(async {
            // Part A: Host takeover invalidates old host & peer engines.
            let (root, old_host, mut old_host_unhandled, old_peer, mut old_peer_unhandled) =
                engine_pair("session_reset", fast_test_cfg());
            let mut old_host_rx = old_host.register_conn(11);
            let host_conn_cancel = old_host.conn_cancelled(11);
            tokio::pin!(host_conn_cancel);
            assert_pending(host_conn_cancel.as_mut()).await;

            let new_host_session =
                DiskSession::new_host(root.path(), "default", "default", Duration::ZERO).unwrap();
            assert_eq!(new_host_session.session_gen, 2);

            old_host.cancelled().await;
            old_peer.cancelled().await;
            host_conn_cancel.await;
            assert_eq!(old_host.conn_count(), 0);
            assert!(old_host_rx.recv().await.is_none());
            assert!(old_host_unhandled.recv().await.is_none());
            assert!(old_peer_unhandled.recv().await.is_none());

            // Part B: Persistent corrupt inbound slot on Peer marks PEER_STOPPING and cancels Peer engine.
            let new_peer_session =
                DiskSession::attach(root.path(), "default", "default", 0).unwrap();
            let peer_inbound_dir = new_peer_session.inbound_dir();
            let (peer_engine, mut peer_unhandled) =
                TunnelAsyncEngine::new(new_peer_session, fast_test_cfg());

            let mut corrupt_h2p =
                encode_batch(2, 1, &[Frame::new(1, MsgType::Data, b"bad".as_slice())]).unwrap();
            *corrupt_h2p.last_mut().unwrap() ^= 0xFF;
            let bad_h2p_path = disk_io::slot_path(&peer_inbound_dir, 0);
            disk_io::write_in_place_writethrough(&bad_h2p_path, &corrupt_h2p).unwrap();

            peer_engine.cancelled().await;
            assert!(peer_unhandled.recv().await.is_none());
            let peer_hb = new_host_session
                .read_peer_heartbeat()
                .unwrap()
                .expect("hb_peer.bin must exist");
            assert_eq!(peer_hb.status, crate::disk_session::PEER_STOPPING);

            // Part C: Persistent corrupt inbound slot on Host marks session.bin STATUS_RESETTING and cancels Host.
            let host_session_gen3 =
                DiskSession::new_host(root.path(), "default", "default", Duration::ZERO).unwrap();
            assert_eq!(host_session_gen3.session_gen, 3);
            let host_inbound_gen3 = host_session_gen3.inbound_dir();
            let (host_engine, mut host_unhandled) =
                TunnelAsyncEngine::new(host_session_gen3, fast_test_cfg());
            let host_session_check = host_engine.session().clone();

            let mut corrupt_p2h =
                encode_batch(3, 1, &[Frame::new(1, MsgType::Data, b"bad".as_slice())]).unwrap();
            *corrupt_p2h.last_mut().unwrap() ^= 0xFF;
            let bad_p2h_path = disk_io::slot_path(&host_inbound_gen3, 0);
            disk_io::write_in_place_writethrough(&bad_p2h_path, &corrupt_p2h).unwrap();

            host_engine.cancelled().await;
            assert!(host_unhandled.recv().await.is_none());
            assert!(
                !host_session_check.check_session_validity(),
                "Host corrupt batch must mark session.bin STATUS_RESETTING"
            );
        })
        .await;
    }

    #[tokio::test]
    async fn test_drop_engine_and_shutdown_rejects_late_ops() {
        with_test_timeout(async {
            let root = TempRoot::new("drop_shutdown");
            let session =
                DiskSession::new_host(root.path(), "default", "default", Duration::ZERO).unwrap();
            let (engine, mut unhandled) = TunnelAsyncEngine::new(session, fast_test_cfg());
            let weak_session = Arc::downgrade(engine.session());
            let tx_ctrl = engine.tx_ctrl.clone();
            let tx_data = engine.tx_data.clone();
            let mut rx = engine.register_conn(42);

            tokio::task::yield_now().await;
            assert!(!tx_ctrl.is_closed());
            assert!(!tx_data.is_closed());

            engine.shutdown_all_conns();
            assert!(rx.recv().await.is_none());
            assert!(unhandled.recv().await.is_none());
            assert!(engine.register_conn(99).recv().await.is_none());
            assert!(
                engine
                    .send_ctrl(Frame::new(99, MsgType::Connect, vec![]))
                    .is_err()
            );
            assert!(
                engine
                    .send_data(Frame::new(99, MsgType::Data, vec![]))
                    .await
                    .is_err()
            );

            drop(engine);
            tx_data.closed().await;
            assert!(tx_ctrl.is_closed());
            wait_until(|| weak_session.upgrade().is_none()).await;
        })
        .await;
    }

    #[tokio::test]
    async fn test_duplicate_connect_ignored_and_oversized_frame_dropped() {
        with_test_timeout(async {
            let (_root, host, _host_unhandled, peer, mut peer_unhandled) =
                engine_pair("dup_oversized", fast_test_cfg());

            host.send_ctrl(Frame::new(50, MsgType::Connect, b"127.0.0.1:1".to_vec()))
                .unwrap();
            host.send_ctrl(Frame::new(50, MsgType::Connect, b"127.0.0.1:2".to_vec()))
                .unwrap();
            host.send_ctrl(Frame::new(51, MsgType::Connect, b"127.0.0.1:3".to_vec()))
                .unwrap();

            let first = peer_unhandled.recv().await.unwrap();
            assert_eq!(first.conn_id, 50);
            assert_eq!(first.target_addr, "127.0.0.1:1");
            let second = peer_unhandled.recv().await.unwrap();
            assert_eq!(second.conn_id, 51);
            assert_eq!(second.target_addr, "127.0.0.1:3");

            let mut rx50 = peer.accept_conn(50).unwrap();

            host.send_data(Frame::new(
                50,
                MsgType::Data,
                vec![0u8; MAX_FRAME_PAYLOAD_LEN + 1],
            ))
            .await
            .unwrap();
            host.send_data(Frame::new(50, MsgType::Data, b"after-oversized".to_vec()))
                .await
                .unwrap();

            let got = rx50.recv().await.expect("frame after oversized");
            assert_eq!(got.payload.as_ref(), b"after-oversized");
        })
        .await;
    }
}
