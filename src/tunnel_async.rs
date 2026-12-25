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
    BatchReader, BatchWriter, DirChangeNotifier, DiskReadError, DiskTransportConfig,
    DiskWriteError, TransportMode,
};
use crate::protocol::{
    BatchEncodeError, CONFIG_SYNC_CONN_ID, Frame, MAX_BATCH_PAYLOAD_LEN, MAX_FRAME_PAYLOAD_LEN,
    MsgType, Role, next_conn_id,
};

const DATA_CHANNEL_CAP: usize = 1024;
const SLOT_CHANNEL_CAP: usize = 256;

/// Global inbound dispatch backlog cap before pausing disk `d_*.bin` reads so backpressure
/// propagates through the spool directory sliding window to the remote sender.
const DISPATCH_BACKLOG_CAP: usize = 512;

/// Maximum CTRL frames packed into a single `c_*.bin` batch write.
const MAX_CTRL_BATCH_FRAMES: usize = 512;
/// Maximum CTRL batch files consumed per blocking reader step.
const MAX_CTRL_READ_BATCHES: usize = 16;
/// Minimum interval between routine `session.json` validity checks (throttling NAS metadata I/O).
const SESSION_VALIDITY_CHECK_INTERVAL: Duration = Duration::from_millis(500);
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
            // Connection already hard-cancelled by CTRL CLOSE; drop any trailing DATA/FIN
            // arriving from earlier disk batches so it cannot refill backlog or leak into rx.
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

/// Result returned by a single blocking disk writer operation.
enum WriterOpResult {
    SessionInvalid,
    CtrlResult(Result<u64, DiskWriteError>),
    DataResult(Result<u64, DiskWriteError>),
}

/// Result returned by a single blocking disk reader step.
struct ReaderStepResult {
    session_valid: bool,
    ctrl_frames: Vec<Frame>,
    data_frames: Vec<Frame>,
    /// True if more in-order CTRL batches (or a fatal CTRL error) remain queued on disk (`buffered_data` dispatch must wait).
    ctrl_pending: bool,
    /// True if the next Slot-mode CTRL slot currently shows a transient torn mid-write within `corrupt_grace`.
    ctrl_torn: bool,
    fatal_corrupt: Option<DiskReadError>,
    io_error: Option<io::Error>,
}

/// Tokio-driven async multiplexing engine over a unidirectional disk/SMB batch spool session.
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
        mut transport_cfg: DiskTransportConfig,
        enable_config_channel: bool,
    ) -> (
        Arc<Self>,
        mpsc::UnboundedReceiver<UnhandledConn>,
        Option<mpsc::UnboundedReceiver<Vec<u8>>>,
    ) {
        // Always align transport mode and ring slot dimensions with the negotiated session
        // so zero-config Peers automatically match Host's `session.bin` layout.
        transport_cfg.mode = session.mode();
        transport_cfg.ctrl_slots = session.ctrl_slots();
        transport_cfg.data_slots = session.data_slots();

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

    /// Send a control-plane `MsgType::ConfigSync` frame over the CTRL lane.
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

    /// Helper to validate frame size and push into a CTRL batch (or stash in `carry_ctrl`).
    fn stage_ctrl_frame(
        frame: Frame,
        pending_ctrl: &mut Vec<Frame>,
        pending_ctrl_bytes: &mut usize,
        carry_ctrl: &mut Option<Frame>,
    ) {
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
        if !pending_ctrl.is_empty()
            && (pending_ctrl.len() >= MAX_CTRL_BATCH_FRAMES
                || pending_ctrl_bytes.saturating_add(flen) > MAX_BATCH_PAYLOAD_LEN)
        {
            *carry_ctrl = Some(frame);
        } else {
            *pending_ctrl_bytes += flen;
            pending_ctrl.push(frame);
        }
    }

    /// Helper to validate frame size and push into a DATA batch (or stash in `carry_data`).
    fn stage_data_frame(
        frame: Frame,
        pending_data: &mut Vec<Frame>,
        pending_data_bytes: &mut usize,
        carry_data: &mut Option<Frame>,
        data_deadline: &mut Option<Instant>,
        effective_max_batch_bytes: usize,
        batch_window: Duration,
    ) {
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
        if !pending_data.is_empty()
            && pending_data_bytes.saturating_add(flen) > effective_max_batch_bytes
        {
            *carry_data = Some(frame);
        } else {
            if pending_data.is_empty() && data_deadline.is_none() {
                *data_deadline = Some(Instant::now() + batch_window);
            }
            *pending_data_bytes += flen;
            pending_data.push(frame);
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

    /// Async writer task: drains CTRL immediately, coalesces DATA frames, runs all disk writes
    /// on `spawn_blocking`, enforces CTRL-before-DATA ordering, and retains DATA on `WindowFull`.
    async fn writer_loop(
        session: Arc<DiskSession>,
        transport_cfg: DiskTransportConfig,
        mut rx_ctrl: mpsc::UnboundedReceiver<Frame>,
        mut rx_data: mpsc::Receiver<Frame>,
        shutdown_rx: watch::Receiver<bool>,
    ) {
        info!(
            "Disk Async Writer Task started ({} gen={}, mode={}).",
            session.role,
            session.session_gen,
            session.mode()
        );

        let effective_max_batch_bytes = transport_cfg.max_batch_bytes.min(MAX_BATCH_PAYLOAD_LEN);
        let mut writer = Some(BatchWriter::new(
            session.mode(),
            session.outbound_dir(),
            session.session_gen,
            transport_cfg.clone(),
        ));

        let mut pending_ctrl: Vec<Frame> = Vec::new();
        let mut pending_ctrl_bytes: usize = 0;
        let mut carry_ctrl: Option<Frame> = None;

        let mut pending_data: Vec<Frame> = Vec::new();
        let mut pending_data_bytes: usize = 0;
        let mut carry_data: Option<Frame> = None;
        let mut data_deadline: Option<Instant> = None;
        let mut data_window_retry_at: Option<Instant> = None;
        let mut data_rx_closed = false;

        let mut last_validity_check = Instant::now();

        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            // 1. Drain ready CTRL frames without delaying for `batch_window`.
            if let Some(frame) = carry_ctrl.take() {
                Self::stage_ctrl_frame(
                    frame,
                    &mut pending_ctrl,
                    &mut pending_ctrl_bytes,
                    &mut carry_ctrl,
                );
            }
            while carry_ctrl.is_none() && pending_ctrl.len() < MAX_CTRL_BATCH_FRAMES {
                match rx_ctrl.try_recv() {
                    Ok(frame) => Self::stage_ctrl_frame(
                        frame,
                        &mut pending_ctrl,
                        &mut pending_ctrl_bytes,
                        &mut carry_ctrl,
                    ),
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        if pending_ctrl.is_empty() && pending_data.is_empty() {
                            return;
                        }
                        break;
                    }
                }
            }

            // 2. Always flush CTRL before any DATA batch (enforces CONNECT/CONNECTED before DATA
            //    and ensures CLOSE/ConfigSync bypass DATA WindowFull backpressure).
            if !pending_ctrl.is_empty() {
                let check_now = last_validity_check.elapsed() >= SESSION_VALIDITY_CHECK_INTERVAL;
                let batch = std::mem::take(&mut pending_ctrl);
                let mut w = writer.take().expect("writer must be present");
                let session_bg = Arc::clone(&session);

                let handle = tokio::task::spawn_blocking(move || {
                    if check_now && !session_bg.check_session_validity() {
                        return (w, batch, WriterOpResult::SessionInvalid);
                    }
                    let res = w.write_ctrl_batch(&batch);
                    if let Err(DiskWriteError::Io(_)) = &res
                        && !session_bg.check_session_validity()
                    {
                        return (w, batch, WriterOpResult::SessionInvalid);
                    }
                    (w, batch, WriterOpResult::CtrlResult(res))
                });

                let (w_back, mut batch_back, op_res) = tokio::select! {
                    biased;
                    _ = wait_for_cancel(shutdown_rx.clone()) => break,
                    res = handle => match res {
                        Ok(tuple) => tuple,
                        Err(err) => {
                            error!("Writer loop: CTRL blocking task panicked: {err}");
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
                    WriterOpResult::CtrlResult(Ok(_seq)) => {
                        pending_ctrl_bytes = 0;
                        continue;
                    }
                    WriterOpResult::CtrlResult(Err(DiskWriteError::Encode(
                        BatchEncodeError::FramePayloadTooLarge { frame_index, .. },
                    ))) => {
                        warn!("Writer loop: dropping oversized CTRL frame at index {frame_index}");
                        if frame_index < batch_back.len() {
                            batch_back.remove(frame_index);
                        }
                        pending_ctrl_bytes = batch_back.iter().map(Frame::encoded_len).sum();
                        pending_ctrl = batch_back;
                        continue;
                    }
                    WriterOpResult::CtrlResult(Err(DiskWriteError::Encode(err))) => {
                        error!("Writer loop: fatal CTRL encode error: {err}");
                        break;
                    }
                    WriterOpResult::CtrlResult(Err(DiskWriteError::Io(err))) => {
                        warn!("Writer loop: transient CTRL write I/O error: {err}");
                        pending_ctrl_bytes = batch_back.iter().map(Frame::encoded_len).sum();
                        pending_ctrl = batch_back;
                        tokio::select! {
                            biased;
                            _ = wait_for_cancel(shutdown_rx.clone()) => break,
                            _ = tokio::time::sleep(transport_cfg.poll_interval) => {}
                        }
                        continue;
                    }
                    WriterOpResult::CtrlResult(Err(DiskWriteError::WindowFull)) => {
                        // Slot ring CTRL window is full: retain pending CTRL batch (never drop!)
                        // and retry on poll_interval while preserving CTRL-before-DATA ordering.
                        pending_ctrl_bytes = batch_back.iter().map(Frame::encoded_len).sum();
                        pending_ctrl = batch_back;
                        tokio::select! {
                            biased;
                            _ = wait_for_cancel(shutdown_rx.clone()) => break,
                            _ = tokio::time::sleep(transport_cfg.poll_interval) => {}
                        }
                        continue;
                    }
                    WriterOpResult::DataResult(_) => unreachable!(),
                }
            }

            // 3. If a pending DATA batch is paused on WindowFull, wait until retry_at while still
            //    waking immediately for any incoming CTRL frames or shutdown.
            if let Some(retry_at) = data_window_retry_at {
                let now = Instant::now();
                if now >= retry_at {
                    data_window_retry_at = None;
                } else {
                    let sleep_for = retry_at - now;
                    tokio::select! {
                        biased;
                        _ = wait_for_cancel(shutdown_rx.clone()) => break,
                        ctrl = rx_ctrl.recv() => {
                            match ctrl {
                                Some(frame) => Self::stage_ctrl_frame(
                                    frame,
                                    &mut pending_ctrl,
                                    &mut pending_ctrl_bytes,
                                    &mut carry_ctrl,
                                ),
                                None => break,
                            }
                            continue;
                        }
                        _ = tokio::time::sleep(sleep_for) => {
                            data_window_retry_at = None;
                        }
                    }
                    // Loop back to step 1 so any newly arrived CTRL flushes before retrying DATA.
                    continue;
                }
            }

            // 4. Coalesce ready DATA frames up to `effective_max_batch_bytes` (unless already sealed
            //    from an earlier WindowFull retry).
            let mut dequeued_data = false;
            if data_deadline.is_none() || pending_data_bytes < effective_max_batch_bytes {
                if carry_data.is_some() && pending_data.is_empty() {
                    let frame = carry_data.take().unwrap();
                    Self::stage_data_frame(
                        frame,
                        &mut pending_data,
                        &mut pending_data_bytes,
                        &mut carry_data,
                        &mut data_deadline,
                        effective_max_batch_bytes,
                        transport_cfg.batch_window,
                    );
                    dequeued_data = true;
                }
                while carry_data.is_none()
                    && pending_data_bytes < effective_max_batch_bytes
                    && !data_rx_closed
                {
                    match rx_data.try_recv() {
                        Ok(frame) => {
                            Self::stage_data_frame(
                                frame,
                                &mut pending_data,
                                &mut pending_data_bytes,
                                &mut carry_data,
                                &mut data_deadline,
                                effective_max_batch_bytes,
                                transport_cfg.batch_window,
                            );
                            dequeued_data = true;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            data_rx_closed = true;
                            break;
                        }
                    }
                }
            }

            // Cross-channel ordering barrier: we just dequeued DATA; if any CTRL (such as the
            // matching CONNECT/CONNECTED enqueued right before DATA) is now present in `rx_ctrl`,
            // loop back to step 1 and publish CTRL before publishing DATA.
            if dequeued_data && (!rx_ctrl.is_empty() || carry_ctrl.is_some()) {
                continue;
            }

            // 5. If we have DATA waiting to coalesce and have not hit byte cap or deadline yet,
            //    wait for more DATA, deadline expiry, CTRL arrival (preempts timer!), or shutdown.
            if !pending_data.is_empty() {
                let reached_cap =
                    carry_data.is_some() || pending_data_bytes >= effective_max_batch_bytes;
                let reached_deadline =
                    data_rx_closed || data_deadline.is_none_or(|d| Instant::now() >= d);

                if !reached_cap && !reached_deadline {
                    let deadline = data_deadline.expect("deadline set for non-empty batch");
                    let wait_for = deadline.saturating_duration_since(Instant::now());
                    tokio::select! {
                        biased;
                        _ = wait_for_cancel(shutdown_rx.clone()) => break,
                        ctrl = rx_ctrl.recv() => {
                            match ctrl {
                                Some(frame) => Self::stage_ctrl_frame(
                                    frame,
                                    &mut pending_ctrl,
                                    &mut pending_ctrl_bytes,
                                    &mut carry_ctrl,
                                ),
                                None => break,
                            }
                            // Stop coalescing timer early so DATA follows promptly after CTRL.
                            data_deadline = Some(Instant::now());
                        }
                        data = rx_data.recv() => {
                            match data {
                                Some(frame) => Self::stage_data_frame(
                                    frame,
                                    &mut pending_data,
                                    &mut pending_data_bytes,
                                    &mut carry_data,
                                    &mut data_deadline,
                                    effective_max_batch_bytes,
                                    transport_cfg.batch_window,
                                ),
                                None => {
                                    data_rx_closed = true;
                                }
                            }
                        }
                        _ = tokio::time::sleep(wait_for) => {}
                    }
                    continue;
                }

                // Final CTRL check before publishing DATA to the spool directory.
                if !rx_ctrl.is_empty() || carry_ctrl.is_some() {
                    continue;
                }

                // 6. Publish sealed DATA batch on `spawn_blocking`.
                let check_now = last_validity_check.elapsed() >= SESSION_VALIDITY_CHECK_INTERVAL;
                let batch = std::mem::take(&mut pending_data);
                let mut w = writer.take().expect("writer must be present");
                let session_bg = Arc::clone(&session);

                let handle = tokio::task::spawn_blocking(move || {
                    if check_now && !session_bg.check_session_validity() {
                        return (w, batch, WriterOpResult::SessionInvalid);
                    }
                    let res = w.try_write_data_batch(&batch);
                    if let Err(DiskWriteError::Io(_)) = &res
                        && !session_bg.check_session_validity()
                    {
                        return (w, batch, WriterOpResult::SessionInvalid);
                    }
                    (w, batch, WriterOpResult::DataResult(res))
                });

                let (w_back, mut batch_back, op_res) = tokio::select! {
                    biased;
                    _ = wait_for_cancel(shutdown_rx.clone()) => break,
                    res = handle => match res {
                        Ok(tuple) => tuple,
                        Err(err) => {
                            error!("Writer loop: DATA blocking task panicked: {err}");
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
                    WriterOpResult::DataResult(Ok(_seq)) => {
                        pending_data_bytes = 0;
                        data_deadline = None;
                        continue;
                    }
                    WriterOpResult::DataResult(Err(DiskWriteError::WindowFull)) => {
                        // Retain pending DATA batch (zero loss) and wait while keeping CTRL open.
                        pending_data = batch_back;
                        data_window_retry_at = Some(Instant::now() + transport_cfg.poll_interval);
                        continue;
                    }
                    WriterOpResult::DataResult(Err(DiskWriteError::Encode(
                        BatchEncodeError::FramePayloadTooLarge { frame_index, .. },
                    ))) => {
                        warn!("Writer loop: dropping oversized DATA frame at index {frame_index}");
                        if frame_index < batch_back.len() {
                            batch_back.remove(frame_index);
                        }
                        pending_data_bytes = batch_back.iter().map(Frame::encoded_len).sum();
                        pending_data = batch_back;
                        if pending_data.is_empty() {
                            data_deadline = None;
                        }
                        continue;
                    }
                    WriterOpResult::DataResult(Err(DiskWriteError::Encode(err))) => {
                        error!("Writer loop: fatal DATA encode error: {err}");
                        break;
                    }
                    WriterOpResult::DataResult(Err(DiskWriteError::Io(err))) => {
                        warn!("Writer loop: transient DATA write I/O error: {err}");
                        pending_data = batch_back;
                        data_window_retry_at = Some(Instant::now() + transport_cfg.poll_interval);
                        continue;
                    }
                    WriterOpResult::CtrlResult(_) => unreachable!(),
                }
            }

            // 7. Idle: throttle session validity checks and sleep event-driven on CTRL/DATA.
            if data_rx_closed {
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
                ctrl = rx_ctrl.recv() => {
                    match ctrl {
                        Some(frame) => Self::stage_ctrl_frame(
                            frame,
                            &mut pending_ctrl,
                            &mut pending_ctrl_bytes,
                            &mut carry_ctrl,
                        ),
                        None => break,
                    }
                }
                data = rx_data.recv() => {
                    match data {
                        Some(frame) => Self::stage_data_frame(
                            frame,
                            &mut pending_data,
                            &mut pending_data_bytes,
                            &mut carry_data,
                            &mut data_deadline,
                            effective_max_batch_bytes,
                            transport_cfg.batch_window,
                        ),
                        None => {
                            data_rx_closed = true;
                        }
                    }
                }
                _ = tokio::time::sleep(next_check_in) => {}
            }
        }
    }

    /// Signal fatal corruption to the remote endpoint respecting per-role file ownership:
    /// Host owns `session.json` (`mark_resetting`), while Peer owns `hb_peer.json` (`mark_peer_stopping`).
    fn signal_fatal_session_reset(session: &DiskSession) {
        if session.is_host() {
            let _ = session.mark_resetting();
        } else {
            let _ = session.mark_peer_stopping();
        }
    }

    /// Blocking helper executed on Tokio's blocking pool for one reader poll cycle.
    fn run_reader_step(
        reader: &mut BatchReader,
        session: &DiskSession,
        check_validity: bool,
        can_read_data: bool,
    ) -> ReaderStepResult {
        if check_validity && !session.check_session_validity() {
            return ReaderStepResult {
                session_valid: false,
                ctrl_frames: Vec::new(),
                data_frames: Vec::new(),
                ctrl_pending: false,
                ctrl_torn: false,
                fatal_corrupt: None,
                io_error: None,
            };
        }

        let mut ctrl_frames = Vec::new();
        let mut data_frames = Vec::new();

        // Always drain CTRL batches first — even when DATA reading is paused by backlog cap.
        let mut ctrl_batches_read = 0usize;
        for _ in 0..MAX_CTRL_READ_BATCHES {
            match reader.try_read_ctrl_batch() {
                Ok(Some(frames)) => {
                    ctrl_frames.extend(frames);
                    ctrl_batches_read += 1;
                }
                Ok(None) => break,
                Err(err @ (DiskReadError::Corrupt { .. } | DiskReadError::SeqMismatch { .. })) => {
                    Self::signal_fatal_session_reset(session);
                    return ReaderStepResult {
                        session_valid: true,
                        ctrl_frames,
                        data_frames,
                        ctrl_pending: false,
                        ctrl_torn: false,
                        fatal_corrupt: Some(err),
                        io_error: None,
                    };
                }
                Err(DiskReadError::Io(io_err)) => {
                    let _ = reader.flush_ack_if_dirty();
                    let valid = session.check_session_validity();
                    return ReaderStepResult {
                        session_valid: valid,
                        ctrl_frames,
                        data_frames,
                        ctrl_pending: reader.has_pending_ctrl(),
                        ctrl_torn: reader.is_ctrl_torn(),
                        fatal_corrupt: None,
                        io_error: if valid { Some(io_err) } else { None },
                    };
                }
            }
        }

        // If we hit the per-step CTRL cap, check whether another in-order CTRL batch is ready
        // (essential in Slot mode so `has_pending_ctrl()` prefetches the next CTRL slot before
        // deciding whether DATA may be read or dispatched).
        if ctrl_batches_read == MAX_CTRL_READ_BATCHES
            && !reader.has_pending_ctrl()
            && !reader.is_ctrl_torn()
            && let Err(io_err) = reader.refresh_ctrl_available()
        {
            let _ = reader.flush_ack_if_dirty();
            let valid = session.check_session_validity();
            return ReaderStepResult {
                session_valid: valid,
                ctrl_frames,
                data_frames,
                ctrl_pending: reader.has_pending_ctrl(),
                ctrl_torn: reader.is_ctrl_torn(),
                fatal_corrupt: None,
                io_error: if valid { Some(io_err) } else { None },
            };
        }

        // Only read DATA once all currently queued in-order CTRL batches have been drained and
        // no in-flight torn CTRL write is pending.
        if can_read_data && !reader.has_pending_ctrl() && !reader.is_ctrl_torn() {
            match reader.try_read_data_batch() {
                Ok(Some(frames)) => {
                    data_frames = frames;
                    // Re-check and drain any CTRL published right before this DATA batch so
                    // CONNECT/CONNECTED is always processed before matching DATA.
                    match reader.refresh_ctrl_available() {
                        Ok(true) => {
                            let mut post_ctrl_read = 0usize;
                            for _ in 0..MAX_CTRL_READ_BATCHES {
                                match reader.try_read_ctrl_batch() {
                                    Ok(Some(frames)) => {
                                        ctrl_frames.extend(frames);
                                        post_ctrl_read += 1;
                                    }
                                    Ok(None) => break,
                                    Err(
                                        err @ (DiskReadError::Corrupt { .. }
                                        | DiskReadError::SeqMismatch { .. }),
                                    ) => {
                                        Self::signal_fatal_session_reset(session);
                                        return ReaderStepResult {
                                            session_valid: true,
                                            ctrl_frames,
                                            data_frames,
                                            ctrl_pending: false,
                                            ctrl_torn: false,
                                            fatal_corrupt: Some(err),
                                            io_error: None,
                                        };
                                    }
                                    Err(DiskReadError::Io(io_err)) => {
                                        let _ = reader.flush_ack_if_dirty();
                                        let valid = session.check_session_validity();
                                        return ReaderStepResult {
                                            session_valid: valid,
                                            ctrl_frames,
                                            data_frames,
                                            ctrl_pending: reader.has_pending_ctrl(),
                                            ctrl_torn: reader.is_ctrl_torn(),
                                            fatal_corrupt: None,
                                            io_error: if valid { Some(io_err) } else { None },
                                        };
                                    }
                                }
                            }
                            if post_ctrl_read == MAX_CTRL_READ_BATCHES
                                && !reader.has_pending_ctrl()
                                && !reader.is_ctrl_torn()
                            {
                                let _ = reader.refresh_ctrl_available();
                            }
                        }
                        Ok(false) => {}
                        Err(io_err) => {
                            let _ = reader.flush_ack_if_dirty();
                            let valid = session.check_session_validity();
                            return ReaderStepResult {
                                session_valid: valid,
                                ctrl_frames,
                                data_frames,
                                ctrl_pending: reader.has_pending_ctrl(),
                                ctrl_torn: reader.is_ctrl_torn(),
                                fatal_corrupt: None,
                                io_error: if valid { Some(io_err) } else { None },
                            };
                        }
                    }
                }
                Ok(None) => {}
                Err(err @ (DiskReadError::Corrupt { .. } | DiskReadError::SeqMismatch { .. })) => {
                    Self::signal_fatal_session_reset(session);
                    return ReaderStepResult {
                        session_valid: true,
                        ctrl_frames,
                        data_frames,
                        ctrl_pending: false,
                        ctrl_torn: false,
                        fatal_corrupt: Some(err),
                        io_error: None,
                    };
                }
                Err(DiskReadError::Io(io_err)) => {
                    let _ = reader.flush_ack_if_dirty();
                    let valid = session.check_session_validity();
                    return ReaderStepResult {
                        session_valid: valid,
                        ctrl_frames,
                        data_frames,
                        ctrl_pending: reader.has_pending_ctrl(),
                        ctrl_torn: reader.is_ctrl_torn(),
                        fatal_corrupt: None,
                        io_error: if valid { Some(io_err) } else { None },
                    };
                }
            }
        }

        // Promptly publish consumed Slot-mode ACKs at the end of every active step so the remote
        // writer never stalls waiting for a half-ring threshold.
        if let Err(io_err) = reader.flush_ack_if_dirty() {
            let valid = session.check_session_validity();
            return ReaderStepResult {
                session_valid: valid,
                ctrl_frames,
                data_frames,
                ctrl_pending: reader.has_pending_ctrl(),
                ctrl_torn: reader.is_ctrl_torn(),
                fatal_corrupt: None,
                io_error: if valid { Some(io_err) } else { None },
            };
        }

        ReaderStepResult {
            session_valid: true,
            ctrl_frames,
            data_frames,
            ctrl_pending: reader.has_pending_ctrl(),
            ctrl_torn: reader.is_ctrl_torn(),
            fatal_corrupt: None,
            io_error: None,
        }
    }

    /// Async reader task: watches inbound lane via `DirChangeNotifier` (`Spool` mode) + adaptive
    /// polling, processes CTRL before DATA even at full backlog, and runs all disk I/O on `spawn_blocking`.
    async fn reader_loop(
        session: Arc<DiskSession>,
        transport_cfg: DiskTransportConfig,
        conn_map: ConnMap,
        unhandled_tx: mpsc::UnboundedSender<UnhandledConn>,
        config_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
        shutdown: watch::Sender<bool>,
    ) {
        info!(
            "Disk Async Reader Task started ({} gen={}, mode={}).",
            session.role,
            session.session_gen,
            session.mode()
        );
        let shutdown_rx = shutdown.subscribe();

        // Only spawn OS directory change watcher in `Spool` mode; `Slot` mode overwrites fixed
        // files in-place and avoids directory watcher handles entirely.
        let inbound_dir = session.inbound_dir();
        let enable_notify =
            session.mode() == TransportMode::Spool && transport_cfg.enable_change_notify;
        let (dir_notifier, dir_notify) = if enable_notify {
            let watch_dir = inbound_dir.clone();
            let init_handle = tokio::task::spawn_blocking(move || {
                DirChangeNotifier::start(&watch_dir, true)
            });
            match tokio::select! {
                biased;
                _ = wait_for_cancel(shutdown_rx.clone()) => return,
                res = init_handle => res,
            } {
                Ok((notifier, notify)) => (Some(notifier), notify),
                Err(err) => {
                    error!("Reader loop: DirChangeNotifier init task panicked: {err}");
                    return;
                }
            }
        } else {
            (None, Arc::new(tokio::sync::Notify::new()))
        };

        let mut reader = Some(BatchReader::new(
            session.mode(),
            inbound_dir,
            session.session_gen,
            transport_cfg.clone(),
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

            let check_validity = last_validity_check.elapsed() >= SESSION_VALIDITY_CHECK_INTERVAL;
            let can_read_data = buffered_data.is_empty() && backlog.total() < DISPATCH_BACKLOG_CAP;
            let mut r = reader.take().expect("reader must be present");
            let session_bg = Arc::clone(&session);

            let handle = tokio::task::spawn_blocking(move || {
                let res = Self::run_reader_step(&mut r, &session_bg, check_validity, can_read_data);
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
                    "Reader loop: batch corruption detected, marked session resetting and exiting: {corrupt}"
                );
                break;
            }

            if !step.ctrl_frames.is_empty() {
                active = true;
                for frame in step.ctrl_frames {
                    Self::classify_ctrl_frame(
                        &conn_map,
                        &unhandled_tx,
                        config_tx.as_ref(),
                        &mut backlog,
                        &mut buffered_data,
                        &shutdown,
                        frame,
                    );
                }
            }

            if !step.data_frames.is_empty() {
                active = true;
                buffered_data.extend(step.data_frames);
            }

            if step.ctrl_pending {
                // Hold buffered_data until remaining visible in-order CTRL batches drain first.
                active = true;
            } else if step.ctrl_torn {
                // Hold buffered_data while an in-flight torn CTRL write finishes, without
                // marking active (so we sleep `poll_interval` instead of busy-spinning SMB).
            } else if !buffered_data.is_empty() && backlog.total() < DISPATCH_BACKLOG_CAP {
                let map = conn_map.read().unwrap_or_else(|e| e.into_inner());
                while backlog.total() < DISPATCH_BACKLOG_CAP {
                    let Some(frame) = buffered_data.pop_front() else {
                        break;
                    };
                    backlog.route_with_map(&map, frame);
                    active = true;
                }
                if backlog.flush_with_map(&map) {
                    active = true;
                }
            }

            if let Some(io_err) = step.io_error {
                warn!("Reader loop: transient disk read I/O error: {io_err}");
            }

            if active {
                last_active = Instant::now();
                tokio::task::yield_now().await;
            } else {
                let wait_dur = if step.ctrl_torn
                    || last_active.elapsed() < READER_HOT_WINDOW
                    || backlog.total() > 0
                {
                    transport_cfg.poll_interval
                } else {
                    transport_cfg.idle_poll_interval
                };
                tokio::select! {
                    biased;
                    _ = wait_for_cancel(shutdown_rx.clone()) => break,
                    _ = dir_notify.notified() => {}
                    _ = tokio::time::sleep(wait_dur) => {}
                }
            }
        }

        // Drop the OS watcher on a blocking thread so Windows CancelIoEx/join never blocks a worker
        // and the directory handle is closed cleanly before reader_loop exits.
        if let Some(notifier) = dir_notifier {
            let _ = tokio::task::spawn_blocking(move || {
                let _notifier = notifier;
            })
            .await;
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
    use crate::disk_transport::{BatchKind, format_batch_filename};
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
            mode: TransportMode::Spool,
            ctrl_slots: 8,
            data_slots: 16,
            corrupt_grace: Duration::from_secs(1),
            batch_window: Duration::from_millis(2),
            max_batch_bytes: 256 * 1024,
            max_inflight_batches: 16,
            max_inflight_bytes: 8 * 1024 * 1024,
            poll_interval: Duration::from_millis(5),
            idle_poll_interval: Duration::from_millis(10),
            enable_change_notify: false,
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
        let root = TempRoot::new(tag);
        let host_session =
            DiskSession::new_host(root.path(), "default", "default", Duration::ZERO)
                .expect("Host session init failed");
        let peer_session =
            DiskSession::attach(root.path(), "default", "default", 0).expect("Peer attach failed");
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
    async fn test_close_bypasses_full_backlog_and_cancels_slow_conn() {
        with_test_timeout(async {
            let mut cfg = fast_test_cfg();
            // Keep batches small so frames spread across multiple files, ensuring backlog fills
            // cleanly and subsequent batches pause on disk.
            cfg.max_batch_bytes = 2048;
            let (_root, host, _host_unhandled, peer, mut peer_unhandled) =
                engine_pair("close_full_backlog", cfg);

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
            let cancelled = peer.conn_cancelled(slow_id);
            tokio::pin!(cancelled);
            assert_pending(cancelled.as_mut()).await;

            // Overfill slow_rx (256) + DISPATCH_BACKLOG_CAP (512) without reading slow_rx.
            let total_slow = SLOT_CHANNEL_CAP + DISPATCH_BACKLOG_CAP + 64;
            for i in 0..total_slow {
                host.send_data(Frame::new(
                    slow_id,
                    MsgType::Data,
                    (i as u32).to_le_bytes().to_vec(),
                ))
                .await
                .unwrap();
            }
            // Wait until slow_rx is completely full and reader backlog is saturated.
            wait_until(|| slow_rx.len() == SLOT_CHANNEL_CAP).await;
            sleep(Duration::from_millis(40)).await;

            // Send a DATA frame on fast_id; it must be held up until slow_id backlog clears.
            host.send_data(Frame::new(fast_id, MsgType::Data, b"fast-probe".to_vec()))
                .await
                .unwrap();
            sleep(Duration::from_millis(30)).await;
            assert!(matches!(
                fast_rx.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
            assert_pending(cancelled.as_mut()).await;

            // CLOSE on CTRL lane bypasses full backlog and cancels slow_id immediately.
            host.send_ctrl(Frame::new(slow_id, MsgType::Close, vec![]))
                .unwrap();
            cancelled.await;

            let probe = fast_rx.recv().await.expect("fast_id unblocked after CLOSE");
            assert_eq!(probe.conn_id, fast_id);
            assert_eq!(probe.payload.as_ref(), b"fast-probe");

            // Draining slow_rx yields only the original buffered SLOT_CHANNEL_CAP frames (no stale
            // backlog frames leaked back into slow_rx).
            for i in 0..SLOT_CHANNEL_CAP {
                let frame = slow_rx.try_recv().expect("slot frame");
                assert_eq!(frame.payload.as_ref(), &(i as u32).to_le_bytes());
            }
            host.send_data(Frame::new(fast_id, MsgType::Data, b"barrier".to_vec()))
                .await
                .unwrap();
            assert_eq!(fast_rx.recv().await.unwrap().payload.as_ref(), b"barrier");
            assert!(matches!(
                slow_rx.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
        })
        .await;
    }

    #[tokio::test]
    async fn test_sliding_window_backpressure_retains_data_and_allows_ctrl() {
        with_test_timeout(async {
            let root = TempRoot::new("window_bp");
            let host_session =
                DiskSession::new_host(root.path(), "default", "default", Duration::ZERO).unwrap();
            let outbound_dir = host_session.outbound_dir();

            let cfg = DiskTransportConfig {
                mode: TransportMode::Spool,
                batch_window: Duration::from_millis(1),
                max_batch_bytes: 64,
                max_inflight_batches: 2,
                max_inflight_bytes: 1024 * 1024,
                poll_interval: Duration::from_millis(5),
                idle_poll_interval: Duration::from_millis(10),
                enable_change_notify: false,
                ..DiskTransportConfig::default()
            };

            // Start ONLY host engine (no peer reader yet) so DATA sliding window fills at 2 files.
            let (host, _host_unhandled) = TunnelAsyncEngine::new(host_session, cfg.clone());

            for i in 0u32..5 {
                let payload = vec![i as u8; 64];
                host.send_data(Frame::new(1, MsgType::Data, payload))
                    .await
                    .unwrap();
            }

            let count_data_files = || -> usize {
                fs::read_dir(&outbound_dir)
                    .unwrap()
                    .filter_map(Result::ok)
                    .filter(|e| {
                        matches!(
                            crate::disk_transport::parse_batch_filename(
                                &e.file_name().to_string_lossy()
                            ),
                            Some((BatchKind::Data, _))
                        )
                    })
                    .count()
            };

            wait_until(|| count_data_files() == 2).await;
            sleep(Duration::from_millis(30)).await;
            assert_eq!(
                count_data_files(),
                2,
                "writer must pause at max_inflight_batches=2"
            );

            // CTRL must still publish immediately while DATA is blocked on WindowFull!
            host.send_config_sync(b"ctrl-while-full".to_vec()).unwrap();
            let ctrl_path = outbound_dir.join(format_batch_filename(BatchKind::Ctrl, 1));
            wait_until(|| ctrl_path.exists()).await;

            // Attach peer reader and verify the CTRL ConfigSync arrives immediately.
            let peer_session = DiskSession::attach(root.path(), "default", "default", 0).unwrap();
            let (peer, peer_unhandled, mut config_rx) =
                TunnelAsyncEngine::new_with_config_channel(peer_session, cfg);

            assert_eq!(config_rx.recv().await.unwrap(), b"ctrl-while-full");
            drop(peer);
            drop(peer_unhandled);

            // Verify zero-loss delivery of all 5 DATA frames after hitting WindowFull.
            let root2 = TempRoot::new("window_bp_zero_loss");
            let host_session2 =
                DiskSession::new_host(root2.path(), "default", "default", Duration::ZERO).unwrap();
            let out2 = host_session2.outbound_dir();
            let cfg2 = DiskTransportConfig {
                mode: TransportMode::Spool,
                batch_window: Duration::from_millis(1),
                max_batch_bytes: 64,
                max_inflight_batches: 2,
                max_inflight_bytes: 1024 * 1024,
                poll_interval: Duration::from_millis(5),
                idle_poll_interval: Duration::from_millis(10),
                enable_change_notify: false,
                ..DiskTransportConfig::default()
            };
            let (host2, _) = TunnelAsyncEngine::new(host_session2, cfg2.clone());
            host2
                .send_ctrl(Frame::new(7, MsgType::Connect, b"127.0.0.1:7777".to_vec()))
                .unwrap();
            for i in 0u32..5 {
                host2
                    .send_data(Frame::new(7, MsgType::Data, vec![(i + 10) as u8; 64]))
                    .await
                    .unwrap();
            }
            wait_until(|| {
                fs::read_dir(&out2)
                    .unwrap()
                    .filter_map(Result::ok)
                    .filter(|e| {
                        matches!(
                            crate::disk_transport::parse_batch_filename(
                                &e.file_name().to_string_lossy()
                            ),
                            Some((BatchKind::Data, _))
                        )
                    })
                    .count()
                    == 2
            })
            .await;

            let peer_session2 =
                DiskSession::attach(root2.path(), "default", "default", 0).unwrap();
            let (peer2, mut unhandled2) = TunnelAsyncEngine::new(peer_session2, cfg2);
            assert_eq!(unhandled2.recv().await.unwrap().conn_id, 7);
            let mut rx7 = peer2.accept_conn(7).unwrap();
            for i in 0u32..5 {
                let frame = rx7.recv().await.expect("retained DATA frame");
                assert_eq!(frame.payload.as_ref(), vec![(i + 10) as u8; 64].as_slice());
            }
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

            // Part B: Corrupt inbound batch on Peer marks PEER_STOPPING and cancels Peer engine.
            let new_peer_session =
                DiskSession::attach(root.path(), "default", "default", 0).unwrap();
            let peer_inbound_dir = new_peer_session.inbound_dir();
            let (peer_engine, mut peer_unhandled) =
                TunnelAsyncEngine::new(new_peer_session, fast_test_cfg());

            let mut corrupt_h2p =
                encode_batch(2, 1, &[Frame::new(1, MsgType::Data, b"bad".as_slice())]).unwrap();
            *corrupt_h2p.last_mut().unwrap() ^= 0xFF;
            let bad_h2p_path = peer_inbound_dir.join(format_batch_filename(BatchKind::Data, 1));
            disk_io::write_atomic(&bad_h2p_path, &corrupt_h2p).unwrap();

            peer_engine.cancelled().await;
            assert!(peer_unhandled.recv().await.is_none());
            assert!(bad_h2p_path.exists(), "corrupt h2p file must be preserved");
            let peer_hb = new_host_session
                .read_peer_heartbeat()
                .unwrap()
                .expect("hb_peer.json must exist");
            assert_eq!(peer_hb.status, crate::disk_session::PEER_STOPPING);

            // Part C: Corrupt inbound batch on Host marks session.json STATUS_RESETTING and cancels Host.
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
            let bad_p2h_path = host_inbound_gen3.join(format_batch_filename(BatchKind::Data, 1));
            disk_io::write_atomic(&bad_p2h_path, &corrupt_p2h).unwrap();

            host_engine.cancelled().await;
            assert!(host_unhandled.recv().await.is_none());
            assert!(bad_p2h_path.exists(), "corrupt p2h file must be preserved");
            assert!(
                !host_session_check.check_session_validity(),
                "Host corrupt batch must mark session.json STATUS_RESETTING"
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

            // Duplicate CONNECT for conn_id=50 followed by sentinel conn_id=51.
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

            // Oversized DATA frame must be dropped without wedging subsequent valid frames.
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

    #[tokio::test]
    async fn test_many_queued_ctrl_batches_drain_before_data() {
        with_test_timeout(async {
            let root = TempRoot::new("many_ctrl_before_data");
            let host_session =
                DiskSession::new_host(root.path(), "default", "default", Duration::ZERO).unwrap();
            let h2p = host_session.outbound_dir();

            // Pre-populate 40 (> 2 * MAX_CTRL_READ_BATCHES) CTRL batches where CONNECT is in c_40,
            // plus d_1 carrying DATA for that same connection.
            let total_ctrl = (MAX_CTRL_READ_BATCHES * 2 + 8) as u64;
            for seq in 1..total_ctrl {
                let raw = encode_batch(
                    1,
                    seq,
                    &[Frame::new(
                        CONFIG_SYNC_CONN_ID,
                        MsgType::ConfigSync,
                        format!("cfg-{seq}").into_bytes(),
                    )],
                )
                .unwrap();
                disk_io::write_atomic(
                    &h2p.join(format_batch_filename(BatchKind::Ctrl, seq)),
                    &raw,
                )
                .unwrap();
            }
            let conn_id = 777;
            let connect_raw = encode_batch(
                1,
                total_ctrl,
                &[Frame::new(conn_id, MsgType::Connect, b"127.0.0.1:7777".as_slice())],
            )
            .unwrap();
            disk_io::write_atomic(
                &h2p.join(format_batch_filename(BatchKind::Ctrl, total_ctrl)),
                &connect_raw,
            )
            .unwrap();

            let data_raw = encode_batch(
                1,
                1,
                &[Frame::new(conn_id, MsgType::Data, b"must-not-drop".as_slice())],
            )
            .unwrap();
            disk_io::write_atomic(&h2p.join(format_batch_filename(BatchKind::Data, 1)), &data_raw)
                .unwrap();

            // Start Peer engine; it must drain all 40 CTRL batches before dispatching d_1 DATA.
            let peer_session = DiskSession::attach(root.path(), "default", "default", 0).unwrap();
            let (peer, mut unhandled, mut config_rx) =
                TunnelAsyncEngine::new_with_config_channel(peer_session, fast_test_cfg());

            for seq in 1..total_ctrl {
                let cfg_msg = config_rx.recv().await.expect("config sync msg");
                assert_eq!(cfg_msg, format!("cfg-{seq}").into_bytes());
            }
            let incoming = unhandled.recv().await.expect("CONNECT from c_40");
            assert_eq!(incoming.conn_id, conn_id);
            assert_eq!(incoming.target_addr, "127.0.0.1:7777");

            let mut rx = peer.accept_conn(conn_id).expect("accept_conn");
            let frame = rx.recv().await.expect("DATA from d_1 must not be dropped");
            assert_eq!(frame.msg_type, MsgType::Data);
            assert_eq!(frame.payload.as_ref(), b"must-not-drop");
        })
        .await;
    }

    fn slot_engine_pair(
        tag: &str,
        host_cfg: DiskTransportConfig,
        peer_cfg: DiskTransportConfig,
    ) -> EnginePair {
        let root = TempRoot::new(tag);
        let host_session = DiskSession::new_host_with_mode(
            root.path(),
            "default",
            "default",
            Duration::ZERO,
            TransportMode::Slot,
            host_cfg.ctrl_slots,
            host_cfg.data_slots,
        )
        .expect("Slot Host session init failed");
        let peer_session = DiskSession::attach_with_mode(
            root.path(),
            "default",
            "default",
            0,
            TransportMode::Slot,
        )
        .expect("Slot Peer attach failed");
        assert_eq!(peer_session.ctrl_slots(), host_cfg.ctrl_slots);
        assert_eq!(peer_session.data_slots(), host_cfg.data_slots);
        let (host, host_unhandled) = TunnelAsyncEngine::new(host_session, host_cfg);
        let (peer, peer_unhandled) = TunnelAsyncEngine::new(peer_session, peer_cfg);
        (root, host, host_unhandled, peer, peer_unhandled)
    }

    #[tokio::test]
    async fn test_slot_mode_bidirectional_ctrl_data_and_wraparound() {
        with_test_timeout(async {
            // Host uses small 4-slot ring; Peer passes default (8/16) config to verify automatic
            // slot layout inheritance from session.bin!
            let host_cfg = DiskTransportConfig {
                mode: TransportMode::Slot,
                ctrl_slots: 4,
                data_slots: 4,
                batch_window: Duration::from_millis(1),
                max_batch_bytes: 32 * 1024,
                max_inflight_batches: 4,
                poll_interval: Duration::from_millis(5),
                idle_poll_interval: Duration::from_millis(10),
                enable_change_notify: true,
                ..DiskTransportConfig::default()
            };
            let peer_cfg = DiskTransportConfig {
                mode: TransportMode::Slot,
                batch_window: Duration::from_millis(1),
                poll_interval: Duration::from_millis(5),
                idle_poll_interval: Duration::from_millis(10),
                ..DiskTransportConfig::default()
            };
            let (_root, host, _host_unhandled, peer, mut peer_unhandled) =
                slot_engine_pair("slot_bidir_wrap", host_cfg, peer_cfg);

            let counter = AtomicU32::new(HOST_CONN_ID_BASE);
            let (conn_id, mut host_rx) = host.allocate_conn(&counter, Role::Host);
            host.send_ctrl(Frame::new(
                conn_id,
                MsgType::Connect,
                b"127.0.0.1:9000".to_vec(),
            ))
            .unwrap();
            let incoming = peer_unhandled.recv().await.expect("slot CONNECT");
            assert_eq!(incoming.conn_id, conn_id);
            let mut peer_rx = peer.accept_conn(conn_id).unwrap();

            peer.send_ctrl(Frame::new(conn_id, MsgType::Connected, vec![]))
                .unwrap();
            assert_eq!(host_rx.recv().await.unwrap().msg_type, MsgType::Connected);

            // Stream 1 MiB across 32 KiB chunks -> >32 batches wrapping 4-slot ring >8 times!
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

            // Reverse Peer -> Host data over Slot mode.
            peer.send_data(Frame::new(conn_id, MsgType::Data, b"slot-reverse-ok".to_vec()))
                .await
                .unwrap();
            let reply = host_rx.recv().await.unwrap();
            assert_eq!(reply.payload.as_ref(), b"slot-reverse-ok");
        })
        .await;
    }

    #[tokio::test]
    async fn test_slot_mode_ctrl_window_backpressure_never_drops_ctrl() {
        with_test_timeout(async {
            let root = TempRoot::new("slot_ctrl_window_bp");
            let host_cfg = DiskTransportConfig {
                mode: TransportMode::Slot,
                ctrl_slots: 2,
                data_slots: 4,
                batch_window: Duration::from_millis(1),
                poll_interval: Duration::from_millis(5),
                idle_poll_interval: Duration::from_millis(10),
                ..DiskTransportConfig::default()
            };
            let host_session = DiskSession::new_host_with_mode(
                root.path(),
                "default",
                "default",
                Duration::ZERO,
                TransportMode::Slot,
                host_cfg.ctrl_slots,
                host_cfg.data_slots,
            )
            .unwrap();

            // Start ONLY Host engine (no Peer reader yet) and send 6 separated CTRL ConfigSync
            // bursts so writer fills ctrl_slots=2 and hits WindowFull repeatedly.
            let (host, _host_unhandled) = TunnelAsyncEngine::new(host_session, host_cfg.clone());
            for i in 0u32..6 {
                host.send_config_sync(format!("cfg-{i}").into_bytes())
                    .unwrap();
                // Allow each burst to publish as its own CTRL batch so slot window saturates.
                sleep(Duration::from_millis(10)).await;
            }
            // Also send DATA that must wait behind pending CTRL!
            host.send_ctrl(Frame::new(99, MsgType::Connect, b"127.0.0.1:99".to_vec()))
                .unwrap();
            host.send_data(Frame::new(99, MsgType::Data, b"after-ctrl-bp".to_vec()))
                .await
                .unwrap();

            // Now attach Peer; ALL 6 ConfigSync messages, CONNECT, and DATA must arrive with ZERO loss!
            let peer_session = DiskSession::attach_with_mode(
                root.path(),
                "default",
                "default",
                0,
                TransportMode::Slot,
            )
            .unwrap();
            let (peer, mut unhandled, mut config_rx) =
                TunnelAsyncEngine::new_with_config_channel(peer_session, host_cfg);

            for i in 0u32..6 {
                let got = config_rx.recv().await.expect("retained ConfigSync");
                assert_eq!(got, format!("cfg-{i}").into_bytes());
            }
            let incoming = unhandled.recv().await.expect("retained CONNECT");
            assert_eq!(incoming.conn_id, 99);
            let mut rx99 = peer.accept_conn(99).unwrap();
            let data = rx99.recv().await.expect("DATA after CTRL window recovery");
            assert_eq!(data.payload.as_ref(), b"after-ctrl-bp");
        })
        .await;
    }

    #[tokio::test]
    async fn test_slot_mode_session_takeover_cancels_engines() {
        with_test_timeout(async {
            let cfg = DiskTransportConfig {
                mode: TransportMode::Slot,
                ctrl_slots: 4,
                data_slots: 4,
                batch_window: Duration::from_millis(2),
                poll_interval: Duration::from_millis(5),
                idle_poll_interval: Duration::from_millis(10),
                ..DiskTransportConfig::default()
            };
            let (root, old_host, mut old_host_unhandled, old_peer, mut old_peer_unhandled) =
                slot_engine_pair("slot_takeover_cancel", cfg.clone(), cfg);
            let mut old_host_rx = old_host.register_conn(21);

            let new_host_session = DiskSession::new_host_with_mode(
                root.path(),
                "default",
                "default",
                Duration::ZERO,
                TransportMode::Slot,
                4,
                4,
            )
            .unwrap();
            assert_eq!(new_host_session.session_gen, 2);

            old_host.cancelled().await;
            old_peer.cancelled().await;
            assert_eq!(old_host.conn_count(), 0);
            assert!(old_host_rx.recv().await.is_none());
            assert!(old_host_unhandled.recv().await.is_none());
            assert!(old_peer_unhandled.recv().await.is_none());
        })
        .await;
    }

    #[tokio::test]
    async fn test_slot_mode_torn_ctrl_holds_data_until_ctrl_completes() {
        with_test_timeout(async {
            let root = TempRoot::new("slot_torn_ctrl_order");
            let host_session = DiskSession::new_host_with_mode(
                root.path(),
                "default",
                "default",
                Duration::ZERO,
                TransportMode::Slot,
                4,
                4,
            )
            .unwrap();
            let h2p = host_session.outbound_dir();

            let conn_id = 555u32;
            let valid_ctrl = encode_batch(
                1,
                1,
                &[Frame::new(
                    conn_id,
                    MsgType::Connect,
                    b"127.0.0.1:5555".as_slice(),
                )],
            )
            .unwrap();
            let mut torn_ctrl = valid_ctrl.clone();
            *torn_ctrl.last_mut().unwrap() ^= 0xFF;

            let valid_data = encode_batch(
                1,
                1,
                &[Frame::new(
                    conn_id,
                    MsgType::Data,
                    b"must-wait-for-ctrl".as_slice(),
                )],
            )
            .unwrap();

            // Write torn CTRL slot 0 AND valid DATA slot 0 before Peer starts reading.
            disk_io::write_in_place_writethrough(&disk_io::ctrl_slot_path(&h2p, 0), &torn_ctrl)
                .unwrap();
            disk_io::write_in_place_writethrough(&disk_io::data_slot_path(&h2p, 0), &valid_data)
                .unwrap();

            let cfg = DiskTransportConfig {
                mode: TransportMode::Slot,
                ctrl_slots: 4,
                data_slots: 4,
                corrupt_grace: Duration::from_secs(1),
                batch_window: Duration::from_millis(2),
                poll_interval: Duration::from_millis(5),
                idle_poll_interval: Duration::from_millis(50),
                ..DiskTransportConfig::default()
            };
            let peer_session = DiskSession::attach_with_mode(
                root.path(),
                "default",
                "default",
                0,
                TransportMode::Slot,
            )
            .unwrap();
            let (peer, mut peer_unhandled) = TunnelAsyncEngine::new(peer_session, cfg);

            // Give reader several poll cycles while CTRL is torn: DATA must NOT be consumed or dropped.
            sleep(Duration::from_millis(50)).await;
            assert!(matches!(
                peer_unhandled.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
            assert_eq!(
                crate::disk_transport::read_ack_file(&h2p, 1).unwrap(),
                Some((0, 0)),
                "DATA slot 0 must stay unread while CTRL slot 0 is torn"
            );

            // Complete the in-flight CTRL write -> CONNECT arrives first, then DATA with zero loss!
            disk_io::write_in_place_writethrough(&disk_io::ctrl_slot_path(&h2p, 0), &valid_ctrl)
                .unwrap();
            let incoming = peer_unhandled
                .recv()
                .await
                .expect("CONNECT after torn CTRL recovers");
            assert_eq!(incoming.conn_id, conn_id);
            assert_eq!(incoming.target_addr, "127.0.0.1:5555");

            let mut rx = peer.accept_conn(conn_id).expect("accept_conn");
            let frame = rx
                .recv()
                .await
                .expect("DATA held behind torn CTRL must be delivered intact");
            assert_eq!(frame.msg_type, MsgType::Data);
            assert_eq!(frame.payload.as_ref(), b"must-wait-for-ctrl");
        })
        .await;
    }
}
