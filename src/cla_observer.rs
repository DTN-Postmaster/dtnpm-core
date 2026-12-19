//! Transparent [`Cla`] and [`Sink`] wrapper observing neighbor peer
//! discovery (`add_peer` / `remove_peer`) without modifying Hardy BPA.

use core::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

use hardy_bpa::async_trait;
use hardy_bpa::cla::{Acceptance, Cla, ClaAddress, ForwardBundleResult, Result as ClaResult, Sink};
use hardy_bpa::stream::{Receiver, Segment};
use hardy_bpv7::bundle::Id;
use hardy_bpv7::eid::NodeId;
use tokio::sync::{Mutex, RwLock};

/// Observer notified when a CLA reports a neighbor peer coming up or going down.
pub trait PeerObserver: Send + Sync {
    /// Called when a CLA is registered with its configured aliases.
    fn on_cla_registered(&self, _cla_name: &str, _cla_type: &str, _aliases: &[String]) {}
    fn on_peer_up(&self, cla_name: &str, cla_type: &str, addr: &ClaAddress, node_ids: &[NodeId]);
    fn on_peer_down(&self, cla_name: &str, addr: &ClaAddress);
    /// Called after a deferred CLA transfer completes (`TransferOutcome::Completed`)
    /// and Hardy BPA has returned any retained bundle to `Waiting`.
    fn on_transfer_completed(&self, _bundle_id: &Id) {}
    /// Called during `Cla::forward` as bytes are read by the underlying CLA.
    fn on_transfer_progress(
        &self,
        _cla_name: &str,
        _bundle_id: &Id,
        _sent_bytes: u64,
        _total_len: u64,
    ) {
    }
    /// Called when `Cla::forward` finishes (regardless of outcome).
    fn on_transfer_finished(&self, _cla_name: &str, _bundle_id: &Id) {}
}

/// Shared BPA-boundary lifecycle gate enforcing immediate TX/RX/peer silence when a CLA is
/// `DISABLED` or `PAUSED_BY_USER`, without unregistering or reinstantiating the CLA.
#[derive(Default)]
pub struct ClaLifecycleGate {
    silenced: AtomicBool,
    sink: RwLock<Option<Arc<dyn Sink>>>,
    active_peers: Mutex<Vec<ClaAddress>>,
    known_peers: Mutex<Vec<(ClaAddress, Vec<NodeId>)>>,
    observer: std::sync::RwLock<Option<Weak<dyn PeerObserver>>>,
}

impl ClaLifecycleGate {
    /// Creates an active (unsilenced) lifecycle gate.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            silenced: AtomicBool::new(false),
            sink: RwLock::new(None),
            active_peers: Mutex::new(Vec::new()),
            known_peers: Mutex::new(Vec::new()),
            observer: std::sync::RwLock::new(None),
        })
    }

    /// Creates a pre-silenced lifecycle gate (for `enabled = false` dormant boot).
    #[must_use]
    pub fn new_silenced() -> Arc<Self> {
        Arc::new(Self {
            silenced: AtomicBool::new(true),
            sink: RwLock::new(None),
            active_peers: Mutex::new(Vec::new()),
            known_peers: Mutex::new(Vec::new()),
            observer: std::sync::RwLock::new(None),
        })
    }

    /// Associates a weak reference to the CLA's [`PeerObserver`] so live metadata updates
    /// (such as APRS alias edits under `SESSION_ACTIVE_LOCK`) can re-notify
    /// [`PeerObserver::on_cla_registered`] without introducing an `Arc` reference cycle.
    pub fn attach_observer(&self, observer: Weak<dyn PeerObserver>) {
        *self.observer.write().unwrap_or_else(|e| e.into_inner()) = Some(observer);
    }

    /// Upgrades and returns the attached [`PeerObserver`], if one is registered and still alive.
    #[must_use]
    pub fn observer(&self) -> Option<Arc<dyn PeerObserver>> {
        self.observer
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(Weak::upgrade)
    }

    /// Returns `true` when the CLA is silenced (`DISABLED` or `PAUSED_BY_USER`).
    #[must_use]
    pub fn is_silenced(&self) -> bool {
        self.silenced.load(Ordering::Acquire)
    }

    /// Silences or unsilences the gate.
    pub fn set_silenced(&self, silenced: bool) {
        self.silenced.store(silenced, Ordering::Release);
    }

    /// Records the underlying BPA [`Sink`] on registration so peers can be withdrawn on pause/disable.
    pub async fn attach_sink(&self, sink: Arc<dyn Sink>) {
        *self.sink.write().await = Some(sink);
    }

    /// Silences the gate and withdraws all currently advertised peers from the BPA [`Sink`].
    pub async fn silence_and_withdraw_peers(&self) {
        self.set_silenced(true);
        let peers = {
            let mut guard = self.active_peers.lock().await;
            std::mem::take(&mut *guard)
        };
        let sink_opt = self.sink.read().await.clone();
        if let Some(sink) = sink_opt {
            for addr in peers {
                let _ = sink.remove_peer(&addr).await;
            }
        }
    }

    async fn track_peer_added(&self, addr: ClaAddress) {
        let mut guard = self.active_peers.lock().await;
        if !guard.contains(&addr) {
            guard.push(addr);
        }
    }

    async fn track_peer_removed(&self, addr: &ClaAddress) {
        let mut guard = self.active_peers.lock().await;
        guard.retain(|a| a != addr);
    }

    async fn record_known_peer(&self, addr: ClaAddress, node_ids: Vec<NodeId>) {
        let mut guard = self.known_peers.lock().await;
        if let Some(existing) = guard.iter_mut().find(|(a, _)| a == &addr) {
            existing.1 = node_ids;
        } else {
            guard.push((addr, node_ids));
        }
    }

    async fn remove_known_peer(&self, addr: &ClaAddress) {
        let mut guard = self.known_peers.lock().await;
        guard.retain(|(a, _)| a != addr);
    }

    /// Unsilences the gate and re-registers any known peers not currently active on the BPA [`Sink`].
    pub async fn unsilence_and_restore_peers(&self) {
        self.set_silenced(false);
        let known = self.known_peers.lock().await.clone();
        let sink_opt = self.sink.read().await.clone();
        if let Some(sink) = sink_opt {
            for (addr, node_ids) in known {
                let already_active = self.active_peers.lock().await.contains(&addr);
                if !already_active
                    && sink
                        .add_peer(addr.clone(), &node_ids)
                        .await
                        .unwrap_or(false)
                {
                    self.track_peer_added(addr).await;
                }
            }
        }
    }
}

/// [`Cla`] wrapper delegating all operations to `inner` while wrapping its
/// [`Sink`] so `add_peer` and `remove_peer` notifications reach `observer`.
pub struct ObservedCla {
    cla_name: String,
    cla_type: String,
    inner: Arc<dyn Cla>,
    observer: Arc<dyn PeerObserver>,
    gate: Arc<ClaLifecycleGate>,
}

impl ObservedCla {
    /// Wraps `inner` with peer-change observation for `cla_name` / `cla_type`.
    pub fn wrap(
        cla_name: impl Into<String>,
        cla_type: impl Into<String>,
        inner: Arc<dyn Cla>,
        observer: Arc<dyn PeerObserver>,
    ) -> Arc<dyn Cla> {
        Self::wrap_with_aliases(cla_name, cla_type, Vec::new(), inner, observer)
    }

    /// Wraps `inner` with peer-change observation and registers `aliases` for `cla_name`.
    pub fn wrap_with_aliases(
        cla_name: impl Into<String>,
        cla_type: impl Into<String>,
        aliases: Vec<String>,
        inner: Arc<dyn Cla>,
        observer: Arc<dyn PeerObserver>,
    ) -> Arc<dyn Cla> {
        Self::wrap_with_gate(
            cla_name,
            cla_type,
            aliases,
            inner,
            observer,
            ClaLifecycleGate::new(),
        )
    }

    /// Wraps `inner` with peer-change observation, aliases, and a shared [`ClaLifecycleGate`].
    pub fn wrap_with_gate(
        cla_name: impl Into<String>,
        cla_type: impl Into<String>,
        aliases: Vec<String>,
        inner: Arc<dyn Cla>,
        observer: Arc<dyn PeerObserver>,
        gate: Arc<ClaLifecycleGate>,
    ) -> Arc<dyn Cla> {
        let cla_name = cla_name.into();
        let cla_type = cla_type.into();
        gate.attach_observer(Arc::downgrade(&observer));
        observer.on_cla_registered(&cla_name, &cla_type, &aliases);
        Arc::new(Self {
            cla_name,
            cla_type,
            inner,
            observer,
            gate,
        })
    }
}

#[async_trait]
impl Cla for ObservedCla {
    async fn on_register(
        &self,
        sink: Box<dyn Sink>,
        node_ids: &[NodeId],
        max_bundle_size: Option<NonZeroU64>,
    ) {
        let shared_sink: Arc<dyn Sink> = Arc::from(sink);
        self.gate.attach_sink(shared_sink.clone()).await;
        let wrapped_sink = Box::new(ObservedClaSink {
            cla_name: self.cla_name.clone(),
            cla_type: self.cla_type.clone(),
            inner: shared_sink,
            observer: self.observer.clone(),
            gate: self.gate.clone(),
        });
        self.inner
            .on_register(wrapped_sink, node_ids, max_bundle_size)
            .await;
    }

    async fn on_unregister(&self) {
        self.inner.on_unregister().await;
    }

    async fn forward(
        &self,
        lane: Option<u32>,
        cla_addr: &ClaAddress,
        bundle_id: &Id,
        total_len: u64,
        stream: &mut dyn Receiver<Segment>,
    ) -> ClaResult<ForwardBundleResult> {
        if self.gate.is_silenced() {
            return Ok(ForwardBundleResult::NoNeighbour);
        }
        self.observer
            .on_transfer_progress(&self.cla_name, bundle_id, 0, total_len);
        let mut metered = MeteredSegmentReceiver {
            inner: stream,
            cla_name: &self.cla_name,
            bundle_id,
            total_len,
            sent_bytes: 0,
            observer: &*self.observer,
        };
        let res = self
            .inner
            .forward(lane, cla_addr, bundle_id, total_len, &mut metered)
            .await;
        self.observer
            .on_transfer_finished(&self.cla_name, bundle_id);
        res
    }
}

struct MeteredSegmentReceiver<'a> {
    inner: &'a mut dyn Receiver<Segment>,
    cla_name: &'a str,
    bundle_id: &'a Id,
    total_len: u64,
    sent_bytes: u64,
    observer: &'a dyn PeerObserver,
}

#[async_trait]
impl Receiver<Segment> for MeteredSegmentReceiver<'_> {
    async fn recv(&mut self) -> std::result::Result<Segment, hardy_bpa::stream::RecvError> {
        let seg = self.inner.recv().await?;
        let chunk_len = match &seg {
            Segment::Next(b) | Segment::Final(b) => b.len() as u64,
        };
        if chunk_len > 0 {
            self.sent_bytes = self.sent_bytes.saturating_add(chunk_len);
            self.observer.on_transfer_progress(
                self.cla_name,
                self.bundle_id,
                self.sent_bytes,
                self.total_len,
            );
        }
        Ok(seg)
    }
}

struct ObservedClaSink {
    cla_name: String,
    cla_type: String,
    inner: Arc<dyn Sink>,
    observer: Arc<dyn PeerObserver>,
    gate: Arc<ClaLifecycleGate>,
}

#[async_trait]
impl Sink for ObservedClaSink {
    async fn unregister(&self) {
        self.inner.unregister().await;
    }

    async fn dispatch(
        &self,
        peer_node: Option<&NodeId>,
        peer_addr: Option<&ClaAddress>,
        stream: &mut dyn Receiver<Segment>,
    ) -> ClaResult<Acceptance> {
        if self.gate.is_silenced() {
            return Ok(Acceptance::Refused);
        }
        self.inner.dispatch(peer_node, peer_addr, stream).await
    }

    async fn add_peer(&self, cla_addr: ClaAddress, node_ids: &[NodeId]) -> ClaResult<bool> {
        self.gate
            .record_known_peer(cla_addr.clone(), node_ids.to_vec())
            .await;
        if self.gate.is_silenced() {
            return Ok(false);
        }
        let added = self.inner.add_peer(cla_addr.clone(), node_ids).await?;
        if added {
            self.gate.track_peer_added(cla_addr.clone()).await;
            self.observer
                .on_peer_up(&self.cla_name, &self.cla_type, &cla_addr, node_ids);
        }
        Ok(added)
    }

    async fn remove_peer(&self, cla_addr: &ClaAddress) -> ClaResult<bool> {
        let removed = self.inner.remove_peer(cla_addr).await?;
        self.gate.track_peer_removed(cla_addr).await;
        self.gate.remove_known_peer(cla_addr).await;
        self.observer.on_peer_down(&self.cla_name, cla_addr);
        Ok(removed)
    }

    async fn transfer_outcome(
        &self,
        bundle_id: &Id,
        outcome: hardy_bpa::cla::TransferOutcome,
    ) -> ClaResult<()> {
        let res = self.inner.transfer_outcome(bundle_id, outcome).await;
        if res.is_ok() && matches!(outcome, hardy_bpa::cla::TransferOutcome::Completed) {
            self.observer.on_transfer_completed(bundle_id);
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockSink {
        accept_peer: bool,
    }

    #[async_trait]
    impl Sink for MockSink {
        async fn unregister(&self) {}

        async fn dispatch(
            &self,
            _peer_node: Option<&NodeId>,
            _peer_addr: Option<&ClaAddress>,
            _stream: &mut dyn Receiver<Segment>,
        ) -> ClaResult<Acceptance> {
            Ok(Acceptance::Accepted)
        }

        async fn add_peer(&self, _cla_addr: ClaAddress, _node_ids: &[NodeId]) -> ClaResult<bool> {
            Ok(self.accept_peer)
        }

        async fn remove_peer(&self, _cla_addr: &ClaAddress) -> ClaResult<bool> {
            Ok(true)
        }

        async fn transfer_outcome(
            &self,
            _bundle_id: &Id,
            _outcome: hardy_bpa::cla::TransferOutcome,
        ) -> ClaResult<()> {
            Ok(())
        }
    }

    struct CountingObserver {
        peer_up_calls: AtomicUsize,
        transfer_completed_calls: AtomicUsize,
    }

    impl PeerObserver for CountingObserver {
        fn on_peer_up(
            &self,
            _cla_name: &str,
            _cla_type: &str,
            _addr: &ClaAddress,
            _node_ids: &[NodeId],
        ) {
            self.peer_up_calls.fetch_add(1, Ordering::SeqCst);
        }

        fn on_peer_down(&self, _cla_name: &str, _addr: &ClaAddress) {}

        fn on_transfer_completed(&self, _bundle_id: &Id) {
            self.transfer_completed_calls.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn add_peer_notifies_observer_only_when_accepted() {
        let addr = ClaAddress::Private(hardy_bpa::Bytes::from_static(b"/tmp/inbox"));
        let node_id: NodeId = "dtn://peer/".parse().unwrap();

        let observer_rejected = Arc::new(CountingObserver {
            peer_up_calls: AtomicUsize::new(0),
            transfer_completed_calls: AtomicUsize::new(0),
        });
        let sink_rejected = ObservedClaSink {
            cla_name: "file-1".to_string(),
            cla_type: "file-cla".to_string(),
            inner: Arc::new(MockSink { accept_peer: false }),
            observer: observer_rejected.clone(),
            gate: ClaLifecycleGate::new(),
        };
        assert!(
            !sink_rejected
                .add_peer(addr.clone(), std::slice::from_ref(&node_id))
                .await
                .unwrap()
        );
        assert_eq!(observer_rejected.peer_up_calls.load(Ordering::SeqCst), 0);

        let observer_accepted = Arc::new(CountingObserver {
            peer_up_calls: AtomicUsize::new(0),
            transfer_completed_calls: AtomicUsize::new(0),
        });
        let sink_accepted = ObservedClaSink {
            cla_name: "file-1".to_string(),
            cla_type: "file-cla".to_string(),
            inner: Arc::new(MockSink { accept_peer: true }),
            observer: observer_accepted.clone(),
            gate: ClaLifecycleGate::new(),
        };
        assert!(
            sink_accepted
                .add_peer(addr, std::slice::from_ref(&node_id))
                .await
                .unwrap()
        );
        assert_eq!(observer_accepted.peer_up_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn transfer_outcome_notifies_observer_on_completed_only() {
        let observer = Arc::new(CountingObserver {
            peer_up_calls: AtomicUsize::new(0),
            transfer_completed_calls: AtomicUsize::new(0),
        });
        let sink = ObservedClaSink {
            cla_name: "tcpcl-1".to_string(),
            cla_type: "tcpclv4".to_string(),
            inner: Arc::new(MockSink { accept_peer: true }),
            observer: observer.clone(),
            gate: ClaLifecycleGate::new(),
        };

        let id = Id {
            source: "dtn://stata/app".parse().unwrap(),
            timestamp: hardy_bpv7::creation_timestamp::CreationTimestamp::now(),
            fragment_info: None,
        };

        sink.transfer_outcome(&id, hardy_bpa::cla::TransferOutcome::Failed)
            .await
            .unwrap();
        assert_eq!(observer.transfer_completed_calls.load(Ordering::SeqCst), 0);

        sink.transfer_outcome(&id, hardy_bpa::cla::TransferOutcome::Completed)
            .await
            .unwrap();
        assert_eq!(observer.transfer_completed_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn lifecycle_gate_blocks_dispatch_add_peer_and_withdraws_on_silence() {
        let addr = ClaAddress::Private(hardy_bpa::Bytes::from_static(b"peer-1"));
        let node_id: NodeId = "dtn://peer/".parse().unwrap();
        let gate = ClaLifecycleGate::new();
        let observer = Arc::new(CountingObserver {
            peer_up_calls: AtomicUsize::new(0),
            transfer_completed_calls: AtomicUsize::new(0),
        });
        let mock_sink: Arc<dyn Sink> = Arc::new(MockSink { accept_peer: true });
        gate.attach_sink(mock_sink.clone()).await;

        let sink = ObservedClaSink {
            cla_name: "hqfbp-1".to_string(),
            cla_type: "hqfbp".to_string(),
            inner: mock_sink,
            observer: observer.clone(),
            gate: gate.clone(),
        };

        assert!(
            sink.add_peer(addr.clone(), std::slice::from_ref(&node_id))
                .await
                .unwrap()
        );
        assert_eq!(gate.active_peers.lock().await.len(), 1);

        gate.silence_and_withdraw_peers().await;
        assert!(gate.is_silenced());
        assert!(gate.active_peers.lock().await.is_empty());

        assert!(
            !sink
                .add_peer(addr, std::slice::from_ref(&node_id))
                .await
                .unwrap()
        );
        assert_eq!(observer.peer_up_calls.load(Ordering::SeqCst), 1);

        struct EmptyReceiver;
        #[async_trait]
        impl Receiver<Segment> for EmptyReceiver {
            async fn recv(&mut self) -> std::result::Result<Segment, hardy_bpa::stream::RecvError> {
                Ok(Segment::Final(hardy_bpa::Bytes::new()))
            }
        }
        let mut rx = EmptyReceiver;
        let acc = sink.dispatch(Some(&node_id), None, &mut rx).await.unwrap();
        assert!(matches!(acc, Acceptance::Refused));
    }

    #[tokio::test]
    async fn lifecycle_gate_records_silenced_peers_and_restores_on_unsilence() {
        let addr = ClaAddress::Private(hardy_bpa::Bytes::from_static(b"static-peer"));
        let node_id: NodeId = "dtn://static-peer/".parse().unwrap();
        let gate = ClaLifecycleGate::new_silenced();
        let observer = Arc::new(CountingObserver {
            peer_up_calls: AtomicUsize::new(0),
            transfer_completed_calls: AtomicUsize::new(0),
        });
        let mock_sink: Arc<dyn Sink> = Arc::new(MockSink { accept_peer: true });
        gate.attach_sink(mock_sink.clone()).await;

        let sink = ObservedClaSink {
            cla_name: "ltp-1".to_string(),
            cla_type: "ltp".to_string(),
            inner: mock_sink,
            observer,
            gate: gate.clone(),
        };

        // Registered while silenced: suppressed from BPA, but recorded in known_peers.
        assert!(
            !sink
                .add_peer(addr.clone(), std::slice::from_ref(&node_id))
                .await
                .unwrap()
        );
        assert!(gate.active_peers.lock().await.is_empty());
        assert_eq!(gate.known_peers.lock().await.len(), 1);

        // Unsilence restores the static peer to active_peers.
        gate.unsilence_and_restore_peers().await;
        assert!(!gate.is_silenced());
        assert_eq!(gate.active_peers.lock().await.as_slice(), &[addr.clone()]);

        // Silence withdraws from active_peers, then unsilence restores again.
        gate.silence_and_withdraw_peers().await;
        assert!(gate.is_silenced());
        assert!(gate.active_peers.lock().await.is_empty());

        gate.unsilence_and_restore_peers().await;
        assert!(!gate.is_silenced());
        assert_eq!(gate.active_peers.lock().await.as_slice(), &[addr]);
    }

    #[test]
    fn lifecycle_gate_holds_weak_observer_without_cycle() {
        struct NoopCla;
        #[async_trait]
        impl Cla for NoopCla {
            async fn on_register(
                &self,
                _sink: Box<dyn Sink>,
                _node_ids: &[NodeId],
                _max_bundle_size: Option<NonZeroU64>,
            ) {
            }
            async fn on_unregister(&self) {}
            async fn forward(
                &self,
                _lane: Option<u32>,
                _cla_addr: &ClaAddress,
                _bundle_id: &Id,
                _total_len: u64,
                _stream: &mut dyn Receiver<Segment>,
            ) -> ClaResult<ForwardBundleResult> {
                Ok(ForwardBundleResult::NoNeighbour)
            }
        }

        let gate = ClaLifecycleGate::new();
        assert!(gate.observer().is_none());

        let observer: Arc<dyn PeerObserver> = Arc::new(CountingObserver {
            peer_up_calls: AtomicUsize::new(0),
            transfer_completed_calls: AtomicUsize::new(0),
        });
        let wrapped = ObservedCla::wrap_with_gate(
            "merc-1",
            "mercury-arq",
            vec!["VHF".to_string()],
            Arc::new(NoopCla),
            observer,
            gate.clone(),
        );

        assert!(gate.observer().is_some());
        drop(wrapped);
        assert!(gate.observer().is_none());
    }
}
