//! Active DTN service tracker and BpaRegistration interceptor.

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex, RwLock};

use hardy_async::async_trait;
use hardy_bpa::{
    bpa::BpaRegistration,
    cla::{self, Acceptance, Cla, ClaAddress, ClaInit, ForwardBundleResult, Sink, TransferOutcome},
    policy::FlowControllerFactory,
    routing::RoutingAgent,
    services::{self, Application, ApplicationSink, Service, ServiceSink, StatusNotify},
    stream::{Receiver, RecvError, Segment},
};
use hardy_bpv7::{
    bundle::Id,
    eid::{Eid, NodeId},
    status_report::ReasonCode,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::broadcast;
use tracing::{info, warn};

use crate::internal_storage::{InternalStorage, chat_message_from_raw_bundle};

/// Maximum serialized bundle size buffered in memory when inspecting gRPC CLA
/// dispatches for outbound `/chat` mirroring.
const MAX_MIRROR_CHAT_BUNDLE_BYTES: usize = 256 * 1024;

/// Information about an active registered DTN service.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceInfo {
    /// Canonical resolved EID (e.g. `dtn://f4jxq/echo` or `dtn://f4jxq/incoming`)
    pub eid: String,
    /// Type / Origin of the service (e.g. "Built-in Echo" or "gRPC Client")
    #[serde(rename = "type")]
    pub service_type: String,
    /// Registration date formatted as ISO 8601 with timezone offset
    pub registered_at: String,
}

/// Real-time service events broadcast over SSE.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ServiceEvent {
    #[serde(rename = "services_update")]
    ServicesUpdate { services: Vec<ServiceInfo> },
    #[serde(rename = "bundles_update")]
    BundlesUpdate,
    #[serde(rename = "chat_message")]
    ChatMessage { message: serde_json::Value },
    #[serde(rename = "file_received")]
    FileReceived { file: serde_json::Value },
    #[serde(rename = "cla_state_changed")]
    ClaStateChanged {
        name: String,
        cla_type: String,
        state: String,
        details: Option<String>,
    },
    #[serde(rename = "contact_window")]
    ContactWindow {
        name: String,
        action: String,
        cla: String,
    },
    #[serde(rename = "custom")]
    Custom {
        event_type: String,
        data: serde_json::Value,
    },
}

/// Generates an ISO 8601 timestamp with local timezone offset (or UTC fallback).
fn now_iso() -> String {
    let now = OffsetDateTime::now_local().unwrap_or_else(|_| OffsetDateTime::now_utc());
    now.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| now.to_string())
}

#[derive(Clone)]
struct OutboundChatMirror {
    storage: InternalStorage,
    local_node_id: String,
}

struct InnerTracker {
    services: RwLock<BTreeMap<String, ServiceInfo>>,
    tx: broadcast::Sender<ServiceEvent>,
    chat_mirror: Mutex<Option<Arc<OutboundChatMirror>>>,
}

impl InnerTracker {
    fn list_services(&self) -> Vec<ServiceInfo> {
        let map = self.services.read().unwrap_or_else(|e| e.into_inner());
        map.values().cloned().collect()
    }

    fn record_service(&self, eid: &Eid, service_type: &str) {
        let eid_str = eid.to_string();
        info!("Registering active service: {} ({})", eid_str, service_type);
        let info = ServiceInfo {
            eid: eid_str.clone(),
            service_type: service_type.to_string(),
            registered_at: now_iso(),
        };

        {
            let mut map = self.services.write().unwrap_or_else(|e| e.into_inner());
            map.insert(eid_str, info);
        }

        self.broadcast_update();
    }

    fn remove_service(&self, eid: &Eid) {
        let eid_str = eid.to_string();
        info!("Unregistering active service: {}", eid_str);
        {
            let mut map = self.services.write().unwrap_or_else(|e| e.into_inner());
            map.remove(&eid_str);
        }

        self.broadcast_update();
    }

    fn broadcast_update(&self) {
        let current = self.list_services();
        let event = ServiceEvent::ServicesUpdate { services: current };
        let _ = self.tx.send(event);
    }
}

/// Central tracker for all active DTN services on the BPA.
#[derive(Clone)]
pub struct ServiceTracker {
    inner_bpa: Arc<dyn BpaRegistration>,
    tracker: Arc<InnerTracker>,
}

impl ServiceTracker {
    /// Creates a new `ServiceTracker` wrapping the given BPA registration provider.
    #[must_use]
    pub fn new(inner_bpa: Arc<dyn BpaRegistration>) -> Self {
        let (tx, _) = broadcast::channel(64);
        Self {
            inner_bpa,
            tracker: Arc::new(InnerTracker {
                services: RwLock::new(BTreeMap::new()),
                tx,
                chat_mirror: Mutex::new(None),
            }),
        }
    }

    /// Configures automatic outbound `/chat` mirroring for bundles dispatched via
    /// gRPC/registered CLAs (e.g. `dtnsend -s dtn://<station>/chat`).
    pub fn set_outbound_chat_mirror(&self, storage: InternalStorage, local_node_id: String) {
        let mut guard = self
            .tracker
            .chat_mirror
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(Arc::new(OutboundChatMirror {
            storage,
            local_node_id,
        }));
    }

    /// Returns a snapshot of all currently active services.
    #[must_use]
    pub fn list_services(&self) -> Vec<ServiceInfo> {
        self.tracker.list_services()
    }

    /// Subscribes to service change events (useful for SSE streams).
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<ServiceEvent> {
        self.tracker.tx.subscribe()
    }

    /// Broadcasts a bundles changed notification over SSE.
    pub fn broadcast_bundles_update(&self) {
        let _ = self.tracker.tx.send(ServiceEvent::BundlesUpdate);
    }

    /// Broadcasts an incoming or outgoing chat message event over SSE.
    pub fn broadcast_chat_message(&self, message: impl Serialize) {
        if let Ok(val) = serde_json::to_value(message) {
            let _ = self
                .tracker
                .tx
                .send(ServiceEvent::ChatMessage { message: val });
        }
    }

    /// Broadcasts a newly received file event over SSE.
    pub fn broadcast_file_received(&self, file: impl Serialize) {
        if let Ok(val) = serde_json::to_value(file) {
            let _ = self
                .tracker
                .tx
                .send(ServiceEvent::FileReceived { file: val });
        }
    }

    /// Broadcasts a CLA state change event (e.g. connected, disconnected) over SSE.
    pub fn broadcast_cla_state(
        &self,
        name: impl Into<String>,
        cla_type: impl Into<String>,
        state: impl Into<String>,
        details: Option<String>,
    ) {
        let _ = self.tracker.tx.send(ServiceEvent::ClaStateChanged {
            name: name.into(),
            cla_type: cla_type.into(),
            state: state.into(),
            details,
        });
    }

    /// Broadcasts a scheduled contact window event over SSE.
    pub fn broadcast_contact_window(
        &self,
        name: impl Into<String>,
        action: impl Into<String>,
        cla: impl Into<String>,
    ) {
        let _ = self.tracker.tx.send(ServiceEvent::ContactWindow {
            name: name.into(),
            action: action.into(),
            cla: cla.into(),
        });
    }

    /// Broadcasts an extensible module-defined event over SSE.
    pub fn broadcast_custom(&self, event_type: impl Into<String>, data: impl Serialize) {
        if let Ok(val) = serde_json::to_value(data) {
            let _ = self.tracker.tx.send(ServiceEvent::Custom {
                event_type: event_type.into(),
                data: val,
            });
        }
    }

    /// Helper to register a service with a custom type label.
    pub async fn register_service_with_type(
        &self,
        service_id: hardy_bpv7::eid::Service,
        service: Arc<dyn Service>,
        service_type: impl Into<String>,
    ) -> services::Result<Eid> {
        let tracked = Arc::new(TrackedService {
            inner: service,
            service_type: service_type.into(),
            tracker: self.tracker.clone(),
            registered_eid: std::sync::Mutex::new(None),
        });

        self.inner_bpa.register_service(service_id, tracked).await
    }
}

// Low-level Service wrapper that intercepts on_register and on_unregister.
struct TrackedService {
    inner: Arc<dyn Service>,
    service_type: String,
    tracker: Arc<InnerTracker>,
    registered_eid: std::sync::Mutex<Option<Eid>>,
}

#[async_trait]
impl Service for TrackedService {
    async fn on_register(&self, source: &Eid, sink: Box<dyn ServiceSink>) {
        *self
            .registered_eid
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(source.clone());
        self.tracker.record_service(source, &self.service_type);
        self.inner.on_register(source, sink).await;
    }

    async fn on_unregister(&self) {
        if let Some(eid) = self
            .registered_eid
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            self.tracker.remove_service(&eid);
        }
        self.inner.on_unregister().await;
    }

    async fn on_deliver(
        &self,
        bundle_id: &Id,
        expiry: OffsetDateTime,
        total_len: u64,
        stream: &mut dyn Receiver<Segment>,
    ) -> services::Result<()> {
        self.inner
            .on_deliver(bundle_id, expiry, total_len, stream)
            .await
    }

    async fn on_status_notify(
        &self,
        bundle_id: &Id,
        from: &Eid,
        kind: StatusNotify,
        reason: ReasonCode,
        timestamp: Option<OffsetDateTime>,
    ) {
        self.inner
            .on_status_notify(bundle_id, from, kind, reason, timestamp)
            .await;
    }
}

// High-level Application wrapper that intercepts on_register and on_unregister.
struct TrackedApplication {
    inner: Arc<dyn Application>,
    service_type: String,
    tracker: Arc<InnerTracker>,
    registered_eid: std::sync::Mutex<Option<Eid>>,
}

#[async_trait]
impl Application for TrackedApplication {
    async fn on_register(&self, source: &Eid, sink: Box<dyn ApplicationSink>) {
        *self
            .registered_eid
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(source.clone());
        self.tracker.record_service(source, &self.service_type);
        self.inner.on_register(source, sink).await;
    }

    async fn on_unregister(&self) {
        if let Some(eid) = self
            .registered_eid
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            self.tracker.remove_service(&eid);
        }
        self.inner.on_unregister().await;
    }

    async fn on_deliver(
        &self,
        bundle_id: &Id,
        expiry: OffsetDateTime,
        ack_requested: bool,
        total_len: u64,
        stream: &mut dyn Receiver<Segment>,
    ) -> services::Result<()> {
        self.inner
            .on_deliver(bundle_id, expiry, ack_requested, total_len, stream)
            .await
    }

    async fn on_status_notify(
        &self,
        bundle_id: &Id,
        from: &Eid,
        kind: StatusNotify,
        reason: ReasonCode,
        timestamp: Option<OffsetDateTime>,
    ) {
        self.inner
            .on_status_notify(bundle_id, from, kind, reason, timestamp)
            .await;
    }
}

struct TeeReceiver<'a> {
    inner: &'a mut dyn Receiver<Segment>,
    buf: Vec<u8>,
    truncated: bool,
}

impl<'a> TeeReceiver<'a> {
    fn new(inner: &'a mut dyn Receiver<Segment>) -> Self {
        Self {
            inner,
            buf: Vec::new(),
            truncated: false,
        }
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        if self.truncated {
            return;
        }
        if self.buf.len().saturating_add(bytes.len()) > MAX_MIRROR_CHAT_BUNDLE_BYTES {
            self.truncated = true;
            self.buf.clear();
            return;
        }
        self.buf.extend_from_slice(bytes);
    }
}

#[async_trait]
impl Receiver<Segment> for TeeReceiver<'_> {
    async fn recv(&mut self) -> core::result::Result<Segment, RecvError> {
        let seg = self.inner.recv().await?;
        match &seg {
            Segment::Next(b) | Segment::Final(b) => self.push_bytes(b),
        }
        Ok(seg)
    }
}

struct MirroredCla {
    inner: Arc<dyn Cla>,
    mirror: Arc<OutboundChatMirror>,
    tracker: Arc<InnerTracker>,
}

#[async_trait]
impl Cla for MirroredCla {
    async fn on_register(
        &self,
        sink: Box<dyn Sink>,
        node_ids: &[NodeId],
        max_bundle_size: Option<NonZeroU64>,
    ) {
        let wrapped_sink: Box<dyn Sink> = Box::new(MirroredClaSink {
            inner: sink,
            mirror: self.mirror.clone(),
            tracker: self.tracker.clone(),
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
        queue: Option<u32>,
        cla_addr: &ClaAddress,
        bundle_id: &Id,
        total_len: u64,
        stream: &mut dyn Receiver<Segment>,
    ) -> cla::Result<ForwardBundleResult> {
        self.inner
            .forward(queue, cla_addr, bundle_id, total_len, stream)
            .await
    }
}

struct MirroredClaSink {
    inner: Box<dyn Sink>,
    mirror: Arc<OutboundChatMirror>,
    tracker: Arc<InnerTracker>,
}

#[async_trait]
impl Sink for MirroredClaSink {
    async fn unregister(&self) {
        self.inner.unregister().await;
    }

    async fn dispatch(
        &self,
        peer_node: Option<&NodeId>,
        peer_addr: Option<&ClaAddress>,
        stream: &mut dyn Receiver<Segment>,
    ) -> cla::Result<Acceptance> {
        // Fast-path: bundles arriving from a known remote peer are network/radio
        // ingress, not local CLI injections (which pass `peer_node: None`).
        if peer_node.is_some() {
            return self.inner.dispatch(peer_node, peer_addr, stream).await;
        }
        let mut tee = TeeReceiver::new(stream);
        let res = self.inner.dispatch(peer_node, peer_addr, &mut tee).await;
        if matches!(res, Ok(Acceptance::Accepted))
            && !tee.truncated
            && let Some(msg) = chat_message_from_raw_bundle(&tee.buf, &self.mirror.local_node_id)
        {
            match self.mirror.storage.insert_chat_message_if_absent(&msg) {
                Ok(true) => {
                    if let Ok(val) = serde_json::to_value(&msg) {
                        let _ = self
                            .tracker
                            .tx
                            .send(ServiceEvent::ChatMessage { message: val });
                    }
                    let _ = self.tracker.tx.send(ServiceEvent::BundlesUpdate);
                }
                Ok(false) => {}
                Err(err) => {
                    warn!(
                        bundle_id = %msg.id,
                        "Failed to mirror outbound CLA chat message: {err}"
                    );
                }
            }
        }
        res
    }

    async fn add_peer(&self, cla_addr: ClaAddress, node_ids: &[NodeId]) -> cla::Result<bool> {
        self.inner.add_peer(cla_addr, node_ids).await
    }

    async fn remove_peer(&self, cla_addr: &ClaAddress) -> cla::Result<bool> {
        self.inner.remove_peer(cla_addr).await
    }

    async fn transfer_outcome(&self, bundle_id: &Id, outcome: TransferOutcome) -> cla::Result<()> {
        self.inner.transfer_outcome(bundle_id, outcome).await
    }
}

#[async_trait]
impl BpaRegistration for ServiceTracker {
    async fn register_cla(
        &self,
        name: String,
        cla: Arc<dyn Cla>,
        policy: Option<Arc<dyn FlowControllerFactory>>,
        init: ClaInit,
    ) -> hardy_bpa::cla::Result<Vec<hardy_bpv7::eid::NodeId>> {
        let mirror = self
            .tracker
            .chat_mirror
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let cla = match mirror {
            Some(mirror) => Arc::new(MirroredCla {
                inner: cla,
                mirror,
                tracker: self.tracker.clone(),
            }) as Arc<dyn Cla>,
            None => cla,
        };
        self.inner_bpa.register_cla(name, cla, policy, init).await
    }

    async fn register_service(
        &self,
        service_id: hardy_bpv7::eid::Service,
        service: Arc<dyn Service>,
    ) -> services::Result<Eid> {
        let tracked = Arc::new(TrackedService {
            inner: service,
            service_type: "gRPC Client".to_string(),
            tracker: self.tracker.clone(),
            registered_eid: std::sync::Mutex::new(None),
        });
        self.inner_bpa.register_service(service_id, tracked).await
    }

    async fn register_application(
        &self,
        service_id: hardy_bpv7::eid::Service,
        application: Arc<dyn Application>,
    ) -> services::Result<Eid> {
        let tracked = Arc::new(TrackedApplication {
            inner: application,
            service_type: "gRPC Client".to_string(),
            tracker: self.tracker.clone(),
            registered_eid: std::sync::Mutex::new(None),
        });
        self.inner_bpa
            .register_application(service_id, tracked)
            .await
    }

    async fn register_dynamic_service(&self, service: Arc<dyn Service>) -> services::Result<Eid> {
        let tracked = Arc::new(TrackedService {
            inner: service,
            service_type: "gRPC Client".to_string(),
            tracker: self.tracker.clone(),
            registered_eid: std::sync::Mutex::new(None),
        });
        self.inner_bpa.register_dynamic_service(tracked).await
    }

    async fn register_dynamic_application(
        &self,
        application: Arc<dyn Application>,
    ) -> services::Result<Eid> {
        let tracked = Arc::new(TrackedApplication {
            inner: application,
            service_type: "gRPC Client".to_string(),
            tracker: self.tracker.clone(),
            registered_eid: std::sync::Mutex::new(None),
        });
        self.inner_bpa.register_dynamic_application(tracked).await
    }

    async fn register_routing_agent(
        &self,
        name: String,
        agent: Arc<dyn RoutingAgent>,
    ) -> hardy_bpa::routing::Result<Vec<hardy_bpv7::eid::NodeId>> {
        self.inner_bpa.register_routing_agent(name, agent).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock_bpa::MockBpa;
    use hardy_bpv7::builder::Builder;
    use hardy_bpv7::creation_timestamp::CreationTimestamp;
    use tokio::sync::OnceCell;

    #[derive(Default)]
    struct DummyCla {
        sink: OnceCell<Arc<dyn Sink>>,
    }

    #[async_trait]
    impl Cla for DummyCla {
        async fn on_register(
            &self,
            sink: Box<dyn Sink>,
            _node_ids: &[NodeId],
            _max_bundle_size: Option<NonZeroU64>,
        ) {
            let _ = self.sink.set(sink.into());
        }

        async fn on_unregister(&self) {}

        async fn forward(
            &self,
            _queue: Option<u32>,
            _cla_addr: &ClaAddress,
            _bundle_id: &Id,
            _total_len: u64,
            _stream: &mut dyn Receiver<Segment>,
        ) -> cla::Result<ForwardBundleResult> {
            Ok(ForwardBundleResult::Sent)
        }
    }

    #[tokio::test]
    async fn test_register_cla_mirrors_local_outbound_chat_and_deduplicates() {
        let mock_bpa = Arc::new(MockBpa::new("dtn://stata/"));
        let tracker = ServiceTracker::new(mock_bpa);
        let storage = InternalStorage::new_in_memory().unwrap();
        tracker.set_outbound_chat_mirror(storage.clone(), "dtn://stata/".to_string());

        let mut rx = tracker.subscribe();
        let cla = Arc::new(DummyCla::default());
        tracker
            .register_cla("dtnsend-test".into(), cla.clone(), None, ClaInit::default())
            .await
            .unwrap();

        let sink = cla.sink.get().expect("sink registered");

        // 1. Local /chat bundle -> mirrored and broadcast
        let (_b1, raw1) = Builder::new(
            "dtn://stata/chat".parse().unwrap(),
            "dtn://statb/chat".parse().unwrap(),
        )
        .with_payload("hello via cla".as_bytes().into())
        .with_lifetime(std::time::Duration::from_secs(3600))
        .build(CreationTimestamp::now())
        .unwrap();

        let mut bytes1 = hardy_bpa::Bytes::from(raw1.clone());
        let verdict = sink.dispatch(None, None, &mut bytes1).await.unwrap();
        assert!(matches!(verdict, Acceptance::Accepted));

        let msgs = storage
            .get_conversation_messages("dtn://statb/chat")
            .unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].content, "hello via cla");
        assert_eq!(msgs[0].auth_status, "unsigned");

        let mut saw_chat_event = false;
        while let Ok(ev) = rx.try_recv() {
            if let ServiceEvent::ChatMessage { message } = ev
                && message["content"] == "hello via cla"
            {
                saw_chat_event = true;
            }
        }
        assert!(saw_chat_event);

        // 2. Duplicate bundle -> no second row
        let mut bytes_dup = hardy_bpa::Bytes::from(raw1);
        let _ = sink.dispatch(None, None, &mut bytes_dup).await.unwrap();
        assert_eq!(
            storage
                .get_conversation_messages("dtn://statb/chat")
                .unwrap()
                .len(),
            1
        );

        // 3. Foreign /chat source -> ignored
        let (_b2, raw2) = Builder::new(
            "dtn://statc/chat".parse().unwrap(),
            "dtn://statb/chat".parse().unwrap(),
        )
        .with_payload("foreign relay".as_bytes().into())
        .with_lifetime(std::time::Duration::from_secs(3600))
        .build(CreationTimestamp::now())
        .unwrap();
        let mut bytes2 = hardy_bpa::Bytes::from(raw2);
        let _ = sink.dispatch(None, None, &mut bytes2).await.unwrap();
        // 4. Remote peer ingress (peer_node = Some) bypasses mirroring fast-path
        let (_b3, raw3) = Builder::new(
            "dtn://stata/chat".parse().unwrap(),
            "dtn://statb/chat".parse().unwrap(),
        )
        .with_payload("bypassed remote peer".as_bytes().into())
        .with_lifetime(std::time::Duration::from_secs(3600))
        .build(CreationTimestamp::now())
        .unwrap();
        let remote_peer: NodeId = "dtn://statb/".parse().unwrap();
        let mut bytes3 = hardy_bpa::Bytes::from(raw3);
        let _ = sink
            .dispatch(Some(&remote_peer), None, &mut bytes3)
            .await
            .unwrap();
        assert_eq!(
            storage
                .get_conversation_messages("dtn://statb/chat")
                .unwrap()
                .len(),
            1
        );
    }
}
