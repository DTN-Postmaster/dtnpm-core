//! `dtnpm-core`: Core library for the `dtn-postmaster` Amateur Radio DTN ecosystem.
//!
//! Provides unified BPA transport abstractions (`BpaClient`, `LocalBpaClient`, `GrpcBpaClient`,
//! `MockBpa`), radio link pacing (`pacing`), storage/inspection utilities, BPsec keystores,
//! configuration types, contact scheduling, and service/route management.

pub mod atlas;
pub mod backoff;
pub mod basket;
pub mod bounded;
pub mod bpa_client;
pub mod bundle_inspector;
pub mod cat_rigctld;
pub mod cla_manager;
pub mod cla_observer;
pub mod cla_supervisor;
pub mod cli_security;
pub mod config;
pub mod coordinator;
pub mod duration;
pub mod heard_store;
pub mod iam;
pub mod internal_storage;
pub mod kiss_hw;
pub mod log_buffer;
pub mod mdns_discover;
pub mod mesh_blocks;
pub mod mock_bpa;
pub mod pacing;
pub mod routing;
pub mod secure_fs;
pub mod security;
pub mod service_tracker;

#[cfg(feature = "transport-grpc")]
pub use bpa_client::GrpcBpaClient;
pub use bpa_client::{BpaClient, LocalBpaClient};
pub use config::HamConfig;
#[cfg(feature = "transport-grpc")]
pub use iam::grpc_guard::{
    DEFAULT_GRPC_PORT, MAX_UNIX_SOCKET_PATH_LEN, SYSTEM_GRPC_SOCKET_PATH, create_remote_bpa,
    default_grpc_socket_candidates, default_grpc_socket_path, discover_default_grpc_socket,
    is_default_loopback_grpc_endpoint,
};
pub use internal_storage::{
    FileBundleRecord, IamApiTokenRecord, IamSessionRecord, IamUserRecord, InternalStorage,
};
pub use log_buffer::{LogBuffer, LogBufferLayer, LogEntry};
pub use mock_bpa::{CapturedBundle, MockBpa};
pub use pacing::LeakyBucket;
pub use routing::RouteManager;
pub use secrecy::{ExposeSecret, SecretBox, SecretString};
pub use service_tracker::{ServiceEvent, ServiceInfo, ServiceTracker};

use hardy_bpa::async_trait;
use hardy_bpa::cla::{Cla as BpaCla, ForwardBundleResult, Sink as ClaSink};
use hardy_bpv7::eid::NodeId;
use tokio::sync::OnceCell;

/// Normalize a user-supplied EID string so the BPv7 parser accepts it.
///
/// The BPv7 `dtn`-scheme parser requires a `/` separating the node name from
/// the (possibly empty) service name. Users commonly omit the trailing slash
/// when they only intend to address a node (e.g. `dtn://beacon` instead of
/// `dtn://beacon/`). This function detects that pattern and appends the
/// missing `/` before the string is handed to the parser.
pub fn normalize_eid(s: &str) -> String {
    let s = s.trim();
    if let Some(rest) = s
        .strip_prefix("dtn://")
        .filter(|r| !r.is_empty() && !r.contains('/'))
    {
        return format!("dtn://{}/", rest);
    }
    s.to_string()
}

/// Resolve the gRPC port based on environment variables and a CLI option or fallback.
///
/// Priority order:
/// 1. `HARDY_GRPC_PORT` env var
/// 2. `DTN_WEB_PORT` env var
/// 3. The provided option (CLI arg)
/// 4. Default fallback port (`"50051"`)
pub fn resolve_grpc_port(cli_port: Option<u16>) -> String {
    if let Ok(env_port) = std::env::var("HARDY_GRPC_PORT") {
        env_port
    } else if let Ok(env_port) = std::env::var("DTN_WEB_PORT") {
        env_port
    } else if let Some(port) = cli_port {
        port.to_string()
    } else {
        "50051".to_string()
    }
}

/// Dummy CLA used purely to acquire a BPA [`ClaSink`] for direct raw bundle dispatch.
pub struct NoopSenderCla {
    pub sink: OnceCell<Box<dyn ClaSink>>,
}

impl Default for NoopSenderCla {
    fn default() -> Self {
        Self {
            sink: OnceCell::new(),
        }
    }
}

#[async_trait]
impl BpaCla for NoopSenderCla {
    async fn on_register(
        &self,
        sink: Box<dyn ClaSink>,
        _node_ids: &[NodeId],
        _max_bundle_size: Option<std::num::NonZeroU64>,
    ) {
        let _ = self.sink.set(sink);
    }

    async fn on_unregister(&self) {}

    async fn forward(
        &self,
        _queue: Option<u32>,
        _cla_addr: &hardy_bpa::cla::ClaAddress,
        _bundle_id: &hardy_bpv7::bundle::Id,
        _total_len: u64,
        _stream: &mut (dyn hardy_bpa::stream::Receiver<hardy_bpa::stream::Segment> + '_),
    ) -> hardy_bpa::cla::Result<ForwardBundleResult> {
        Ok(ForwardBundleResult::Sent)
    }
}
