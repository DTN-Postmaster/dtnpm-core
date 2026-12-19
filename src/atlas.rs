//! Composite Atlas directory and wire protocol (`Text` / `CBOR`, never JSON)
//! for `dtn://<node>/atlas`.
//!
//! Composes read-only views from [`HeardStore`], [`ClaManager`], [`RouteManager`],
//! and optional [`AtlasRoutingProvider`] (Rego Routing + ANSRVR) without
//! duplicating Hardy's RIB or `hardy-tvr`.

use std::collections::HashSet;
use std::sync::Arc;

use ciborium::Value as CborValue;
use serde::{Deserialize, Serialize};

use crate::cla_manager::ClaManager;
use crate::config::AtlasYamlConfig;
use crate::config::cla::ScheduleConfig;
use crate::duration::{format_duration, parse_duration};
use crate::heard_store::{
    HeardObservation, HeardSource, HeardStore, MAX_HEARD_ENTRIES, MAX_HEARD_TTL_SECS,
    MIN_HEARD_ENTRIES, MIN_HEARD_TTL_SECS, now_unix_ms,
};
use crate::routing::RouteManager;

/// Maximum wire payload size accepted on `/atlas` requests.
pub const MAX_ATLAS_REQUEST_BYTES: usize = 512;

/// Maximum wire payload size accepted when decoding CBOR `/atlas` responses.
pub const MAX_ATLAS_RESPONSE_BYTES: usize = 65_536;

/// Normalized runtime configuration for [`AtlasDirectory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtlasConfig {
    pub enabled: bool,
    pub service_name: String,
    pub grid: Option<String>,
    pub heard_ttl_secs: u64,
    pub max_heard_entries: usize,
    pub max_reply_bytes: usize,
    pub rate_limit_secs: u64,
    pub expose_heard: bool,
    pub expose_aliases: bool,
    pub expose_contacts: bool,
    pub expose_groups: bool,
    pub expose_routes: bool,
    pub exclude_contacts: Vec<String>,
    pub exclude_heard: Vec<String>,
    pub exclude_groups: Vec<String>,
}

impl Default for AtlasConfig {
    fn default() -> Self {
        Self::from_yaml(&AtlasYamlConfig::default())
    }
}

impl AtlasConfig {
    /// Converts [`AtlasYamlConfig`] into a bounded [`AtlasConfig`].
    #[must_use]
    pub fn from_yaml(yaml: &AtlasYamlConfig) -> Self {
        let name = yaml.service_name.trim();
        Self {
            enabled: yaml.enabled,
            service_name: if name.is_empty() {
                "atlas".to_string()
            } else {
                name.to_string()
            },
            grid: yaml
                .grid
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_uppercase()),
            heard_ttl_secs: yaml
                .heard_ttl_secs
                .clamp(MIN_HEARD_TTL_SECS, MAX_HEARD_TTL_SECS),
            max_heard_entries: yaml
                .max_heard_entries
                .clamp(MIN_HEARD_ENTRIES, MAX_HEARD_ENTRIES),
            max_reply_bytes: yaml.max_reply_bytes.clamp(256, 65_536),
            rate_limit_secs: yaml.rate_limit_secs,
            expose_heard: yaml.expose_heard,
            expose_aliases: yaml.expose_aliases,
            expose_contacts: yaml.expose_contacts,
            expose_groups: yaml.expose_groups,
            expose_routes: yaml.expose_routes,
            exclude_contacts: normalize_exclusions(&yaml.exclude_contacts),
            exclude_heard: normalize_exclusions(&yaml.exclude_heard),
            exclude_groups: normalize_exclusions(&yaml.exclude_groups),
        }
    }
}

fn normalize_exclusions(items: &[String]) -> Vec<String> {
    items
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Wire format used by a `/atlas` request and its matching reply (never JSON).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtlasWireFormat {
    Text,
    Cbor,
}

/// Query kind supported on `dtn://<node>/atlas`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum AtlasQueryKind {
    Summary = 0,
    Heard = 1,
    Aliases = 2,
    Contacts = 3,
    Groups = 4,
    Find = 5,
    All = 6,
    Help = 7,
}

impl AtlasQueryKind {
    /// Returns the compact CBOR integer discriminant (`0..=7`).
    #[must_use]
    pub const fn to_code(self) -> u8 {
        self as u8
    }

    /// Decodes a CBOR query discriminant, returning `None` if unknown.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Summary),
            1 => Some(Self::Heard),
            2 => Some(Self::Aliases),
            3 => Some(Self::Contacts),
            4 => Some(Self::Groups),
            5 => Some(Self::Find),
            6 => Some(Self::All),
            7 => Some(Self::Help),
            _ => None,
        }
    }
}

/// Parsed `/atlas` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtlasRequest {
    pub kind: AtlasQueryKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u16>,
}

impl Default for AtlasRequest {
    fn default() -> Self {
        Self {
            kind: AtlasQueryKind::Summary,
            max_age_sec: None,
            filter: None,
            limit: None,
        }
    }
}

/// Contact schedule kind aligned with `hardy-tvr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum AtlasContactSchedule {
    Permanent = 0,
    OneShot = 1,
    Recurring = 2,
    Manual = 3,
}

impl AtlasContactSchedule {
    #[must_use]
    pub const fn to_code(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn from_code(code: u8) -> Self {
        match code {
            0 => Self::Permanent,
            1 => Self::OneShot,
            2 => Self::Recurring,
            3 => Self::Manual,
            _ => Self::Manual,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Permanent => "permanent",
            Self::OneShot => "one_shot",
            Self::Recurring => "recurring",
            Self::Manual => "manual",
        }
    }
}

/// Declared or scheduled CLA contact aligned with `hardy-tvr`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtlasContact {
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    pub cla: String,
    pub schedule_kind: AtlasContactSchedule,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_expr: Option<String>,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_us: Option<u32>,
}

/// Per-CLA alias advertisement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtlasClaAlias {
    pub cla_name: String,
    pub cla_type: String,
    pub aliases: Vec<String>,
}

/// Node and CLA alias summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtlasAliasSection {
    pub supported_aliases: Vec<String>,
    pub trapped_aliases: Vec<String>,
    pub cla_aliases: Vec<AtlasClaAlias>,
}

/// Active ANSRVR group summary (member EIDs are never leaked).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtlasGroupSummary {
    pub name: String,
    pub member_count: usize,
}

/// Publishable static route summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtlasRouteSummary {
    pub pattern: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop: Option<String>,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cla: Option<String>,
}

/// Complete or partial Atlas snapshot returned locally or decoded from CBOR.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AtlasSnapshot {
    pub version: u8,
    pub node_eid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callsign: Option<String>,
    pub generated_at_ms: i64,
    pub is_digipeater: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aliases: Option<AtlasAliasSection>,
    #[serde(default)]
    pub heard: Vec<HeardObservation>,
    #[serde(default)]
    pub contacts: Vec<AtlasContact>,
    #[serde(default)]
    pub groups: Vec<AtlasGroupSummary>,
    #[serde(default)]
    pub routes: Vec<AtlasRouteSummary>,
    pub truncated: bool,
}

/// Optional provider for Rego Routing & ANSRVR metadata without creating a crate cycle.
pub trait AtlasRoutingProvider: Send + Sync {
    fn is_digipeater(&self) -> bool;
    fn supported_aliases(&self) -> Vec<String>;
    fn trapped_aliases(&self) -> Vec<String>;
    fn ansrvr_groups(&self) -> Vec<AtlasGroupSummary>;
}

/// Read-only composite directory aggregating heard observations, CLAs, contacts,
/// routes, aliases, and ANSRVR groups.
pub struct AtlasDirectory {
    local_eid: String,
    callsign: Option<String>,
    config: AtlasConfig,
    cla_manager: ClaManager,
    route_manager: Option<Arc<RouteManager>>,
    routing_provider: Option<Arc<dyn AtlasRoutingProvider>>,
}

impl AtlasDirectory {
    /// Creates a new [`AtlasDirectory`].
    #[must_use]
    pub fn new(
        local_eid: impl Into<String>,
        callsign: Option<String>,
        config: AtlasConfig,
        cla_manager: ClaManager,
        route_manager: Option<Arc<RouteManager>>,
        routing_provider: Option<Arc<dyn AtlasRoutingProvider>>,
    ) -> Self {
        Self {
            local_eid: local_eid.into(),
            callsign: callsign
                .map(|c| c.trim().to_ascii_uppercase())
                .filter(|c| !c.is_empty()),
            config,
            cla_manager,
            route_manager,
            routing_provider,
        }
    }

    /// Returns the directory's normalized [`AtlasConfig`].
    #[must_use]
    pub fn config(&self) -> &AtlasConfig {
        &self.config
    }

    /// Returns the attached [`HeardStore`] if any.
    pub async fn heard_store(&self) -> Option<Arc<HeardStore>> {
        self.cla_manager.heard_store().await
    }

    /// Builds an [`AtlasSnapshot`] from all underlying sources of truth.
    ///
    /// Remote DTN callers must always pass `apply_exclusions = true`.
    pub async fn snapshot(
        &self,
        cla_filter: Option<&str>,
        max_age_secs: Option<u64>,
        apply_exclusions: bool,
    ) -> AtlasSnapshot {
        let clas = self.cla_manager.atlas_cla_snapshot().await;
        let hidden_clas: HashSet<String> = if apply_exclusions {
            clas.iter()
                .filter(|c| !c.advertise)
                .map(|c| c.name.clone())
                .collect()
        } else {
            HashSet::new()
        };

        let effective_max_age = if apply_exclusions {
            Some(
                max_age_secs
                    .map(|a| a.min(self.config.heard_ttl_secs))
                    .unwrap_or(self.config.heard_ttl_secs),
            )
        } else {
            max_age_secs
        };

        let heard = if !apply_exclusions || self.config.expose_heard {
            if let Some(store) = self.cla_manager.heard_store().await {
                let cla_owned = cla_filter.map(str::to_string);
                let list_res = tokio::task::spawn_blocking(move || {
                    store.list(cla_owned.as_deref(), effective_max_age)
                })
                .await;
                let raw_heard = match list_res {
                    Ok(Ok(rows)) => rows,
                    Ok(Err(e)) => {
                        tracing::warn!("AtlasDirectory: HeardStore::list failed: {e}");
                        Vec::new()
                    }
                    Err(e) => {
                        tracing::warn!("AtlasDirectory: HeardStore::list task failed: {e}");
                        Vec::new()
                    }
                };
                raw_heard
                    .into_iter()
                    .filter(|obs| {
                        !apply_exclusions
                            || (!hidden_clas.contains(&obs.cla_name)
                                && !is_excluded_target(
                                    &obs.callsign,
                                    obs.node_id.as_deref(),
                                    &self.config.exclude_heard,
                                ))
                    })
                    .collect()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        let (is_digipeater, supported_aliases, trapped_aliases, raw_groups) =
            if let Some(ref provider) = self.routing_provider {
                (
                    provider.is_digipeater(),
                    provider.supported_aliases(),
                    provider.trapped_aliases(),
                    provider.ansrvr_groups(),
                )
            } else {
                (false, Vec::new(), Vec::new(), Vec::new())
            };

        let aliases = if !apply_exclusions || self.config.expose_aliases {
            let cla_aliases = clas
                .iter()
                .filter(|c| !apply_exclusions || !hidden_clas.contains(&c.name))
                .filter(|c| cla_filter.is_none_or(|f| f == c.name))
                .map(|c| AtlasClaAlias {
                    cla_name: c.name.clone(),
                    cla_type: c.cla_type.clone(),
                    aliases: c.effective_aliases.clone(),
                })
                .collect();
            Some(AtlasAliasSection {
                supported_aliases,
                trapped_aliases,
                cla_aliases,
            })
        } else {
            None
        };

        let mut contacts = Vec::new();
        if !apply_exclusions || self.config.expose_contacts {
            for c in &clas {
                if apply_exclusions && hidden_clas.contains(&c.name) {
                    continue;
                }
                if cla_filter.is_some_and(|f| f != c.name) {
                    continue;
                }
                for peer in &c.configured_peers {
                    if apply_exclusions
                        && is_excluded_target(
                            &peer.target,
                            peer.node_id.as_deref(),
                            &self.config.exclude_contacts,
                        )
                    {
                        continue;
                    }
                    let eff_sched = peer.schedule.as_ref().or(c.cla_schedule.as_ref());
                    let (schedule_kind, schedule_expr) =
                        schedule_summary(eff_sched, c.cla_type.as_str());
                    let state = c
                        .coordinator_status
                        .as_ref()
                        .map(|st| {
                            if st
                                .active_peer
                                .as_deref()
                                .is_some_and(|p| p.eq_ignore_ascii_case(&peer.target))
                            {
                                "active".to_string()
                            } else if st.suspended {
                                "paused".to_string()
                            } else {
                                c.state.as_str().to_string()
                            }
                        })
                        .unwrap_or_else(|| {
                            if c.active_peer
                                .as_deref()
                                .is_some_and(|p| p.eq_ignore_ascii_case(&peer.target))
                            {
                                "active".to_string()
                            } else {
                                c.state.as_str().to_string()
                            }
                        });
                    contacts.push(AtlasContact {
                        target: peer.target.clone(),
                        node_id: peer.node_id.clone(),
                        cla: c.name.clone(),
                        schedule_kind,
                        schedule_expr,
                        state,
                        bandwidth_bps: None,
                        delay_us: None,
                    });
                }
            }
        }

        let groups = if !apply_exclusions || self.config.expose_groups {
            raw_groups
                .into_iter()
                .filter(|g| {
                    !apply_exclusions
                        || !self
                            .config
                            .exclude_groups
                            .iter()
                            .any(|ex| ex == &g.name.to_ascii_lowercase())
                })
                .collect()
        } else {
            Vec::new()
        };

        let routes = if (!apply_exclusions || self.config.expose_routes)
            && let Some(ref rm) = self.route_manager
        {
            rm.list_routes()
                .await
                .into_iter()
                .filter(|r| cla_filter.is_none_or(|f| r.cla == f))
                .filter(|r| {
                    !apply_exclusions
                        || (!hidden_clas.contains(&r.cla)
                            && !is_excluded_target(
                                &r.pattern,
                                r.next_hop.as_deref(),
                                &self.config.exclude_contacts,
                            ))
                })
                .map(|r| AtlasRouteSummary {
                    pattern: r.pattern,
                    next_hop: r.next_hop,
                    action: r.action.unwrap_or_else(|| "via".to_string()),
                    cla: if r.cla.is_empty() { None } else { Some(r.cla) },
                })
                .collect()
        } else {
            Vec::new()
        };

        AtlasSnapshot {
            version: 1,
            node_eid: self.local_eid.clone(),
            callsign: self.callsign.clone(),
            generated_at_ms: now_unix_ms(),
            is_digipeater,
            grid: self.config.grid.clone(),
            aliases,
            heard,
            contacts,
            groups,
            routes,
            truncated: false,
        }
    }

    /// Processes a raw DTN wire payload (Text or CBOR) and returns the encoded
    /// reply in the **exact same wire format** (never JSON).
    pub async fn handle_wire_request(
        &self,
        payload: &[u8],
    ) -> Result<(AtlasWireFormat, Vec<u8>), String> {
        if payload.len() > MAX_ATLAS_REQUEST_BYTES {
            return Err(format!(
                "Atlas request exceeds maximum size ({MAX_ATLAS_REQUEST_BYTES} bytes)"
            ));
        }

        let format = detect_wire_format(payload)?;
        let req = match format {
            AtlasWireFormat::Cbor => decode_cbor_request(payload)?,
            AtlasWireFormat::Text => {
                let text = std::str::from_utf8(payload)
                    .map_err(|_| "Atlas text request must be valid UTF-8".to_string())?;
                parse_text_request(text)?
            }
        };

        if req.kind == AtlasQueryKind::Help {
            return match format {
                AtlasWireFormat::Text => Ok((AtlasWireFormat::Text, HELP_TEXT.as_bytes().to_vec())),
                AtlasWireFormat::Cbor => {
                    let snap = self.snapshot(None, None, true).await;
                    let mut filtered = filter_snapshot_for_request(snap, &req);
                    filtered.heard.clear();
                    filtered.contacts.clear();
                    filtered.routes.clear();
                    let bytes =
                        encode_cbor_response_bounded(&filtered, self.config.max_reply_bytes)?;
                    Ok((AtlasWireFormat::Cbor, bytes))
                }
            };
        }

        let snap = self.snapshot(None, req.max_age_sec, true).await;
        let mut filtered = filter_snapshot_for_request(snap, &req);

        match format {
            AtlasWireFormat::Text => {
                let text = format_text_response(&filtered, req.kind, self.config.max_reply_bytes);
                Ok((AtlasWireFormat::Text, text.into_bytes()))
            }
            AtlasWireFormat::Cbor => {
                if req.kind == AtlasQueryKind::Summary {
                    filtered.heard.clear();
                    filtered.contacts.clear();
                    filtered.routes.clear();
                }
                let bytes = encode_cbor_response_bounded(&filtered, self.config.max_reply_bytes)?;
                Ok((AtlasWireFormat::Cbor, bytes))
            }
        }
    }
}

const HELP_TEXT: &str = "ATLAS v1 cmds: SUMMARY | HEARD [age] | ALIASES | CONTACTS | GROUPS | FIND <q> | ALL [age] | HELP";

fn extract_eid_authority(raw: &str) -> Option<String> {
    let low = raw.trim().to_ascii_lowercase();
    let rest = low.strip_prefix("dtn://")?;
    let host = rest.split('/').next()?.trim();
    let host = host.trim_end_matches('*').trim();
    (!host.is_empty()).then(|| host.to_string())
}

fn is_excluded_target(primary: &str, secondary: Option<&str>, exclusions: &[String]) -> bool {
    let p_low = primary.trim().to_ascii_lowercase();
    let p_auth = extract_eid_authority(&p_low);
    let s_low = secondary.map(|s| s.trim().to_ascii_lowercase());
    let s_auth = s_low.as_deref().and_then(extract_eid_authority);
    exclusions.iter().any(|ex| {
        let ex_auth = extract_eid_authority(ex);
        ex == &p_low
            || s_low.as_deref().is_some_and(|s| s == ex)
            || p_auth.as_deref().is_some_and(|a| a == ex)
            || s_auth.as_deref().is_some_and(|a| a == ex)
            || ex_auth.as_deref().is_some_and(|ea| {
                ea == p_low
                    || s_low.as_deref().is_some_and(|s| s == ea)
                    || p_auth.as_deref().is_some_and(|a| a == ea)
                    || s_auth.as_deref().is_some_and(|a| a == ea)
            })
    })
}

fn schedule_summary(
    sched: Option<&ScheduleConfig>,
    cla_type: &str,
) -> (AtlasContactSchedule, Option<String>) {
    match sched {
        Some(ScheduleConfig::Recurring { cron, duration, .. }) => (
            AtlasContactSchedule::Recurring,
            Some(format!("{cron} ({})", format_duration(*duration))),
        ),
        Some(ScheduleConfig::OneShot { start, end, .. }) => {
            let expr = match (start, end) {
                (Some(s), Some(e)) => format!("{s}..{e}"),
                (Some(s), None) => format!("{s}.."),
                (None, Some(e)) => format!("..{e}"),
                (None, None) => "one-shot".to_string(),
            };
            (AtlasContactSchedule::OneShot, Some(expr))
        }
        None => {
            if cla_type.eq_ignore_ascii_case("tcpclv4") {
                (AtlasContactSchedule::Permanent, None)
            } else {
                (AtlasContactSchedule::Manual, None)
            }
        }
    }
}

/// Detects wire format from the first payload byte (CBOR map/array vs UTF-8 text).
pub fn detect_wire_format(payload: &[u8]) -> Result<AtlasWireFormat, String> {
    if payload.is_empty() {
        return Ok(AtlasWireFormat::Text);
    }
    let first = payload[0];
    if matches!(first, 0x80..=0xBF) {
        return Ok(AtlasWireFormat::Cbor);
    }
    Ok(AtlasWireFormat::Text)
}

/// Parses a human-readable single-line `/atlas` text request.
pub fn parse_text_request(input: &str) -> Result<AtlasRequest, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(AtlasRequest::default());
    }
    let mut parts = trimmed.split_whitespace();
    let cmd = parts.next().unwrap_or("SUMMARY").to_ascii_uppercase();
    let rest: Vec<&str> = parts.collect();

    match cmd.as_str() {
        "SUMMARY" | "INFO" => Ok(AtlasRequest {
            kind: AtlasQueryKind::Summary,
            ..Default::default()
        }),
        "HEARD" => {
            let max_age_sec = if !rest.is_empty() {
                let dur_str = rest.join(" ");
                Some(
                    parse_duration(&dur_str)
                        .map_err(|e| format!("Invalid duration '{dur_str}': {e}"))?
                        .as_secs(),
                )
            } else {
                None
            };
            Ok(AtlasRequest {
                kind: AtlasQueryKind::Heard,
                max_age_sec,
                ..Default::default()
            })
        }
        "ALIASES" | "ALIAS" => Ok(AtlasRequest {
            kind: AtlasQueryKind::Aliases,
            ..Default::default()
        }),
        "CONTACTS" | "PEERS" => Ok(AtlasRequest {
            kind: AtlasQueryKind::Contacts,
            ..Default::default()
        }),
        "GROUPS" | "ANSRVR" => Ok(AtlasRequest {
            kind: AtlasQueryKind::Groups,
            ..Default::default()
        }),
        "FIND" => {
            let q = rest.join(" ").trim().to_string();
            if q.is_empty() {
                return Err("FIND requires a search term".to_string());
            }
            Ok(AtlasRequest {
                kind: AtlasQueryKind::Find,
                filter: Some(q),
                ..Default::default()
            })
        }
        "ALL" => {
            let max_age_sec = if !rest.is_empty() {
                let dur_str = rest.join(" ");
                Some(
                    parse_duration(&dur_str)
                        .map_err(|e| format!("Invalid duration '{dur_str}': {e}"))?
                        .as_secs(),
                )
            } else {
                None
            };
            Ok(AtlasRequest {
                kind: AtlasQueryKind::All,
                max_age_sec,
                ..Default::default()
            })
        }
        "HELP" | "?" => Ok(AtlasRequest {
            kind: AtlasQueryKind::Help,
            ..Default::default()
        }),
        other => Err(format!(
            "Unknown ATLAS command '{other}'. Send HELP for available commands."
        )),
    }
}

/// Applies section, `FIND`, and `limit` filtering to a snapshot.
#[must_use]
pub fn filter_snapshot_for_request(mut snap: AtlasSnapshot, req: &AtlasRequest) -> AtlasSnapshot {
    let limit = req.limit.map(usize::from);

    match req.kind {
        AtlasQueryKind::Summary | AtlasQueryKind::Help => {
            // Keep aliases/groups/counts compact; clear detailed routes unless needed.
            if let Some(lim) = limit {
                snap.heard.truncate(lim);
                snap.contacts.truncate(lim);
                snap.groups.truncate(lim);
            }
            snap.routes.clear();
        }
        AtlasQueryKind::Heard => {
            snap.aliases = None;
            snap.contacts.clear();
            snap.groups.clear();
            snap.routes.clear();
            if let Some(lim) = limit {
                snap.heard.truncate(lim);
            }
        }
        AtlasQueryKind::Aliases => {
            snap.heard.clear();
            snap.contacts.clear();
            snap.groups.clear();
            snap.routes.clear();
        }
        AtlasQueryKind::Contacts => {
            snap.aliases = None;
            snap.heard.clear();
            snap.groups.clear();
            if let Some(lim) = limit {
                snap.contacts.truncate(lim);
                snap.routes.truncate(lim);
            }
        }
        AtlasQueryKind::Groups => {
            snap.aliases = None;
            snap.heard.clear();
            snap.contacts.clear();
            snap.routes.clear();
            if let Some(lim) = limit {
                snap.groups.truncate(lim);
            }
        }
        AtlasQueryKind::Find => {
            let needle = req
                .filter
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            snap.heard.retain(|h| {
                h.callsign.to_ascii_lowercase().contains(&needle)
                    || h.cla_name.to_ascii_lowercase().contains(&needle)
                    || h.node_id
                        .as_deref()
                        .is_some_and(|n| n.to_ascii_lowercase().contains(&needle))
                    || h.grid
                        .as_deref()
                        .is_some_and(|g| g.to_ascii_lowercase().contains(&needle))
            });
            snap.contacts.retain(|c| {
                c.target.to_ascii_lowercase().contains(&needle)
                    || c.cla.to_ascii_lowercase().contains(&needle)
                    || c.node_id
                        .as_deref()
                        .is_some_and(|n| n.to_ascii_lowercase().contains(&needle))
            });
            snap.groups
                .retain(|g| g.name.to_ascii_lowercase().contains(&needle));
            snap.routes.retain(|r| {
                r.pattern.to_ascii_lowercase().contains(&needle)
                    || r.next_hop
                        .as_deref()
                        .is_some_and(|n| n.to_ascii_lowercase().contains(&needle))
            });
            if let Some(mut al) = snap.aliases {
                al.supported_aliases
                    .retain(|a| a.to_ascii_lowercase().contains(&needle));
                al.trapped_aliases
                    .retain(|a| a.to_ascii_lowercase().contains(&needle));
                al.cla_aliases.retain(|c| {
                    c.cla_name.to_ascii_lowercase().contains(&needle)
                        || c.aliases
                            .iter()
                            .any(|a| a.to_ascii_lowercase().contains(&needle))
                });
                snap.aliases = Some(al);
            }
            if let Some(lim) = limit {
                snap.heard.truncate(lim);
                snap.contacts.truncate(lim);
                snap.groups.truncate(lim);
                snap.routes.truncate(lim);
            }
        }
        AtlasQueryKind::All => {
            if let Some(lim) = limit {
                snap.heard.truncate(lim);
                snap.contacts.truncate(lim);
                snap.groups.truncate(lim);
                snap.routes.truncate(lim);
            }
        }
    }
    snap
}

fn sanitize_text_token(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

/// Formats an [`AtlasSnapshot`] as compact HF-friendly UTF-8 text bounded by `max_bytes`.
#[must_use]
pub fn format_text_response(
    snap: &AtlasSnapshot,
    kind: AtlasQueryKind,
    max_bytes: usize,
) -> String {
    let mut lines = Vec::new();
    let call_part = snap
        .callsign
        .as_deref()
        .map(sanitize_text_token)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "-".to_string());
    let digi = u8::from(snap.is_digipeater);
    let grid_part = snap
        .grid
        .as_deref()
        .map(sanitize_text_token)
        .filter(|s| !s.is_empty())
        .map(|g| format!(" GRID={g}"))
        .unwrap_or_default();
    lines.push(format!(
        "ATLAS v1 {} {} DIGI={digi}{grid_part}",
        sanitize_text_token(&snap.node_eid),
        call_part
    ));

    if kind == AtlasQueryKind::Summary {
        lines.push(format!(
            "COUNTS heard={} contacts={} groups={}",
            snap.heard.len(),
            snap.contacts.len(),
            snap.groups.len()
        ));
    }

    if let Some(ref al) = snap.aliases
        && (!al.supported_aliases.is_empty()
            || !al.trapped_aliases.is_empty()
            || !al.cla_aliases.is_empty())
    {
        if !al.supported_aliases.is_empty() {
            let clean: Vec<String> = al
                .supported_aliases
                .iter()
                .map(|s| sanitize_text_token(s))
                .collect();
            lines.push(format!("ALIASES {}", clean.join(",")));
        }
        if !al.trapped_aliases.is_empty() {
            let clean: Vec<String> = al
                .trapped_aliases
                .iter()
                .map(|s| sanitize_text_token(s))
                .collect();
            lines.push(format!("TRAPPED {}", clean.join(",")));
        }
        for c in &al.cla_aliases {
            let clean_al: Vec<String> = c.aliases.iter().map(|s| sanitize_text_token(s)).collect();
            lines.push(format!(
                "CLA {} [{}]: {}",
                sanitize_text_token(&c.cla_name),
                sanitize_text_token(&c.cla_type),
                clean_al.join(",")
            ));
        }
    }

    if !snap.groups.is_empty() {
        let grp_str: Vec<String> = snap
            .groups
            .iter()
            .map(|g| format!("{}({})", sanitize_text_token(&g.name), g.member_count))
            .collect();
        lines.push(format!("GROUPS: {}", grp_str.join(" ")));
    }

    if kind != AtlasQueryKind::Summary && !snap.heard.is_empty() {
        lines.push(format!("HEARD ({}):", snap.heard.len()));
        let now_ms = snap.generated_at_ms;
        for h in &snap.heard {
            let age_secs =
                u64::try_from(now_ms.saturating_sub(h.last_seen_ms).max(0) / 1000).unwrap_or(0);
            let age_str = format_duration(std::time::Duration::from_secs(age_secs));
            let eid = h
                .node_id
                .as_deref()
                .map(sanitize_text_token)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".to_string());
            let mut extras = Vec::new();
            if let Some(snr) = h.snr_db.filter(|v| v.is_finite()) {
                extras.push(format!("snr={snr:.1}"));
            }
            if let Some(freq) = h.freq_hz {
                extras.push(format!("freq={freq}"));
            }
            if let Some(ref g) = h.grid {
                extras.push(format!("grid={}", sanitize_text_token(g)));
            }
            if let Some(bw) = h.bw_hz {
                extras.push(format!("bw={bw}"));
            }
            extras.push(format!("age={age_str}"));
            lines.push(format!(
                "{} {} {} {} {}",
                sanitize_text_token(&h.callsign),
                eid,
                sanitize_text_token(&h.cla_name),
                h.source.as_str(),
                extras.join(" ")
            ));
        }
    }

    if kind != AtlasQueryKind::Summary && !snap.contacts.is_empty() {
        lines.push(format!("CONTACTS ({}):", snap.contacts.len()));
        for c in &snap.contacts {
            let nid = c
                .node_id
                .as_deref()
                .map(sanitize_text_token)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".to_string());
            let sched = c
                .schedule_expr
                .as_deref()
                .map(sanitize_text_token)
                .filter(|s| !s.is_empty())
                .map(|e| format!(" {e}"))
                .unwrap_or_default();
            lines.push(format!(
                "{} {} {} {} {}{}",
                sanitize_text_token(&c.target),
                nid,
                sanitize_text_token(&c.cla),
                c.schedule_kind.as_str(),
                sanitize_text_token(&c.state),
                sched
            ));
        }
    }

    if !snap.routes.is_empty() {
        lines.push(format!("ROUTES ({}):", snap.routes.len()));
        for r in &snap.routes {
            let hop = r
                .next_hop
                .as_deref()
                .map(sanitize_text_token)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".to_string());
            lines.push(format!(
                "{} -> {} ({})",
                sanitize_text_token(&r.pattern),
                hop,
                sanitize_text_token(&r.action)
            ));
        }
    }

    let full = lines.join("\n");
    truncate_text_reply(&full, max_bytes)
}

fn truncate_text_reply(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    const MARKER: &str = "\n[TRUNCATED]";
    if max_bytes <= MARKER.len() {
        return truncate_utf8(text, max_bytes).to_string();
    }
    let budget = max_bytes - MARKER.len();
    let sliced = truncate_utf8(text, budget);
    let cut = sliced.rfind('\n').unwrap_or(sliced.len());
    let head = if cut > 0 { &sliced[..cut] } else { sliced };
    format!("{head}{MARKER}")
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

// ============================================================================
// CBOR Wire Codec (RFC 8949, integer keys)
// ============================================================================

/// Encodes an [`AtlasRequest`] into compact CBOR with integer keys.
pub fn encode_cbor_request(req: &AtlasRequest) -> Result<Vec<u8>, String> {
    let mut entries = vec![
        (cbor_int(0), cbor_int(1)),
        (cbor_int(1), cbor_int(i64::from(req.kind.to_code()))),
    ];
    if let Some(age) = req.max_age_sec {
        entries.push((cbor_int(2), cbor_u64(age)));
    }
    if let Some(ref f) = req.filter {
        entries.push((cbor_int(3), CborValue::Text(f.clone())));
    }
    if let Some(lim) = req.limit {
        entries.push((cbor_int(4), cbor_int(i64::from(lim))));
    }
    let mut buf = Vec::with_capacity(64);
    ciborium::into_writer(&CborValue::Map(entries), &mut buf)
        .map_err(|e| format!("Failed to encode Atlas CBOR request: {e}"))?;
    Ok(buf)
}

/// Decodes a compact CBOR [`AtlasRequest`].
pub fn decode_cbor_request(bytes: &[u8]) -> Result<AtlasRequest, String> {
    let val: CborValue =
        ciborium::from_reader(bytes).map_err(|e| format!("Invalid Atlas CBOR request: {e}"))?;
    let map = val
        .into_map()
        .map_err(|_| "Atlas CBOR request must be a map".to_string())?;

    let mut kind = AtlasQueryKind::Summary;
    let mut max_age_sec = None;
    let mut filter = None;
    let mut limit = None;

    for (k, v) in map {
        let Some(key) = cbor_as_i64(&k) else {
            continue;
        };
        match key {
            0 => {
                let ver =
                    cbor_as_u64(&v).ok_or_else(|| "Invalid version in CBOR request".to_string())?;
                if ver != 1 {
                    return Err(format!("Unsupported Atlas CBOR request version {ver}"));
                }
            }
            1 => {
                let code = cbor_as_u64(&v)
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or_else(|| "Invalid query kind in CBOR request".to_string())?;
                kind = AtlasQueryKind::from_code(code)
                    .ok_or_else(|| format!("Unsupported query kind {code}"))?;
            }
            2 => {
                let age = cbor_as_u64(&v)
                    .ok_or_else(|| "Invalid max_age_sec in CBOR request".to_string())?;
                max_age_sec = Some(age);
            }
            3 => match v {
                CborValue::Text(s) => filter = Some(s),
                _ => return Err("Invalid filter in CBOR request".to_string()),
            },
            4 => {
                let lim =
                    cbor_as_u64(&v).ok_or_else(|| "Invalid limit in CBOR request".to_string())?;
                limit = Some(u16::try_from(lim).unwrap_or(u16::MAX));
            }
            _ => {}
        }
    }

    if kind == AtlasQueryKind::Find && filter.as_deref().map(str::trim).is_none_or(str::is_empty) {
        return Err("FIND requires a non-empty filter".to_string());
    }

    Ok(AtlasRequest {
        kind,
        max_age_sec,
        filter,
        limit,
    })
}

/// Encodes an [`AtlasSnapshot`] into CBOR while strictly respecting `max_bytes`.
/// Progressively trims `routes`, `contacts`, `heard`, and `groups` if needed and sets
/// `truncated = true` (key `11`) while guaranteeing valid CBOR output.
pub fn encode_cbor_response_bounded(
    snap: &AtlasSnapshot,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut working = snap.clone();
    let encoded = encode_cbor_snapshot(&working)?;
    if encoded.len() <= max_bytes {
        return Ok(encoded);
    }

    working.truncated = true;
    // Step 1: drop routes if any
    if !working.routes.is_empty() {
        working.routes.clear();
        let bytes = encode_cbor_snapshot(&working)?;
        if bytes.len() <= max_bytes {
            return Ok(bytes);
        }
    }
    // Step 2: trim whichever non-empty section is largest so no single section is starved
    while !working.contacts.is_empty() || !working.heard.is_empty() || !working.groups.is_empty() {
        let h_len = working.heard.len();
        let c_len = working.contacts.len();
        let g_len = working.groups.len();
        if h_len >= c_len && h_len >= g_len {
            if h_len > 1 {
                working.heard.truncate(h_len / 2);
            } else {
                working.heard.clear();
            }
        } else if c_len >= g_len {
            if c_len > 1 {
                working.contacts.truncate(c_len / 2);
            } else {
                working.contacts.clear();
            }
        } else if g_len > 1 {
            working.groups.truncate(g_len / 2);
        } else {
            working.groups.clear();
        }
        let bytes = encode_cbor_snapshot(&working)?;
        if bytes.len() <= max_bytes {
            return Ok(bytes);
        }
    }

    working.aliases = None;
    let bytes = encode_cbor_snapshot(&working)?;
    if bytes.len() <= max_bytes {
        return Ok(bytes);
    }

    working.grid = None;
    let bytes = encode_cbor_snapshot(&working)?;
    if bytes.len() <= max_bytes {
        return Ok(bytes);
    }

    Err(format!(
        "Atlas CBOR response header ({} bytes) exceeds max_bytes ({max_bytes})",
        bytes.len()
    ))
}

fn encode_cbor_snapshot(snap: &AtlasSnapshot) -> Result<Vec<u8>, String> {
    let mut entries = vec![
        (cbor_int(0), cbor_int(i64::from(snap.version))),
        (cbor_int(1), CborValue::Text(snap.node_eid.clone())),
    ];
    if let Some(ref call) = snap.callsign {
        entries.push((cbor_int(2), CborValue::Text(call.clone())));
    }
    entries.push((cbor_int(3), cbor_int(snap.generated_at_ms)));
    entries.push((cbor_int(4), CborValue::Bool(snap.is_digipeater)));
    if let Some(ref grid) = snap.grid {
        entries.push((cbor_int(5), CborValue::Text(grid.clone())));
    }
    if let Some(ref al) = snap.aliases {
        let cla_arr: Vec<CborValue> = al
            .cla_aliases
            .iter()
            .map(|c| {
                CborValue::Map(vec![
                    (cbor_int(0), CborValue::Text(c.cla_name.clone())),
                    (cbor_int(1), CborValue::Text(c.cla_type.clone())),
                    (
                        cbor_int(2),
                        CborValue::Array(c.aliases.iter().cloned().map(CborValue::Text).collect()),
                    ),
                ])
            })
            .collect();
        entries.push((
            cbor_int(6),
            CborValue::Map(vec![
                (
                    cbor_int(0),
                    CborValue::Array(
                        al.supported_aliases
                            .iter()
                            .cloned()
                            .map(CborValue::Text)
                            .collect(),
                    ),
                ),
                (
                    cbor_int(1),
                    CborValue::Array(
                        al.trapped_aliases
                            .iter()
                            .cloned()
                            .map(CborValue::Text)
                            .collect(),
                    ),
                ),
                (cbor_int(2), CborValue::Array(cla_arr)),
            ]),
        ));
    }
    if !snap.heard.is_empty() {
        let arr = snap.heard.iter().map(encode_cbor_heard).collect();
        entries.push((cbor_int(7), CborValue::Array(arr)));
    }
    if !snap.contacts.is_empty() {
        let arr = snap.contacts.iter().map(encode_cbor_contact).collect();
        entries.push((cbor_int(8), CborValue::Array(arr)));
    }
    if !snap.groups.is_empty() {
        let arr = snap
            .groups
            .iter()
            .map(|g| {
                CborValue::Map(vec![
                    (cbor_int(0), CborValue::Text(g.name.clone())),
                    (cbor_int(1), cbor_u64(g.member_count as u64)),
                ])
            })
            .collect();
        entries.push((cbor_int(9), CborValue::Array(arr)));
    }
    if !snap.routes.is_empty() {
        let arr = snap
            .routes
            .iter()
            .map(|r| {
                let mut m = vec![
                    (cbor_int(0), CborValue::Text(r.pattern.clone())),
                    (cbor_int(2), CborValue::Text(r.action.clone())),
                ];
                if let Some(ref nh) = r.next_hop {
                    m.push((cbor_int(1), CborValue::Text(nh.clone())));
                }
                if let Some(ref cla) = r.cla {
                    m.push((cbor_int(3), CborValue::Text(cla.clone())));
                }
                CborValue::Map(m)
            })
            .collect();
        entries.push((cbor_int(10), CborValue::Array(arr)));
    }
    entries.push((cbor_int(11), CborValue::Bool(snap.truncated)));

    let mut buf = Vec::with_capacity(256);
    ciborium::into_writer(&CborValue::Map(entries), &mut buf)
        .map_err(|e| format!("Failed to encode Atlas CBOR response: {e}"))?;
    Ok(buf)
}

fn encode_cbor_heard(h: &HeardObservation) -> CborValue {
    let mut m = vec![
        (cbor_int(0), CborValue::Text(h.callsign.clone())),
        (cbor_int(2), CborValue::Text(h.cla_name.clone())),
        (cbor_int(3), cbor_int(i64::from(h.source.to_code()))),
        (cbor_int(4), CborValue::Bool(h.verified)),
        (cbor_int(5), cbor_int(h.last_seen_ms)),
        (cbor_int(14), CborValue::Text(h.cla_type.clone())),
        (cbor_int(15), cbor_u64(h.heard_count)),
    ];
    if let Some(ref nid) = h.node_id {
        m.push((cbor_int(1), CborValue::Text(nid.clone())));
    }
    if let Some(snr) = h.snr_db {
        m.push((cbor_int(6), CborValue::Float(f64::from(snr))));
    }
    if let Some(freq) = h.freq_hz {
        m.push((cbor_int(7), cbor_u64(freq)));
    }
    if let Some(bw) = h.bw_hz {
        m.push((cbor_int(8), cbor_u64(u64::from(bw))));
    }
    if let Some(ref grid) = h.grid {
        m.push((cbor_int(9), CborValue::Text(grid.clone())));
    }
    if let Some(lat) = h.lat {
        m.push((cbor_int(10), CborValue::Float(lat)));
    }
    if let Some(lon) = h.lon {
        m.push((cbor_int(11), CborValue::Float(lon)));
    }
    if let Some(alt) = h.alt_m {
        m.push((cbor_int(12), CborValue::Float(f64::from(alt))));
    }
    if let Some(ref mode) = h.mode {
        m.push((cbor_int(13), CborValue::Text(mode.clone())));
    }
    CborValue::Map(m)
}

fn encode_cbor_contact(c: &AtlasContact) -> CborValue {
    let mut m = vec![
        (cbor_int(0), CborValue::Text(c.target.clone())),
        (cbor_int(2), CborValue::Text(c.cla.clone())),
        (cbor_int(3), cbor_int(i64::from(c.schedule_kind.to_code()))),
        (cbor_int(5), CborValue::Text(c.state.clone())),
    ];
    if let Some(ref nid) = c.node_id {
        m.push((cbor_int(1), CborValue::Text(nid.clone())));
    }
    if let Some(ref expr) = c.schedule_expr {
        m.push((cbor_int(4), CborValue::Text(expr.clone())));
    }
    if let Some(bw) = c.bandwidth_bps {
        m.push((cbor_int(6), cbor_u64(bw)));
    }
    if let Some(delay) = c.delay_us {
        m.push((cbor_int(7), cbor_u64(u64::from(delay))));
    }
    CborValue::Map(m)
}

/// Decodes a CBOR [`AtlasSnapshot`] response received over DTN.
pub fn decode_cbor_response(bytes: &[u8]) -> Result<AtlasSnapshot, String> {
    if bytes.len() > MAX_ATLAS_RESPONSE_BYTES {
        return Err(format!(
            "Atlas CBOR response exceeds maximum size ({MAX_ATLAS_RESPONSE_BYTES} bytes)"
        ));
    }
    let val: CborValue =
        ciborium::from_reader(bytes).map_err(|e| format!("Invalid Atlas CBOR response: {e}"))?;
    let map = val
        .into_map()
        .map_err(|_| "Atlas CBOR response must be a map".to_string())?;

    let mut snap = AtlasSnapshot {
        version: 1,
        node_eid: String::new(),
        callsign: None,
        generated_at_ms: 0,
        is_digipeater: false,
        grid: None,
        aliases: None,
        heard: Vec::new(),
        contacts: Vec::new(),
        groups: Vec::new(),
        routes: Vec::new(),
        truncated: false,
    };

    for (k, v) in map {
        let Some(key) = cbor_as_i64(&k) else {
            continue;
        };
        match key {
            0 => {
                snap.version = cbor_as_u64(&v)
                    .and_then(|n| u8::try_from(n).ok())
                    .unwrap_or(1);
            }
            1 => {
                if let CborValue::Text(s) = v {
                    snap.node_eid = s;
                }
            }
            2 => {
                if let CborValue::Text(s) = v {
                    snap.callsign = Some(s);
                }
            }
            3 => snap.generated_at_ms = cbor_as_i64(&v).unwrap_or(0),
            4 => {
                if let CborValue::Bool(b) = v {
                    snap.is_digipeater = b;
                }
            }
            5 => {
                if let CborValue::Text(s) = v {
                    snap.grid = Some(s);
                }
            }
            6 => snap.aliases = decode_cbor_aliases(v),
            7 => {
                if let CborValue::Array(arr) = v {
                    snap.heard = arr.into_iter().filter_map(decode_cbor_heard).collect();
                }
            }
            8 => {
                if let CborValue::Array(arr) = v {
                    snap.contacts = arr.into_iter().filter_map(decode_cbor_contact).collect();
                }
            }
            9 => {
                if let CborValue::Array(arr) = v {
                    snap.groups = arr.into_iter().filter_map(decode_cbor_group).collect();
                }
            }
            10 => {
                if let CborValue::Array(arr) = v {
                    snap.routes = arr.into_iter().filter_map(decode_cbor_route).collect();
                }
            }
            11 => {
                if let CborValue::Bool(b) = v {
                    snap.truncated = b;
                }
            }
            _ => {}
        }
    }

    if snap.node_eid.is_empty() {
        return Err("Atlas CBOR response missing node_eid".to_string());
    }
    Ok(snap)
}

fn decode_cbor_aliases(val: CborValue) -> Option<AtlasAliasSection> {
    let map = val.into_map().ok()?;
    let mut out = AtlasAliasSection::default();
    for (k, v) in map {
        match cbor_as_i64(&k) {
            Some(0) => out.supported_aliases = cbor_string_array(v),
            Some(1) => out.trapped_aliases = cbor_string_array(v),
            Some(2) => {
                if let CborValue::Array(arr) = v {
                    for item in arr {
                        if let Ok(cm) = item.into_map() {
                            let mut cla_name = String::new();
                            let mut cla_type = String::new();
                            let mut aliases = Vec::new();
                            for (ck, cv) in cm {
                                match cbor_as_i64(&ck) {
                                    Some(0) => {
                                        if let CborValue::Text(s) = cv {
                                            cla_name = s;
                                        }
                                    }
                                    Some(1) => {
                                        if let CborValue::Text(s) = cv {
                                            cla_type = s;
                                        }
                                    }
                                    Some(2) => aliases = cbor_string_array(cv),
                                    _ => {}
                                }
                            }
                            if !cla_name.is_empty() {
                                out.cla_aliases.push(AtlasClaAlias {
                                    cla_name,
                                    cla_type,
                                    aliases,
                                });
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Some(out)
}

fn decode_cbor_heard(val: CborValue) -> Option<HeardObservation> {
    let map = val.into_map().ok()?;
    let mut obs = HeardObservation::new("", "", "", HeardSource::PassiveRf);
    obs.first_seen_ms = 0;
    obs.last_seen_ms = 0;
    for (k, v) in map {
        match cbor_as_i64(&k) {
            Some(0) => {
                if let CborValue::Text(s) = v {
                    obs.callsign = sanitize_text_token(&s);
                }
            }
            Some(1) => {
                if let CborValue::Text(s) = v {
                    let clean = sanitize_text_token(&s);
                    obs.node_id = (!clean.is_empty()).then_some(clean);
                }
            }
            Some(2) => {
                if let CborValue::Text(s) = v {
                    obs.cla_name = sanitize_text_token(&s);
                }
            }
            Some(3) => {
                if let Some(code) = cbor_as_u64(&v).and_then(|n| u8::try_from(n).ok()) {
                    obs.source = HeardSource::from_code(code);
                }
            }
            Some(4) => {
                if let CborValue::Bool(b) = v {
                    obs.verified = b;
                }
            }
            Some(5) => {
                if let Some(ts) = cbor_as_i64(&v) {
                    obs.last_seen_ms = ts;
                    obs.first_seen_ms = ts;
                }
            }
            Some(6) => obs.snr_db = cbor_as_f64(&v).map(|f| f as f32).filter(|f| f.is_finite()),
            Some(7) => obs.freq_hz = cbor_as_u64(&v),
            Some(8) => obs.bw_hz = cbor_as_u64(&v).and_then(|n| u32::try_from(n).ok()),
            Some(9) => {
                if let CborValue::Text(s) = v {
                    let clean = sanitize_text_token(&s);
                    obs.grid = (!clean.is_empty()).then_some(clean);
                }
            }
            Some(10) => {
                obs.lat = cbor_as_f64(&v).filter(|v| v.is_finite() && (-90.0..=90.0).contains(v));
            }
            Some(11) => {
                obs.lon = cbor_as_f64(&v).filter(|v| v.is_finite() && (-180.0..=180.0).contains(v));
            }
            Some(12) => obs.alt_m = cbor_as_f64(&v).map(|f| f as f32).filter(|f| f.is_finite()),
            Some(13) => {
                if let CborValue::Text(s) = v {
                    let clean = sanitize_text_token(&s);
                    obs.mode = (!clean.is_empty()).then_some(clean);
                }
            }
            Some(14) => {
                if let CborValue::Text(s) = v {
                    obs.cla_type = sanitize_text_token(&s);
                }
            }
            Some(15) => {
                if let Some(cnt) = cbor_as_u64(&v) {
                    obs.heard_count = cnt;
                }
            }
            _ => {}
        }
    }
    (!obs.callsign.is_empty()).then_some(obs)
}

fn decode_cbor_contact(val: CborValue) -> Option<AtlasContact> {
    let map = val.into_map().ok()?;
    let mut target = String::new();
    let mut node_id = None;
    let mut cla = String::new();
    let mut schedule_kind = AtlasContactSchedule::Manual;
    let mut schedule_expr = None;
    let mut state = String::new();
    let mut bandwidth_bps = None;
    let mut delay_us = None;

    for (k, v) in map {
        match cbor_as_i64(&k) {
            Some(0) => {
                if let CborValue::Text(s) = v {
                    target = s;
                }
            }
            Some(1) => {
                if let CborValue::Text(s) = v {
                    node_id = Some(s);
                }
            }
            Some(2) => {
                if let CborValue::Text(s) = v {
                    cla = s;
                }
            }
            Some(3) => {
                if let Some(code) = cbor_as_u64(&v).and_then(|n| u8::try_from(n).ok()) {
                    schedule_kind = AtlasContactSchedule::from_code(code);
                }
            }
            Some(4) => {
                if let CborValue::Text(s) = v {
                    schedule_expr = Some(s);
                }
            }
            Some(5) => {
                if let CborValue::Text(s) = v {
                    state = s;
                }
            }
            Some(6) => bandwidth_bps = cbor_as_u64(&v),
            Some(7) => delay_us = cbor_as_u64(&v).and_then(|n| u32::try_from(n).ok()),
            _ => {}
        }
    }

    (!target.is_empty()).then_some(AtlasContact {
        target,
        node_id,
        cla,
        schedule_kind,
        schedule_expr,
        state,
        bandwidth_bps,
        delay_us,
    })
}

fn decode_cbor_group(val: CborValue) -> Option<AtlasGroupSummary> {
    let map = val.into_map().ok()?;
    let mut name = String::new();
    let mut member_count = 0usize;
    for (k, v) in map {
        match cbor_as_i64(&k) {
            Some(0) => {
                if let CborValue::Text(s) = v {
                    name = s;
                }
            }
            Some(1) => {
                member_count = cbor_as_u64(&v)
                    .and_then(|n| usize::try_from(n).ok())
                    .unwrap_or(0);
            }
            _ => {}
        }
    }
    (!name.is_empty()).then_some(AtlasGroupSummary { name, member_count })
}

fn decode_cbor_route(val: CborValue) -> Option<AtlasRouteSummary> {
    let map = val.into_map().ok()?;
    let mut pattern = String::new();
    let mut next_hop = None;
    let mut action = "via".to_string();
    let mut cla = None;
    for (k, v) in map {
        match cbor_as_i64(&k) {
            Some(0) => {
                if let CborValue::Text(s) = v {
                    pattern = s;
                }
            }
            Some(1) => {
                if let CborValue::Text(s) = v {
                    next_hop = Some(s);
                }
            }
            Some(2) => {
                if let CborValue::Text(s) = v {
                    action = s;
                }
            }
            Some(3) => {
                if let CborValue::Text(s) = v {
                    cla = Some(s);
                }
            }
            _ => {}
        }
    }
    (!pattern.is_empty()).then_some(AtlasRouteSummary {
        pattern,
        next_hop,
        action,
        cla,
    })
}

fn cbor_int(v: i64) -> CborValue {
    CborValue::Integer(ciborium::value::Integer::from(v))
}

fn cbor_u64(v: u64) -> CborValue {
    CborValue::Integer(ciborium::value::Integer::from(v))
}

fn cbor_as_i64(v: &CborValue) -> Option<i64> {
    match v {
        CborValue::Integer(i) => i64::try_from(*i).ok(),
        _ => None,
    }
}

fn cbor_as_u64(v: &CborValue) -> Option<u64> {
    match v {
        CborValue::Integer(i) => u64::try_from(*i).ok(),
        _ => None,
    }
}

fn cbor_as_f64(v: &CborValue) -> Option<f64> {
    match v {
        CborValue::Float(f) => Some(*f),
        CborValue::Integer(i) => i64::try_from(*i).ok().map(|n| n as f64),
        _ => None,
    }
}

fn cbor_string_array(v: CborValue) -> Vec<String> {
    match v {
        CborValue::Array(arr) => arr
            .into_iter()
            .filter_map(|item| match item {
                CborValue::Text(s) => Some(s),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cla_manager::ManagedClaEntry;
    use crate::config::cla::{ClaConfig, ClaType, MercuryArqHamConfig, MercuryPeerHamConfig};

    struct MockRoutingProvider;
    impl AtlasRoutingProvider for MockRoutingProvider {
        fn is_digipeater(&self) -> bool {
            true
        }
        fn supported_aliases(&self) -> Vec<String> {
            vec!["WIDE1-1".to_string(), "HF".to_string()]
        }
        fn trapped_aliases(&self) -> Vec<String> {
            vec!["WIDE3".to_string()]
        }
        fn ansrvr_groups(&self) -> Vec<AtlasGroupSummary> {
            vec![
                AtlasGroupSummary {
                    name: "DTN-FR".to_string(),
                    member_count: 3,
                },
                AtlasGroupSummary {
                    name: "PRIVATE-GRP".to_string(),
                    member_count: 2,
                },
            ]
        }
    }

    async fn build_test_directory(cfg: AtlasConfig) -> AtlasDirectory {
        let store = Arc::new(HeardStore::open_in_memory(64, 3600).unwrap());
        let mut obs1 =
            HeardObservation::new("K6ORJ", "merc_hf", "mercury-arq", HeardSource::Beacon);
        obs1.freq_hz = Some(7_102_500);
        obs1.grid = Some("CM87".to_string());
        obs1.bw_hz = Some(2300);
        obs1.snr_db = Some(-4.5);
        store.record(obs1).unwrap();

        let mut obs2 =
            HeardObservation::new("SECRET1", "merc_hf", "mercury-arq", HeardSource::Session);
        obs2.verified = true;
        obs2.node_id = Some("dtn://secret1/".to_string());
        store.record(obs2).unwrap();

        let obs3 = HeardObservation::new("PRIVPEER", "tcp_priv", "tcpclv4", HeardSource::Connected);
        store.record(obs3).unwrap();

        let mgr = ClaManager::new();
        mgr.set_heard_store(store).await;
        mgr.register_managed_cla(ManagedClaEntry::from_config(ClaConfig {
            name: "merc_hf".to_string(),
            enabled: true,
            advertise: true,
            cla_type: ClaType::MercuryArq(MercuryArqHamConfig {
                peers: vec![MercuryPeerHamConfig {
                    callsign: "VA3NB".to_string(),
                    enabled: true,
                    node_id: Some("dtn://va3nb/".to_string()),
                    schedule: None,
                    max_retries: None,
                }],
                ..Default::default()
            }),
            policy: None,
            schedule: None,
            max_retries: None,
            aliases: vec!["40M".to_string()],
            modem_process: None,
            cat_control: None,
        }))
        .await;
        mgr.register_managed_cla(ManagedClaEntry::from_config(ClaConfig {
            name: "tcp_priv".to_string(),
            enabled: true,
            advertise: false,
            cla_type: ClaType::Other {
                cla_type: "tcpclv4".to_string(),
                config: serde_json::json!({ "peers": ["10.0.0.5:4556"] }),
            },
            policy: None,
            schedule: None,
            max_retries: None,
            aliases: vec!["INET".to_string()],
            modem_process: None,
            cat_control: None,
        }))
        .await;

        AtlasDirectory::new(
            "dtn://f4jxq/",
            Some("F4JXQ".to_string()),
            cfg,
            mgr,
            None,
            Some(Arc::new(MockRoutingProvider)),
        )
    }

    #[tokio::test]
    async fn test_text_and_cbor_roundtrips_and_exclusions() {
        let cfg = AtlasConfig {
            exclude_heard: vec!["secret1".to_string()],
            exclude_groups: vec!["private-grp".to_string()],
            ..Default::default()
        };
        let dir = build_test_directory(cfg).await;

        // Text -> Text
        let (fmt, reply) = dir.handle_wire_request(b"ALL 1h").await.unwrap();
        assert_eq!(fmt, AtlasWireFormat::Text);
        let text = String::from_utf8(reply).unwrap();
        assert!(text.contains("ATLAS v1 dtn://f4jxq/ F4JXQ DIGI=1"));
        assert!(text.contains("K6ORJ"));
        assert!(text.contains("VA3NB"));
        assert!(text.contains("DTN-FR(3)"));
        // Exclusions applied:
        assert!(!text.contains("SECRET1"));
        assert!(!text.contains("PRIVATE-GRP"));
        assert!(!text.contains("tcp_priv"));
        assert!(!text.contains("PRIVPEER"));

        // CBOR -> CBOR
        let cbor_req = encode_cbor_request(&AtlasRequest {
            kind: AtlasQueryKind::All,
            max_age_sec: Some(3600),
            filter: None,
            limit: None,
        })
        .unwrap();
        let (fmt2, reply2) = dir.handle_wire_request(&cbor_req).await.unwrap();
        assert_eq!(fmt2, AtlasWireFormat::Cbor);
        let decoded = decode_cbor_response(&reply2).unwrap();
        assert_eq!(decoded.node_eid, "dtn://f4jxq/");
        assert_eq!(decoded.heard.len(), 1);
        assert_eq!(decoded.heard[0].callsign, "K6ORJ");
        assert_eq!(decoded.heard[0].grid.as_deref(), Some("CM87"));
        assert_eq!(decoded.groups.len(), 1);
        assert_eq!(decoded.groups[0].name, "DTN-FR");
        let decoded_aliases = decoded.aliases.expect("aliases in ALL CBOR reply");
        assert_eq!(decoded_aliases.cla_aliases.len(), 1);
        assert_eq!(decoded_aliases.cla_aliases[0].cla_name, "merc_hf");
        assert!(
            decoded_aliases.cla_aliases[0]
                .aliases
                .contains(&"40M".to_string())
        );
    }

    #[tokio::test]
    async fn test_cbor_and_text_truncation_bounds() {
        let cfg = AtlasConfig {
            max_reply_bytes: 256,
            ..Default::default()
        };
        let dir = build_test_directory(cfg).await;
        let store = dir.heard_store().await.unwrap();
        for i in 0..30 {
            let mut obs = HeardObservation::new(
                format!("CALL{i:02}"),
                "merc_hf",
                "mercury-arq",
                HeardSource::Beacon,
            );
            obs.grid = Some("JN18".to_string());
            obs.freq_hz = Some(14_100_000);
            store.record(obs).unwrap();
        }

        let (fmt, text_bytes) = dir.handle_wire_request(b"HEARD").await.unwrap();
        assert_eq!(fmt, AtlasWireFormat::Text);
        assert!(text_bytes.len() <= 256);
        let text = String::from_utf8(text_bytes).unwrap();
        assert!(text.ends_with("[TRUNCATED]"));

        let cbor_req = encode_cbor_request(&AtlasRequest {
            kind: AtlasQueryKind::Heard,
            ..Default::default()
        })
        .unwrap();
        let (fmt2, cbor_bytes) = dir.handle_wire_request(&cbor_req).await.unwrap();
        assert_eq!(fmt2, AtlasWireFormat::Cbor);
        assert!(cbor_bytes.len() <= 256);
        let decoded = decode_cbor_response(&cbor_bytes).unwrap();
        assert!(decoded.truncated);
    }

    #[test]
    fn test_decode_cbor_response_rejects_oversized_and_find_validation() {
        let oversized = vec![0xa1u8; MAX_ATLAS_RESPONSE_BYTES + 1];
        assert!(decode_cbor_response(&oversized).is_err());

        // CBOR Find with empty filter must fail.
        let bad_find = encode_cbor_request(&AtlasRequest {
            kind: AtlasQueryKind::Find,
            filter: Some("   ".to_string()),
            ..Default::default()
        })
        .unwrap();
        assert!(decode_cbor_request(&bad_find).is_err());

        // Unsupported version must fail.
        let bad_ver = ciborium::Value::Map(vec![(cbor_int(0), cbor_int(2))]);
        let mut buf = Vec::new();
        ciborium::into_writer(&bad_ver, &mut buf).unwrap();
        assert!(decode_cbor_request(&buf).is_err());
    }

    #[test]
    fn test_exclusion_eid_callsign_cross_match_and_text_sanitization() {
        assert!(is_excluded_target(
            "dtn://va3nb/**",
            Some("dtn://va3nb/"),
            &["va3nb".to_string()]
        ));
        assert!(is_excluded_target(
            "SECRET1",
            None,
            &["dtn://secret1/".to_string()]
        ));

        let mut obs =
            HeardObservation::new("K6ORJ\nFAKE", "merc", "mercury-arq", HeardSource::Beacon);
        obs.last_seen_ms = i64::MIN;
        let snap = AtlasSnapshot {
            version: 1,
            node_eid: "dtn://stata/".to_string(),
            callsign: Some("STATA".to_string()),
            generated_at_ms: 1_700_000_000_000,
            is_digipeater: false,
            grid: None,
            aliases: None,
            heard: vec![obs],
            contacts: Vec::new(),
            groups: Vec::new(),
            routes: Vec::new(),
            truncated: false,
        };
        let txt = format_text_response(&snap, AtlasQueryKind::Heard, 2048);
        assert!(!txt.contains("K6ORJ\nFAKE"));
        assert!(txt.contains("K6ORJ FAKE"));
    }
}
