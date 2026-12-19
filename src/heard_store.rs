//! Persistent SQLite store for stations heard across all CLAs
//! (Mercury beacons, passive RF frames, active sessions, TCPCLv4 peers,
//! and future RADIANT/UKHAS BPv7 beacons).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Minimum and maximum bounds for `HeardStore` capacity and TTL.
pub const MIN_HEARD_ENTRIES: usize = 16;
pub const MAX_HEARD_ENTRIES: usize = 65_536;
pub const MIN_HEARD_TTL_SECS: u64 = 60;
pub const MAX_HEARD_TTL_SECS: u64 = 365 * 86_400;

const MAX_BEACON_META_KEYS: usize = 32;
const MAX_META_KEY_LEN: usize = 64;
const MAX_META_VAL_LEN: usize = 256;
const MAX_CLOCK_SKEW_MS: i64 = 300_000;

fn sanitize_bounded_str(raw: &str, max_len: usize) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max_len)
        .collect();
    cleaned
}

use anyhow::Context;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::Notify;

const HEARD_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS atlas_heard (
    cla_name TEXT NOT NULL,
    callsign_upper TEXT NOT NULL,
    callsign TEXT NOT NULL,
    node_id TEXT,
    cla_type TEXT NOT NULL,
    source INTEGER NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0,
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL,
    heard_count INTEGER NOT NULL DEFAULT 1,
    snr_db REAL,
    freq_hz INTEGER,
    bw_hz INTEGER,
    grid TEXT,
    lat REAL,
    lon REAL,
    alt_m REAL,
    mode TEXT,
    beacon_meta TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (cla_name, callsign_upper)
);
CREATE INDEX IF NOT EXISTS idx_atlas_heard_last_seen ON atlas_heard(last_seen_ms DESC);
"#;

/// Provenance of a heard-station observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum HeardSource {
    /// Gateway or position beacon (e.g. Mercury `STATION LAYOUT=2`).
    Beacon = 0,
    /// Passive RF frame decoded on channel (`CALL`, `CQ`, KISS frame).
    PassiveRf = 1,
    /// Authenticated or active radio ARQ/CLA session (`CONNECTED`, `FRAME_HELLO`).
    Session = 2,
    /// Connected TCPCLv4 / network peer.
    Connected = 3,
    /// RADIANT / UKHAS BPv7 station identification or telemetry beacon.
    RadiantBeacon = 4,
}

impl HeardSource {
    /// Returns the canonical lowercase string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Beacon => "beacon",
            Self::PassiveRf => "passive_rf",
            Self::Session => "session",
            Self::Connected => "connected",
            Self::RadiantBeacon => "radiant_beacon",
        }
    }

    /// Returns the compact CBOR discriminant (`0..=4`).
    #[must_use]
    pub const fn to_code(self) -> u8 {
        self as u8
    }

    /// Decodes a compact CBOR discriminant, defaulting unknown values to `PassiveRf`.
    #[must_use]
    pub const fn from_code(code: u8) -> Self {
        match code {
            0 => Self::Beacon,
            1 => Self::PassiveRf,
            2 => Self::Session,
            3 => Self::Connected,
            4 => Self::RadiantBeacon,
            _ => Self::PassiveRf,
        }
    }
}

/// Observation record for a heard remote station.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeardObservation {
    pub callsign: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    pub cla_name: String,
    pub cla_type: String,
    pub source: HeardSource,
    pub verified: bool,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub heard_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snr_db: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freq_hz: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bw_hz: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lat: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lon: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alt_m: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub beacon_meta: BTreeMap<String, String>,
}

impl HeardObservation {
    /// Creates a minimal observation stamped at the current UTC time.
    #[must_use]
    pub fn new(
        callsign: impl Into<String>,
        cla_name: impl Into<String>,
        cla_type: impl Into<String>,
        source: HeardSource,
    ) -> Self {
        let now = now_unix_ms();
        Self {
            callsign: callsign.into().trim().to_ascii_uppercase(),
            node_id: None,
            cla_name: cla_name.into(),
            cla_type: cla_type.into(),
            source,
            verified: false,
            first_seen_ms: now,
            last_seen_ms: now,
            heard_count: 1,
            snr_db: None,
            freq_hz: None,
            bw_hz: None,
            grid: None,
            lat: None,
            lon: None,
            alt_m: None,
            mode: None,
            beacon_meta: BTreeMap::new(),
        }
    }
}

/// Thread-safe SQLite-backed store of heard stations with bounded capacity and TTL pruning.
pub struct HeardStore {
    conn: Mutex<Connection>,
    max_entries: usize,
    default_ttl_secs: u64,
    version: AtomicU64,
    notify: Arc<Notify>,
}

impl std::fmt::Debug for HeardStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeardStore")
            .field("max_entries", &self.max_entries)
            .field("default_ttl_secs", &self.default_ttl_secs)
            .field("version", &self.version.load(Ordering::Relaxed))
            .finish()
    }
}

impl HeardStore {
    /// Opens or creates a file-backed [`HeardStore`].
    pub fn open(path: &Path, max_entries: usize, default_ttl_secs: u64) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create HeardStore directory {parent:?}"))?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("Failed to open HeardStore SQLite at {path:?}"))?;
        Self::from_connection(conn, max_entries, default_ttl_secs)
    }

    /// Opens an in-memory [`HeardStore`] (for ephemeral nodes and tests).
    pub fn open_in_memory(max_entries: usize, default_ttl_secs: u64) -> anyhow::Result<Self> {
        let conn = Connection::open_in_memory().context("Failed to open in-memory HeardStore")?;
        Self::from_connection(conn, max_entries, default_ttl_secs)
    }

    fn from_connection(
        conn: Connection,
        max_entries: usize,
        default_ttl_secs: u64,
    ) -> anyhow::Result<Self> {
        let _ = conn.busy_timeout(Duration::from_secs(5));
        let _ = conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;");
        conn.execute_batch("PRAGMA foreign_keys = ON;")
            .context("Failed to enable SQLite foreign keys for HeardStore")?;
        conn.execute_batch(HEARD_SCHEMA_SQL)
            .context("Failed to initialize atlas_heard schema")?;
        Ok(Self {
            conn: Mutex::new(conn),
            max_entries: max_entries.clamp(MIN_HEARD_ENTRIES, MAX_HEARD_ENTRIES),
            default_ttl_secs: default_ttl_secs.clamp(MIN_HEARD_TTL_SECS, MAX_HEARD_TTL_SECS),
            version: AtomicU64::new(1),
            notify: Arc::new(Notify::new()),
        })
    }

    /// Monotonic version counter incremented on every mutation.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    /// Returns a [`Notify`] triggered whenever the store changes.
    #[must_use]
    pub fn change_notifier(&self) -> Arc<Notify> {
        self.notify.clone()
    }

    /// Records or updates a heard-station observation, preserving existing non-`None`
    /// radio/position metadata when the incoming observation omits them.
    pub fn record(&self, mut obs: HeardObservation) -> anyhow::Result<()> {
        let callsign_clean = sanitize_bounded_str(&obs.callsign, 32).to_ascii_uppercase();
        let cla_name_clean = sanitize_bounded_str(&obs.cla_name, 64);
        if callsign_clean.is_empty() || cla_name_clean.is_empty() {
            return Ok(());
        }
        obs.callsign = callsign_clean.clone();
        obs.cla_name = cla_name_clean;
        obs.cla_type = sanitize_bounded_str(&obs.cla_type, 32);
        obs.node_id = obs
            .node_id
            .take()
            .map(|s| sanitize_bounded_str(&s, 256))
            .filter(|s| !s.is_empty());
        obs.grid = obs
            .grid
            .take()
            .map(|s| sanitize_bounded_str(&s, 16))
            .filter(|s| !s.is_empty());
        obs.mode = obs
            .mode
            .take()
            .map(|s| sanitize_bounded_str(&s, 64))
            .filter(|s| !s.is_empty());
        obs.snr_db = obs.snr_db.filter(|v| v.is_finite());
        obs.alt_m = obs.alt_m.filter(|v| v.is_finite());
        obs.lat = obs
            .lat
            .filter(|v| v.is_finite() && (-90.0..=90.0).contains(v));
        obs.lon = obs
            .lon
            .filter(|v| v.is_finite() && (-180.0..=180.0).contains(v));
        obs.beacon_meta = obs
            .beacon_meta
            .into_iter()
            .filter_map(|(k, v)| {
                let kc = sanitize_bounded_str(&k, MAX_META_KEY_LEN);
                let vc = sanitize_bounded_str(&v, MAX_META_VAL_LEN);
                (!kc.is_empty()).then_some((kc, vc))
            })
            .take(MAX_BEACON_META_KEYS)
            .collect();

        let wall_now = now_unix_ms();
        let now = if obs.last_seen_ms > 0 {
            obs.last_seen_ms
                .min(wall_now.saturating_add(MAX_CLOCK_SKEW_MS))
        } else {
            wall_now
        };
        obs.last_seen_ms = now;
        if obs.first_seen_ms <= 0 || obs.first_seen_ms > obs.last_seen_ms {
            obs.first_seen_ms = obs.last_seen_ms;
        }

        let mut guard = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("HeardStore mutex poisoned"))?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;

        struct ExistingHeardRow {
            node_id: Option<String>,
            source: HeardSource,
            first_seen_ms: i64,
            last_seen_ms: i64,
            heard_count: u64,
            verified: bool,
            snr_db: Option<f32>,
            freq_hz: Option<u64>,
            bw_hz: Option<u32>,
            grid: Option<String>,
            lat: Option<f64>,
            lon: Option<f64>,
            alt_m: Option<f32>,
            mode: Option<String>,
            beacon_meta_json: String,
        }

        let existing: Option<ExistingHeardRow> = tx
            .query_row(
                "SELECT node_id, source, first_seen_ms, last_seen_ms, heard_count, verified,
                        snr_db, freq_hz, bw_hz, grid, lat, lon, alt_m, mode, beacon_meta
                 FROM atlas_heard WHERE cla_name = ?1 AND callsign_upper = ?2",
                params![obs.cla_name, callsign_clean],
                |row| {
                    let source_i64: i64 = row.get(1)?;
                    let freq_i64: Option<i64> = row.get(7)?;
                    let bw_i64: Option<i64> = row.get(8)?;
                    let snr_f64: Option<f64> = row.get(6)?;
                    let alt_f64: Option<f64> = row.get(12)?;
                    let count_i64: i64 = row.get(4)?;
                    let ver_i64: i64 = row.get(5)?;
                    Ok(ExistingHeardRow {
                        node_id: row.get(0)?,
                        source: HeardSource::from_code(u8::try_from(source_i64).unwrap_or(1)),
                        first_seen_ms: row.get(2)?,
                        last_seen_ms: row.get(3)?,
                        heard_count: u64::try_from(count_i64.max(1)).unwrap_or(1),
                        verified: ver_i64 != 0,
                        snr_db: snr_f64.map(|v| v as f32),
                        freq_hz: freq_i64.and_then(|v| u64::try_from(v).ok()),
                        bw_hz: bw_i64.and_then(|v| u32::try_from(v).ok()),
                        grid: row.get(9)?,
                        lat: row.get(10)?,
                        lon: row.get(11)?,
                        alt_m: alt_f64.map(|v| v as f32),
                        mode: row.get(13)?,
                        beacon_meta_json: row.get(14)?,
                    })
                },
            )
            .optional()?;

        let is_insert = existing.is_none();
        if let Some(prev) = existing {
            obs.last_seen_ms = prev.last_seen_ms.max(obs.last_seen_ms);
            obs.first_seen_ms = prev
                .first_seen_ms
                .min(obs.first_seen_ms)
                .min(obs.last_seen_ms);
            obs.heard_count = prev.heard_count.saturating_add(1);
            // Protect verified identity/source from being overwritten by unverified passive RF frames.
            if prev.verified && !obs.verified {
                obs.node_id = prev.node_id.or(obs.node_id);
                if matches!(prev.source, HeardSource::Session | HeardSource::Connected)
                    && matches!(
                        obs.source,
                        HeardSource::PassiveRf | HeardSource::Beacon | HeardSource::RadiantBeacon
                    )
                {
                    obs.source = prev.source;
                }
            } else if obs.node_id.is_none() {
                obs.node_id = prev.node_id;
            }
            obs.verified = obs.verified || prev.verified;
            if obs.snr_db.is_none() {
                obs.snr_db = prev.snr_db;
            }
            if obs.freq_hz.is_none() {
                obs.freq_hz = prev.freq_hz;
            }
            if obs.bw_hz.is_none() {
                obs.bw_hz = prev.bw_hz;
            }
            if obs.grid.is_none() {
                obs.grid = prev.grid;
            }
            if obs.lat.is_none() {
                obs.lat = prev.lat;
            }
            if obs.lon.is_none() {
                obs.lon = prev.lon;
            }
            if obs.alt_m.is_none() {
                obs.alt_m = prev.alt_m;
            }
            if obs.mode.is_none() {
                obs.mode = prev.mode;
            }
            if let Ok(mut prev_meta) =
                serde_json::from_str::<BTreeMap<String, String>>(&prev.beacon_meta_json)
            {
                for (k, v) in obs.beacon_meta {
                    if prev_meta.contains_key(&k) || prev_meta.len() < MAX_BEACON_META_KEYS {
                        prev_meta.insert(k, v);
                    }
                }
                obs.beacon_meta = prev_meta;
            }
        }

        let meta_json =
            serde_json::to_string(&obs.beacon_meta).unwrap_or_else(|_| "{}".to_string());
        let freq_i64 = obs.freq_hz.and_then(|v| i64::try_from(v).ok());
        let bw_i64 = obs.bw_hz.map(i64::from);
        let count_i64 = i64::try_from(obs.heard_count).unwrap_or(i64::MAX);

        tx.execute(
            "INSERT INTO atlas_heard (
                cla_name, callsign_upper, callsign, node_id, cla_type, source, verified,
                first_seen_ms, last_seen_ms, heard_count, snr_db, freq_hz, bw_hz,
                grid, lat, lon, alt_m, mode, beacon_meta
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)
            ON CONFLICT(cla_name, callsign_upper) DO UPDATE SET
                callsign = excluded.callsign,
                node_id = excluded.node_id,
                cla_type = excluded.cla_type,
                source = excluded.source,
                verified = excluded.verified,
                first_seen_ms = excluded.first_seen_ms,
                last_seen_ms = excluded.last_seen_ms,
                heard_count = excluded.heard_count,
                snr_db = excluded.snr_db,
                freq_hz = excluded.freq_hz,
                bw_hz = excluded.bw_hz,
                grid = excluded.grid,
                lat = excluded.lat,
                lon = excluded.lon,
                alt_m = excluded.alt_m,
                mode = excluded.mode,
                beacon_meta = excluded.beacon_meta",
            params![
                obs.cla_name,
                callsign_clean,
                obs.callsign,
                obs.node_id,
                obs.cla_type,
                i64::from(obs.source.to_code()),
                i64::from(obs.verified),
                obs.first_seen_ms,
                obs.last_seen_ms,
                count_i64,
                obs.snr_db.map(f64::from),
                freq_i64,
                bw_i64,
                obs.grid,
                obs.lat,
                obs.lon,
                obs.alt_m.map(f64::from),
                obs.mode,
                meta_json,
            ],
        )?;

        if is_insert {
            let cap = i64::try_from(self.max_entries).unwrap_or(1024);
            tx.execute(
                "DELETE FROM atlas_heard
                 WHERE rowid IN (
                     SELECT rowid FROM atlas_heard ORDER BY last_seen_ms DESC LIMIT -1 OFFSET ?1
                 )",
                params![cap],
            )?;
        }

        tx.commit()?;
        self.version.fetch_add(1, Ordering::Release);
        self.notify.notify_waiters();
        Ok(())
    }

    /// Lists heard stations ordered by most recent `last_seen_ms` first,
    /// applying optional CLA filter and max-age filter (or default store TTL).
    pub fn list(
        &self,
        cla_filter: Option<&str>,
        max_age_secs: Option<u64>,
    ) -> anyhow::Result<Vec<HeardObservation>> {
        let effective_age = max_age_secs.unwrap_or(self.default_ttl_secs);
        let cutoff_ms = now_unix_ms()
            .saturating_sub(i64::try_from(effective_age.saturating_mul(1000)).unwrap_or(i64::MAX));

        let guard = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("HeardStore mutex poisoned"))?;

        let mut stmt = guard.prepare(
            "SELECT callsign, node_id, cla_name, cla_type, source, verified,
                    first_seen_ms, last_seen_ms, heard_count, snr_db, freq_hz, bw_hz,
                    grid, lat, lon, alt_m, mode, beacon_meta
             FROM atlas_heard
             WHERE last_seen_ms >= ?1
               AND (?2 IS NULL OR cla_name = ?2)
             ORDER BY last_seen_ms DESC",
        )?;

        let rows = stmt.query_map(params![cutoff_ms, cla_filter], |row| {
            let source_code: i64 = row.get(4)?;
            let verified_i64: i64 = row.get(5)?;
            let count_i64: i64 = row.get(8)?;
            let snr_f64: Option<f64> = row.get(9)?;
            let freq_i64: Option<i64> = row.get(10)?;
            let bw_i64: Option<i64> = row.get(11)?;
            let alt_f64: Option<f64> = row.get(15)?;
            let meta_json: String = row.get(17)?;
            let beacon_meta =
                serde_json::from_str::<BTreeMap<String, String>>(&meta_json).unwrap_or_default();

            Ok(HeardObservation {
                callsign: row.get(0)?,
                node_id: row.get(1)?,
                cla_name: row.get(2)?,
                cla_type: row.get(3)?,
                source: HeardSource::from_code(u8::try_from(source_code).unwrap_or(1)),
                verified: verified_i64 != 0,
                first_seen_ms: row.get(6)?,
                last_seen_ms: row.get(7)?,
                heard_count: u64::try_from(count_i64.max(1)).unwrap_or(1),
                snr_db: snr_f64.map(|v| v as f32),
                freq_hz: freq_i64.and_then(|v| u64::try_from(v).ok()),
                bw_hz: bw_i64.and_then(|v| u32::try_from(v).ok()),
                grid: row.get(12)?,
                lat: row.get(13)?,
                lon: row.get(14)?,
                alt_m: alt_f64.map(|v| v as f32),
                mode: row.get(16)?,
                beacon_meta,
            })
        })?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Removes a specific heard entry by CLA name and callsign.
    pub fn remove(&self, cla_name: &str, callsign: &str) -> anyhow::Result<bool> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("HeardStore mutex poisoned"))?;
        let deleted = guard.execute(
            "DELETE FROM atlas_heard WHERE cla_name = ?1 AND callsign_upper = ?2",
            params![cla_name, callsign.trim().to_ascii_uppercase()],
        )?;
        if deleted > 0 {
            self.version.fetch_add(1, Ordering::Release);
            self.notify.notify_waiters();
        }
        Ok(deleted > 0)
    }

    /// Deletes entries older than `default_ttl_secs`.
    pub fn prune_expired(&self) -> anyhow::Result<usize> {
        let cutoff_ms = now_unix_ms().saturating_sub(
            i64::try_from(self.default_ttl_secs.saturating_mul(1000)).unwrap_or(i64::MAX),
        );
        let guard = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("HeardStore mutex poisoned"))?;
        let deleted = guard.execute(
            "DELETE FROM atlas_heard WHERE last_seen_ms < ?1",
            params![cutoff_ms],
        )?;
        if deleted > 0 {
            self.version.fetch_add(1, Ordering::Release);
            self.notify.notify_waiters();
        }
        Ok(deleted)
    }
}

/// Current UTC timestamp in Unix milliseconds.
#[must_use]
pub fn now_unix_ms() -> i64 {
    let ns = OffsetDateTime::now_utc().unix_timestamp_nanos();
    i64::try_from(ns / 1_000_000).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_record_preserves_metadata_and_increments_count() {
        let store = HeardStore::open_in_memory(64, 3600).unwrap();
        let mut beacon =
            HeardObservation::new("k6orj", "mercury_hf", "mercury-arq", HeardSource::Beacon);
        beacon.freq_hz = Some(7_102_500);
        beacon.grid = Some("CM87".to_string());
        beacon.bw_hz = Some(2300);
        beacon.snr_db = Some(-4.5);
        beacon.mode = Some("DATAC16".to_string());
        store.record(beacon).unwrap();

        let mut call =
            HeardObservation::new("K6ORJ", "mercury_hf", "mercury-arq", HeardSource::Session);
        call.verified = true;
        call.node_id = Some("dtn://k6orj/".to_string());
        call.snr_db = Some(3.2);
        store.record(call).unwrap();

        let entries = store.list(None, None).unwrap();
        assert_eq!(entries.len(), 1);
        let e = &entries[0];
        assert_eq!(e.callsign, "K6ORJ");
        assert_eq!(e.heard_count, 2);
        assert!(e.verified);
        assert_eq!(e.node_id.as_deref(), Some("dtn://k6orj/"));
        assert_eq!(e.freq_hz, Some(7_102_500));
        assert_eq!(e.grid.as_deref(), Some("CM87"));
        assert_eq!(e.snr_db, Some(3.2));
    }

    #[test]
    fn test_lru_eviction_and_radiant_fields() {
        let store = HeardStore::open_in_memory(16, 3600).unwrap();
        let base = now_unix_ms();
        for i in 0..20 {
            let mut obs = HeardObservation::new(
                format!("N0CAL-{i}"),
                "hqfbp_vhf",
                "hqfbp",
                HeardSource::RadiantBeacon,
            );
            obs.last_seen_ms = base - (20 - i) * 1000;
            obs.lat = Some(48.8566);
            obs.lon = Some(2.3522);
            obs.alt_m = Some(1200.5);
            obs.beacon_meta
                .insert("battery_v".to_string(), "3.85".to_string());
            store.record(obs).unwrap();
        }
        let entries = store.list(None, None).unwrap();
        assert_eq!(entries.len(), 16);
        assert_eq!(entries[0].callsign, "N0CAL-19");
        assert_eq!(entries[0].alt_m, Some(1200.5));
        assert_eq!(
            entries[0].beacon_meta.get("battery_v").map(String::as_str),
            Some("3.85")
        );
    }

    #[test]
    fn test_ttl_pruning_and_remove() {
        let store = HeardStore::open_in_memory(32, 60).unwrap();
        let now = now_unix_ms();

        let mut stale = HeardObservation::new("STALE1", "merc", "mercury-arq", HeardSource::Beacon);
        stale.last_seen_ms = now - 120_000;
        store.record(stale).unwrap();

        let mut fresh = HeardObservation::new("FRESH1", "merc", "mercury-arq", HeardSource::Beacon);
        fresh.last_seen_ms = now - 5_000;
        store.record(fresh).unwrap();

        let pruned = store.prune_expired().unwrap();
        assert_eq!(pruned, 1);
        let entries = store.list(None, None).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].callsign, "FRESH1");

        assert!(store.remove("merc", "fresh1").unwrap());
        assert!(!store.remove("merc", "fresh1").unwrap());
        assert!(store.list(None, None).unwrap().is_empty());
    }

    #[test]
    fn test_verified_protection_beacon_meta_cap_and_timestamp_merge() {
        let store = HeardStore::open_in_memory(32, 3600).unwrap();
        let base = now_unix_ms();

        let mut verified =
            HeardObservation::new("K6ORJ", "merc", "mercury-arq", HeardSource::Session);
        verified.verified = true;
        verified.node_id = Some("dtn://k6orj/".to_string());
        verified.last_seen_ms = base - 10_000;
        store.record(verified).unwrap();

        // Unverified passive RF with older timestamp and spoofed node_id must not downgrade/poison.
        let mut spoof =
            HeardObservation::new("K6ORJ", "merc", "mercury-arq", HeardSource::PassiveRf);
        spoof.verified = false;
        spoof.node_id = Some("dtn://evil/".to_string());
        spoof.last_seen_ms = base - 50_000;
        spoof.snr_db = Some(f32::NAN);
        spoof.lat = Some(999.0);
        for i in 0..50 {
            spoof.beacon_meta.insert(format!("k{i}"), format!("v{i}\n"));
        }
        store.record(spoof).unwrap();

        let entries = store.list(None, None).unwrap();
        assert_eq!(entries.len(), 1);
        let row = &entries[0];
        assert!(row.verified);
        assert_eq!(row.source, HeardSource::Session);
        assert_eq!(row.node_id.as_deref(), Some("dtn://k6orj/"));
        assert_eq!(row.last_seen_ms, base - 10_000);
        assert!(row.first_seen_ms <= row.last_seen_ms);
        assert!(row.snr_db.is_none());
        assert!(row.lat.is_none());
        assert!(row.beacon_meta.len() <= MAX_BEACON_META_KEYS);
    }

    #[test]
    fn test_foreign_keys_enabled_on_open() -> anyhow::Result<()> {
        let query_fk = |store: &HeardStore| -> anyhow::Result<i64> {
            let conn = store
                .conn
                .lock()
                .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
            let enabled: i64 = conn.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?;
            Ok(enabled)
        };

        let mem_store = HeardStore::open_in_memory(16, 3600)?;
        assert_eq!(query_fk(&mem_store)?, 1);

        let tmp = tempfile::tempdir()?;
        let db_path = tmp.path().join("heard.db");
        let disk_store = HeardStore::open(&db_path, 16, 3600)?;
        assert_eq!(query_fk(&disk_store)?, 1);
        Ok(())
    }
}
