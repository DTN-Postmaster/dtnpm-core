//! Asynchronous Hamlib `rigctld` TCP CAT client and continuous TX Time-Out Timer (TOT) tracker.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

const RIGCTLD_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const RIGCTLD_IO_TIMEOUT: Duration = Duration::from_millis(1500);
const RIGCTLD_PASSBAND_TIMEOUT: Duration = Duration::from_millis(500);

/// Snapshot of CAT radio telemetry from `rigctld`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CatTelemetrySnapshot {
    pub configured: bool,
    pub online: bool,
    pub sampled_at_ms: Option<u64>,
    pub s_meter: Option<String>,
    pub rssi_dbm: Option<i32>,
    pub freq_hz: Option<u64>,
    pub mode: Option<String>,
    pub ptt_tx: Option<bool>,
    pub error: Option<String>,
}

/// Converts Hamlib `STRENGTH` (dB relative to S9, where S9 = 0 dB, S0 = -54 dB) to `S0..S9+60` label.
#[must_use]
pub fn strength_db_to_s_meter(strength_db: i32) -> String {
    if strength_db >= 0 {
        if strength_db == 0 {
            "S9".to_string()
        } else {
            format!("S9+{}", strength_db.min(60))
        }
    } else {
        // Each S-unit below S9 is 6 dB
        let s_unit = (9 + (strength_db / 6)).clamp(0, 9);
        format!("S{s_unit}")
    }
}

async fn query_line(
    writer: &mut OwnedWriteHalf,
    reader: &mut BufReader<OwnedReadHalf>,
    cmd: &str,
) -> Result<String, String> {
    tokio::time::timeout(RIGCTLD_IO_TIMEOUT, async {
        writer.write_all(cmd.as_bytes()).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| "CAT write timeout".to_string())?
    .map_err(|e| format!("CAT write error: {e}"))?;

    let mut line = String::new();
    let mut limited = reader.take(1024);
    let n = tokio::time::timeout(RIGCTLD_IO_TIMEOUT, limited.read_line(&mut line))
        .await
        .map_err(|_| "CAT read timeout".to_string())?
        .map_err(|e| format!("CAT read error: {e}"))?;
    if n == 0 {
        return Err("CAT closed connection".to_string());
    }
    let trimmed = line.trim().to_string();
    if trimmed.is_empty() {
        return Err("CAT closed connection".to_string());
    }
    Ok(trimmed)
}

/// Persistent Hamlib `rigctld` TCP CAT client that reuses a single TCP connection across polls
/// and reconnects automatically on I/O errors or remote EOF.
pub struct RigctldClient {
    addr: SocketAddr,
    conn: Option<(BufReader<OwnedReadHalf>, OwnedWriteHalf)>,
}

impl RigctldClient {
    /// Creates a new persistent client targeting `addr` (connects lazily on first `poll()`).
    #[must_use]
    pub fn new(addr: SocketAddr) -> Self {
        Self { addr, conn: None }
    }

    /// Queries `rigctld` for frequency, mode, PTT, `STRENGTH`, and `RAWSTR`, reusing the
    /// underlying TCP connection when healthy and dropping it only on transport failure.
    pub async fn poll(&mut self, now_ms: u64) -> CatTelemetrySnapshot {
        let mut snap = CatTelemetrySnapshot {
            configured: true,
            online: false,
            ..Default::default()
        };

        if self.conn.is_none() {
            let stream =
                match tokio::time::timeout(RIGCTLD_CONNECT_TIMEOUT, TcpStream::connect(self.addr))
                    .await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        snap.error = Some(format!("CAT connect error {}: {e}", self.addr));
                        return snap;
                    }
                    Err(_) => {
                        snap.error = Some(format!("CAT connect timeout {}", self.addr));
                        return snap;
                    }
                };
            let _ = stream.set_nodelay(true);
            let (reader_half, writer_half) = stream.into_split();
            self.conn = Some((BufReader::new(reader_half), writer_half));
        }

        let Some((reader, writer)) = self.conn.as_mut() else {
            return snap;
        };

        // Frequency (Hz)
        match query_line(writer, reader, "f\n").await {
            Ok(line) if !line.starts_with("RPRT") => {
                if let Ok(hz) = line.parse::<u64>() {
                    snap.freq_hz = Some(hz);
                }
            }
            Err(e) => {
                self.conn = None;
                snap.error = Some(e);
                return snap;
            }
            _ => {}
        }

        // Mode (+ passband line)
        match query_line(writer, reader, "m\n").await {
            Ok(mode_line) if !mode_line.starts_with("RPRT") => {
                snap.mode = Some(mode_line);
                // rigctld `m` returns mode on line 1 and passband width on line 2
                let mut pb_line = String::new();
                let mut limited = reader.take(256);
                match tokio::time::timeout(
                    RIGCTLD_PASSBAND_TIMEOUT,
                    limited.read_line(&mut pb_line),
                )
                .await
                {
                    Ok(Ok(0)) => {
                        self.conn = None;
                        snap.error = Some("CAT closed connection".to_string());
                        return snap;
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => {
                        self.conn = None;
                        snap.error = Some(format!("CAT read error: {e}"));
                        return snap;
                    }
                    Err(_) => {
                        self.conn = None;
                        snap.error = Some("CAT passband read timeout".to_string());
                        return snap;
                    }
                }
            }
            Err(e) => {
                self.conn = None;
                snap.error = Some(e);
                return snap;
            }
            _ => {}
        }

        // PTT (0 = RX, >0 = TX)
        match query_line(writer, reader, "t\n").await {
            Ok(ptt_line) if !ptt_line.starts_with("RPRT") => {
                if let Ok(val) = ptt_line.parse::<i32>() {
                    snap.ptt_tx = Some(val != 0);
                }
            }
            Err(e) => {
                self.conn = None;
                snap.error = Some(e);
                return snap;
            }
            _ => {}
        }

        // S-meter STRENGTH
        let mut strength_db_opt = None;
        match query_line(writer, reader, "l STRENGTH\n").await {
            Ok(str_line) if !str_line.starts_with("RPRT") => {
                if let Ok(val) = str_line.parse::<f32>() {
                    let db = val.round() as i32;
                    strength_db_opt = Some(db);
                    snap.s_meter = Some(strength_db_to_s_meter(db));
                }
            }
            Err(e) => {
                self.conn = None;
                snap.error = Some(e);
                return snap;
            }
            _ => {}
        }

        // RAWSTR (dBm or raw ADC, fallback to STRENGTH - 73 dBm)
        match query_line(writer, reader, "l RAWSTR\n").await {
            Ok(raw_line) if !raw_line.starts_with("RPRT") => {
                if let Ok(val) = raw_line.parse::<f32>() {
                    snap.rssi_dbm = Some(val.round() as i32);
                }
            }
            Err(e) => {
                self.conn = None;
                snap.error = Some(e);
                return snap;
            }
            _ => {
                if let Some(db) = strength_db_opt {
                    snap.rssi_dbm = Some(db - 73);
                }
            }
        }

        snap.online = true;
        snap.sampled_at_ms = Some(now_ms);
        snap
    }
}

/// One-shot probe querying a `rigctld` TCP server for frequency, mode, PTT, `STRENGTH`, and `RAWSTR`.
pub async fn probe_rigctld(addr: SocketAddr, now_ms: u64) -> CatTelemetrySnapshot {
    RigctldClient::new(addr).poll(now_ms).await
}

/// Tracks continuous TX duration for Stuck-PTT Time-Out Timer (TOT) protection.
#[derive(Debug, Clone)]
pub struct PttTotTracker {
    tot_warning_sec: u32,
    tx_started_at: Option<Instant>,
    last_known_tx: Option<bool>,
}

/// Serialized PTT + TOT state for REST and SSE telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PttTelemetryDto {
    pub state: String, // "RX" | "TX" | "UNKNOWN"
    pub tx_continuous_sec: u64,
    pub tot_warning_sec: u32,
    pub tot_exceeded: bool,
}

impl PttTotTracker {
    #[must_use]
    pub fn new(tot_warning_sec: u32) -> Self {
        Self {
            tot_warning_sec: tot_warning_sec.max(5),
            tx_started_at: None,
            last_known_tx: None,
        }
    }

    pub fn set_tot_warning_sec(&mut self, sec: u32) {
        self.tot_warning_sec = sec.max(5);
    }

    /// Updates PTT state from CAT or modem driver and returns the current DTO.
    pub fn update(&mut self, ptt_tx: Option<bool>, now: Instant) -> PttTelemetryDto {
        match ptt_tx {
            Some(true) => {
                if self.tx_started_at.is_none() {
                    self.tx_started_at = Some(now);
                }
                self.last_known_tx = Some(true);
                let elapsed = self
                    .tx_started_at
                    .map_or(0, |t| now.saturating_duration_since(t).as_secs());
                PttTelemetryDto {
                    state: "TX".to_string(),
                    tx_continuous_sec: elapsed,
                    tot_warning_sec: self.tot_warning_sec,
                    tot_exceeded: elapsed >= u64::from(self.tot_warning_sec),
                }
            }
            Some(false) => {
                self.tx_started_at = None;
                self.last_known_tx = Some(false);
                PttTelemetryDto {
                    state: "RX".to_string(),
                    tx_continuous_sec: 0,
                    tot_warning_sec: self.tot_warning_sec,
                    tot_exceeded: false,
                }
            }
            None => {
                self.tx_started_at = None;
                self.last_known_tx = None;
                PttTelemetryDto {
                    state: "UNKNOWN".to_string(),
                    tx_continuous_sec: 0,
                    tot_warning_sec: self.tot_warning_sec,
                    tot_exceeded: false,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn test_strength_to_s_meter() {
        assert_eq!(strength_db_to_s_meter(-54), "S0");
        assert_eq!(strength_db_to_s_meter(-12), "S7");
        assert_eq!(strength_db_to_s_meter(0), "S9");
        assert_eq!(strength_db_to_s_meter(20), "S9+20");
    }

    #[test]
    fn test_ptt_tot_tracker_threshold() {
        let mut tracker = PttTotTracker::new(60);
        let t0 = Instant::now();
        let d1 = tracker.update(Some(true), t0);
        assert_eq!(d1.state, "TX");
        assert!(!d1.tot_exceeded);

        let d2 = tracker.update(Some(true), t0 + Duration::from_secs(65));
        assert_eq!(d2.tx_continuous_sec, 65);
        assert!(d2.tot_exceeded);

        let d3 = tracker.update(Some(false), t0 + Duration::from_secs(66));
        assert_eq!(d3.state, "RX");
        assert!(!d3.tot_exceeded);
    }

    #[tokio::test]
    async fn test_probe_mock_rigctld() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let (r, mut w) = stream.into_split();
                let mut br = BufReader::new(r);
                let mut line = String::new();
                while br.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let resp = match line.trim() {
                        "f" => "7042000\n",
                        "m" => "USB-D\n2400\n",
                        "t" => "1\n",
                        "l STRENGTH" => "-12\n",
                        "l RAWSTR" => "-85\n",
                        _ => "RPRT -1\n",
                    };
                    let _ = w.write_all(resp.as_bytes()).await;
                    line.clear();
                }
            }
        });

        let snap = probe_rigctld(addr, 12345).await;
        assert!(snap.online);
        assert_eq!(snap.freq_hz, Some(7_042_000));
        assert_eq!(snap.mode.as_deref(), Some("USB-D"));
        assert_eq!(snap.ptt_tx, Some(true));
        assert_eq!(snap.s_meter.as_deref(), Some("S7"));
        assert_eq!(snap.rssi_dbm, Some(-85));
    }

    #[tokio::test]
    async fn test_rigctld_client_reuses_persistent_connection_and_reconnects_on_drop() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_count = Arc::new(AtomicUsize::new(0));
        let accept_count_srv = accept_count.clone();

        tokio::spawn(async move {
            // Connection #1: serve 3 full poll cycles (15 commands), then close to simulate drop.
            if let Ok((stream, _)) = listener.accept().await {
                accept_count_srv.fetch_add(1, Ordering::SeqCst);
                let (r, mut w) = stream.into_split();
                let mut br = BufReader::new(r);
                let mut line = String::new();
                let mut cmds = 0usize;
                while br.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let resp = match line.trim() {
                        "f" => "14070000\n",
                        "m" => "USB\n2400\n",
                        "t" => "0\n",
                        "l STRENGTH" => "0\n",
                        "l RAWSTR" => "RPRT -11\n",
                        _ => "RPRT -1\n",
                    };
                    let _ = w.write_all(resp.as_bytes()).await;
                    line.clear();
                    cmds += 1;
                    if cmds >= 15 {
                        break;
                    }
                }
            }

            // Connection #2: accept reconnect and serve cleanly.
            if let Ok((stream, _)) = listener.accept().await {
                accept_count_srv.fetch_add(1, Ordering::SeqCst);
                let (r, mut w) = stream.into_split();
                let mut br = BufReader::new(r);
                let mut line = String::new();
                while br.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let resp = match line.trim() {
                        "f" => "7074000\n",
                        "m" => "PKTUSB\n3000\n",
                        "t" => "1\n",
                        "l STRENGTH" => "10\n",
                        "l RAWSTR" => "-63\n",
                        _ => "RPRT -1\n",
                    };
                    let _ = w.write_all(resp.as_bytes()).await;
                    line.clear();
                }
            }
        });

        let mut client = RigctldClient::new(addr);
        for i in 1..=3 {
            let snap = client.poll(1000 + i).await;
            assert!(snap.online, "poll #{i} should be online");
            assert_eq!(snap.freq_hz, Some(14_070_000));
            assert_eq!(snap.s_meter.as_deref(), Some("S9"));
            assert_eq!(snap.rssi_dbm, Some(-73));
        }
        assert_eq!(
            accept_count.load(Ordering::SeqCst),
            1,
            "3 polls must reuse the single persistent TCP connection"
        );

        // Next poll observes server-side close (EOF) and drops connection.
        let dropped = client.poll(2000).await;
        assert!(!dropped.online);

        // Following poll reconnects transparently.
        let recovered = client.poll(3000).await;
        assert!(recovered.online);
        assert_eq!(recovered.freq_hz, Some(7_074_000));
        assert_eq!(recovered.ptt_tx, Some(true));
        assert_eq!(accept_count.load(Ordering::SeqCst), 2);
    }
}
