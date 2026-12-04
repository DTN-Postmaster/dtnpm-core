//! Generic KISS `SetHardware (0x06)` codec, multi-vendor dialect state, and `esp-pdu-tnc` support.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub const KISS_FEND: u8 = 0xC0;
pub const KISS_FESC: u8 = 0xDB;
pub const KISS_TFEND: u8 = 0xDC;
pub const KISS_TFESC: u8 = 0xDD;
pub const KISS_CMD_DATA: u8 = 0x00;
pub const KISS_CMD_TXDELAY: u8 = 0x01;
pub const KISS_CMD_PERSISTENCE: u8 = 0x02;
pub const KISS_CMD_SLOTTIME: u8 = 0x03;
pub const KISS_CMD_TXTAIL: u8 = 0x04;
pub const KISS_CMD_SET_HARDWARE: u8 = 0x06;

/// Vendor/firmware dialect for KISS `SetHardware (0x06)` frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KissHardwareProfile {
    /// Passive auto-detection: decodes incoming `0x06` frames without sending unsolicited binary probes.
    #[default]
    Auto,
    /// ESP-NOW `esp-pdu-tnc` binary `0x06` subcommand protocol.
    #[serde(alias = "esp-pdu")]
    EspPduTnc,
    /// Direwolf TNC KISS `0x06` text/status dialect.
    Direwolf,
    /// Kenwood TH-D72/D74/D75/TM-D710 KISS `0x06` ASCII dialect.
    Kenwood,
    /// Generic printable ASCII `0x06` dialect.
    Ascii,
    /// Raw hexadecimal `0x06` payload passthrough.
    Raw,
    /// Hardware `0x06` inspection disabled.
    #[serde(alias = "disabled")]
    None,
}

impl KissHardwareProfile {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::EspPduTnc => "esp-pdu-tnc",
            Self::Direwolf => "direwolf",
            Self::Kenwood => "kenwood",
            Self::Ascii => "ascii",
            Self::Raw => "raw",
            Self::None => "none",
        }
    }
}

/// ESP-NOW PHY rate codes (`SetPhyRate 0x04` and `Status 0x85`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EspPhyRate {
    Rate1ML,
    Rate2ML,
    Rate5_5ML,
    Rate11ML,
    Rate6M,
    Rate9M,
    Rate12M,
    Rate18M,
    Rate24M,
    Rate36M,
    Rate48M,
    Rate54M,
    RateMcs0Lgi,
    RateMcs1Lgi,
    RateMcs2Lgi,
    RateMcs3Lgi,
    RateMcs4Lgi,
    RateMcs5Lgi,
    RateMcs6Lgi,
    RateMcs7Lgi,
    RateLr512K,
    RateLr250K,
    Unknown(u8),
}

impl EspPhyRate {
    #[must_use]
    pub fn from_code(code: u8) -> Self {
        match code {
            0x00 => Self::Rate1ML,
            0x01 => Self::Rate2ML,
            0x02 => Self::Rate5_5ML,
            0x03 => Self::Rate11ML,
            0x04 => Self::Rate6M,
            0x05 => Self::Rate9M,
            0x06 => Self::Rate12M,
            0x07 => Self::Rate18M,
            0x08 => Self::Rate24M,
            0x09 => Self::Rate36M,
            0x0A => Self::Rate48M,
            0x0B => Self::Rate54M,
            0x10 => Self::RateMcs0Lgi,
            0x11 => Self::RateMcs1Lgi,
            0x12 => Self::RateMcs2Lgi,
            0x13 => Self::RateMcs3Lgi,
            0x14 => Self::RateMcs4Lgi,
            0x15 => Self::RateMcs5Lgi,
            0x16 => Self::RateMcs6Lgi,
            0x17 => Self::RateMcs7Lgi,
            0x20 => Self::RateLr512K,
            0x21 => Self::RateLr250K,
            other => Self::Unknown(other),
        }
    }

    #[must_use]
    pub fn code(&self) -> u8 {
        match self {
            Self::Rate1ML => 0x00,
            Self::Rate2ML => 0x01,
            Self::Rate5_5ML => 0x02,
            Self::Rate11ML => 0x03,
            Self::Rate6M => 0x04,
            Self::Rate9M => 0x05,
            Self::Rate12M => 0x06,
            Self::Rate18M => 0x07,
            Self::Rate24M => 0x08,
            Self::Rate36M => 0x09,
            Self::Rate48M => 0x0A,
            Self::Rate54M => 0x0B,
            Self::RateMcs0Lgi => 0x10,
            Self::RateMcs1Lgi => 0x11,
            Self::RateMcs2Lgi => 0x12,
            Self::RateMcs3Lgi => 0x13,
            Self::RateMcs4Lgi => 0x14,
            Self::RateMcs5Lgi => 0x15,
            Self::RateMcs6Lgi => 0x16,
            Self::RateMcs7Lgi => 0x17,
            Self::RateLr512K => 0x20,
            Self::RateLr250K => 0x21,
            Self::Unknown(c) => *c,
        }
    }

    #[must_use]
    pub fn cli_name(&self) -> &'static str {
        match self {
            Self::Rate1ML => "1m",
            Self::Rate2ML => "2m",
            Self::Rate5_5ML => "5.5m",
            Self::Rate11ML => "11m",
            Self::Rate6M => "6m",
            Self::Rate9M => "9m",
            Self::Rate12M => "12m",
            Self::Rate18M => "18m",
            Self::Rate24M => "24m",
            Self::Rate36M => "36m",
            Self::Rate48M => "48m",
            Self::Rate54M => "54m",
            Self::RateMcs0Lgi => "mcs0",
            Self::RateMcs1Lgi => "mcs1",
            Self::RateMcs2Lgi => "mcs2",
            Self::RateMcs3Lgi => "mcs3",
            Self::RateMcs4Lgi => "mcs4",
            Self::RateMcs5Lgi => "mcs5",
            Self::RateMcs6Lgi => "mcs6",
            Self::RateMcs7Lgi => "mcs7",
            Self::RateLr512K => "lr-512k",
            Self::RateLr250K => "lr-250k",
            Self::Unknown(_) => "unknown",
        }
    }

    pub fn from_cli_name(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "1m" | "rate1ml" => Ok(Self::Rate1ML),
            "2m" | "rate2ml" => Ok(Self::Rate2ML),
            "5.5m" | "rate5_5ml" => Ok(Self::Rate5_5ML),
            "11m" | "rate11ml" => Ok(Self::Rate11ML),
            "6m" => Ok(Self::Rate6M),
            "9m" => Ok(Self::Rate9M),
            "12m" => Ok(Self::Rate12M),
            "18m" => Ok(Self::Rate18M),
            "24m" => Ok(Self::Rate24M),
            "36m" => Ok(Self::Rate36M),
            "48m" => Ok(Self::Rate48M),
            "54m" => Ok(Self::Rate54M),
            "mcs0" => Ok(Self::RateMcs0Lgi),
            "mcs1" => Ok(Self::RateMcs1Lgi),
            "mcs2" => Ok(Self::RateMcs2Lgi),
            "mcs3" => Ok(Self::RateMcs3Lgi),
            "mcs4" => Ok(Self::RateMcs4Lgi),
            "mcs5" => Ok(Self::RateMcs5Lgi),
            "mcs6" => Ok(Self::RateMcs6Lgi),
            "mcs7" => Ok(Self::RateMcs7Lgi),
            "lr" | "lr-512k" => Ok(Self::RateLr512K),
            "lr-250k" => Ok(Self::RateLr250K),
            other => Err(format!("Unsupported ESP-NOW PHY rate '{other}'")),
        }
    }

    #[must_use]
    pub fn is_long_range(&self) -> bool {
        matches!(self, Self::RateLr512K | Self::RateLr250K)
    }
}

/// `esp-pdu-tnc` `SetHardware (0x06)` subcommands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EspPduSubcommand {
    SetChannel(u8),
    SetFrequencyHz(u64),
    SetTxPowerQdbm(u8),
    SetPhyRate(EspPhyRate),
    GetStatus,
    SetPeerMac([u8; 6]),
    GetPeerMac,
    SetUartBaud(u32),
}

impl EspPduSubcommand {
    /// Encodes the subcommand into raw unescaped KISS payload bytes (after the `0x06` command byte).
    pub fn encode_payload(&self) -> Result<Vec<u8>, String> {
        match self {
            Self::SetChannel(ch) => {
                if !(1..=6).contains(ch) {
                    return Err(format!("Channel {ch} out of legal range 1..=6"));
                }
                Ok(vec![0x01, *ch])
            }
            Self::SetFrequencyHz(hz) => {
                if !(2_400_000_000..=2_439_500_000).contains(hz) {
                    return Err(format!("Frequency {hz} Hz out of 2.4 GHz band"));
                }
                let mut out = Vec::with_capacity(9);
                out.push(0x02);
                out.extend_from_slice(&hz.to_be_bytes());
                Ok(out)
            }
            Self::SetTxPowerQdbm(qdbm) => {
                if !(8..=80).contains(qdbm) {
                    return Err(format!("TX power {qdbm} qdBm out of range 8..=80"));
                }
                Ok(vec![0x03, *qdbm])
            }
            Self::SetPhyRate(rate) => Ok(vec![0x04, rate.code()]),
            Self::GetStatus => Ok(vec![0x05]),
            Self::SetPeerMac(mac) => {
                let mut out = Vec::with_capacity(7);
                out.push(0x07);
                out.extend_from_slice(mac);
                Ok(out)
            }
            Self::GetPeerMac => Ok(vec![0x08]),
            Self::SetUartBaud(baud) => {
                if !(9600..=921_600).contains(baud) {
                    return Err(format!("UART baud {baud} out of range 9600..=921600"));
                }
                let mut out = Vec::with_capacity(5);
                out.push(0x09);
                out.extend_from_slice(&baud.to_be_bytes());
                Ok(out)
            }
        }
    }
}

/// Converts quarter-dBm (`8..=80`) to dBm (`2.0..=20.0`).
#[must_use]
pub fn qdbm_to_dbm(qdbm: u8) -> f32 {
    f32::from(qdbm) * 0.25
}

/// Parses a colon- or hyphen-separated MAC address into 6 bytes.
pub fn parse_mac_addr(s: &str) -> Result<[u8; 6], String> {
    let cleaned = s.trim();
    let parts: Vec<&str> = if cleaned.contains(':') {
        cleaned.split(':').collect()
    } else if cleaned.contains('-') {
        cleaned.split('-').collect()
    } else {
        return Err("MAC address must use ':' or '-' separators".to_string());
    };
    if parts.len() != 6 {
        return Err(format!("Expected 6 MAC octets, got {}", parts.len()));
    }
    let mut mac = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        mac[i] =
            u8::from_str_radix(part, 16).map_err(|e| format!("Invalid MAC octet '{part}': {e}"))?;
    }
    Ok(mac)
}

/// Formats 6 MAC bytes as uppercase `AA:BB:CC:DD:EE:FF`.
#[must_use]
pub fn format_mac_addr(mac: &[u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Encodes a complete KISS frame (`FEND`, escaped `(port << 4) | (cmd & 0x0F)`, escaped `payload`, `FEND`).
#[must_use]
pub fn encode_kiss_frame_bytes(port: u8, cmd_nibble: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.push(KISS_FEND);
    push_kiss_escaped(&mut out, ((port & 0x0F) << 4) | (cmd_nibble & 0x0F));
    for &b in payload {
        push_kiss_escaped(&mut out, b);
    }
    out.push(KISS_FEND);
    out
}

fn push_kiss_escaped(buf: &mut Vec<u8>, byte: u8) {
    match byte {
        KISS_FEND => {
            buf.push(KISS_FESC);
            buf.push(KISS_TFEND);
        }
        KISS_FESC => {
            buf.push(KISS_FESC);
            buf.push(KISS_TFESC);
        }
        _ => buf.push(byte),
    }
}

/// Decoded `esp-pdu-tnc` `Status (0x85)` telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EspPduStatusDto {
    pub channel: u8,
    pub tx_power_qdbm: u8,
    pub tx_power_dbm: f32,
    pub phy_rate_code: u8,
    pub phy_rate: String,
    pub is_long_range: bool,
    pub rx_count: u32,
    pub tx_count: u32,
    pub last_rssi_dbm: i8,
    pub last_src_mac: String,
}

/// Standard KISS timing parameters (`0x01..0x04`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KissTimingParamsDto {
    pub tx_delay: Option<u8>,
    pub persistence: Option<u8>,
    pub slot_time: Option<u8>,
    pub tx_tail: Option<u8>,
}

/// Decoded result of an incoming KISS `0x06` frame.
#[derive(Debug, Clone, PartialEq)]
pub enum DecodedKissHardware {
    Ignored,
    EspPduStatus(EspPduStatusDto),
    EspPduPeerMac(String),
    AsciiText {
        text: String,
        kv_pairs: BTreeMap<String, String>,
    },
    RawHex(String),
}

/// Decodes unescaped payload bytes following the KISS `0x06` command byte.
#[must_use]
pub fn decode_hardware_payload(
    profile: KissHardwareProfile,
    payload: &[u8],
) -> DecodedKissHardware {
    if profile == KissHardwareProfile::None || payload.is_empty() {
        return DecodedKissHardware::Ignored;
    }

    if matches!(
        profile,
        KissHardwareProfile::Auto | KissHardwareProfile::EspPduTnc
    ) {
        if payload.len() == 19 && payload[0] == 0x85 {
            let channel = payload[1];
            let tx_power_qdbm = payload[2];
            let rate = EspPhyRate::from_code(payload[3]);
            let rx_count = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
            let tx_count = u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]);
            let last_rssi_dbm = payload[12] as i8;
            let last_src_mac = format_mac_addr(&[
                payload[13],
                payload[14],
                payload[15],
                payload[16],
                payload[17],
                payload[18],
            ]);
            return DecodedKissHardware::EspPduStatus(EspPduStatusDto {
                channel,
                tx_power_qdbm,
                tx_power_dbm: qdbm_to_dbm(tx_power_qdbm),
                phy_rate_code: rate.code(),
                phy_rate: rate.cli_name().to_string(),
                is_long_range: rate.is_long_range(),
                rx_count,
                tx_count,
                last_rssi_dbm,
                last_src_mac,
            });
        }
        if payload.len() == 7 && payload[0] == 0x88 {
            let mac = format_mac_addr(&[
                payload[1], payload[2], payload[3], payload[4], payload[5], payload[6],
            ]);
            return DecodedKissHardware::EspPduPeerMac(mac);
        }
    }

    if profile != KissHardwareProfile::Raw
        && payload
            .iter()
            .all(|&b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        && let Ok(text) = std::str::from_utf8(payload)
    {
        let trimmed = text.trim().to_string();
        let mut kv_pairs = BTreeMap::new();
        for token in trimmed.split([',', ';', ' ']) {
            if let Some((k, v)) = token.split_once('=').or_else(|| token.split_once(':')) {
                let k = k.trim();
                let v = v.trim();
                if !k.is_empty() && !v.is_empty() {
                    kv_pairs.insert(k.to_string(), v.to_string());
                }
            }
        }
        return DecodedKissHardware::AsciiText {
            text: trimmed,
            kv_pairs,
        };
    }

    DecodedKissHardware::RawHex(hex::encode(payload))
}

/// Unified KISS hardware state exposed in CLA telemetry.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct KissHardwareState {
    pub dialect: String,
    pub supports_set_hardware: bool,
    pub esp_status: Option<EspPduStatusDto>,
    pub peer_mac: Option<String>,
    pub ascii_status: Option<String>,
    pub ascii_kv: BTreeMap<String, String>,
    pub raw_hex: Option<String>,
    pub kiss_params: KissTimingParamsDto,
    pub updated_at_ms: Option<u64>,
}

impl KissHardwareState {
    #[must_use]
    pub fn with_profile(profile: KissHardwareProfile) -> Self {
        Self {
            dialect: profile.as_str().to_string(),
            supports_set_hardware: profile != KissHardwareProfile::None,
            ..Default::default()
        }
    }

    pub fn apply_decoded(&mut self, decoded: DecodedKissHardware, now_ms: u64) {
        match decoded {
            DecodedKissHardware::Ignored => {}
            DecodedKissHardware::EspPduStatus(status) => {
                self.dialect = KissHardwareProfile::EspPduTnc.as_str().to_string();
                self.supports_set_hardware = true;
                self.esp_status = Some(status);
                self.updated_at_ms = Some(now_ms);
            }
            DecodedKissHardware::EspPduPeerMac(mac) => {
                self.dialect = KissHardwareProfile::EspPduTnc.as_str().to_string();
                self.supports_set_hardware = true;
                self.peer_mac = Some(mac);
                self.updated_at_ms = Some(now_ms);
            }
            DecodedKissHardware::AsciiText { text, kv_pairs } => {
                if self.dialect == "auto" {
                    self.dialect = KissHardwareProfile::Ascii.as_str().to_string();
                }
                self.supports_set_hardware = true;
                self.ascii_status = Some(text);
                self.ascii_kv = kv_pairs;
                self.updated_at_ms = Some(now_ms);
            }
            DecodedKissHardware::RawHex(hex_str) => {
                if self.dialect == "auto" {
                    self.dialect = KissHardwareProfile::Raw.as_str().to_string();
                }
                self.supports_set_hardware = true;
                self.raw_hex = Some(hex_str);
                self.updated_at_ms = Some(now_ms);
            }
        }
    }
}

/// Request payload for `POST /api/v1/clas/{name}/hardware`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum KissHardwareRequest {
    EspPdu {
        channel: Option<u8>,
        frequency_hz: Option<u64>,
        tx_power_qdbm: Option<u8>,
        phy_rate: Option<String>,
        peer_mac: Option<String>,
        uart_baud: Option<u32>,
        refresh: Option<bool>,
    },
    KissParams {
        tx_delay: Option<u8>,
        persistence: Option<u8>,
        slot_time: Option<u8>,
        tx_tail: Option<u8>,
    },
    Ascii {
        command: String,
    },
    RawHex {
        hex: String,
    },
}

/// Builds raw KISS wire bytes for a [`KissHardwareRequest`] on the given KISS port (`0..=15`).
pub fn build_kiss_hardware_frames(port: u8, req: &KissHardwareRequest) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    match req {
        KissHardwareRequest::EspPdu {
            channel,
            frequency_hz,
            tx_power_qdbm,
            phy_rate,
            peer_mac,
            uart_baud,
            refresh,
        } => {
            if let Some(ch) = channel {
                let p = EspPduSubcommand::SetChannel(*ch).encode_payload()?;
                out.extend_from_slice(&encode_kiss_frame_bytes(port, KISS_CMD_SET_HARDWARE, &p));
            }
            if let Some(hz) = frequency_hz {
                let p = EspPduSubcommand::SetFrequencyHz(*hz).encode_payload()?;
                out.extend_from_slice(&encode_kiss_frame_bytes(port, KISS_CMD_SET_HARDWARE, &p));
            }
            if let Some(qdbm) = tx_power_qdbm {
                let p = EspPduSubcommand::SetTxPowerQdbm(*qdbm).encode_payload()?;
                out.extend_from_slice(&encode_kiss_frame_bytes(port, KISS_CMD_SET_HARDWARE, &p));
            }
            if let Some(rate_str) = phy_rate {
                let rate = EspPhyRate::from_cli_name(rate_str)?;
                let p = EspPduSubcommand::SetPhyRate(rate).encode_payload()?;
                out.extend_from_slice(&encode_kiss_frame_bytes(port, KISS_CMD_SET_HARDWARE, &p));
            }
            if let Some(mac_str) = peer_mac {
                let mac = parse_mac_addr(mac_str)?;
                let p = EspPduSubcommand::SetPeerMac(mac).encode_payload()?;
                out.extend_from_slice(&encode_kiss_frame_bytes(port, KISS_CMD_SET_HARDWARE, &p));
            }
            if let Some(baud) = uart_baud {
                let p = EspPduSubcommand::SetUartBaud(*baud).encode_payload()?;
                out.extend_from_slice(&encode_kiss_frame_bytes(port, KISS_CMD_SET_HARDWARE, &p));
            }
            if refresh.unwrap_or(false) || out.is_empty() {
                let p = EspPduSubcommand::GetStatus.encode_payload()?;
                out.extend_from_slice(&encode_kiss_frame_bytes(port, KISS_CMD_SET_HARDWARE, &p));
            }
        }
        KissHardwareRequest::KissParams {
            tx_delay,
            persistence,
            slot_time,
            tx_tail,
        } => {
            if let Some(v) = tx_delay {
                out.extend_from_slice(&encode_kiss_frame_bytes(port, KISS_CMD_TXDELAY, &[*v]));
            }
            if let Some(v) = persistence {
                out.extend_from_slice(&encode_kiss_frame_bytes(port, KISS_CMD_PERSISTENCE, &[*v]));
            }
            if let Some(v) = slot_time {
                out.extend_from_slice(&encode_kiss_frame_bytes(port, KISS_CMD_SLOTTIME, &[*v]));
            }
            if let Some(v) = tx_tail {
                out.extend_from_slice(&encode_kiss_frame_bytes(port, KISS_CMD_TXTAIL, &[*v]));
            }
            if out.is_empty() {
                return Err("No KISS timing parameter specified".to_string());
            }
        }
        KissHardwareRequest::Ascii { command } => {
            let trimmed = command.trim();
            if trimmed.is_empty() || trimmed.len() > 128 {
                return Err("ASCII hardware command must be 1..=128 bytes".to_string());
            }
            if !trimmed.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
                return Err(
                    "ASCII hardware command contains disallowed control characters".to_string(),
                );
            }
            out.extend_from_slice(&encode_kiss_frame_bytes(
                port,
                KISS_CMD_SET_HARDWARE,
                trimmed.as_bytes(),
            ));
        }
        KissHardwareRequest::RawHex { hex: hex_str } => {
            let cleaned: String = hex_str.chars().filter(|c| !c.is_whitespace()).collect();
            let bytes = hex::decode(&cleaned).map_err(|e| format!("Invalid hex payload: {e}"))?;
            if bytes.is_empty() || bytes.len() > 128 {
                return Err("Raw hex payload must be 1..=128 bytes".to_string());
            }
            out.extend_from_slice(&encode_kiss_frame_bytes(
                port,
                KISS_CMD_SET_HARDWARE,
                &bytes,
            ));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_esp_pdu_status_decode_and_phy_rates() {
        let mut payload = vec![0x85, 3, 80, 0x20];
        payload.extend_from_slice(&42u32.to_be_bytes());
        payload.extend_from_slice(&39u32.to_be_bytes());
        payload.push((-72i8) as u8);
        payload.extend_from_slice(&[0xA4, 0xCF, 0x12, 0x88, 0x01, 0x02]);
        assert_eq!(payload.len(), 19);

        let decoded = decode_hardware_payload(KissHardwareProfile::Auto, &payload);
        match decoded {
            DecodedKissHardware::EspPduStatus(st) => {
                assert_eq!(st.channel, 3);
                assert_eq!(st.tx_power_qdbm, 80);
                assert!((st.tx_power_dbm - 20.0).abs() < f32::EPSILON);
                assert_eq!(st.phy_rate, "lr-512k");
                assert!(st.is_long_range);
                assert_eq!(st.rx_count, 42);
                assert_eq!(st.tx_count, 39);
                assert_eq!(st.last_rssi_dbm, -72);
                assert_eq!(st.last_src_mac, "A4:CF:12:88:01:02");
            }
            other => panic!("Unexpected decode result: {other:?}"),
        }
    }

    #[test]
    fn test_esp_pdu_subcommand_encoding_and_kiss_escaping() {
        let p = EspPduSubcommand::SetChannel(4).encode_payload().unwrap();
        assert_eq!(p, vec![0x01, 4]);
        let frame = encode_kiss_frame_bytes(0, KISS_CMD_SET_HARDWARE, &[KISS_FEND, KISS_FESC]);
        assert_eq!(
            frame,
            vec![
                KISS_FEND, 0x06, KISS_FESC, KISS_TFEND, KISS_FESC, KISS_TFESC, KISS_FEND
            ]
        );
    }

    #[test]
    fn test_ascii_and_raw_hex_decoding() {
        let ascii = decode_hardware_payload(KissHardwareProfile::Direwolf, b"TNC=DW,BUSY=0");
        assert!(matches!(ascii, DecodedKissHardware::AsciiText { .. }));
        let raw = decode_hardware_payload(KissHardwareProfile::Raw, &[0x01, 0xFF]);
        assert_eq!(raw, DecodedKissHardware::RawHex("01ff".to_string()));
    }
}
