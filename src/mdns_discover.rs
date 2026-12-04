//! Offline-safe mDNS / Avahi discovery for LAN KISS TCP TNCs (`_kiss-tnc._tcp.local.`, `_direwolf._tcp.local.`, `_tnc._tcp.local.`).

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;

const MDNS_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_PORT: u16 = 5353;

/// Discovered KISS TCP endpoint on the local network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredKissEndpoint {
    pub label: String,
    pub hostname: String,
    pub ip: String,
    pub port: u16,
    pub addr: String,
    pub service: String,
    pub is_local: bool,
    pub hardware_hint: String,
    pub txt: BTreeMap<String, String>,
}

fn infer_hardware_hint(name: &str, host: &str, txt: &BTreeMap<String, String>) -> String {
    let hay = format!(
        "{} {} {}",
        name.to_ascii_lowercase(),
        host.to_ascii_lowercase(),
        txt.values()
            .cloned()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase()
    );
    if hay.contains("esp-pdu") || hay.contains("espnow") || hay.contains("esp32") {
        "esp-pdu-tnc".to_string()
    } else if hay.contains("direwolf") {
        "direwolf".to_string()
    } else {
        "generic".to_string()
    }
}

fn is_local_ip_str(ip_str: &str) -> bool {
    ip_str
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

/// Builds a minimal DNS PTR query packet for a single service name (e.g. `_kiss-tnc._tcp.local.`).
#[must_use]
pub fn build_mdns_ptr_query(service_fqdn: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    // Header: ID=0, Flags=0 (standard query), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    pkt.extend_from_slice(&[
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    for label in service_fqdn.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        if !bytes.is_empty() && bytes.len() <= 63 {
            pkt.push(bytes.len() as u8);
            pkt.extend_from_slice(bytes);
        }
    }
    pkt.push(0x00); // root
    // QTYPE = PTR (12), QCLASS = IN (1) with QU=1 (0x8001) for unicast reply to ephemeral socket
    pkt.extend_from_slice(&[0x00, 0x0C, 0x80, 0x01]);
    pkt
}

/// Parses a DNS name with compression pointer loop protection.
fn parse_dns_name(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut jumped = false;
    let mut next_after = start;
    let mut hops = 0usize;

    while pos < pkt.len() && hops < 64 {
        hops += 1;
        let len = pkt[pos];
        if len == 0 {
            if !jumped {
                next_after = pos + 1;
            }
            return Some((labels.join("."), next_after));
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            let ptr = ((usize::from(len & 0x3F)) << 8) | usize::from(pkt[pos + 1]);
            if ptr >= pkt.len() {
                return None;
            }
            if !jumped {
                next_after = pos + 2;
                jumped = true;
            }
            pos = ptr;
        } else {
            let l = usize::from(len);
            if pos + 1 + l > pkt.len() {
                return None;
            }
            let label = String::from_utf8_lossy(&pkt[pos + 1..pos + 1 + l]).to_string();
            labels.push(label);
            pos += 1 + l;
            if !jumped {
                next_after = pos;
            }
        }
    }
    None
}

/// Parses a raw mDNS response packet into `(instance, service, hostname, port, ips, txt)` records.
pub fn parse_mdns_response(pkt: &[u8]) -> Vec<DiscoveredKissEndpoint> {
    if pkt.len() < 12 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some((_, next)) = parse_dns_name(pkt, pos) else {
            return Vec::new();
        };
        if next + 4 > pkt.len() {
            return Vec::new();
        }
        pos = next + 4;
    }

    let mut srv_map: HashMap<String, (u16, String)> = HashMap::new();
    let mut txt_map: HashMap<String, BTreeMap<String, String>> = HashMap::new();
    let mut a_map: HashMap<String, IpAddr> = HashMap::new();
    let mut ptrs: Vec<(String, String)> = Vec::new();

    let total_rr = ancount
        .saturating_add(nscount)
        .saturating_add(arcount)
        .min(128);
    for _ in 0..total_rr {
        let Some((name, next)) = parse_dns_name(pkt, pos) else {
            break;
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start.saturating_add(rdlen);
        if rdata_end > pkt.len() {
            break;
        }

        match rtype {
            // PTR
            12 => {
                if let Some((target, _)) = parse_dns_name(pkt, rdata_start) {
                    ptrs.push((name, target));
                }
            }
            // SRV
            33 if rdlen >= 6 => {
                let port = u16::from_be_bytes([pkt[rdata_start + 4], pkt[rdata_start + 5]]);
                if let Some((target, _)) = parse_dns_name(pkt, rdata_start + 6) {
                    srv_map.insert(name, (port, target));
                }
            }
            // TXT
            16 => {
                let mut tpos = rdata_start;
                let mut kv = BTreeMap::new();
                while tpos < rdata_end {
                    let slen = usize::from(pkt[tpos]);
                    tpos += 1;
                    if tpos + slen > rdata_end {
                        break;
                    }
                    let entry = String::from_utf8_lossy(&pkt[tpos..tpos + slen]);
                    if let Some((k, v)) = entry.split_once('=') {
                        kv.insert(k.trim().to_string(), v.trim().to_string());
                    }
                    tpos += slen;
                }
                txt_map.insert(name, kv);
            }
            // A
            1 if rdlen == 4 => {
                let ip = IpAddr::V4(Ipv4Addr::new(
                    pkt[rdata_start],
                    pkt[rdata_start + 1],
                    pkt[rdata_start + 2],
                    pkt[rdata_start + 3],
                ));
                a_map.insert(name.to_ascii_lowercase(), ip);
            }
            _ => {}
        }
        pos = rdata_end;
    }

    let mut out = Vec::new();
    for (svc_name, instance_name) in ptrs {
        if let Some((port, target_host)) = srv_map.get(&instance_name) {
            let ip_str = a_map
                .get(&target_host.to_ascii_lowercase())
                .map_or_else(|| target_host.clone(), ToString::to_string);
            let txt = txt_map.get(&instance_name).cloned().unwrap_or_default();
            let short_instance = instance_name
                .split('.')
                .next()
                .unwrap_or(&instance_name)
                .to_string();
            let hardware_hint = infer_hardware_hint(&short_instance, target_host, &txt);
            let is_local = is_local_ip_str(&ip_str);
            out.push(DiscoveredKissEndpoint {
                label: format!("{short_instance} @ {target_host}:{port}"),
                hostname: target_host.clone(),
                ip: ip_str.clone(),
                port: *port,
                addr: format!("{ip_str}:{port}"),
                service: svc_name,
                is_local,
                hardware_hint,
                txt,
            });
        }
    }
    out
}

/// Discovers KISS TCP TNCs on the local LAN via mDNS multicast + optional `avahi-browse`.
pub async fn discover_kiss_tncs(timeout: Duration) -> Vec<DiscoveredKissEndpoint> {
    let bounded = timeout.clamp(Duration::from_millis(300), Duration::from_millis(3000));
    let mut results: BTreeMap<String, DiscoveredKissEndpoint> = BTreeMap::new();

    // 1. Native UDP multicast mDNS query
    if let Ok(sock) =
        UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))).await
    {
        let target = SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST_V4, MDNS_PORT));
        for svc in [
            "_kiss-tnc._tcp.local.",
            "_direwolf._tcp.local.",
            "_tnc._tcp.local.",
        ] {
            let pkt = build_mdns_ptr_query(svc);
            let _ = sock.send_to(&pkt, target).await;
        }

        let deadline = tokio::time::Instant::now() + bounded.min(Duration::from_millis(900));
        let mut buf = [0u8; 4096];
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            match tokio::time::timeout(deadline - now, sock.recv_from(&mut buf)).await {
                Ok(Ok((n, _))) => {
                    for ep in parse_mdns_response(&buf[..n]) {
                        results.entry(ep.addr.clone()).or_insert(ep);
                    }
                }
                _ => break,
            }
        }
    }

    // 2. Optional shell-less `avahi-browse` fallback on Linux
    if let Ok(output) = tokio::time::timeout(
        bounded,
        tokio::process::Command::new("avahi-browse")
            .args(["-p", "-t", "-r", "-k", "_kiss-tnc._tcp"])
            .kill_on_drop(true)
            .output(),
    )
    .await
        && let Ok(out) = output
        && out.status.success()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            if !line.starts_with('=') {
                continue;
            }
            let cols: Vec<&str> = line.split(';').collect();
            if cols.len() >= 9 {
                let instance = cols[3].trim().to_string();
                let service = cols[4].trim().to_string();
                let hostname = cols[6].trim().to_string();
                let ip = cols[7].trim().to_string();
                if let Ok(port) = cols[8].trim().parse::<u16>() {
                    let addr = format!("{ip}:{port}");
                    let txt = BTreeMap::new();
                    let hardware_hint = infer_hardware_hint(&instance, &hostname, &txt);
                    results
                        .entry(addr.clone())
                        .or_insert(DiscoveredKissEndpoint {
                            label: format!("{instance} @ {hostname}:{port}"),
                            hostname,
                            is_local: is_local_ip_str(&ip),
                            ip,
                            port,
                            addr,
                            service,
                            hardware_hint,
                            txt,
                        });
                }
            }
        }
    }

    results.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_mdns_query_and_compression_loop_safety() {
        let q = build_mdns_ptr_query("_kiss-tnc._tcp.local.");
        assert!(q.len() > 12);
        // Malformed self-referencing compression pointer must not hang
        let mut bad = vec![0u8; 16];
        bad[5] = 1; // 1 question
        bad[12] = 0xC0;
        bad[13] = 0x0C; // points to itself at offset 12
        assert!(parse_dns_name(&bad, 12).is_none());
        assert!(parse_mdns_response(&bad).is_empty());
    }
}
