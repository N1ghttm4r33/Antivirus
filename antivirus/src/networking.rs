use std::io::{BufRead, BufReader};
use std::mem;

use bloomfilter::Bloom;
use dashmap::DashSet;
use url::Url;

use crate::{BlockCmd, METRICS, ThreatEvent};
use crate::ring_diag;
use std::os::fd::AsRawFd;

const MAX_PAYLOAD: usize = 256;

fn try_send_threat(tx: &tokio::sync::mpsc::Sender<ThreatEvent>, ev: ThreatEvent) {
    if tx.try_send(ev).is_err() {
        METRICS.channel_blocked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NetEvent {
    timestamp_ns: u64,
    kind: u8,
    pub src_ip: u32,
    pub dst_port: u16,
    pub proto: u8,
    pub reason: u8,
    pub payload_len: u8,
    pub payload: [u8; MAX_PAYLOAD],
    // Campos aditivos p/ não-IPv4 — layout deve bater com o eBPF (maps.rs).
    pub src_ip6: [u8; 16],
    pub is_ipv6: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LsmEventBin {
    pub ts_ns: u64,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub event_type: u8,
    pub payload_len: u16,
    pub comm: [u8; 16],
    pub payload: [u8; 256],
    pub kind: u8,
    pub exec_key: crate::ExecKey,
    // ---- espelho dos campos aditivos do kernel (híbrido) ----
    // Layout deve bater byte a byte com `antivirus-ebpf/src/maps.rs::LsmEvent`.
    pub start_boottime: u64,
    pub ns_id: u32,
    pub _pad: u32,
}

pub fn parse_dns_query(payload: &[u8]) -> Option<String> {
    if payload.len() < 12 {
        return None;
    }

    let mut i = 12;
    let mut domain = String::new();
    let mut terminated = false;

    while i < payload.len() {
        let len = payload[i] as usize;
        if len == 0 {
            terminated = true;
            break;
        }
        if len >= 64 || i + 1 + len > payload.len() {
            return None;
        }

        if !domain.is_empty() {
            domain.push('.');
        }

        let part = std::str::from_utf8(&payload[i + 1..i + 1 + len]).ok()?;
        domain.push_str(part);
        i += 1 + len;
    }

    // Domínio truncado (payload acabou antes do terminador 0x00) é descartado:
    // um prefixo parcial pode gerar match falso no BloomFilter de domínios.
    if !terminated || domain.is_empty() { None } else { Some(domain) }
}

#[cfg(test)]
mod tests {
    use super::parse_dns_query;

    fn dns_query_bytes(domain: &str) -> Vec<u8> {
        let mut payload = vec![0u8; 12];
        for label in domain.split('.') {
            payload.push(label.len() as u8);
            payload.extend_from_slice(label.as_bytes());
        }
        payload.push(0); // terminator
        payload
    }

    #[test]
    fn parses_simple_domain() {
        let pkt = dns_query_bytes("example.com");
        assert_eq!(parse_dns_query(&pkt).as_deref(), Some("example.com"));
    }

    #[test]
    fn returns_none_if_too_short() {
        assert_eq!(parse_dns_query(&[0u8; 5]), None);
    }

    #[test]
    fn returns_none_if_no_terminator() {
        // 12-byte header + a label without a trailing 0 → no complete domain
        let mut pkt = vec![0u8; 12];
        pkt.extend_from_slice(&[3, b'e', b'x', b'a']);
        assert_eq!(parse_dns_query(&pkt), None);
    }

    #[test]
    fn handles_multiple_labels_and_root_marker() {
        let pkt = dns_query_bytes("sub.example.co.uk");
        assert_eq!(parse_dns_query(&pkt).as_deref(), Some("sub.example.co.uk"));
    }
}

pub async fn net_reader(
    mut ring: aya::maps::RingBuf<aya::maps::MapData>,
    tx: tokio::sync::mpsc::Sender<ThreatEvent>,
    url_bloom: Option<std::sync::Arc<bloomfilter::Bloom<String>>>,
    drop_counts: std::sync::Arc<Option<aya::maps::PerCpuArray<aya::maps::MapData, u64>>>,
) {
    log::info!(
        "NET_READER start, NetEvent size = {}",
        mem::size_of::<NetEvent>()
    );
    // O tamanho do ring precisa bater com o definido no eBPF (antivirus-ebpf/maps.rs).
    const RING_SIZE: u32 = 1 << 24;
    const DIAG_WINDOW: std::time::Duration = std::time::Duration::from_secs(5);
    const STUCK_WINDOWS: u32 = 3;
    const EMPTY_SLEEP: std::time::Duration = std::time::Duration::from_millis(2);
    /// Após muitos polls vazios seguidos, dorme mais tempo para reduzir wakeups.
    const EMPTY_SLEEP_MAX: std::time::Duration = std::time::Duration::from_millis(10);

    // Diagnóstico: janelas de 5s com contagem de eventos bons/curtos/polls.
    let mut diag_start = std::time::Instant::now();
    let mut diag_ok = 0u64;
    let mut diag_short = 0u64;
    let mut diag_none = 0u64;

    // Watchdog p/ "cabeça BUSY presa": usa os drops lidos DIRETO do map (per-CPU)
    // aqui na cadência da janela (5s), não o METRICS que só atualiza a cada 10s.
    let mut stuck_windows = 0u32;
    let mut empty_streak = 0u32;
    let mut drops_at_window = ring_diag::drop(&drop_counts, 0);

    // Correlator de spoofing ARP: para cada IP (SPA) guardamos a MAC que o
    // anunciou. Se um mesmo IP for anunciado por MACs diferentes em pouco
    // tempo = possível spoofing (rota/proxy malicioso). Estado vivo entre
    // pacotes; evicta entradas velhas (30s) para não acumular.
    use std::collections::HashMap;
    let mut arp_claims: HashMap<u32, ([u8; 6], std::time::Instant)> = HashMap::new();

    loop {
        // ---- Fase de drenagem: consome TUDO que estiver no ring de uma vez.
        let mut drained = false;
        while let Some(data) = ring.next() {
            drained = true;

            if data.len() < mem::size_of::<NetEvent>() {
                diag_short += 1;
                continue;
            }
            diag_ok += 1;
            let ev = unsafe { &*(data.as_ptr() as *const NetEvent) };

            let payload_len = (ev.payload_len as usize).min(MAX_PAYLOAD);

            if ev.proto == 17 && ev.dst_port == 53 && payload_len > 0 {
                let payload_slice = &ev.payload[..payload_len];

                if let Some(domain) = parse_dns_query(payload_slice) {
                    if let Some(bloom) = url_bloom.as_ref() {
                        if bloom.check(&domain.to_lowercase()) {
                            log::warn!("🌍 PHISHING/C2 BLOQUEADO: Tentativa de acessar domínio malicioso -> {}", domain);

                            try_send_threat(&tx, ThreatEvent::MaliciousDns {
                                src_ip: ev.src_ip,
                                domain,
                            });
                        }
                    }
                }
            }

            // ---- Eventos IPv6 (is_ipv6==1): visibilidade sem blocagem de
            // endereço (os maps de bloqueio são IPv4-u32). Encaminha ao decisor
            // para log + heurística; o eBPF já preenche o reason (scan/redirect).
            if ev.is_ipv6 == 1 {
                let obs = match ev.reason {
                    5 => crate::NetObservation::SuspiciousPayload,
                    7 => crate::NetObservation::Ipv6Redirect,
                    8 => crate::NetObservation::NonIpv4,
                    x => crate::NetObservation::Unknown(x),
                };
                log::debug!(
                    "IPv6 proto={} porta={} reason={:?} src={}",
                    ev.proto,
                    ev.dst_port,
                    obs,
                    hex6(&ev.src_ip6)
                );
                if ev.reason != 8 {
                    try_send_threat(&tx, ThreatEvent::Ipv6Net {
                        src: ev.src_ip6,
                        dst_port: ev.dst_port,
                        proto: ev.proto,
                        reason: obs,
                    });
                }
                continue;
            }

            // ---- Respostas ARP (reason==6): correlaciona MAC/IP p/ detectar
            // spoofing. O eBPF põe o SPA em src_ip e o sender-MAC no payload(6B).
            if ev.reason == 6 {
                let spa = ev.src_ip;
                let mut mac = [0u8; 6];
                let plen = ev.payload.len().min(6);
                mac[..plen].copy_from_slice(&ev.payload[..plen]);
                let now = std::time::Instant::now();
                let changed = match arp_claims.get(&spa) {
                    Some((prev, _)) => prev != &mac,
                    None => false,
                };
                if arp_claims.len() > 512 {
                    arp_claims.retain(|_, (_, t)| {
                        now.duration_since(*t) < std::time::Duration::from_secs(30)
                    });
                }
                arp_claims.insert(spa, (mac, now));
                if changed {
                    log::warn!(
                        "🛡 ARP SPOOF: IP {} anunciado por MAC divergente {}",
                        std::net::Ipv4Addr::from(spa),
                        fmt_mac(&mac)
                    );
                    try_send_threat(&tx, ThreatEvent::ArpSpoof { spa, mac });
                }
                continue;
            }

            // Fingerprinting TLS/JA3 para C2 criptografado (ClientHello na mão).
            if ev.proto == 6
                && ev.dst_port == 443
                && payload_len >= 11
                && crate::config::JA3_ENABLED.load(std::sync::atomic::Ordering::Relaxed)
            {
                if let Some(info) =
                    crate::tls_fingerprint::parse_client_hello(&ev.payload[..payload_len])
                {
                    if crate::tls_fingerprint::is_blacklisted(&info.ja3) {
                        let fp = crate::tls_fingerprint::ja3_md5(&info.ja3);
                        log::warn!(
                            "🕵️ JA3 C2 DETECTADO: src={} sni={:?} ja3_md5={}",
                            std::net::Ipv4Addr::from(ev.src_ip),
                            info.sni,
                            fp
                        );
                        try_send_threat(&tx, ThreatEvent::TlsFingerprint {
                            src_ip: ev.src_ip,
                            sni: info.sni,
                            ja3_md5: fp,
                        });
                    }
                }
            }

            let reason = match ev.reason {
                1 | 2 | 3 => crate::NetObservation::DroppedByXdp(ev.reason),
                4 => crate::NetObservation::Malformed,
                5 => crate::NetObservation::SuspiciousPayload,
                x => crate::NetObservation::Unknown(x),
            };

            let kind = match ev.kind {
                0 => crate::NetEventKind::EarlyMalformed,
                1 => crate::NetEventKind::NetObserved,
                _ => crate::NetEventKind::EarlyMalformed,
            };

            METRICS.net_events.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

            try_send_threat(&tx, ThreatEvent::Net {
                src_ip: ev.src_ip,
                kind,
                dst_port: ev.dst_port,
                proto: ev.proto,
                reason,
                payload: ev.payload,
            });
        }
        // fim do while de drenagem

        // ---- Janela de diagnóstico (5s): ring drops lidos direto + snapshot cru.
        if diag_start.elapsed() >= DIAG_WINDOW {
            let cur_drops = ring_diag::drop(&drop_counts, 0);

            // Snapshot cru do mmap do anel (A): classifica a cabeça.
            let snap = unsafe { ring_diag::snapshot(ring.as_raw_fd(), RING_SIZE) };
            let head_desc = snap
                .map(|s| ring_diag::head_fmt(&s))
                .unwrap_or_else(|| "indisponível".to_string());
            match snap {
                Some(s) => log::debug!(
                    "NET_RING_DIAG prod={} cons={} pend={} head=[{}] size={}",
                    s.producer_pos, s.consumer_pos, s.pending, head_desc, s.ring_size
                ),
                None => log::debug!("NET_RING_DIAG indisponível (mmap falhou)"),
            }

            log::debug!(
                "NET_READER_DIAG ok={} short={} polls={} ring_drops_net={}",
                diag_ok, diag_short, diag_none, cur_drops
            );

            // Watchdog corrigido: drops lidos aqui (5s), não METRICS (10s).
            let stalled = diag_ok == 0 && diag_short == 0;
            let drops_grew = cur_drops > drops_at_window;
            let head_busy = snap.map(|s| s.head_busy).unwrap_or(false);
            if stalled && drops_grew {
                stuck_windows += 1;
            } else {
                stuck_windows = 0;
            }
            if stuck_windows >= STUCK_WINDOWS {
                if head_busy {
                    log::error!(
                        "🚨 NET_READER STUCK ({} janela): anel cheio + cabeça BUSY. \
                         Eventos sendo descartados no kernel ({} drops). O produtor eBPF \
                         fez reserve de um slot que NUNCA é committado/discardado (caminho \
                         que pula `submit`). Corrigir o produtor do NET_EVENTS.", 
                        stuck_windows, cur_drops
                    );
                } else {
                    log::warn!(
                        "🚨 NET_READER STUCK ({} janela): nenhum evento lido & drops \
                         cresceram ({}). Cabeça NÃO-BUSY: produtor está enchendo o anel \
                         mais rápido que o consumidor OU consumidor não avança.",
                        stuck_windows, cur_drops
                    );
                }
                stuck_windows = 0; // evita repetir a cada janela
            }
            drops_at_window = cur_drops;

            diag_start = std::time::Instant::now();
            diag_ok = 0;
            diag_short = 0;
            diag_none = 0;
        }

        // ---- Sem sleep enquanto houver dados; dorme só quando vazio.
        if !drained {
            diag_none += 1;
            empty_streak = empty_streak.saturating_add(1);
            // Backoff adaptativo: 2ms com tráfego recente, 10ms quando ocioso.
            let sleep = if empty_streak > 100 { EMPTY_SLEEP_MAX } else { EMPTY_SLEEP };
            tokio::time::sleep(sleep).await;
        } else {
            empty_streak = 0;
        }
    }
}

pub async fn load_abuseipdb(
    tx: tokio::sync::mpsc::Sender<BlockCmd>,
    mode: crate::config::IntegrityMode,
) -> anyhow::Result<()> {
    let path = std::path::Path::new("data/abuseipdb-s100-30d.ipv4");
    crate::integrity::verify_or(path, mode)?;
    let file = std::fs::File::open(path)?;
    let mmap = unsafe { memmap2::Mmap::map(&file)? };

    for (i, line) in mmap.split(|&b| b == b'\n').enumerate() {
        if let Ok(line) = std::str::from_utf8(line) {
            let clean = line.split('#').next().unwrap_or("").trim();
            if let Ok(ip) = clean.parse::<std::net::Ipv4Addr>() {
                let _ = tx.send(BlockCmd::Insert(u32::from(ip)));
            }
        }

        if i % 10_000 == 0 {
            tokio::task::yield_now().await;
        }
    }

    log::info!("AbuseIPDB loaded into blocklist actor");
    Ok(())
}

pub async fn load_urlhaus_domains(
    filepath: &str,
    mode: crate::config::IntegrityMode,
) -> anyhow::Result<Bloom<String>> {
    let path = std::path::Path::new(filepath);
    crate::integrity::verify_or(path, mode)?;
    let mut bloom = Bloom::new_for_fp_rate_with_seed(200_000, 0.01, &[0u8; 32]).unwrap();
    let filepath = filepath.to_string();
    let bloom_result = tokio::task::spawn_blocking(move || -> anyhow::Result<Bloom<String>> {
        let file = std::fs::File::open(filepath)?;
        let reader = BufReader::new(file);

        for line in reader.lines() {
            let line = line?;
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }

            let parts: Vec<&str> = line.split("\",\"").collect();
            if parts.len() > 2 {
                let url_str = parts[2].trim_matches('"');
                if let Ok(parsed_url) = Url::parse(url_str) {
                    if let Some(domain) = parsed_url.host_str() {
                        bloom.set(&domain.to_lowercase());
                    }
                }
            }
        }

        Ok(bloom)
    }).await??;

    log::info!("URLhaus carregado. Domínios maliciosos mapeados no BloomFilter.");
    Ok(bloom_result)
}

pub async fn load_cscb_thumbprints(
    filepath: &str,
    mode: crate::config::IntegrityMode,
) -> anyhow::Result<DashSet<String>> {
    let path = std::path::Path::new(filepath);
    crate::integrity::verify_or(path, mode)?;
    let set = DashSet::new();
    let filepath = filepath.to_string();
    let set_result = tokio::task::spawn_blocking(move || -> anyhow::Result<DashSet<String>> {
        let file = std::fs::File::open(filepath)?;
        let reader = BufReader::new(file);

        for line in reader.lines() {
            let line = line?;
            if line.starts_with("\"time_stamp") || !line.starts_with('"') {
                continue;
            }

            let parts: Vec<&str> = line.split("\",\"").collect();
            if parts.len() > 2 {
                let thumbprint = parts[2].trim_matches('"').to_lowercase();
                set.insert(thumbprint);
            }
        }

        Ok(set)
    }).await??;

    log::info!("MalwareBazaar CSCB carregado. Thumbprints mapeados.");
    Ok(set_result)
}

pub struct DpiAnalyzer;

impl DpiAnalyzer {
    pub fn is_dns_tunnel(data: &[u8]) -> bool {
        if data.len() < 40 {
            return false;
        }
        let entropy = crate::binary_analysis::shannon_entropy(data);
        entropy > 6.5 && data.len() > 100
    }

    pub fn is_icmp_tunnel(data: &[u8]) -> bool {
        if data.len() < 64 {
            return false;
        }
        let entropy = crate::binary_analysis::shannon_entropy(data);
        entropy > 6.0 && data.len() > 128
    }

    pub fn extract_sni(data: &[u8]) -> Option<String> {
        if data.len() < 43 || data[0] != 0x16 {
            return None;
        }
        if data[5] != 0x01 {
            return None;
        }
        let mut offset = 43;
        if offset >= data.len() {
            return None;
        }
        let session_id_len = data[offset] as usize;
        offset += 1 + session_id_len;
        if offset + 2 > data.len() {
            return None;
        }
        let cipher_suites_len = u16::from_be_bytes([data[offset], data[offset + 1]]) as usize;
        offset += 2 + cipher_suites_len;
        if offset >= data.len() {
            return None;
        }
        let compression_len = data[offset] as usize;
        offset += 1 + compression_len;
        if offset + 2 > data.len() {
            return None;
        }
        let extensions_len = u16::from_be_bytes([data[offset], data[offset + 1]]) as usize;
        offset += 2;
        let extensions_end = offset + extensions_len;
        if extensions_end > data.len() {
            return None;
        }

        while offset + 4 < extensions_end {
            let ext_type = u16::from_be_bytes([data[offset], data[offset + 1]]);
            let ext_len = u16::from_be_bytes([data[offset + 2], data[offset + 3]]) as usize;

            if ext_type == 0x0000 {
                let sni_offset = offset + 4;
                if sni_offset + 5 < data.len() {
                    let sni_len = u16::from_be_bytes([data[sni_offset], data[sni_offset + 1]]) as usize;
                    if sni_offset + 2 + sni_len <= data.len() {
                        let sni_bytes = &data[sni_offset + 2..sni_offset + 2 + sni_len];
                        return std::str::from_utf8(sni_bytes).ok().map(|s| s.to_string());
                    }
                }
                break;
            }

            offset += 4 + ext_len;
        }

        None
    }
}

/// Formata uma origem IPv6 de 16 bytes como string (grupos hex de 16-bit).
fn hex6(addr: &[u8; 16]) -> String {
    let mut out = String::new();
    for (i, chunk) in addr.chunks(2).enumerate() {
        if i > 0 {
            out.push(':');
        }
        out.push_str(&format!("{:02x}{:02x}", chunk[0], chunk[1]));
    }
    out
}

/// Formata um MAC de 6 bytes como aa:bb:cc:dd:ee:ff.
fn fmt_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}
