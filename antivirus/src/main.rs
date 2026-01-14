use anyhow::{Context as _, Error};
use aya::programs::{Lsm, Xdp, XdpFlags};
use clap::Parser;
#[rustfmt::skip]
use log::{debug, warn};

use std::fs::File;
use aya::{Btf, Ebpf};
use aya::maps::{BloomFilter, MapData, hash_map};

use aya::maps::RingBuf;
use tokio::signal;

use sha2::{Sha256, Digest};

use memmap2::Mmap;
use std::net::Ipv4Addr;

use std::collections::HashMap;
use std::time::{Instant, Duration};

use tokio::fs::OpenOptions;
use tokio::io::AsyncWriteExt;

use serde::Serialize;

use hyperscan::{BlockDatabase, Matching, Pattern};
use hyperscan::Patterns;
use hyperscan::CompileFlags;
use hyperscan::Builder;

use std::sync::atomic::{AtomicU64, Ordering};
use log::info;

struct Metrics {
    net_events: AtomicU64,
    hyperscan_events: AtomicU64,
    yara_events: AtomicU64,
    decisions_block_ip: AtomicU64,
    decisions_kill_proc: AtomicU64,
    channel_blocked: AtomicU64,
    channel_dropped: AtomicU64,
    file_events: AtomicU64,
    hash_detections: AtomicU64,
    elif_scans: AtomicU64,
    elif_latency_ns: AtomicU64,
}

static METRICS: Metrics = Metrics {
    net_events: AtomicU64::new(0),
    hyperscan_events: AtomicU64::new(0),
    yara_events: AtomicU64::new(0),
    decisions_block_ip: AtomicU64::new(0),
    decisions_kill_proc: AtomicU64::new(0),
    channel_blocked: AtomicU64::new(0),
    channel_dropped: AtomicU64::new(0),
    file_events: AtomicU64::new(0),
    hash_detections: AtomicU64::new(0),
    elif_scans: AtomicU64::new(0),
    elif_latency_ns: AtomicU64::new(0),
};

#[derive(Debug, Clone)]
enum Severity {
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
enum HyperscanRule {
    // Execução
    RemoteShell,
    ReverseShell,
    CommandInjection,

    // Staging
    PayloadDownload,
    PayloadExecution,

    // C2
    Beaconing,
    DnsTunneling,
    ApiC2,

    // Plataforma
    PowerShell,
    WindowsLolbin,
    UnixLolbin,

    // Infra
    SshTunneling,

    // Exploit / shellcode
    MemoryExploit,

    // Crypto
    CryptoMining,
}

#[derive(Debug, Clone)]
struct HyperscanNetEvent {
    src_ip: u32,
    dst_port: u16,
    proto: u8,
    rule: HyperscanRule,
    severity: Severity,
    matched_text: [u8; 256],
    start_offset: u64,
    end_offset: u64,
}

#[derive(Hash, Eq, PartialEq, Clone)]
struct FlowKey {
    src_ip: u32,
    dst_port: u16,
    proto: u8,
}

use hyperscan::{
    StreamingDatabase, Scratch, Stream,
};

struct StreamState {
    stream: Stream,
    bytes_seen: u64,
    last_seen: Instant,
}

struct HyperscanEngine {
    db: StreamingDatabase,
    scratch: Scratch,
    streams: HashMap<FlowKey, StreamState>,
}

impl HyperscanEngine {
    pub fn new_net() -> Self {
        fn pat(expr: &str, flags: CompileFlags, id: HyperscanRule) -> Pattern {
            let mut p = Pattern::with_flags(expr, flags).unwrap();
            p.id = Some(id as usize);
            p
        }

        let mut patterns = Vec::new();

        /* ========= FAST INTENT ========= */

        patterns.extend([
            pat(r#"\b/(bin|usr/bin)/(sh|bash|dash|zsh|ksh)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::RemoteShell),

            pat(r#"\b(sh|bash|zsh)\s+-c\s+[^ \n]{3,}"#,
                CompileFlags::CASELESS,
                HyperscanRule::RemoteShell),

            pat(r#"\|\s*(sh|bash|python|perl|php)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::CommandInjection),
        ]);

        /* ========= STAGING ========= */

        patterns.extend([
            pat(r#"\b(curl|wget|fetch|ftp|tftp)\b[^\n]{0,120}https?://"#,
                CompileFlags::CASELESS,
                HyperscanRule::PayloadDownload),

            pat(r#"(curl|wget)[^\n]{0,120}\|\s*(sh|bash|python|perl)"#,
                CompileFlags::CASELESS,
                HyperscanRule::PayloadExecution),
        ]);

        /* ========= POWERSHELL ========= */

        patterns.extend([
            pat(r#"\bpowershell(\.exe)?\b.*-(enc|encodedcommand)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::PowerShell),

            pat(r#"\bpowershell\b[^\n]{0,120}(iex|invoke-expression)"#,
                CompileFlags::CASELESS,
                HyperscanRule::PowerShell),
        ]);

        /* ========= REVERSE SHELL ========= */

        patterns.extend([
            pat(r#"\b(nc|netcat)\b.*\s(-e|-c)\s"#,
                CompileFlags::CASELESS,
                HyperscanRule::ReverseShell),

            pat(r#"/dev/tcp/[0-9\.]+/[0-9]+"#,
                CompileFlags::empty(),
                HyperscanRule::ReverseShell),
        ]);

        /* ========= C2 ========= */

        patterns.extend([
            pat(r#"(raw\.githubusercontent\.com|pastebin\.com|gist\.github\.com|cdn\.discordapp\.com)"#,
                CompileFlags::CASELESS,
                HyperscanRule::ApiC2),

            pat(r#"\b[a-zA-Z0-9]{20,}\.[a-zA-Z0-9]{20,}\."#,
                CompileFlags::CASELESS,
                HyperscanRule::DnsTunneling),
        ]);

        /* ========= EXPLOIT ========= */

        patterns.extend([
            pat(r#"(?:\\x[0-9a-fA-F]{2}){12,}"#,
                CompileFlags::empty(),
                HyperscanRule::MemoryExploit),

            pat(r#"\x1f\x8b\x08"#,
                CompileFlags::empty(),
                HyperscanRule::MemoryExploit),
        ]);

        /* ========= CRYPTO ========= */

        patterns.push(
            pat(r#"\b(xmrig|minerd|stratum\+tcp)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::CryptoMining)
        );

        let db = Patterns::from(patterns).build().unwrap();
        let scratch = db.alloc_scratch().unwrap();

        Self {
            db,
            scratch,
            streams: HashMap::new(),
        }
    }
}

fn hyperscan_rule_severity(rule: HyperscanRule) -> Severity {
    match rule {
        HyperscanRule::MemoryExploit => Severity::Critical,
        HyperscanRule::ReverseShell => Severity::Critical,
        HyperscanRule::PowerShell => Severity::High,
        HyperscanRule::PayloadExecution => Severity::High,
        HyperscanRule::ApiC2 => Severity::High,
        HyperscanRule::DnsTunneling => Severity::Medium,
        HyperscanRule::PayloadDownload => Severity::Medium,
        HyperscanRule::CommandInjection => Severity::High,
        HyperscanRule::CryptoMining => Severity::Low,
        _ => Severity::Medium,
    }
}

#[inline(always)]
fn hyperscan_noop_handler(
    _id: u32,
    _from: u64,
    _to: u64,
    _flags: u32,
) -> Matching {
    Matching::Continue
}

impl TryFrom<u32> for HyperscanRule {
    type Error = ();

    fn try_from(v: u32) -> Result<Self, Self::Error> {
        if v <= HyperscanRule::CryptoMining as u32 {
            Ok(unsafe { std::mem::transmute(v) })
        } else {
            Err(())
        }
    }
}

async fn hyperscan_actor(
    mut engine: HyperscanEngine,
    mut rx: tokio::sync::mpsc::Receiver<ThreatEvent>,
    tx: tokio::sync::mpsc::Sender<ThreatEvent>,
) {
    const STREAM_TIMEOUT: Duration = Duration::from_secs(30);
    const MAX_STREAM_BYTES: u64 = 64 * 1024;

    while let Some(ev) = rx.recv().await {
        if let ThreatEvent::Net {
            src_ip,
            dst_port,
            proto,
            payload,
            kind: NetEventKind::NetObserved,
            ..
        } = ev
        {
            let key = FlowKey { src_ip, dst_port, proto };

            let state = engine.streams.entry(key.clone()).or_insert_with(|| StreamState {
                stream: engine.db.open_stream().unwrap(),
                bytes_seen: 0,
                last_seen: Instant::now(),
            });

            let base_offset = state.bytes_seen;
            state.bytes_seen += payload.len() as u64;
            state.last_seen = Instant::now();

            let _ = state.stream.scan(&payload, &mut engine.scratch, |id, from: u64, to: u64, _| {
                let rule = match HyperscanRule::try_from(id) {
                    Ok(r) => r,
                    Err(_) => return Matching::Continue,
                };

                let severity = hyperscan_rule_severity(rule);

                let mut buf = [0u8; 256];

                let payload_len = payload.len() as u64;
                let start = from.min(payload_len) as usize;
                let end = to.min(payload_len) as usize;

                if start < end {
                    let slice_len = (end - start).min(256);
                    buf[..slice_len].copy_from_slice(&payload[start..start + slice_len]);
                }

                let event = ThreatEvent::HyperscanNet(HyperscanNetEvent {
                    src_ip,
                    dst_port,
                    proto,
                    rule,
                    severity,
                    matched_text: buf,
                    start_offset: base_offset + from,
                    end_offset: base_offset + to,
                });

                let _ = tx.try_send(event);
                Matching::Continue
            });

            if state.bytes_seen > MAX_STREAM_BYTES {
                let s = engine.streams.remove(&key).unwrap();
                let _ = s.stream.close(&mut engine.scratch, hyperscan_noop_handler);
            }
        }

        // Garbage collector simples
        engine.streams.retain(|_, s| {
            if s.last_seen.elapsed() > STREAM_TIMEOUT {
                let stream = std::mem::replace(&mut s.stream, engine.db.open_stream().unwrap());
                let _ = stream.close(&mut engine.scratch, hyperscan_noop_handler);
                false
            } else {
                true
            }
        });
    }
}

#[derive(Debug, Clone)]
enum ThreatEvent {
    Net {
        src_ip: u32,
        kind: NetEventKind,
        dst_port: u16,
        proto: u8,
        reason: NetObservation,
        payload: [u8; 256],
    },
    FileExec {
        pid: u32,
        uid: u32,
        path_hash: [u8; 32],
    },
    FileAccess {
        pid: u32,
        uid: u32,
        path_hash: [u8; 32],
    },
    YaraMatch {
        pid: u32,
        uid: u32,
        rule_id: u64,
        file_hash: [u8; 32],
        exec_key: ExecKey,
    },
    HyperscanNet(HyperscanNetEvent),
    HashMatch {
        pid: u32,
        uid: u32,
        verdict: ScanVerdict,
        exec_key: ExecKey,
        file_hash: [u8; 32],
    },
    ElifBinary {
        scan_job: ScanJob,
        elif: BinaryFeatures,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NetObservation {
    DroppedByXdp(u8),
    Malformed,
    SuspiciousPayload,
    Unknown(u8),
}

#[derive(Debug, Clone, Copy, Serialize)]
enum Decision {
    Allow,
    Observe,
    BlockIP(u32),
    KillProcess(u32),
    QuarantineFile([u8; 32]),
    DenyExec(ExecKey),
    AllowExec(ExecKey),
}

struct ThreatScore {
    net: f32,
    file: f32,
    yara: f32,
    hyperscan: f32,
    hash: f32,
    elif: f32,

    hyperscan_state: Option<HyperscanScoreState>,

    last_update: Instant,
}

#[derive(Hash, Eq, PartialEq)]
enum ScoreKey {
    IP(u32),
    Process(u32),
    File(u32),
    Unknown,
}

fn decay(score: &mut ThreatScore) {
    let now = Instant::now();
    let dt = now.duration_since(score.last_update).as_secs_f32();

    // meia-vida de 60s (ajuste conforme quiser)
    let lambda = 0.5_f32.powf(dt / 60.0);

    score.net *= lambda;
    score.file *= lambda;
    score.yara *= lambda;
    score.hyperscan *= lambda;

    score.last_update = now;
}

fn clamp(v: f32, max: f32) -> f32 {
    v.min(max)
}

impl ThreatScore {
    fn total(&self) -> f32 {
        clamp(self.net, 40.0) * 0.4 +
        clamp(self.file, 30.0) * 0.2 +
        clamp(self.hyperscan, 50.0) * 0.3 +
        clamp(self.yara, 80.0) * 0.6 +
        clamp(self.elif, 50.0) * 0.45
    }

}

#[derive(Debug)]
pub struct ElifScore {
    pub total: f32,
    pub structural: f32,
    pub symbols: f32,
    pub relocations: f32,
    pub segments: f32,
    pub entropy: f32,
    pub loader: f32,
    pub deps: f32,
}

pub fn score_binary_features(f: &BinaryFeatures) -> f32 {
    let mut s = ElifScore {
        total: 0.0,
        structural: 0.0,
        symbols: 0.0,
        relocations: 0.0,
        segments: 0.0,
        entropy: 0.0,
        loader: 0.0,
        deps: 0.0,
    };

    /* ================= Estrutura geral ================= */

    if f.entry_outside_text {
        s.structural += 10.0;
    }

    if f.very_few_functions {
        s.structural += 10.0;
    }

    if f.minimal_loader {
        s.structural += 15.0;
    }

    if f.suspicious_early_exec {
        s.structural += 20.0;
    }

    /* ================= Imports / Symbols ================= */

    if f.stripped {
        s.symbols += 10.0;
    }

    if f.symbol_ratio < 0.3 {
        s.symbols += 10.0;
    }

    s.symbols += (f.suspicious_symbol_names.min(5) as f32) * 4.0;
    s.symbols += (f.suspicious_imports.min(5) as f32) * 5.0;

    if f.no_exports {
        s.symbols += 5.0;
    }

    /* ================= Relocations ================= */

    if f.has_text_relocations {
        s.relocations += 20.0;
    }

    if f.excessive_relocations {
        s.relocations += 10.0;
    }

    if f.low_addr_relocs > 0 {
        s.relocations += 10.0;
    }

    if f.rel_density > 3.0 {
        s.relocations += 10.0;
    }

    s.relocations += (f.exec_non_text.min(5) as f32) * 4.0;

    /* ================= Segmentos / memória ================= */

    if f.exec_stack {
        s.segments += 25.0;
    }

    s.segments += (f.rwx_segments.min(2) as f32) * 20.0;
    s.segments += (f.tiny_exec_segments.min(3) as f32) * 10.0;

    if f.overlapping_segments {
        s.segments += 20.0;
    }

    if f.write_exec_staging {
        s.segments += 25.0;
    }

    if f.close_wx_segments {
        s.segments += 15.0;
    }

    /* ================= Entropia ================= */

    if f.text_high_entropy {
        s.entropy += 20.0;
    }

    if f.rx_high_entropy {
        s.entropy += 25.0;
    }

    /* ================= Loader / runtime ================= */

    if f.has_init_array && f.suspicious_init_array {
        s.loader += 20.0;
    }

    if f.uses_dlopen {
        s.loader += 10.0;
    }

    if f.uses_dlsym {
        s.loader += 10.0;
    }

    if f.suspicious_interpreter {
        s.loader += 15.0;
    }

    if f.has_rpath {
        s.loader += 5.0;
    }

    if f.has_runpath {
        s.loader += 5.0;
    }

    /* ================= Dependências ================= */

    if !f.libc_dep {
        s.deps += 10.0;
    }

    if f.no_libc_but_syscalls {
        s.deps += 25.0;
    }

    if f.low_dep_count {
        s.deps += 10.0;
    }

    if f.suspicious_lib_names {
        s.deps += 15.0;
    }

    if f.is_static {
        s.deps += 5.0;
    }

    /* ================= ABI / Plataforma ================= */

    if f.suspicious_abi {
        s.structural += 10.0;
    }

    if !f.has_build_id {
        s.structural += 5.0;
    }

    /* ================= Total ================= */

    s.total = s.structural
        + s.symbols
        + s.relocations
        + s.segments
        + s.entropy
        + s.loader
        + s.deps;

    // clamp defensivo
    if s.total > 100.0 {
        s.total = 100.0;
    }

    s.total
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum TechniqueClass {
    Exploitation,
    Execution,
    CommandAndControl,
    LateralMovement,
    Persistence,
    ResourceAbuse,
    Recon,
}

fn classify_rule(rule: HyperscanRule) -> TechniqueClass {
    use HyperscanRule::*;
    match rule {
        MemoryExploit => TechniqueClass::Exploitation,

        RemoteShell | ReverseShell | PayloadExecution | PowerShell =>
            TechniqueClass::Execution,

        ApiC2 | Beaconing | DnsTunneling =>
            TechniqueClass::CommandAndControl,

        SshTunneling =>
            TechniqueClass::LateralMovement,

        PayloadDownload =>
            TechniqueClass::Persistence,

        CryptoMining =>
            TechniqueClass::ResourceAbuse,

        CommandInjection | WindowsLolbin | UnixLolbin =>
            TechniqueClass::Execution,
    }
}

fn base_score(class: TechniqueClass) -> f64 {
    match class {
        TechniqueClass::Exploitation => 50.0,
        TechniqueClass::Execution => 35.0,
        TechniqueClass::CommandAndControl => 45.0,
        TechniqueClass::LateralMovement => 40.0,
        TechniqueClass::Persistence => 30.0,
        TechniqueClass::ResourceAbuse => 20.0,
        TechniqueClass::Recon => 15.0,
    }
}

fn severity_multiplier(sev: Severity) -> f64 {
    match sev {
        Severity::Critical => 1.6,
        Severity::High => 1.3,
        Severity::Medium => 1.0,
        Severity::Low => 0.6,
    }
}

use std::collections::HashSet;

fn repetition_decay(count: &mut u32) -> f64 {
    match count {
        0 | 1 => 1.0,
        2 => 0.7,
        3 => 0.5,
        _ => 0.3,
    }
}

fn correlation_bonus(
    seen: &HashSet<TechniqueClass>,
    new: TechniqueClass,
) -> f64 {
    use TechniqueClass::*;

    match (seen.contains(&Execution), new) {
        (true, CommandAndControl) => 1.4,
        (true, Persistence) => 1.3,
        _ => 1.0,
    }
}

#[derive(Clone)]
struct HyperscanScoreState {
    total: f64,

    // Quantas vezes cada regra disparou
    rule_hits: HashMap<HyperscanRule, u32>,

    // Quais classes já apareceram
    seen_classes: HashSet<TechniqueClass>,

    // Último evento (opcional, útil p/ heurísticas temporais)
    last_seen: Instant,
}

fn is_terminal(rule: HyperscanRule) -> bool {
    matches!(
        rule,
        HyperscanRule::MemoryExploit
        | HyperscanRule::ReverseShell
    )
}

const HARD_BLOCK_SCORE: f64 = 90.0;
const SOFT_BLOCK_SCORE: f64 = 65.0;

fn dangerous_combo(classes: &HashSet<TechniqueClass>) -> bool {
    use TechniqueClass::*;

    (classes.contains(&Execution) && classes.contains(&CommandAndControl))
    || (classes.contains(&Execution) && classes.contains(&Persistence))
    || (classes.contains(&LateralMovement) && classes.contains(&Execution))
}

fn should_block(
    state: &HyperscanScoreState,
    last_rule: HyperscanRule,
) -> bool {
    // 1. Técnica terminal
    if is_terminal(last_rule) {
        return true;
    }

    // 2. Score absurdamente alto
    if state.total >= HARD_BLOCK_SCORE {
        return true;
    }

    // 3. Score alto + execução
    if state.total >= SOFT_BLOCK_SCORE
        && state.seen_classes.contains(&TechniqueClass::Execution)
    {
        return true;
    }

    // 4. Correlação de técnicas perigosas
    if state.total >= SOFT_BLOCK_SCORE
        && dangerous_combo(&state.seen_classes)
    {
        return true;
    }

    false
}

fn decide(
    event: &ThreatEvent, 
    score: &mut ThreatScore,
    scan_tx: tokio::sync::mpsc::Sender<ScanJob>,
) -> Option<Decision> {
    match event {
        ThreatEvent::Net { src_ip, reason, .. } => {
            score.net += match reason {
                NetObservation::DroppedByXdp(..) => 0.0,
                NetObservation::Malformed => 15.0,
                NetObservation::SuspiciousPayload => 25.0,
                NetObservation::Unknown(..) => 15.0,
                _ => 5.0,
            };

            if score.total() >= 75.0 {
                return Some(Decision::BlockIP(*src_ip));
            }
        }

        ThreatEvent::HyperscanNet(event) => {
            let class = classify_rule(event.rule);

            let hs = score.hyperscan_state.get_or_insert_with(|| HyperscanScoreState {
                total: 0.0,
                rule_hits: HashMap::new(),
                seen_classes: HashSet::new(),
                last_seen: Instant::now(),
            });

            let hits = hs.rule_hits.entry(event.rule).or_insert(0);
            *hits += 1;

            let base = base_score(class);
            let sev = severity_multiplier(event.severity.clone());
            let decay = repetition_decay(hits);
            let corr = correlation_bonus(&hs.seen_classes, class);

            let delta = base * sev * decay * corr;
            score.hyperscan += delta as f32;

            if score.hyperscan >= 70.0
            && hs.seen_classes.contains(&TechniqueClass::Execution)
            && hs.seen_classes.contains(&TechniqueClass::CommandAndControl)
            {
                return Some(Decision::BlockIP(event.src_ip));
            }

        }

        ThreatEvent::YaraMatch { exec_key, .. } => {
            score.yara += 80.0;

            // YARA é decisivo
            if score.yara >= 80.0 {
                return Some(Decision::DenyExec(*exec_key));
            }
        }

        ThreatEvent::FileExec { .. } => {
            score.file += 10.0;
        }

        ThreatEvent::FileAccess { .. } => {
            score.file += 5.0;
        }

        ThreatEvent::HashMatch { verdict, .. } => {
            match verdict {
                ScanVerdict::Malware { .. } => {
                    score.hash += 90.0;

                    if score.total() >= 70.0 {
                        return Some(Decision::DenyExec (match event {
                            ThreatEvent::HashMatch { exec_key, .. } => *exec_key,
                            _ => unreachable!(),
                        }));
                    }
                }
                ScanVerdict::Clean => {}
            }
        }

        ThreatEvent::ElifBinary { scan_job, elif, .. } => {
            score.elif += score_binary_features(elif);

            if score.total() >= 20.0 {
                let _ = scan_tx.send(ScanJob { 
                    path: scan_job.path.clone(), 
                    pid: scan_job.pid.clone(), 
                    uid: scan_job.uid.clone(), 
                    exec_key: scan_job.exec_key.clone() 
                });

                METRICS.elif_scans.fetch_add(1, Ordering::Relaxed);
            } 
            
            if score.total() >= 40.0 {
                return Some(Decision::KillProcess(scan_job.pid.clone()));
            }
        }

        _ => {}
    }

    None
}

struct DecisionCache {
    ip: HashMap<u32, (Decision, Instant)>,
    file: HashMap<[u8; 32], (Decision, Instant)>,
}

impl DecisionCache {
    fn should_skip(&mut self, key: CacheKey) -> Option<Decision> {
        let now = Instant::now();
        let ttl = Duration::from_secs(300);

        match key {
            CacheKey::IP(ip) => {
                self.ip.get(&ip)
                    .filter(|(_, t)| now.duration_since(*t) < ttl)
                    .map(|(d, _)| *d)
            }
            CacheKey::File(hash) => {
                self.file.get(&hash)
                    .filter(|(_, t)| now.duration_since(*t) < ttl)
                    .map(|(d, _)| *d)
            }
        }
    }
}

enum CacheKey {
    IP(u32),
    File([u8; 32]),
}

async fn persist(decision: &Decision) -> anyhow::Result<()> {
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open("/var/lib/antivirus/decisions.log")
        .await?;

    let line = serde_json::to_string(decision)?;
    f.write_all(line.as_bytes()).await?;
    f.write_all(b"\n").await?;

    Ok(())
}

fn insert_exec_decision(
    map: &mut aya::maps::HashMap<aya::maps::MapData, ExecKey, ExecDecision>,
    exec_key: ExecKey,
    verdict: u8,
) -> anyhow::Result<()> {
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos() as u64;

    let ttl_ns = match verdict {
        2 => 24 * 60 * 60 * 1_000_000_000u64, // DENY = 24h
        1 =>  1 * 60 * 60 * 1_000_000_000u64, // ALLOW = 1h
        _ => return Ok(()),
    };

    let entry = ExecDecision {
        verdict,
        expires_at: now_ns + ttl_ns,
    };

    map.insert(exec_key, entry, 0)?;
    Ok(())
}

async fn decision_engine(
    mut rx: tokio::sync::mpsc::Receiver<ThreatEvent>,
    block_tx: tokio::sync::mpsc::Sender<BlockCmd>,
    exec_map: Arc<tokio::sync::Mutex<aya::maps::HashMap<aya::maps::MapData, ExecKey, ExecDecision>>>,
    lief_tx: tokio::sync::mpsc::Sender<ScanJob>,
) -> anyhow::Result<()> {
    let mut scores: HashMap<ScoreKey, ThreatScore> = HashMap::new();

    let mut cache = DecisionCache {
        ip: HashMap::new(),
        file: HashMap::new(),
    };

    while let Some(event) = rx.recv().await {
        let decision = match &event {
            ThreatEvent::Net { src_ip, .. } => {
                if let Some(d) = cache.should_skip(CacheKey::IP(*src_ip)) {
                    Some(d)
                } else {
                    let key = ScoreKey::IP(*src_ip);
                    let score = scores.entry(key).or_insert_with(|| ThreatScore {
                        net: 0.0,
                        file: 0.0,
                        yara: 0.0,
                        hyperscan: 0.0,
                        hash: 0.0,
                        elif: 0.0,
                        hyperscan_state: None,
                        last_update: Instant::now(),
                    });

                    decay(score);
                    decide(&event, score, lief_tx.clone())
                }
            }

            ThreatEvent::FileExec { pid, path_hash, .. } => {
                if let Some(d) = cache.should_skip(CacheKey::File(*path_hash)) {
                    Some(d)
                } else {
                    let key = ScoreKey::Process(*pid);
                    let score = scores.entry(key).or_insert_with(|| ThreatScore {
                        net: 0.0,
                        file: 0.0,
                        yara: 0.0,
                        hyperscan: 0.0,
                        hash: 0.0,
                        elif: 0.0,
                        hyperscan_state: None,
                        last_update: Instant::now(),
                    });

                    decay(score);
                    decide(&event, score, lief_tx.clone())
                }
            }

            ThreatEvent::FileAccess { pid, path_hash, .. } => {
                if let Some(d) = cache.should_skip(CacheKey::File(*path_hash)) {
                    Some(d)
                } else {
                    let key = ScoreKey::File(*pid);
                    let score = scores.entry(key).or_insert_with(|| ThreatScore {
                        net: 0.0,
                        file: 0.0,
                        yara: 0.0,
                        hyperscan: 0.0,
                        hash: 0.0,
                        elif: 0.0,
                        hyperscan_state: None,
                        last_update: Instant::now(),
                    });

                    decay(score);
                    decide(&event, score, lief_tx.clone())
                }
            }

            ThreatEvent::YaraMatch { file_hash, pid, .. } => {
                if let Some(d) = cache.should_skip(CacheKey::File(*file_hash)) {
                    Some(d)
                } else {
                    let key = ScoreKey::Process(pid.clone());
                    let score = scores.entry(key).or_insert_with(|| ThreatScore {
                        net: 0.0,
                        file: 0.0,
                        yara: 0.0,
                        hyperscan: 0.0,
                        hash: 0.0,
                        elif: 0.0,
                        hyperscan_state: None,
                        last_update: Instant::now(),
                    });

                    decay(score);
                    decide(&event, score, lief_tx.clone())
                }
            }

            ThreatEvent::HyperscanNet(ev) => {
                if let Some(d) = cache.should_skip(CacheKey::IP(ev.src_ip)) {
                    Some(d)
                } else {
                    let key = ScoreKey::IP(ev.src_ip);

                    let score = scores.entry(key).or_insert_with(|| ThreatScore {
                        net: 0.0,
                        file: 0.0,
                        yara: 0.0,
                        hyperscan: 0.0,
                        hash: 0.0,
                        elif: 0.0,
                        hyperscan_state: None,
                        last_update: Instant::now(),
                    });

                    decay(score);
                    decide(&event, score, lief_tx.clone())
                }
            }

            ThreatEvent::HashMatch {pid, file_hash, ..} => {
                if let Some(d) = cache.should_skip(CacheKey::File(*file_hash)) {
                    Some(d)
                } else {
                    let key = ScoreKey::Process(*pid);
                    let score = scores.entry(key).or_insert_with(|| ThreatScore {
                        net: 0.0,
                        file: 0.0,
                        yara: 0.0,
                        hyperscan: 0.0,
                        hash: 0.0,
                        elif: 0.0,
                        hyperscan_state: None,
                        last_update: Instant::now(),
                    });

                    decay(score);
                    decide(&event, score, lief_tx.clone())
                }
            }

            ThreatEvent::ElifBinary { scan_job, .. } => { 
                let mut hasher = Sha256::new();
                hasher.update(scan_job.path.as_bytes());
                let result = hasher.finalize();
                let path_hash = result.into();

                if let Some(d) = cache.should_skip(CacheKey::File(path_hash)) {
                    Some(d)
                } else {
                    let key = ScoreKey::Process(scan_job.pid);
                    let score = scores.entry(key).or_insert_with(|| ThreatScore {
                        net: 0.0,
                        file: 0.0,
                        yara: 0.0,
                        hyperscan: 0.0,
                        hash: 0.0,
                        elif: 0.0,
                        hyperscan_state: None,
                        last_update: Instant::now(),
                    });

                    decay(score);
                    decide(&event, score, lief_tx.clone())
                }
            }

            _ => {
                let key = ScoreKey::Unknown;
                    let score = scores.entry(key).or_insert_with(|| ThreatScore {
                        net: 0.0,
                        file: 0.0,
                        yara: 0.0,
                        hyperscan: 0.0,
                        hash: 0.0,
                        elif: 0.0,
                        hyperscan_state: None,
                        last_update: Instant::now(),
                    });
                decay(score);
                decide(&event, score, lief_tx.clone())
            }
        };

        if let Some(d) = decision {
            METRICS.decisions_block_ip.fetch_add(
                matches!(d, Decision::BlockIP(_)) as u64,
                Ordering::Relaxed,
            );
            METRICS.decisions_kill_proc.fetch_add(
                matches!(d, Decision::KillProcess(_)) as u64,
                Ordering::Relaxed,
            );

            persist(&d).await?;

            match d {
                Decision::DenyExec(exec_key) => {
                    let mut map = exec_map.lock().await;
                    insert_exec_decision(&mut map, exec_key, 2)?;
                }
                Decision::AllowExec(exec_key) => {
                    let mut map = exec_map.lock().await;
                    insert_exec_decision(&mut map, exec_key, 1)?;
                }
                Decision::BlockIP(ip) => {
                    let _ = block_tx.blocking_send(BlockCmd::Insert(ip));
                    cache.ip.insert(ip, (d, Instant::now()));
                    evict_lru(&mut cache.ip);
                }
                Decision::KillProcess(pid) => {
                    unsafe { libc::kill(pid as i32, libc::SIGKILL); }
                }
                Decision::QuarantineFile(hash) => {
                    cache.file.insert(hash, (d, Instant::now()));
                    evict_lru_file(&mut cache.file);
                }
                _ => {}
            }
        }
    }

    Ok(())
}

enum BlockCmd {
    Insert(u32),
}

#[derive(Debug, Clone)]
struct ScanJob {
    path: String,
    pid: u32,
    uid: u32,
    exec_key: ExecKey,
}

async fn net_reader(
    mut ring: RingBuf<MapData>,
    tx: tokio::sync::mpsc::Sender<ThreatEvent>,
) {
    loop {
        if let Some(data) = ring.next() {
            let ev = unsafe { &*(data.as_ptr() as *const NetEvent) };

            let reason = match ev.reason {
                1 | 2 | 3 => NetObservation::DroppedByXdp(ev.reason),
                4 => NetObservation::Malformed,
                5 => NetObservation::SuspiciousPayload,
                x => NetObservation::Unknown(x),
            };

            let kind = match ev.kind {
                0 => NetEventKind::EarlyMalformed,
                1 => NetEventKind::NetObserved,
                _ => NetEventKind::EarlyMalformed,
            };

            METRICS.net_events.fetch_add(1, Ordering::Relaxed);

            if tx.send(ThreatEvent::Net {
                src_ip: ev.src_ip,
                kind,
                dst_port: ev.dst_port,
                proto: ev.proto,
                reason,
                payload: ev.payload,
            }).await.is_err() {
                METRICS.channel_blocked.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            tokio::task::yield_now().await;
        }
    }
}

const MAX_IP_CACHE: usize = 50_000;

fn evict_lru(map: &mut HashMap<u32, (Decision, Instant)>) {
    if map.len() <= MAX_IP_CACHE {
        return;
    }

    if let Some((oldest_ip, _)) = map
        .iter()
        .min_by_key(|(_, (_, t))| *t)
        .map(|(ip, v)| (*ip, *v))
    {
        map.remove(&oldest_ip);
    }
}

const MAX_FILE_CACHE: usize = 2048;
const FILE_TTL: Duration = Duration::from_secs(3600);

fn evict_lru_file(cache: &mut HashMap<[u8; 32], (Decision, Instant)>) {
    let now = Instant::now();

    // 1. Remove expirados
    cache.retain(|_, (_, ts)| now.duration_since(*ts) < FILE_TTL);

    // 2. Se ainda passou do limite, remove os mais antigos
    if cache.len() <= MAX_FILE_CACHE {
        return;
    }

    // Coletar as chaves dos elementos mais antigos primeiro
    let mut keys_to_remove = Vec::new();
    
    // Primeiro iteramos imutavelmente para coletar as chaves
    let mut entries: Vec<_> = cache.iter().map(|(k, (_, ts))| (*k, *ts)).collect();
    entries.sort_by_key(|(_, ts)| *ts);
    
    let excess = cache.len() - MAX_FILE_CACHE;
    for (key, _) in entries.into_iter().take(excess) {
        keys_to_remove.push(key);
    }
    
    // Depois removemos usando as chaves coletadas
    for key in keys_to_remove {
        cache.remove(&key);
    }
}

async fn blocklist_actor(
    mut blocklist: BloomFilter<MapData, u32>,
    mut rx: tokio::sync::mpsc::Receiver<BlockCmd>,
) {
    while let Some(cmd) = rx.recv().await {
        match cmd {
            BlockCmd::Insert(ip) => {
                let _ = blocklist.insert(&ip, 0);
                METRICS.decisions_block_ip.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[derive(Debug, Clone)]
pub enum HashAlg {
    MD5,
    SHA1,
    SHA256,
}

#[derive(Debug, Clone)]
pub struct HashSignature {
    pub name: String,
    pub size: Option<u64>, // Some(size) for MDB/HDB, None for HSB
}

#[derive(Hash, Eq, PartialEq)]
enum SignatureKey {
    MD5([u8; 16]),
    SHA1([u8; 20]),
    SHA256([u8; 32]),
}

use tokio::sync::Mutex;
use tokio::sync::RwLock;

pub struct HashSignatureDB {
    // múltiplos mmaps por algoritmo
    md5_maps: Vec<Arc<Mmap>>,
    sha1_maps: Vec<Arc<Mmap>>,

    // bloom único por algoritmo
    bloom_md5: Bloom<[u8; 16]>,
    bloom_sha1: Bloom<[u8; 20]>,

    // cache lazy (offset + qual mmap)
    md5_index: RwLock<HashMap<[u8; 16], (usize, usize)>>, // hash -> (map_id, offset)
    sha1_index: RwLock<HashMap<[u8; 20], (usize, usize)>>,
}

struct SignatureEvent {
    pid: u32,
    uid: u32,
    path_hash: [u8; 32],
    path: [u8; 256],
    kind: u8, // 0 = exec, 1 = access
    exec_key: ExecKey,
}

#[derive(Debug, Clone)]
pub enum ScanVerdict {
    Clean,
    Malware { name: String, source: &'static str },
}
pub struct ScanContext {
    pub md5: Option<[u8; 16]>,
    pub sha1: Option<[u8; 20]>,
    pub sha256: Option<[u8; 32]>,
    pub size: u64,
}

use bloomfilter::Bloom;

#[inline]
fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_bytes<const N: usize>(buf: &[u8]) -> Option<[u8; N]> {
    if buf.len() != N * 2 {
        return None;
    }

    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_val(buf[i * 2])?;
        let lo = hex_val(buf[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

use std::path::Path;
use anyhow::Result;

pub struct HashPaths {
    pub main_hdb: String,
    pub main_mdb: String,
    pub main_hsb: String,
    pub daily_hdb: String,
    pub daily_mdb: String,
    pub daily_hsb: String,
}

impl HashSignatureDB {
    pub fn load(paths: &HashPaths) -> Result<Arc<Self>> {
        let mut md5_maps = Vec::new();
        let mut sha1_maps = Vec::new();

        for p in [&paths.main_hdb, &paths.main_mdb, &paths.daily_hdb, &paths.daily_mdb] {
            let f = File::open(p)?;
            md5_maps.push(Arc::new(unsafe { Mmap::map(&f)? }));
        }

        for p in [&paths.main_hsb, &paths.daily_hsb] {
            let f = File::open(p)?;
            sha1_maps.push(Arc::new(unsafe { Mmap::map(&f)? }));
        }

        let mut bloom_md5 =
            Bloom::new_for_fp_rate_with_seed(3_000_000, 0.01, &[0u8; 32]).unwrap();
        let mut bloom_sha1 =
            Bloom::new_for_fp_rate_with_seed(1_500_000, 0.01, &[0u8; 32]).unwrap();

        // construir blooms tocando cada mmap uma vez
        for mmap in &md5_maps {
            Self::build_bloom_md5(mmap, &mut bloom_md5);
        }

        for mmap in &sha1_maps {
            Self::build_bloom_sha1(mmap, &mut bloom_sha1);
        }

        Ok(Arc::new(Self {
            md5_maps,
            sha1_maps,
            bloom_md5,
            bloom_sha1,
            md5_index: RwLock::new(HashMap::new()),
            sha1_index: RwLock::new(HashMap::new()),
        }))
    }


    fn build_bloom_md5(mmap: &Mmap, bloom: &mut Bloom<[u8; 16]>) {
        let data = &mmap[..];
        let mut start = 0;

        for i in 0..data.len() {
            if data[i] == b'\n' {
                let line = &data[start..i];
                start = i + 1;

                if line.len() < 32 || line[0] == b'#' {
                    continue;
                }

                if let Some(hash) = parse_hex_bytes::<16>(&line[..32]) {
                    bloom.set(&hash);
                }
            }
        }
    }

    fn build_bloom_sha1(mmap: &Mmap, bloom: &mut Bloom<[u8; 20]>) {
        let data = &mmap[..];
        let mut start = 0;

        for i in 0..data.len() {
            if data[i] == b'\n' {
                let line = &data[start..i];
                start = i + 1;

                if line.len() < 40 || line[0] == b'#' {
                    continue;
                }

                if let Some(hash) = parse_hex_bytes::<20>(&line[..40]) {
                    bloom.set(&hash);
                }
            }
        }
    }

    async fn lookup_md5(&self, hash: &[u8; 16]) -> Option<&[u8]> {
        if let Some(&(map_id, off)) = self.md5_index.read().await.get(hash) {
            return Some(read_line(&self.md5_maps[map_id], off));
        }

        for (i, mmap) in self.md5_maps.iter().enumerate() {
            if let Some(off) = Self::scan_mmap_md5(mmap, hash) {
                self.md5_index.write().await.insert(*hash, (i, off));
                return Some(read_line(mmap, off));
            }
        }

        None
    }

    async fn lookup_sha1(&self, hash: &[u8; 20]) -> Option<&[u8]> {
        if let Some(&(map_id, off)) = self.sha1_index.read().await.get(hash) {
            return Some(read_line(&self.sha1_maps[map_id], off));
        }

        for (i, mmap) in self.sha1_maps.iter().enumerate() {
            if let Some(off) = Self::scan_mmap_sha1(mmap, hash) {
                self.sha1_index.write().await.insert(*hash, (i, off));
                return Some(read_line(mmap, off));
            }
        }

        None
    }

    fn scan_mmap_md5(mmap: &Mmap, hash: &[u8; 16]) -> Option<usize> {
        let hex = hex::encode(hash);
        let needle = hex.as_bytes();
        let data = &mmap[..];

        let mut start = 0;
        for i in 0..data.len() {
            if data[i] == b'\n' {
                let line = &data[start..i];
                let off = start;
                start = i + 1;

                if line.len() >= 32 && &line[..32] == needle {
                    return Some(off);
                }
            }
        }
        None
    }

    fn scan_mmap_sha1(mmap: &Mmap, hash: &[u8; 20]) -> Option<usize> {
        let hex = hex::encode(hash);
        let needle = hex.as_bytes();
        let data = &mmap[..];

        let mut start = 0;
        for i in 0..data.len() {
            if data[i] == b'\n' {
                let line = &data[start..i];
                let off = start;
                start = i + 1;

                if line.len() >= 32 && &line[..32] == needle {
                    return Some(off);
                }
            }
        }
        None
    }

    pub async fn scan(&self, ctx: &ScanContext) -> Option<ScanVerdict> {
        if let Some(md5) = ctx.md5 {
            if self.bloom_md5.check(&md5) {
                if let Some(line) = self.lookup_md5(&md5).await {
                    return Some(ScanVerdict::Malware {
                        name: Self::extract_name(line),
                        source: "clamav-md5",
                    });
                }
            }
        }

        if let Some(sha1) = ctx.sha1 {
            if self.bloom_sha1.check(&sha1) {
                if let Some(line) = self.lookup_sha1(&sha1).await {
                    return Some(ScanVerdict::Malware {
                        name: Self::extract_name(line),
                        source: "clamav-sha1",
                    });
                }
            }
        }

        None
    }


    fn extract_name(line: &[u8]) -> String {
        let mut parts = line.split(|&b| b == b':');
        parts.next(); // hash
        parts.next(); // size
        parts
            .next()
            .map(|s| String::from_utf8_lossy(s).to_string())
            .unwrap_or_else(|| "unknown".into())
    }

}

fn read_line<'a>(mmap: &'a Mmap, offset: usize) -> &'a [u8] {
    let data = &mmap[..];
    let mut end = offset;

    while end < data.len() && data[end] != b'\n' {
        end += 1;
    }

    &data[offset..end]
}

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;

fn open_file_from_u8_array_unix(array: &[u8; 256]) -> std::io::Result<File> {
    let len = array.iter().position(|&b| b == 0).unwrap_or(array.len());
    let os_string = OsString::from_vec(array[..len].to_vec());
    File::open(os_string)
}

use aya::Pod;

#[repr(C)]
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ExecKey {
    pub inode: u64,
    pub dev: u64,
    pub size: u64,
    pub mtime: u64,
}

// Safety: ExecKey é apenas u64s, sem padding, alinhado
unsafe impl Pod for ExecKey {}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ExecDecision {
    pub verdict: u8,     // 0 = unknown, 1 = allow, 2 = deny
    pub expires_at: u64, // ktime_ns
}

// Safety: ExecDecision tem campos simples, repr(C)
unsafe impl Pod for ExecDecision {}

use std::io::Read;

async fn hash_actor(
    db: Arc<HashSignatureDB>,
    mut rx: tokio::sync::mpsc::Receiver<SignatureEvent>,
    tx: tokio::sync::mpsc::Sender<ThreatEvent>,
    lief_tx: tokio::sync::mpsc::Sender<ScanJob>,
) -> anyhow::Result<()> {
    use sha2::{Sha256, Digest};
    use sha1::Sha1;

    // Cache de hashes já vistos (evitar reescaneio)
    let seen_cache = dashmap::DashSet::<[u8; 32]>::new();
    
    // Pool de buffers reutilizáveis
    let buffer_pool = object_pool::Pool::new(8, || Vec::with_capacity(1024 * 1024));

    while let Some(ev) = rx.recv().await {
        let mut file = match open_file_from_u8_array_unix(&ev.path) {
            Ok(f) => f,
            Err(_) => continue,
        };

        let meta = match file.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };

        let buffer_guard = buffer_pool.pull(|| Vec::with_capacity(1024 * 1024));
        let mut buffer = buffer_guard;
        buffer.resize(meta.len() as usize, 0);

        if let Err(_) = file.read_exact(&mut buffer) {
            continue;
        }

        let sha256: [u8; 32] = Sha256::digest(&*buffer).into();
        
        // Verificar cache
        if !seen_cache.insert(sha256) {
            continue; // Já escaneado
        }

        let sha1: [u8; 20] = Sha1::digest(&*buffer).into();
        let md5: [u8; 16] = md5::compute(&*buffer).into();

        let ctx = ScanContext {
            md5: Some(md5),
            sha1: Some(sha1),
            sha256: Some(sha256),
            size: meta.len(),
        };

        if let Some(verdict) = db.scan(&ctx).await {
            match verdict {
                ScanVerdict::Clean => {
                    let _ = lief_tx.send(ScanJob {
                        path: std::str::from_utf8(&ev.path)
                            .unwrap_or("")
                            .trim_end_matches('\0')
                            .to_string(),
                        pid: ev.pid,
                        uid: ev.uid,
                        exec_key: ev.exec_key,
                    });
                }
                ScanVerdict::Malware { .. } => {
                    METRICS.hash_detections.fetch_add(1, Ordering::Relaxed);

                    // Enviar alerta
                    let _ = tx.send(ThreatEvent::HashMatch {
                        pid: ev.pid,
                        uid: ev.uid,
                        verdict,
                        file_hash: sha256,
                        exec_key: ev.exec_key,
                    });
                }
            }
        }
    }

    Ok(())
}

use std::sync::Arc;

pub struct SignatureStore {
    pub hash_db: Arc<HashSignatureDB>,
}

async fn lsm_reader(
    mut ring: RingBuf<MapData>,
    tx: tokio::sync::mpsc::Sender<SignatureEvent>,
) {
    loop {
        if let Some(data) = ring.next() {
            let ev = unsafe { &*(data.as_ptr() as *const LsmEventBin) };
            let hash = Sha256::digest(&ev.payload[..ev.payload_len as usize]);

            match ev.event_type {
                b'b' => {
                    let _ = tx.send(SignatureEvent {
                        pid: ev.pid,
                        uid: ev.uid,
                        path_hash: hash.into(),
                        path: ev.payload,
                        kind: ev.kind,
                        exec_key: ev.exec_key,
                    });
                    METRICS.file_events.fetch_add(1, Ordering::Relaxed);
                }
                b'f' => {
                    let _ = tx.send(SignatureEvent {
                        pid: ev.pid,
                        uid: ev.uid,
                        path_hash: hash.into(),
                        path: ev.payload,
                        kind: ev.kind,
                        exec_key: ev.exec_key,
                    });
                    METRICS.file_events.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        } else {
            tokio::task::yield_now().await;
        }
    }
}


pub struct YaraScanner {
    _rules: Arc<yara_x::Rules>,
    pub scanner: yara_x::Scanner<'static>,
}

impl YaraScanner {
    pub fn new(rules: yara_x::Rules) -> Self {
        let rules_arc = Arc::new(rules);
        
        // Método mais direto e claro:
        let static_ref = unsafe {
            let ptr = Arc::as_ptr(&rules_arc);
            &*ptr
        };
        
        Self {
            _rules: rules_arc,
            scanner: yara_x::Scanner::new(static_ref),
        }
    }
}

async fn yara_actor(
    mut scanner: yara_x::Scanner<'static>,
    mut rx: tokio::sync::mpsc::Receiver<ScanJob>,
    tx: tokio::sync::mpsc::Sender<ThreatEvent>,
) -> anyhow::Result<()> {
    use std::collections::HashSet;

    let mut seen = HashSet::<[u8; 32]>::new();

    while let Some(job) = rx.recv().await {
        let file = match File::open(&job.path) {
            Ok(f) => f,
            Err(_) => continue,
        };

        let mmap = unsafe { Mmap::map(&file)? };
        let hash: [u8; 32] = Sha256::digest(&mmap).into();

        if !seen.insert(hash) {
            continue;
        }

        let res = match scanner.scan(&mmap) {
            Ok(r) => r,
            Err(_) => continue,
        };

        for rule in res.matching_rules() {
            let rule_id = rule
                .identifier()
                .as_bytes()
                .iter()
                .fold(0u64, |a, &b| a.wrapping_mul(31) ^ b as u64);

            let _ = tx.send(ThreatEvent::YaraMatch {
                pid: job.pid,
                uid: job.uid,
                rule_id,
                file_hash: hash,
                exec_key: job.exec_key,
            });

            METRICS.yara_events.fetch_add(1, Ordering::Relaxed);
        }
    }

    Ok(())
}

async fn load_abuseipdb(
    tx: tokio::sync::mpsc::Sender<BlockCmd>,
) -> anyhow::Result<()> {
    let file = File::open("data/abuseipdb-s100-30d.ipv4")?;
    let mmap = unsafe { Mmap::map(&file)? };

    for (i, line) in mmap.split(|&b| b == b'\n').enumerate() {
        if let Ok(line) = std::str::from_utf8(line) {
            let clean = line.split('#').next().unwrap_or("").trim();
            if let Ok(ip) = clean.parse::<Ipv4Addr>() {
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

#[derive(Default)]
pub struct LiefScore {
    pub value: i32,
}

impl LiefScore {
    #[inline]
    pub fn add(&mut self, v: i32) {
        self.value += v;
    }
}

use lief::elf::Binary;
use lief::generic::{Binary as GenericBinary, Section as GenericSection};
use lief::generic::Symbol;
use lief::Relocation;
use lief::elf::dynamic::Tag;
use lief::elf::segment::Type;
use lief::elf::dynamic::Entries;
use lief::elf::Notes;
use lief::elf::note::NoteBase;
use lief::elf::section::Flags as SecFlags;

#[derive(Debug, Clone)]
pub struct BinaryFeatures {
    pub section_count: usize,
    pub suspicious_section_names: u32,

    pub entry_outside_text: bool,

    pub imported_symbol_count: usize,
    pub suspicious_imports: u32,

    pub uses_dlopen: bool,
    pub uses_dlsym: bool,

    pub has_interpreter: bool,
    pub suspicious_interpreter: bool,

    pub has_text_relocations: bool,
    pub low_addr_relocs: usize,
    pub excessive_relocations: bool,

    pub rwx_segments: u32,
    pub exec_stack: bool,
    pub tiny_exec_segments: usize,

    pub has_rpath: bool,
    pub has_runpath: bool,

    pub stripped: bool,
    pub symbol_ratio: f32,
    pub suspicious_symbol_names: usize,

    pub has_build_id: bool,

    pub very_few_functions: bool,

    pub exec_non_text: u32,
    pub relocation_count: usize,
    pub rel_density: f32,

    pub suspicious_abi: bool,
    pub has_init_array: bool,
    pub no_exports: bool,
    pub libc_dep: bool,

    pub low_dep_count: bool,
    pub suspicious_lib_names: bool,
    pub suspicious_init_array: bool,

    pub no_libc_but_syscalls: bool,
    pub is_pie: bool,
    pub is_static: bool,

    pub overlapping_segments: bool,
    pub rx_high_entropy: bool,
    pub text_high_entropy: bool,
    pub suspicious_early_exec: bool,
    pub minimal_loader: bool,

    pub write_exec_staging: bool,
    pub close_wx_segments: bool,
}

const PF_X: u32 = 0x1;
const PF_W: u32 = 0x2;
const PF_R: u32 = 0x4;

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }

    let mut freq = [0u32; 256];
    for &b in data {
        freq[b as usize] += 1;
    }

    let len = data.len() as f64;
    let mut entropy = 0.0;

    for &count in freq.iter() {
        if count == 0 {
            continue;
        }
        let p = count as f64 / len;
        entropy -= p * p.log2();
    }

    entropy
}

pub fn extract_features(path: &Path) -> Option<BinaryFeatures> {
    let elf = Binary::parse(path)?;

    /* ================= Sections ================= */

    let mut suspicious_section_names = 0;
    let sections: Vec<_> = elf.sections().collect();
    let section_count = sections.len();

    for sec in &sections {
        let name = sec.name().to_lowercase();
        if matches!(
            name.as_str(),
            ".upx" | ".packed" | ".crypt" | ".stub" | ".loader"
        ) {
            suspicious_section_names += 1;
        }
    }

    /* ================= Entry point ================= */

    let entry = elf.entrypoint();
    let entry_section = elf.section_from_virtual_address(entry, true);

    let entry_outside_text = entry_section
        .as_ref()
        .map(|s| s.name() != ".text")
        .unwrap_or(true);

    let entry = elf.entrypoint();

    let entry_in_rx = elf.sections().any(|sec| {
        let flags = sec.flags();
        if flags.contains(SecFlags::EXECINSTR) {
            let start = sec.virtual_address();
            let end = start + sec.size();
            entry >= start && entry < end
        } else {
            false
        }
    });

    let suspicious_entrypoint = !entry_in_rx;

    /* ================= Imports ================= */

    let mut suspicious_imports = 0;
    let imported_symbols: Vec<_> = elf.imported_symbols().collect();

    for sym in &imported_symbols {
        let name = sym.name().to_lowercase();
        if matches!(
            name.as_str(),
            "ptrace"
                | "process_vm_writev"
                | "process_vm_readv"
                | "dlopen"
                | "dlsym"
                | "memfd_create"
        ) {
            suspicious_imports += 1;
        }
    }

    let imported_symbol_count = imported_symbols.len();

    let uses_dlopen = imported_symbols
        .iter()
        .any(|s| s.name() == "dlopen");

    let uses_dlsym = imported_symbols
        .iter()
        .any(|s| s.name() == "dlsym");

    /* ================= Bibliotecas ================= */

    let mut needed_libs = Vec::new();

    for entry in elf.dynamic_entries() {
        if let Entries::Library(lib) = entry {
            needed_libs.push(lib.name().to_string());
        }
    }

    let needed_count = needed_libs.len();

    let low_dep_count = needed_count < 2;

    let suspicious_lib_names = needed_libs.iter().any(|l| {
        let l = l.to_lowercase();
        l.contains("tmp")
            || l.contains("payload")
            || l.contains("random")
            || l.contains("inject")
    });

    /* ================= Interpreter ================= */

    let has_interpreter = !elf.interpreter().is_empty();

    let interp = elf.interpreter().to_lowercase();

    let suspicious_interpreter =
        !interp.is_empty() &&
        !interp.contains("ld-linux") &&
        !interp.contains("ld-musl");

    /* ================= Relocations ================= */

    let mut exec_non_text = 0;

    let mut has_text_relocations = false;
    for rel in elf.relocations() {
        if let Some(sec) = elf.section_from_virtual_address(rel.address(), true) {
            if sec.name() == ".text" {
                has_text_relocations = true;
                break;
            } else {
                exec_non_text += 1;
            }
        }
    }

    let mut text_high_entropy = false;

    if let Some(text) = elf.section_by_name(".text") {
        let content = text.content();

        // evita falso positivo em binários minúsculos
        if content.len() > 4096 {
            let entropy = shannon_entropy(content);

            if entropy > 7.2 {
                text_high_entropy = true;
            }
        }
    }

    let mut rx_high_entropy = false;

    for sec in elf.sections() {
        let flags = sec.flags();

        if flags.contains(SecFlags::EXECINSTR) && flags.contains(SecFlags::ALLOC) {
            let content = sec.content();

            if content.len() > 4096 {
                let entropy = shannon_entropy(content);
                if entropy > 7.2 {
                    rx_high_entropy = true;
                    break;
                }
            }
        }
    }

    let relocation_count = elf.relocations().count();
    let excessive_relocations = relocation_count > 500;

    let low_addr_relocs = elf.relocations()
    .filter(|r| r.address() < 0x1000)
    .count();

    let rel_density =
    relocation_count as f32 / (elf.virtual_size().max(1) as f32 / 1024.0);

    /* ================= Segments (RWX) ================= */

    let mut rwx_segments = 0;

    for seg in elf.segments() {
        let flags = seg.flags();

        let is_r = flags & PF_R != 0;
        let is_w = flags & PF_W != 0;
        let is_x = flags & PF_X != 0;

        if is_r && is_w && is_x {
            rwx_segments += 1;
        }
    }

    let tiny_exec_segments = elf.segments()
        .filter(|s| (s.flags() & 0x1 != 0) && s.virtual_size() < 0x2000)
        .count();

    let mut exec_stack = false;

    let mut write_exec_staging = false;
    let mut close_wx_segments = false;

    let segments: Vec<_> = elf.segments().collect();

    for w in &segments {
        let wf = w.flags();
        let is_w = wf & PF_W != 0;
        let is_x = wf & PF_X != 0;

        if is_w && !is_x && w.virtual_size() < 0x8000 {
            for x in &segments {
                let xf = x.flags();
                let x_is_x = xf & PF_X != 0;

                if x_is_x && x.virtual_size() < 0x8000 {
                    let dist = if w.virtual_address() > x.virtual_address() {
                        w.virtual_address() - x.virtual_address()
                    } else {
                        x.virtual_address() - w.virtual_address()
                    };

                    if dist < 0x20000 {
                        close_wx_segments = true;

                        // reloc apontando para região executável
                        if elf.relocations().any(|r| {
                            let addr = r.address();
                            addr >= x.virtual_address() &&
                            addr < x.virtual_address() + x.virtual_size()
                        }) {
                            write_exec_staging = true;
                        }
                    }
                }
            }
        }
    }

    for seg in elf.segments() {
        if seg.p_type() == Type::GNU_STACK {
            if seg.flags() & 0x1 != 0 {
                exec_stack = true;
            }
        }
    }

    let mut overlapping_segments = false;

    for (i, a) in segments.iter().enumerate() {
        let a_start = a.virtual_address();
        let a_end = a_start + a.virtual_size();

        for b in segments.iter().skip(i + 1) {
            let b_start = b.virtual_address();
            let b_end = b_start + b.virtual_size();

            if a_start < b_end && b_start < a_end {
                overlapping_segments = true;
                break;
            }
        }

        if overlapping_segments {
            break;
        }
    }

    /* ================= Symbols ================= */

    let stripped = elf.symtab_symbols().next().is_none();

    let dyn_sym = elf.dynamic_symbols().count();
    let symtab = elf.symtab_symbols().count();

    let symbol_ratio = if symtab > 0 {
        dyn_sym as f32 / symtab as f32
    } else {
        0.0
    };

    let suspicious_symbol_names = elf.dynamic_symbols()
    .filter(|s| {
        let n = s.name();
        n.contains("decrypt") ||
        n.contains("payload") ||
        n.contains("shellcode")
    })
    .count();

    let has_build_id = elf.notes().any(|note| {
        matches!(
            note,
            Notes::Generic(n)
                if n.name() == "GNU"
                && n.get_type() == lief::elf::note::Type::GNU_BUILD_ID
        )
    });

    let suspicious_abi = elf.notes().any(|note| {
        matches!(
            note,
            Notes::Generic(n)
                if n.name().contains("Android")
                || n.name().contains("Custom")
        )
    });

    /* ================= Init Array ================= */

    let init_array = elf.get_relocated_dynamic_array(Tag::INIT_ARRAY);
    let has_init_array = !init_array.is_empty();

    let exported_count = elf.exported_symbols().count();
    let no_exports = exported_count == 0;

    let init_array_len = elf
        .get_relocated_dynamic_array(Tag::INIT_ARRAY)
        .len();

    let suspicious_init_array = init_array_len > 4;

    let suspicious_early_exec =
        entry_outside_text && has_init_array && stripped;

    /* ================= Path ================= */

    let mut has_rpath = false;
    let mut has_runpath = false;

    for entry in elf.dynamic_entries() {
        match entry {
            Entries::Rpath(_) => has_rpath = true,
            Entries::RunPath(_) => has_runpath = true,
            _ => {}
        }
    }

    /* ================= Libc ================= */

    let libc_dep = elf.get_library("libc.so.6").is_some();

    let no_libc_but_syscalls = !libc_dep && imported_symbols.iter().any(|s| {
        matches!(
            s.name().as_str(),
            "syscall" | "__syscall" | "__syscall_cp"
        )
    });

    /* ================= Binário ================= */

    let is_pie = elf.header().file_type() == lief::elf::header::FileType::DYN;
    let is_static = !has_interpreter && !libc_dep;

    let minimal_loader =
    stripped &&
    !libc_dep &&
    low_dep_count &&
    (rx_high_entropy || suspicious_entrypoint);

    /* ================= Funções ================= */

    let function_count = elf.functions().count();
    let very_few_functions = function_count < 5;

    Some(BinaryFeatures {
        section_count,
        suspicious_section_names,
        entry_outside_text,
        imported_symbol_count,
        suspicious_imports,
        has_interpreter,
        suspicious_interpreter,
        has_text_relocations,
        rwx_segments,
        stripped,
        symbol_ratio,
        suspicious_symbol_names,
        has_build_id,
        low_addr_relocs,
        excessive_relocations,
        uses_dlopen,
        uses_dlsym,
        exec_stack,
        tiny_exec_segments,
        has_rpath,
        has_runpath,
        very_few_functions,
        exec_non_text,
        relocation_count,
        rel_density,
        suspicious_abi,
        has_init_array,
        no_exports,
        libc_dep,
        low_dep_count,
        suspicious_lib_names,
        suspicious_init_array,
        no_libc_but_syscalls,
        is_pie,
        is_static,
        text_high_entropy: text_high_entropy,
        rx_high_entropy,
        suspicious_early_exec,
        minimal_loader,
        write_exec_staging,
        close_wx_segments,
        overlapping_segments,
    })
}

async fn elif_actor(
    mut rx: tokio::sync::mpsc::Receiver<ScanJob>,
    tx: tokio::sync::mpsc::Sender<ThreatEvent>,
) {
    while let Some(ev) = rx.recv().await {
        let start = std::time::Instant::now();

        let path = Path::new(&ev.path);

        let mut bin_features = BinaryFeatures {
            section_count: 0,
            suspicious_section_names: 0,
            entry_outside_text: false,
            imported_symbol_count: 0,
            suspicious_imports: 0,
            uses_dlopen: false,
            uses_dlsym: false,
            has_interpreter: false,
            suspicious_interpreter: false,
            has_text_relocations: false,
            low_addr_relocs: 0,
            excessive_relocations: false,
            rwx_segments: 0,
            exec_stack: false,
            tiny_exec_segments: 0,
            has_rpath: false,
            has_runpath: false,
            stripped: false,
            symbol_ratio: 0.0,
            suspicious_symbol_names: 0,
            has_build_id: false,
            very_few_functions: false,
            exec_non_text: 0,
            relocation_count: 0,
            rel_density: 0.0,
            suspicious_abi: false,
            has_init_array: false,
            no_exports: false,
            libc_dep: false,
            low_dep_count: false,
            suspicious_lib_names: false,
            suspicious_init_array: false,
            no_libc_but_syscalls: false,
            is_pie: false,
            is_static: false,
            overlapping_segments: false,
            rx_high_entropy: false,
            text_high_entropy: false,
            suspicious_early_exec: false,
            minimal_loader: false,
            write_exec_staging: false,
            close_wx_segments: false,
        };
        
        if let Some(features) = extract_features(path) {
            bin_features = features;
        } else {
            continue;
        }
        METRICS.elif_latency_ns.fetch_add(
            start.elapsed().as_nanos() as u64,
            Ordering::Relaxed,
        );

        if tx.send(ThreatEvent::ElifBinary {
            scan_job: ev,
            elif: bin_features,
        }).await.is_err() {
            METRICS.channel_blocked.fetch_add(1, Ordering::Relaxed);
        }
    }
}

const MAX_PAYLOAD: usize = 256;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetEventKind {
    EarlyMalformed = 0, // antes de IP válido
    NetObserved    = 1, // IP válido
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NetEvent {
    timestamp_ns: u64,
    kind: u8,
    src_ip: u32,
    dst_port: u16,
    proto: u8,
    reason: u8,
    pub payload_len: u16,
    pub payload: [u8; MAX_PAYLOAD],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct LsmEventBin {
    pub ts_ns: u64,
    pub pid: u32,
    pub uid: u32,
    pub event_type: u8,
    pub payload_len: u16,
    pub comm: [u8; 16],
    pub payload: [u8; 256],
    pub kind: u8, // 1 = bprm_check_security, 2 = file_open
    pub exec_key: ExecKey,
}

#[derive(Debug, Parser)]
struct Opt {
    #[clap(short, long, default_value = "wlp3s0")]
    iface: String,
}

use sysinfo::System;

fn print_memory_usage() {
    let mut sys = System::new_all();
    sys.refresh_all();
    
    let pid = std::process::id();
    
    if let Some(process) = sys.process(sysinfo::Pid::from(pid as usize)) {
        info!("=== MEMORY DIAGNOSIS ===");
        info!("PID: {}", pid);
        info!("Virtual Memory: {:.2} MB", process.virtual_memory() as f64 / 1024.0 / 1024.0);
        info!("Resident Memory: {:.2} MB", process.memory() as f64 / 1024.0 / 1024.0);
        info!("===============");
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let opt = Opt::parse();

    env_logger::Builder::from_default_env()
        .filter_level(log::LevelFilter::Info)
        .init();

    // Bump the memlock rlimit. This is needed for older kernels that don't use the
    // new memcg based accounting, see https://lwn.net/Articles/837122/
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {}", ret);
    }

    // This will include your eBPF object file as raw bytes at compile-time and load it at
    // runtime. This approach is recommended for most real-world use cases. If you would
    // like to specify the eBPF program at runtime rather than at compile-time, you can
    // reach for `Bpf::load_file` instead.
    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/antivirus"
    )))?;
    if let Err(e) = aya_log::EbpfLogger::init(&mut ebpf) {
        // This can happen if you remove all log statements from your eBPF program.
        warn!("failed to initialize eBPF logger: {}", e);
    }

    let btf = Btf::from_sys_fs()?;
    let cs: &mut Lsm = ebpf.program_mut("check_security").unwrap().try_into()?;
    cs.load("bprm_check_security", &btf)?;
    cs.attach()?;

    let of: &mut Lsm = ebpf.program_mut("file_open").unwrap().try_into()?;
    of.load("file_open", &btf)?;
    of.attach()?;

    let hyperscan_engine = HyperscanEngine::new_net();

    let Opt { iface } = opt;

    let (net_tx, net_rx) = tokio::sync::mpsc::channel::<ThreatEvent>(4096);
    let (event_tx, event_rx) = tokio::sync::mpsc::channel::<ThreatEvent>(8192);

    let (block_tx, block_rx) = tokio::sync::mpsc::channel::<BlockCmd>(1024);
    let (elif_tx, elif_rx) = tokio::sync::mpsc::channel::<ScanJob>(4096);
    let (scan_tx, scan_rx) = tokio::sync::mpsc::channel::<ScanJob>(4096);

    let (lsm_tx, lsm_rx) = tokio::sync::mpsc::channel::<SignatureEvent>(4096);

    let net_events = ebpf.take_map("NET_EVENTS").unwrap();
    let lsm_events = ebpf.take_map("LSM_EVENTS").unwrap();
    let exec_events = ebpf.take_map("EXEC_DECISION_MAP").unwrap();

    let net_ring = RingBuf::try_from(net_events)?;
    let lsm_ring = RingBuf::try_from(lsm_events)?;
    let exec_decision_map: aya::maps::HashMap<_, ExecKey, ExecDecision> = aya::maps::HashMap::try_from(exec_events)?;
    let exec_decision_map = Arc::new(tokio::sync::Mutex::new(exec_decision_map));

    let xdp_program: &mut Xdp = ebpf.program_mut("xdp_firewall").unwrap().try_into()?;
    xdp_program.load()?;
    xdp_program.attach(&iface, XdpFlags::default())
        .context("failed to attach the XDP program with default flags - try changing XdpFlags::default() to XdpFlags::SKB_MODE")?;

    let blocklist_map = ebpf.take_map("BLOCKLIST").unwrap();
    let blocklist: BloomFilter<MapData, u32> = BloomFilter::try_from(blocklist_map)?;

    //use once_cell::sync::Lazy;

    /*static YARA_RULES: Lazy<yara_x::Rules> = Lazy::new(|| {
        let rules_path = "/media/n1ghtm4r33/Disco Local (E)/RustroverProjects/antivirus/data/packers.yarc";
        let mut compiler = yara_x::Compiler::new();
        let rules_content = std::fs::read_to_string(rules_path)
        .expect("Falha ao ler o arquivo de regras");
        compiler.add_source(&*rules_content).unwrap();
        compiler.build()
    });

    let scanner = yara_x::Scanner::new(&YARA_RULES);*/

    let local = tokio::task::LocalSet::new();

    let block_tx_decision = block_tx.clone();
    let block_tx_abuse = block_tx.clone();

    let hash_paths = HashPaths {
        main_hdb: "data/main/main.hdb".to_string(),
        main_mdb: "data/main/main.mdb".to_string(),
        main_hsb: "data/main/main.hsb".to_string(),
        daily_hdb: "data/daily/daily.hdb".to_string(),
        daily_mdb: "data/daily/daily.mdb".to_string(),
        daily_hsb: "data/daily/daily.hsb".to_string(),
    };

    let db = HashSignatureDB::load(&hash_paths).unwrap();

    local.run_until(async move {
        // Loader do AbuseIPDB
        tokio::spawn(async move {
            if let Err(e) = load_abuseipdb(block_tx_abuse).await {
                log::error!("failed to load abuseipdb: {:?}", e);
            }
        });

        tokio::spawn(blocklist_actor(blocklist, block_rx));
        tokio::spawn(net_reader(net_ring, net_tx.clone()));
        tokio::spawn(hyperscan_actor(hyperscan_engine, net_rx, event_tx.clone()));
        tokio::spawn(lsm_reader(lsm_ring, lsm_tx.clone()));
        tokio::spawn(hash_actor(db, lsm_rx, event_tx.clone(), elif_tx.clone()));
        tokio::spawn(elif_actor(elif_rx, event_tx.clone()));

        tokio::spawn(decision_engine(
            event_rx,
            block_tx_decision,
            exec_decision_map,
            scan_tx,
        ));

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                info!(
                    "Metrics: net_events={}, hyperscan_events={}, yara_events={},
                     decisions_block_ip={}, decisions_kill_proc={}, 
                     channel_blocked={}, channel_dropped={}, 
                     file_events={}, hash_events={},
                     elif_events={}, elif_latency_ns={}",
                    METRICS.net_events.load(Ordering::Relaxed),
                    METRICS.hyperscan_events.load(Ordering::Relaxed),
                    METRICS.yara_events.load(Ordering::Relaxed),
                    METRICS.decisions_block_ip.load(Ordering::Relaxed),
                    METRICS.decisions_kill_proc.load(Ordering::Relaxed),
                    METRICS.channel_blocked.load(Ordering::Relaxed),
                    METRICS.channel_dropped.load(Ordering::Relaxed),
                    METRICS.file_events.load(Ordering::Relaxed),
                    METRICS.hash_detections.load(Ordering::Relaxed),
                    METRICS.elif_scans.load(Ordering::Relaxed),
                    METRICS.elif_latency_ns.load(Ordering::Relaxed),
                );

                print_memory_usage();
            }
        });

        tokio::signal::ctrl_c().await.expect("failed to listen for ctrl-c");
    }).await;

    info!("Shutting down...");

    Ok(())
}