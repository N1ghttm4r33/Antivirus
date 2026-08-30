use std::collections::{HashMap, HashSet};
use std::time::Instant;

use aya::Pod;
use serde::{Deserialize, Serialize};

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HyperscanRule {
    // ============================================================
    // EXECUTION
    // ============================================================
    RemoteShell,
    ReverseShell,
    CommandInjection,
    PayloadDownload,
    PayloadExecution,

    // ============================================================
    // COMMAND & CONTROL
    // ============================================================
    Beaconing,
    DnsTunneling,
    ApiC2,
    SshTunneling,

    // ============================================================
    // WINDOWS / CROSS-PLATFORM
    // ============================================================
    PowerShell,
    WindowsLolbin,
    UnixLolbin,

    // ============================================================
    // DISCOVERY / MOVEMENT / COLLECTION
    // ============================================================
    Discovery,
    LateralMovement,
    Collection,
    Exfiltration,

    // ============================================================
    // PRIVILEGE / DEFENSE
    // ============================================================
    MemoryExploit,
    Persistence,
    DefenseEvasion,
    AntiForensics,
    PrivilegeEscalation,
    CredentialAccess,

    // ============================================================
    // EXPLOIT / WEB / IMPACT
    // ============================================================
    ExploitCVE,
    WebAttack,
    Impact,

    // ============================================================
    // RESOURCE HIJACKING
    // ============================================================
    CryptoMining,
}


#[derive(Debug, Clone)]
pub enum Severity {
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

#[derive(Debug, Clone)]
pub struct HyperscanNetEvent {
    pub src_ip: u32,
    pub dst_port: u16,
    pub proto: u8,
    pub rule: HyperscanRule,
    pub severity: Severity,
    pub matched_text: [u8; 256],
    pub start_offset: u64,
    pub end_offset: u64,
}

#[derive(Debug, Clone)]
pub struct HyperscanScoreState {
    pub total: f64,
    pub rule_hits: HashMap<HyperscanRule, u32>,
    pub seen_classes: HashSet<crate::binary_analysis::TechniqueClass>,
    pub last_seen: Instant,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetEventKind {
    EarlyMalformed = 0,
    NetObserved = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetObservation {
    DroppedByXdp(u8),
    Malformed,
    SuspiciousPayload,
    /// Resposta ARP observada (candidata a detecção de spoofing de MAC/IP).
    ArpReply,
    /// ICMPv6 redirect (anúncio de rota) observado.
    Ipv6Redirect,
    /// Evento de observação não-IPv4 (IPv6, outros).
    NonIpv4,
    Unknown(u8),
}

#[derive(Debug, Clone)]
pub enum ThreatEvent {
    Net {
        src_ip: u32,
        kind: NetEventKind,
        dst_port: u16,
        proto: u8,
        reason: NetObservation,
        payload: [u8; 256],
    },
    /// Evento de observação IPv6 (ou não-IPv4), com endereço de origem 128-bit.
    Ipv6Net {
        src: [u8; 16],
        dst_port: u16,
        proto: u8,
        reason: NetObservation,
    },
    /// Detecção de spoofing: um mesmo IP (SPA) foi anunciado por MACs distintos.
    ArpSpoof {
        spa: u32,
        mac: [u8; 6],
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
        verdict: crate::signature_db::ScanVerdict,
        exec_key: ExecKey,
        file_hash: [u8; 32],
        path: String,
    },
    ElifBinary {
        scan_job: ScanJob,
        elif: crate::binary_analysis::BinaryFeatures,
    },
    SuspiciousBind { pid: u32, port: u16 },
    RansomwareBehavior { pid: u32 },
    CertificateBlacklisted { pid: u32, path: String },
    MaliciousDns { src_ip: u32, domain: String },
    /// Fingerprint JA3 de ClientHello presente na blacklist de C2.
    TlsFingerprint {
        src_ip: u32,
        sni: Option<String>,
        ja3_md5: String,
    },
    /// Exec negada SINCRONAMENTE no kernel (EXEC_DECISION_MAP verdict=deny).
    /// Vem do hook bprm_check_security com o exec_key do binário — base do
    /// detector de respawn (watchdog) no decision_engine.
    ExecDenied {
        pid: u32,
        uid: u32,
        exec_key: ExecKey,
    },
    /// Escrita em block device bloqueada NO kernel pela política anti-wipe.
    DevWriteBlocked {
        pid: u32,
        uid: u32,
    },
    /// mmap/mprotect RWX de binário NÃO-verificado observado no kernel.
    /// Com `policy.kill_rwx` desarmado (default) é apenas observação; com
    /// armado, o evento chega junto da ação. Pode indicar staging de código
    /// (T1620) — JITs legítimos ficam em TRUSTED_EXEC e não geram evento.
    RwxAttempt {
        pid: u32,
        uid: u32,
        exec_key: ExecKey,
    },
    /// Execução via memfd_create+fexecve (payload sem arquivo em disco, T1651).
    /// Usada por tooling legítimo também; alimenta correlação no engine.
    MemfdExec {
        pid: u32,
        uid: u32,
    },
    /// Tentativa de ptrace (anti-injeção T1055) observada sobre não-root.
    PtraceObserved {
        pid: u32,
        uid: u32,
    },
    /// Connect para porta tipicamente associada a C2 (T1071/T1043).
    SuspiciousConnect {
        pid: u32,
        uid: u32,
        src_ip: u32,
        port: u16,
    },
    /// Path recusado por conter symlink / tentar escapar da base de análise
    /// (openat2 RESOLVE_NO_SYMLINKS|BENEATH). Provável tentativa de TOCTOU /
    /// symlink swap. Sinal de atividade suspeita, não é kill automático.
    SymlinkEscape {
        pid: u32,
        path: String,
    },
}

impl ThreatEvent {
    pub fn resolve_pid(&self) -> Option<u32> {
        match self {
            ThreatEvent::FileExec { pid, .. }
            | ThreatEvent::FileAccess { pid, .. }
            | ThreatEvent::YaraMatch { pid, .. }
            | ThreatEvent::HashMatch { pid, .. }
            | ThreatEvent::SuspiciousBind { pid, .. }
            | ThreatEvent::CertificateBlacklisted { pid, .. }
            | ThreatEvent::RansomwareBehavior { pid, .. }
            | ThreatEvent::ExecDenied { pid, .. }
            | ThreatEvent::DevWriteBlocked { pid, .. }
            | ThreatEvent::RwxAttempt { pid, .. }
            | ThreatEvent::MemfdExec { pid, .. }
            | ThreatEvent::PtraceObserved { pid, .. }
            | ThreatEvent::SuspiciousConnect { pid, .. } => Some(*pid),
            ThreatEvent::SymlinkEscape { pid, .. } => Some(*pid),
            ThreatEvent::ElifBinary { scan_job, .. } => Some(scan_job.pid),
            ThreatEvent::MaliciousDns { src_ip, .. } | ThreatEvent::Net { src_ip, .. } => crate::IP_TO_PID.get(src_ip).map(|v| v.pid),
            ThreatEvent::HyperscanNet(ev) => crate::IP_TO_PID.get(&ev.src_ip).map(|v| v.pid),
            ThreatEvent::TlsFingerprint { .. }
            | ThreatEvent::Ipv6Net { .. }
            | ThreatEvent::ArpSpoof { .. } => None,
        }
    }

    pub fn resolve_key(&self) -> ScoreKey {
        if let Some(pid) = self.resolve_pid() {
            // Resolução lazy da identidade composta: `observe` é cacheado no
            // DashMap (1 lookup) e resolve (start_boottime, pid_ns_inum) via
            // procfs na 1ª vez — protege contra PID-reuse/namespace confusion
            // sem inflar o layout de cada variante ThreatEvent.
            ScoreKey::Process(crate::proc_info::observe(pid))
        } else {
            match self {
                ThreatEvent::MaliciousDns { src_ip, .. } => ScoreKey::IP(*src_ip),
                ThreatEvent::Net { src_ip, .. } => ScoreKey::IP(*src_ip),
                ThreatEvent::TlsFingerprint { src_ip, .. } => ScoreKey::IP(*src_ip),
                ThreatEvent::HyperscanNet(ev) => ScoreKey::IP(ev.src_ip),
                ThreatEvent::ArpSpoof { spa, .. } => ScoreKey::IP(*spa),
                _ => ScoreKey::Unknown,
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Decision {
    Allow,
    Observe,
    BlockIP(u32),
    /// Bloqueio fino por fluxo (IP+porta), poupando IPs compartilhados.
    BlockFlow { ip: u32, port: u16 },
    KillProcess(u32),
    FreezeProcess(u32),
    QuarantineFile { path: String, hash: [u8; 32] },
    DenyExec(ExecKey),
    AllowExec(ExecKey),
}

#[derive(Debug, Clone)]
pub struct ThreatScore {
    pub net: f32,
    pub file: f32,
    pub yara: f32,
    pub hyperscan: f32,
    pub hash: f32,
    pub elif: f32,
    pub hyperscan_state: Option<HyperscanScoreState>,
    pub last_update: Instant,
}

#[derive(Hash, Eq, PartialEq)]
pub enum ScoreKey {
    IP(u32),
    /// Correlação por identidade composta (ns, pid, start) — protege contra
    /// PID-reuse e namespace confusion na agregação de score.
    Process(antivirus_common::ProcessKey),
    File(u32),
    Unknown,
}

pub fn decay(score: &mut ThreatScore) {
    let now = Instant::now();
    let dt = now.duration_since(score.last_update).as_secs_f32();
    let lambda = 0.5_f32.powf(dt / 60.0);
    score.net *= lambda;
    score.file *= lambda;
    score.yara *= lambda;
    score.hyperscan *= lambda;
    score.last_update = now;
}

pub fn clamp(v: f32, max: f32) -> f32 {
    v.min(max)
}

impl ThreatScore {
    pub fn total(&self) -> f32 {
        clamp(self.net, 40.0) * 0.4
            + clamp(self.file, 30.0) * 0.2
            + clamp(self.hyperscan, 50.0) * 0.3
            + clamp(self.yara, 80.0) * 0.6
            + clamp(self.elif, 50.0) * 0.45
            + clamp(self.hash, 80.0) * 0.5
    }
}

#[derive(Debug, Clone)]
pub enum BlockCmd {
    Insert(u32),
    /// Bloqueio fino de fluxo (IP + porta destino), TTL 1h no kernel.
    InsertFlow { ip: u32, port: u16 },
}

#[derive(Debug, Clone)]
pub struct ScanJob {
    pub path: String,
    pub pid: u32,
    pub uid: u32,
    pub exec_key: ExecKey,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct ExecKey {
    pub inode: u64,
    pub dev: u64,
    pub size: u64,
    pub mtime: u64,
}

unsafe impl Pod for ExecKey {}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ExecDecision {
    pub verdict: u8,
    pub expires_at: u64,
}

unsafe impl Pod for ExecDecision {}

/// Valor do mapa `TRUSTED_EXEC` no kernel. `trusted` != 0 indica que o binário
/// está aprovado; `expires_at` é o horizonte (monotônico) em que a confiança
/// expira — o kernel deixa de considerá-lo confiável e o userspace re-executa
/// o scan on-demand quando ele voltar a ser executado.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ExecTrust {
    pub trusted: u8,
    pub expires_at: u64,
}

unsafe impl Pod for ExecTrust {}

impl ExecTrust {
    pub fn trusted(ttl_secs: u64) -> Self {
        Self {
            trusted: 1,
            expires_at: monotonic_ns().saturating_add(ttl_secs * 1_000_000_000),
        }
    }
}

/// TTL padrão (horas) para binários confiados via scan on-demand.
pub const TRUST_SCAN_TTL_HOURS: u64 = 24;
/// TTL (dias) para binários verificados pelo gerenciador de pacotes.
pub const TRUST_PKG_TTL_DAYS: u64 = 7;

/// `now` em nanos no relógio MONOTÔNICO — o mesmo time base de
/// `bpf_ktime_get_ns()` no kernel. Usar wall-clock aqui criaria um mismatch
/// após reboot/NTP, fazendo o TTL do kernel expirar na hora errada.
pub fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // CLOCK_MONOTONIC nunca falha em Linux.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 {
        return 0;
    }
    (ts.tv_sec as u64) * 1_000_000_000 + ts.tv_nsec as u64
}
