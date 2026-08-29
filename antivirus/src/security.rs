use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::os::unix::fs::PermissionsExt;

use log::warn;
use tokio::fs;

pub struct Metrics {
    pub net_events: AtomicU64,
    pub hyperscan_events: AtomicU64,
    pub yara_events: AtomicU64,
    pub decisions_block_ip: AtomicU64,
    pub decisions_kill_proc: AtomicU64,
    pub channel_blocked: AtomicU64,
    pub channel_dropped: AtomicU64,
    pub file_events: AtomicU64,
    pub elif_scans: AtomicU64,
    pub elif_latency_ns: AtomicU64,
    pub hash_detections: AtomicU64,
    pub ring_drops_net: AtomicU64,
    pub ring_drops_lsm: AtomicU64,
    pub ring_drops_exec: AtomicU64,
    /// Escritas em block device negadas SINCRONAMENTE no kernel (anti-wipe).
    pub kernel_dev_blocks: AtomicU64,
    /// Execs negadas sincronamente no kernel (EXEC_DECISION_MAP deny).
    pub kernel_exec_denied: AtomicU64,
    /// Respawn de binário morto detectado (watchdog).
    pub respawn_events: AtomicU64,
    /// mmap/mprotect RWX de binário não-verificado (observado ou negado).
    pub kernel_rwx: AtomicU64,
    /// Execs via memfd observadas (T1651).
    pub kernel_memfd: AtomicU64,
    /// Tentativas de ptrace observadas (T1055).
    pub kernel_ptrace: AtomicU64,
    /// Connects para portas de C2 observados.
    pub kernel_c2_ports: AtomicU64,
}

pub static METRICS: Metrics = Metrics {
    net_events: AtomicU64::new(0),
    hyperscan_events: AtomicU64::new(0),
    yara_events: AtomicU64::new(0),
    decisions_block_ip: AtomicU64::new(0),
    decisions_kill_proc: AtomicU64::new(0),
    channel_blocked: AtomicU64::new(0),
    channel_dropped: AtomicU64::new(0),
    file_events: AtomicU64::new(0),
    elif_scans: AtomicU64::new(0),
    elif_latency_ns: AtomicU64::new(0),
    hash_detections: AtomicU64::new(0),
    ring_drops_net: AtomicU64::new(0),
    ring_drops_lsm: AtomicU64::new(0),
    ring_drops_exec: AtomicU64::new(0),
    kernel_dev_blocks: AtomicU64::new(0),
    kernel_exec_denied: AtomicU64::new(0),
    respawn_events: AtomicU64::new(0),
    kernel_rwx: AtomicU64::new(0),
    kernel_memfd: AtomicU64::new(0),
    kernel_ptrace: AtomicU64::new(0),
    kernel_c2_ports: AtomicU64::new(0),
};

/// Configura o ambiente do Cgroups v2 no boot do agente
pub async fn setup_cgroup_jail() -> anyhow::Result<()> {
    let jail_path = "/sys/fs/cgroup/antivirus_jail";

    if !Path::new(jail_path).exists() {
        fs::create_dir_all(jail_path).await?;
    }

    fs::write(format!("{}/cgroup.freeze", jail_path), b"1").await?;
    Ok(())
}

/// Move o PID para o grupo restrito e o congela
pub async fn freeze_process(pid: u32) -> anyhow::Result<()> {
    let jail_path = "/sys/fs/cgroup/antivirus_jail";
    let procs_file = format!("{}/cgroup.procs", jail_path);
    fs::write(&procs_file, pid.to_string().as_bytes()).await?;

    warn!("🚨 PID {} foi CONGELADO via Cgroups v2 para análise forense.", pid);
    Ok(())
}

/// Move o arquivo malicioso para uma pasta segura e retira permissões (chmod 000)
pub async fn quarantine_file(original_path: &str, file_hash: &[u8; 32]) -> anyhow::Result<()> {
    let quarantine_dir = "/var/lib/antivirus/quarantine";

    if !Path::new(quarantine_dir).exists() {
        fs::create_dir_all(quarantine_dir).await?;
        let mut dir_perms = fs::metadata(quarantine_dir).await?.permissions();
        dir_perms.set_mode(0o700);
        fs::set_permissions(quarantine_dir, dir_perms).await?;
    }

    let hash_hex = hex::encode(file_hash);
    let file_name = Path::new(original_path).file_name().unwrap_or_default();
    let dest_path = format!("{}/{}_{}", quarantine_dir, hash_hex, file_name.to_string_lossy());

    fs::rename(original_path, &dest_path).await?;

    let mut perms = fs::metadata(&dest_path).await?.permissions();
    perms.set_mode(0o000);
    fs::set_permissions(&dest_path, perms).await?;

    warn!("🔒 ARQUIVO EM QUARENTENA: {} movido para {}", original_path, dest_path);
    Ok(())
}
