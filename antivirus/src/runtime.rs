use std::ffi::OsString;
use std::fs::File;
use std::io::Read;
use std::os::unix::ffi::OsStringExt;
use std::path::Path;
use std::sync::Arc;

use aya::maps::{BloomFilter, MapData, PerCpuArray, RingBuf};
use std::os::fd::AsRawFd;
use dashmap::DashSet;
use memmap2::Mmap;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::ring_diag;

use crate::{
    BlockCmd, ExecKey, IP_TO_PID, PROCESS_TREE, ScanJob, ThreatEvent,
};
use crate::identity_protector::{process_file_open_event, FileAccessDecision};
use crate::security::METRICS;
use crate::signature_db::{HashSignatureDB, ScanContext, ScanVerdict};
use crate::trust_gate::TrustJob;
use crate::types::ExecTrust;

#[derive(Debug, Clone)]
pub struct SignatureEvent {
    pub pid: u32,
    pub uid: u32,
    pub path_hash: [u8; 32],
    pub path: [u8; 256],
    pub kind: u8,
    pub exec_key: ExecKey,
}

/// Abre um arquivo a partir da representação em bytes do path (payload do
/// evento eBPF), passando pela abertura SEGURA (`openat2` + `RESOLVE_NO_SYMLINKS`)
/// para mitigar TOCTOU/symlink-swap. Path recusado/inexistente vira `Err`.
pub fn open_file_from_u8_array_unix(array: &[u8; 256]) -> std::io::Result<File> {
    let len = array.iter().position(|&b| b == 0).unwrap_or(array.len());
    let path = OsString::from_vec(array[..len].to_vec());
    match crate::secure_open::open_read_analysis(Path::new(&path)) {
        crate::secure_open::OpenGuard::Ok(f) => Ok(f),
        crate::secure_open::OpenGuard::Escape { .. } => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "path recusado (symlink/escape)",
        )),
        crate::secure_open::OpenGuard::Io => Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "falha de I/O",
        )),
    }
}

/// Envia sem bloquear o reader no ring: se o canal downstream estiver cheio,
/// o evento é descartado e contabilizado (backpressure nunca trava o ring).
fn try_send_sig(tx: &mpsc::Sender<SignatureEvent>, ev: SignatureEvent) {
    if tx.try_send(ev).is_err() {
        METRICS.channel_blocked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

fn try_send_threat(tx: &mpsc::Sender<ThreatEvent>, ev: ThreatEvent) {
    if tx.try_send(ev).is_err() {
        METRICS.channel_blocked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Consome comandos do canal de bloqueio e injeta IPs no BloomFilter BLOCKLIST
/// (bloqueio total) e fluxos no mapa FLOW_BLOCK (bloqueio fino por IP+porta).
pub async fn blocklist_actor(
    mut blocklist: BloomFilter<MapData, u32>,
    mut flow_block: Option<aya::maps::HashMap<MapData, antivirus_common::FlowKey, u64>>,
    mut rx: mpsc::Receiver<BlockCmd>,
) {
    while let Some(cmd) = rx.recv().await {
        match cmd {
            BlockCmd::Insert(ip) => {
                if let Err(e) = blocklist.insert(&ip, 0) {
                    log::warn!("falha ao inserir IP {ip} na BLOCKLIST: {e}");
                }
            }
            BlockCmd::InsertFlow { ip, port } => {
                let Some(flow_map) = flow_block.as_mut() else {
                    log::debug!("FLOW_BLOCK indisponível; ignorando InsertFlow");
                    continue;
                };
                // O kernel usa bpf_ktime_get_ns (CLOCK_MONOTONIC).
                let mut ts = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                };
                let ts_ns = unsafe {
                    if libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) == 0 {
                        (ts.tv_sec as u64).wrapping_mul(1_000_000_000)
                            .wrapping_add(ts.tv_nsec as u64)
                    } else {
                        0
                    }
                };
                let key = antivirus_common::FlowKey {
                    src_ip: ip,
                    dst_port_be: port.to_be(),
                    proto: 6,
                    _pad: 0,
                };
                if let Err(e) = flow_map.insert(&key, &ts_ns, 0) {
                    log::warn!("falha ao inserir fluxo {ip}:{port} na FLOW_BLOCK: {e}");
                } else {
                    log::info!("fluxo {ip}:{port} bloqueado por TTL de 1h");
                }
            }
        }
    }
}

pub async fn hash_actor(
    db: Option<Arc<HashSignatureDB>>,
    mut rx: mpsc::Receiver<SignatureEvent>,
    tx: mpsc::Sender<ThreatEvent>,
    lief_tx: mpsc::Sender<ScanJob>,
    trusted_exec: Option<
        std::sync::Arc<tokio::sync::Mutex<aya::maps::HashMap<MapData, ExecKey, ExecTrust>>>,
    >,
    trust_tx: mpsc::Sender<TrustJob>,
    package_ttl_secs: u64,
) -> anyhow::Result<()> {
    let seen_cache = DashSet::<[u8; 32]>::new();
    // Paths já verificados como package-owned nesta sessão (evita re-verify).
    let verified_paths = DashSet::<String>::new();

    while let Some(ev) = rx.recv().await {
        // Leitura do arquivo + hashes fora do executor assíncrono: feito inline,
        // um `read_exact`/SHA de arquivos grandes travava um worker tokio e
        // estourava o canal, travando a drenagem do ring. Em spawn_blocking o
        // hash_actor segue consumindo sem travar o pipeline.
        let ev_path = ev.path;
        let pid = ev.pid;
        let uid = ev.uid;
        let exec_key = ev.exec_key;
        let kind = ev.kind;
        let path = std::str::from_utf8(&ev_path)
            .unwrap_or("")
            .trim_end_matches('\0')
            .to_string();

        // Alimenta o TRUSTED_EXEC no kernel (com TTL): binários de pacote
        // verificado (dpkg/pacman/rpm) ganham isenção nos hooks de RWX/memfd —
        // os JITs legítimos (V8/Electron, JVM, Mesa/llvmpipe) nunca são punidos.
        // Só em eventos de EXEC (kind=1), onde o exec_key é real; o evento de
        // open (kind=2) não carrega contexto de execução.
        if kind == 1 && exec_key.inode != 0 && !path.is_empty() {
            let owned = crate::system_legitimacy::is_owned(&path);
            if owned {
                // `is_owned` é barato (lookup em hashmap); o `verify` (lê +
                // hasheia o arquivo) roda uma vez por path nesta sessão.
                if verified_paths.insert(path.clone()) {
                    if matches!(
                        crate::system_legitimacy::verify(&path),
                        crate::system_legitimacy::Legitimacy::OwnedIntact
                            | crate::system_legitimacy::Legitimacy::Owned
                    ) {
                        if let Some(t) = trusted_exec.as_ref() {
                            let mut tmap = t.lock().await;
                            let _ = tmap.insert(
                                exec_key,
                                ExecTrust::trusted(package_ttl_secs),
                                0,
                            );
                        }
                    }
                }
            } else if crate::system_legitimacy::classify_path(&path)
                != crate::system_legitimacy::TrustClass::Temporary
            {
                // Não-pacote e não-temporário: enfileira o portão de confiança
                // on-demand. O actor deduplica/renova por path (1 scan por TTL).
                if trust_tx.try_send(TrustJob {
                    path: path.clone(),
                    pid,
                    uid,
                    exec_key,
                })
                .is_err()
                {
                    METRICS
                        .channel_blocked
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }

        let read_result: Option<([u8; 32], [u8; 20], [u8; 16], u64, bool)> =
            tokio::task::spawn_blocking(move || {
                use sha1::Sha1;

                let mut file = match open_file_from_u8_array_unix(&ev_path) {
                    Ok(f) => f,
                    Err(_) => return None,
                };

                let meta = match file.metadata() {
                    Ok(m) => m,
                    Err(_) => return None,
                };

                let mut buffer = Vec::with_capacity(meta.len() as usize);
                buffer.resize(meta.len() as usize, 0);
                if file.read_exact(&mut buffer).is_err() {
                    return None;
                }

                let sha256: [u8; 32] = Sha256::digest(&buffer).into();
                let sha1: [u8; 20] = Sha1::digest(&buffer).into();
                let md5: [u8; 16] = md5::compute(&buffer).into();
                // Pré-filtragem barata (sempre roda): só o parse ELF/LIEF entende
                // ELF; mandar arquivos não-ELF (texto/log/config/PE/Mach-O) ao
                // `elif_actor` é trabalho perdido. O hash ainda é feito p/ a base
                // de assinaturas — isto só roteia a análise estrutural cara.
                let is_elf = crate::prefilter::analyze(&buffer).is_elf();
                Some((sha256, sha1, md5, meta.len(), is_elf))
            })
            .await
            .unwrap_or(None);

        let Some((sha256, sha1, md5, size, is_elf)) = read_result else { continue; };

        if !seen_cache.insert(sha256) {
            continue;
        }

        // Sem base de assinaturas carregada, seguimos direto para a análise ELF.
        // Pré-filtragem: só arquivos ELF passam → construct do lado userspace nunca
        // tenta parse LIEF em arquivo que não é ELF.
        let Some(db) = db.as_ref() else {
            if is_elf {
                let _ = lief_tx.send(ScanJob {
                    path,
                    pid,
                    uid,
                    exec_key,
                });
            }
            continue;
        };

        let ctx = ScanContext {
            md5: Some(md5),
            sha1: Some(sha1),
            sha256: Some(sha256),
            size,
        };

        if let Some(verdict) = db.scan(&ctx).await {
            match verdict {
                ScanVerdict::Clean => {
                    if is_elf {
                        let _ = lief_tx.send(ScanJob {
                            path,
                            pid,
                            uid,
                            exec_key,
                        });
                    }
                }
                ScanVerdict::Malware { .. } => {
                    METRICS.hash_detections.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    try_send_threat(&tx, ThreatEvent::HashMatch {
                        pid,
                        uid,
                        verdict,
                        file_hash: sha256,
                        exec_key,
                        path,
                    });
                }
            }
        }
    }

    Ok(())
}

pub async fn lsm_reader(
    mut ring: RingBuf<aya::maps::MapData>,
    tx: mpsc::Sender<SignatureEvent>,
    event_tx: mpsc::Sender<ThreatEvent>,
    drop_counts: std::sync::Arc<Option<PerCpuArray<MapData, u64>>>,
    allowlist: std::sync::Arc<crate::allowlist::Allowlist>,
    suspicious_ports: Vec<u16>,
) {
    use std::collections::HashMap;
    // Detecção de ransomware por rajada: conta operações de delete/rename
    // por PID numa janela de tempo e só alerta acima do limiar.
    let mut fs_burst: HashMap<u32, (u32, std::time::Instant)> = HashMap::new();
    const BURST_WINDOW: std::time::Duration = std::time::Duration::from_secs(10);
    const BURST_THRESHOLD: u32 = 20;

    log::info!(
        "LSM_READER start, LsmEventBin size = {}",
        std::mem::size_of::<crate::networking::LsmEventBin>()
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
    let mut drops_at_window = ring_diag::drop(&drop_counts, 1);

    loop {
        // ---- Fase de drenagem: consome TUDO que estiver no ring de uma vez.
        let mut drained = false;
        while let Some(data) = ring.next() {
            drained = true;

            if data.len() < std::mem::size_of::<crate::networking::LsmEventBin>() {
                diag_short += 1;
                continue;
            }
            diag_ok += 1;
            let ev = unsafe { &*(data.as_ptr() as *const crate::networking::LsmEventBin) };

            if ev.ppid > 0 {
                // Árvore de parentesco por identidade COMPOSTA (ns, pid, start):
                // procede por procfs (fonte canônica dos correlation maps) para
                // bater com os lookups do decision_engine/watchdog. PID-reuse e
                // mudança de namespace produzem uma chave diferente → o filho
                // não herda score de uma encarnação anterior.
                PROCESS_TREE.insert(
                    crate::proc_info::observe(ev.pid),
                    crate::proc_info::observe(ev.ppid),
                );
            }

            let payload_len = (ev.payload_len as usize).min(256);

            let hash = Sha256::digest(&ev.payload[..payload_len]);

            match ev.event_type {
                b'b' => {
                    try_send_sig(&tx, SignatureEvent {
                        pid: ev.pid,
                        uid: ev.uid,
                        path_hash: hash.into(),
                        path: ev.payload,
                        kind: ev.kind,
                        exec_key: ev.exec_key,
                    });
                    METRICS.file_events.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                b'W' => {
                    // Bloqueio SÍNCRONO de escrita em block device (o kernel
                    // já negou com -EACCES; aqui só alerta/audita).
                    METRICS.kernel_dev_blocks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let len = (ev.payload_len as usize).min(256);
                    let path = std::str::from_utf8(&ev.payload[..len])
                        .unwrap_or("(path indisponível)")
                        .trim_end_matches('\0');
                    log::error!(
                        "🚨 BLOQUEIO KERNEL: PID {} ({}) tentou ESCREVER em block device: {}",
                        ev.pid,
                        std::str::from_utf8(&ev.comm).unwrap_or("?").trim_end_matches('\0'),
                        path
                    );
                    try_send_threat(&event_tx, ThreatEvent::DevWriteBlocked { pid: ev.pid, uid: ev.uid });
                }
                b'R' => {
                    // RWX de binário não-verificado (observado ou negado no
                    // kernel conforme policy.kill_rwx; payload[0] = 1 se negado).
                    METRICS.kernel_rwx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let denied = ev.payload_len >= 1 && ev.payload[0] == 1;
                    let comm = std::str::from_utf8(&ev.comm).unwrap_or("?").trim_end_matches('\0');
                    log::warn!(
                        "⚡ RWX {}no processo {} (PID {}, UID={}) — binário não-verificado",
                        if denied { "NEGADO " } else { "" },
                        comm, ev.pid, ev.uid
                    );
                    try_send_threat(&event_tx, ThreatEvent::RwxAttempt {
                        pid: ev.pid,
                        uid: ev.uid,
                        exec_key: ev.exec_key,
                    });
                }
                b'F' => {
                    // Execução via memfd (payload sem arquivo em disco).
                    METRICS.kernel_memfd.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    try_send_threat(&event_tx, ThreatEvent::MemfdExec { pid: ev.pid, uid: ev.uid });
                }
                b'Q' => {
                    // Tentativa de ptrace (T1055) observada.
                    METRICS.kernel_ptrace.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    try_send_threat(&event_tx, ThreatEvent::PtraceObserved { pid: ev.pid, uid: ev.uid });
                }
                b'J' => {
                    // Connect para porta típica de C2 (observado ou negado).
                    METRICS.kernel_c2_ports.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let (src_ip, port) = if ev.payload_len >= 6 {
                        (
                            u32::from_ne_bytes(ev.payload[..4].try_into().unwrap_or([0; 4])),
                            u16::from_be_bytes([ev.payload[4], ev.payload[5]]),
                        )
                    } else {
                        (0, 0)
                    };
                    try_send_threat(&event_tx, ThreatEvent::SuspiciousConnect {
                        pid: ev.pid,
                        uid: ev.uid,
                        src_ip,
                        port,
                    });
                }
                b'X' => {
                    // Exec negada sincronamente (deny persistente de binário
                    // morto). Alimenta o detector de respawn (watchdog).
                    METRICS.kernel_exec_denied.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    try_send_threat(&event_tx, ThreatEvent::ExecDenied {
                        pid: ev.pid,
                        uid: ev.uid,
                        exec_key: ev.exec_key,
                    });
                }
                b'f' => {
                    let len = (ev.payload_len as usize).min(256);
                    let path = std::str::from_utf8(&ev.payload[..len])
                        .unwrap_or("")
                        .trim_end_matches('\0');

                    if let Some(decision) = process_file_open_event(ev.pid, ev.uid, path, &allowlist) {
                        match decision {
                            FileAccessDecision::Allow => {
                                try_send_sig(&tx, SignatureEvent {
                                    pid: ev.pid,
                                    uid: ev.uid,
                                    path_hash: hash.into(),
                                    path: ev.payload,
                                    kind: ev.kind,
                                    exec_key: ev.exec_key,
                                });
                                METRICS.file_events.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                            FileAccessDecision::AllowWatch { pid, .. } => {
                                // Do PRÓPRIO dono, binário ainda não-verificado:
                                // permite o acesso (fluxo de hashing normal) e pontua
                                // suave (+5) p/ o decision_engine pesar comportamento.
                                try_send_sig(&tx, SignatureEvent {
                                    pid: ev.pid,
                                    uid: ev.uid,
                                    path_hash: hash.into(),
                                    path: ev.payload,
                                    kind: ev.kind,
                                    exec_key: ev.exec_key,
                                });
                                METRICS.file_events.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                try_send_threat(&event_tx, ThreatEvent::FileAccess {
                                    pid,
                                    uid: ev.uid,
                                    path_hash: hash.into(),
                                });
                            }
                            FileAccessDecision::Block { pid, category, path } => {
                                log::warn!("🚨 ACESSO BLOQUEADO: PID {} (UID={}) tentou acessar {} em {}", pid, ev.uid, category.as_str(), path);
                                try_send_threat(&event_tx, ThreatEvent::FileAccess {
                                    pid,
                                    uid: ev.uid,
                                    path_hash: hash.into(),
                                });
                            }
                        }
                    } else {
                        try_send_sig(&tx, SignatureEvent {
                            pid: ev.pid,
                            uid: ev.uid,
                            path_hash: hash.into(),
                            path: ev.payload,
                            kind: ev.kind,
                            exec_key: ev.exec_key,
                        });
                        METRICS.file_events.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
                b'c' => {
                    if ev.payload_len == 4 {
                        let ip_bytes: [u8; 4] = ev.payload[..4].try_into().unwrap_or([0; 4]);
                        let dst_ip = u32::from_ne_bytes(ip_bytes);
                        IP_TO_PID.insert(dst_ip, crate::proc_info::observe(ev.pid));
                    }
                }
                b'd' => {
                    if ev.payload_len == 2 {
                        let port_bytes: [u8; 2] = ev.payload[..2].try_into().unwrap_or([0; 2]);
                        let port = u16::from_ne_bytes(port_bytes);
                        if suspicious_ports.contains(&port) {
                            log::warn!("ALERTA: PID {} tentou BIND na porta suspeita {}", ev.pid, port);
                            try_send_threat(&event_tx, ThreatEvent::SuspiciousBind { pid: ev.pid, port });
                        }
                    }
                }
                b'r' | b'e' => {
                    // Contabiliza a operação na janela do PID; só alerta acima
                    // do limiar (comportamento em massa = ransomware).
                    let now = std::time::Instant::now();
                    let entry = fs_burst.entry(ev.pid).or_insert((0, now));
                    if now.duration_since(entry.1) > BURST_WINDOW {
                        *entry = (0, now);
                    }
                    entry.0 += 1;
                    if entry.0 == BURST_THRESHOLD {
                        log::warn!(
                            "RANSOMWARE DETECTADO: PID {} realizou {} operações de \
                             rename/unlink em {:?}",
                            ev.pid, BURST_THRESHOLD, BURST_WINDOW
                        );
                        try_send_threat(&event_tx, ThreatEvent::RansomwareBehavior { pid: ev.pid });
                    }
                    // Poda periódica para o mapa não crescer sem limite.
                    if fs_burst.len() > 4096 {
                        fs_burst.retain(|_, (_, ts)| now.duration_since(*ts) <= BURST_WINDOW);
                    }
                }
                _ => {}
            }
        }
        // fim do while de drenagem

        // ---- Janela de diagnóstico (5s): ring drops lidos direto + snapshot cru.
        if diag_start.elapsed() >= DIAG_WINDOW {
            let cur_drops = ring_diag::drop(&drop_counts, 1);

            // Snapshot cru do mmap do anel (A): classifica a cabeça.
            let snap = unsafe { ring_diag::snapshot(ring.as_raw_fd(), RING_SIZE) };
            let head_desc = snap
                .map(|s| ring_diag::head_fmt(&s))
                .unwrap_or_else(|| "indisponível".to_string());
            match snap {
                Some(s) => log::debug!(
                    "LSM_RING_DIAG prod={} cons={} pend={} head=[{}] size={}",
                    s.producer_pos, s.consumer_pos, s.pending, head_desc, s.ring_size
                ),
                None => log::debug!("LSM_RING_DIAG indisponível (mmap falhou)"),
            }

            log::debug!(
                "LSM_READER_DIAG ok={} short={} polls={} ring_drops_lsm={}",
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
                        "🚨 LSM_READER STUCK ({} janela): anel cheio + cabeça BUSY. \
                         Eventos sendo descartados no kernel ({} drops). O produtor eBPF \
                         fez reserve de um slot que NUNCA é committado/discardado (caminho \
                         que pula `submit`). Corrigir o produtor do LSM_EVENTS.",
                        stuck_windows, cur_drops
                    );
                } else {
                    log::warn!(
                        "🚨 LSM_READER STUCK ({} janela): nenhum evento lido & drops \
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

/// Scanner YARA on-demand: as regras (pesadas) só são carregadas/desserializadas
/// quando o primeiro job chega, e ficam em cache para os jobs seguintes.
pub async fn yara_actor(
    mut rx: mpsc::Receiver<ScanJob>,
    tx: mpsc::Sender<ThreatEvent>,
    cfg: crate::config::YaraConfig,
    scan_timeout: std::time::Duration,
    integrity_mode: crate::config::IntegrityMode,
) -> anyhow::Result<()> {
    use std::collections::HashSet;

    if !cfg.enabled {
        log::info!("YARA desativado pela configuração; actor encerrado.");
        return Ok(());
    }

    let mut seen = HashSet::<[u8; 32]>::new();
    // Regras compiladas em cache — carregadas apenas quando o 1º job chegar
    // (evita manter o scanner ativo/consumindo memória sem necessidade).
    let mut cached_rules: Option<yara_x::Rules> = None;
    let rules_path = Path::new(&cfg.rules);

    while let Some(job) = rx.recv().await {
        // Carrega as regras sob demanda (uma única vez).
        if cached_rules.is_none() {
            // Verificação de integridade (assinatura ed25519) das regras
            // compiladas ANTES de desserializar/usar o conteúdo.
            crate::integrity::verify_or(rules_path, integrity_mode)?;
            let rules_bytes = match tokio::fs::read(rules_path).await {
                Ok(bytes) => bytes,
                Err(err) => {
                    log::warn!("falha ao ler regras YARA {:?}: {err}; YARA desativado", rules_path);
                    return Ok(());
                }
            };
            match yara_x::Rules::deserialize(&rules_bytes) {
                Ok(r) => cached_rules = Some(r),
                Err(err) => {
                    log::warn!("falha ao desserializar regras YARA: {err}");
                    return Ok(());
                }
            }
            log::info!("Regras YARA carregadas on-demand (primeiro job recebido).");
        }

        // Abertura SEGURA (openat2 + RESOLVE_NO_SYMLINKS): evita TOCTOU/symlink-
        // swap entre a checagem de tamanho e o mmap. Path recusado/ilegível é
        // pulado (o threat_engine recebe o SymlinkEscape pela via do trust_gate
        // /elif; aqui apenas não escaneia o path suspeito).
        let file = match crate::secure_open::open_read_analysis(Path::new(&job.path)) {
            crate::secure_open::OpenGuard::Ok(f) => f,
            _ => continue,
        };
        let meta = match file.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.len() > cfg.max_scan_bytes {
            log::debug!(
                "arquivo {} ({}) acima do limite de YARA ({}); pulado",
                job.path, meta.len(), cfg.max_scan_bytes
            );
            continue;
        }

        // SAFETY: mmap somente-leitura de um arquivo regular já aberto; o SO
        // garante o mapeamento enquanto `file` está vivo dentro deste escopo.
        let mmap = unsafe { Mmap::map(&file) };
        let mmap = match mmap {
            Ok(m) => m,
            Err(_) => continue,
        };

        let hash: [u8; 32] = Sha256::digest(&mmap).into();
        if !seen.insert(hash) {
            continue;
        }

        let rules = cached_rules.as_ref().expect("regras carregadas acima");
        let mut scanner = yara_x::Scanner::new(rules);

        // Timeout por scan para não travar o actor em arquivos patológicos.
        let res = match tokio::time::timeout(scan_timeout, async { scanner.scan(&mmap).map_err(|e| e.to_string()) }).await {
            Ok(Ok(r)) => r,
            Ok(Err(err)) => {
                log::warn!("YARA scan falhou para {}: {err}", job.path);
                continue;
            }
            Err(_) => {
                log::warn!("YARA scan excedeu o timeout de {scan_timeout:?} para {}", job.path);
                continue;
            }
        };

        METRICS.yara_events.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        for rule in res.matching_rules() {
            let rule_id = rule.identifier().as_bytes().iter().fold(0u64, |a, &b| a.wrapping_mul(31) ^ b as u64);
            let _ = tx.send(ThreatEvent::YaraMatch {
                pid: job.pid,
                uid: job.uid,
                rule_id,
                file_hash: hash,
                exec_key: job.exec_key,
            }).await;
        }
    }

    Ok(())
}

pub fn check_pe_signature(path: &Path, blocked_thumbprints: &dashmap::DashSet<String>) -> bool {
    if let Some(pe) = path.to_str().and_then(lief::pe::Binary::parse) {
        for sig in pe.signatures() {
            for cert in sig.certificates() {
                let cert_bytes = cert.raw();
                use sha2::{Digest as _, Sha256};
                let mut hasher = Sha256::new();
                hasher.update(cert_bytes);
                let thumbprint_hex = hex::encode(hasher.finalize()).to_lowercase();
                if blocked_thumbprints.contains(&thumbprint_hex) {
                    log::warn!("CERTIFICADO ROUBADO DETECTADO: Thumbprint {}", thumbprint_hex);
                    return true;
                }
            }
        }
    }
    false
}

pub async fn elif_actor(
    mut rx: mpsc::Receiver<ScanJob>,
    tx: mpsc::Sender<ThreatEvent>,
    blocked_certs: Option<std::sync::Arc<dashmap::DashSet<String>>>,
) {
    while let Some(ev) = rx.recv().await {
        let start = std::time::Instant::now();
        let path = Path::new(&ev.path);

        if let Some(certs) = blocked_certs.as_ref() {
            if check_pe_signature(path, certs) {
                let _ = tx.send(ThreatEvent::CertificateBlacklisted {
                    pid: ev.pid,
                    path: ev.path.clone(),
                }).await;
            }
        }

        let mut bin_features = match crate::binary_analysis::extract_features(path) {
            Ok(Some(features)) => features,
            Ok(None) => continue,
            Err(escaped) => {
                // Path recusado por conter symlink / tentar escapar: provável
                // symlink-swap; loga como evento suspeito e pula análise.
                let _ = tx
                    .send(ThreatEvent::SymlinkEscape {
                        pid: ev.pid,
                        path: escaped,
                    })
                    .await;
                continue;
            }
        };

        // Payload empacotado: tenta descompactar (UPX) em thread bloqueante
        // para analisar o binário real, não só o stub.
        if bin_features.packed
            && crate::config::UPX_UNPACK_ENABLED.load(std::sync::atomic::Ordering::Relaxed)
        {
            let p = path.to_path_buf();
            if let Ok(Some(unpacked)) =
                tokio::task::spawn_blocking(move || {
                    crate::binary_analysis::try_upx_unpack(&p)
                })
                .await
            {
                match std::fs::read(&unpacked) {
                    Ok(bytes) => {
                        let sha: [u8; 32] = Sha256::digest(&bytes).into();
                        log::info!(
                            "UPX descompactado com sucesso: {} -> {} (sha256 {:?})",
                            ev.path,
                            unpacked.display(),
                            hex::encode(sha)
                        );
                        bin_features.unpacked_sha256 = Some(sha);
                    }
                    Err(e) => log::warn!("falha ao ler payload descompactado: {e}"),
                }
                let _ = std::fs::remove_file(&unpacked);
            } else {
                log::debug!("unpack UPX indisponível para {} (upx ausente ou não-packed)", ev.path);
            }
        }

        METRICS.elif_latency_ns.fetch_add(start.elapsed().as_nanos() as u64, std::sync::atomic::Ordering::Relaxed);

        if tx.send(ThreatEvent::ElifBinary { scan_job: ev, elif: bin_features }).await.is_err() {
            METRICS.channel_blocked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Backfill do `TRUSTED_EXEC`: varre `/proc/*/exe` e insere no mapa do kernel
/// os binários de pacote verificado (dpkg/pacman/rpm).
///
/// Motivação: os hooks de RWX/memfd consultam `TRUSTED_EXEC` por ExecKey do
/// binário, mas o mapa só era alimentado por eventos de **exec** — processos
/// criados por `fork()` (todos os filhos do Firefox: `Isolated Web Co`,
/// `DOM Worker`, `WebExtensions`) nunca geram exec e ficavam "não-verificados".
/// Como `mm->exe_file` deles aponta para o MESMO inode do binário pai, um
/// único insert por binário confia pai + filhos de uma vez. Também cobre
/// processos que já estavam vivos no boot do agente.
///
/// TTL: a confiança expira (por padrão 7 dias para pacote) e o loop RENOVA o
/// TTL de qualquer binário já confiado usado por um processo vivo — o binário
/// que parar de ser usado some do mapa sozinho. Paths desconhecidos passam pelo
/// `verify` caro apenas UMA vez por sessão (dedup `seen`) e, quando não são
/// pacote, logam o motivo via `verify_reason` (diagnóstico).
pub async fn trusted_exec_backfill(
    trusted_exec: Option<Arc<tokio::sync::Mutex<aya::maps::HashMap<MapData, ExecKey, ExecTrust>>>>,
    trusted_pids: Option<Arc<tokio::sync::Mutex<aya::maps::HashMap<MapData, u32, u8>>>>,
    period_secs: u64,
    package_ttl_secs: u64,
) {
    use std::os::unix::fs::MetadataExt;

    let Some(map) = trusted_exec else {
        log::debug!("TRUSTED_EXEC indisponível; backfill desativado");
        return;
    };

    // Dedup global de paths já avaliados (uma vez por sessão do agente).
    let seen: DashSet<String> = DashSet::new();
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(period_secs));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        interval.tick().await;
        let mut inserted = 0u32;
        let mut renewed = 0u32;
        let mut procs_seen = 0u32;

        let dir = match std::fs::read_dir("/proc") {
            Ok(d) => d,
            Err(_) => continue,
        };
        for entry in dir.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            // Só PIDs numéricos.
            if !name.bytes().all(|b| b.is_ascii_digit()) || name.is_empty() {
                continue;
            }
            let exe_link = format!("/proc/{}/exe", name);
            let Ok(target) = std::fs::read_link(&exe_link) else {
                continue; // processo morto ou sem permissão
            };
            let path = target.to_string_lossy().into_owned();
            procs_seen += 1;

            // ExecKey pela MESMA fórmula do kernel (inode/dev/size/mtime).
            let Ok(md) = std::fs::metadata(&exe_link) else {
                continue;
            };
            let key = ExecKey {
                inode: md.ino(),
                dev: md.dev(),
                size: md.size(),
                mtime: md.mtime().max(0) as u64,
            };

            // Binário JÁ confiado: renova o TTL (barato, sem re-verify do
            // arquivo). É isso que mantém processos de vida longa confiados.
            {
                let mut m = map.lock().await;
                match m.get(&key, 0) {
                    Ok(v) if v.trusted != 0 => {
                        let _ = m.insert(key, ExecTrust::trusted(package_ttl_secs), 0);
                        renewed += 1;
                        continue;
                    }
                    _ => {}
                }
            }

            if !seen.insert(path.clone()) {
                continue; // já avaliado nesta sessão
            }

            // Só binários de pacote (verify lê + hasheia o arquivo: caro).
            let legit = crate::system_legitimacy::verify(&path);
            if !matches!(
                legit,
                crate::system_legitimacy::Legitimacy::OwnedIntact
                    | crate::system_legitimacy::Legitimacy::Owned
            ) {
                // Diagnóstico solicitado: motivo pelo qual o path NÃO entrou.
                log::debug!(
                    "BACKFILL DIAG: {} verify={:?} reason={} (não inserido)",
                    path,
                    legit,
                    crate::system_legitimacy::verify_reason(&path).as_str()
                );
                continue;
            }

            if map.lock().await.insert(key, ExecTrust::trusted(package_ttl_secs), 0).is_ok() {
                inserted += 1;
                log::debug!(
                    "BACKFILL TRUSTED: {} -> {} (inode={})",
                    path,
                    crate::system_legitimacy::verify_reason(&path).as_str(),
                    key.inode
                );
            }
            // Marca o PID como confiável para filhos herdarem confiança
            if let Ok(pid) = name.parse::<u32>() {
                if let Some(ref ped) = trusted_pids {
                    let mut m = ped.lock().await;
                    let _ = m.insert(pid, 1u8, 0);
                }
            }
        }

        if inserted > 0 || renewed > 0 {
            log::info!(
                "TRUSTED_EXEC backfill: +{inserted} novos, {renewed} renovados ({} processos varridos)",
                procs_seen
            );
        }
    }
}
