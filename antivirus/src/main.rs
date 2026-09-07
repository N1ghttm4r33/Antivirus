#![allow(dead_code)]

mod allowlist;
mod binary_analysis;
mod config;
mod decision_engine;
mod scan_engine;
mod secure_open;
mod identity_protector;
mod integrity;
mod reputation;
mod networking;
mod posture_scanner;
mod prefilter;
mod proc_info;
mod runtime;
mod ring_diag;
mod scoring;
mod seccomp;
mod security;
mod self_defense;
mod signature_db;
mod system_legitimacy;
mod store;
mod periodic_scan;
mod threat_engine;
mod tls_fingerprint;
mod trust_gate;
mod types;
mod yara_rules;

pub use types::{
    BlockCmd, Decision, ExecDecision, ExecKey, HyperscanNetEvent, HyperscanRule, HyperscanScoreState,
    NetEventKind, NetObservation, ScanJob, ScoreKey, Severity, ThreatEvent, ThreatScore,
};

use anyhow::Context as _;
use aya::programs::Xdp;
use clap::Parser;
#[rustfmt::skip]
use log::{debug, warn};

use decision_engine::decision_engine;
use decision_engine::restore_from_disk as decision_engine_restore;
use networking::{load_abuseipdb, load_cscb_thumbprints, load_urlhaus_domains, net_reader};
use security::METRICS;

use std::path::Path;
use aya::{Btf, Ebpf};
use aya::maps::{BloomFilter, MapData};


use aya::maps::RingBuf;


use std::time::{Instant, Duration};



use crate::scan_engine::{NetScanEngine, net_scan_actor};
use crate::runtime::{blocklist_actor, trusted_exec_backfill, SignatureEvent, elif_actor, hash_actor, lsm_reader, yara_actor};
use crate::trust_gate::{trust_scan_actor, TrustJob};
use crate::signature_db::{HashPaths, HashSignatureDB};
use crate::posture_scanner::{AlertSeverity, run_posture_scan};
use crate::binary_analysis::print_memory_usage;
use crate::store::Store;
use std::sync::Arc;

use std::sync::atomic::Ordering;
use log::info;

use dashmap::DashMap;
use once_cell::sync::Lazy;

use crate::types::ExecTrust;

static IP_TO_PID: Lazy<DashMap<u32, antivirus_common::ProcessKey>> = Lazy::new(|| {
    DashMap::new()
});

static PROCESS_TREE: Lazy<DashMap<antivirus_common::ProcessKey, antivirus_common::ProcessKey>> = Lazy::new(|| {
    DashMap::new()
});






const MAX_PAYLOAD: usize = 256;

#[derive(Debug, Parser)]
struct Opt {
    #[clap(long, short, default_value = "wlp3s0")]
    iface: String,
    #[clap(long)]
    config: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let opt = Opt::parse();
    let cfg = crate::config::Config::load(opt.config.as_deref())
        .context("falha ao carregar config")?;
    // O `--iface` da CLI tem prioridade; caso contrário usa o da config.
    let iface = if opt.iface == "wlp3s0" { cfg.iface.clone() } else { opt.iface.clone() };

    crate::config::UPX_UNPACK_ENABLED.store(cfg.features.upx_unpack, std::sync::atomic::Ordering::Relaxed);
    crate::config::JA3_ENABLED.store(cfg.features.ja3, std::sync::atomic::Ordering::Relaxed);
    crate::reputation::set_grace_secs((cfg.trust.grace_hours as i64) * 3600);

    let allowlist = crate::allowlist::Allowlist::load(cfg.allowlist_path.as_deref().map(Path::new))
        .context("falha ao carregar allowlist")?;
    let allowlist = std::sync::Arc::new(allowlist);

    // Enriquece a allowlist com os paths "owned" pelo gerenciador de pacotes
    // (dpkg/rpm). Inserimos os caminhos EXATOS (não os diretórios-pai) para
    // não permitir tudo abaixo de /usr etc.
    let owned = crate::system_legitimacy::owned_paths();
    if !owned.is_empty() {
        for p in &owned {
            allowlist.paths.insert(p.clone());
        }
        info!(
            "Allowlist enriquecida com {} arquivos owned por pacotes do sistema",
            owned.len()
        );
    }
    let cfg_yara = cfg.yara.clone();
    let yara_timeout = cfg.limits.yara_scan_timeout_secs;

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
        warn!("remove limit on locked memory failed, ret is: {}", ret);
    } else {
        info!("RLIMIT_MEMLOCK set to unlimited");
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

    // Registra o PID do próprio AV no mapa eBPF para Self-Defense
    let agent_pid = std::process::id();
    let mut agent_pid_map: aya::maps::Array<_, u32> = 
        aya::maps::Array::try_from(ebpf.map_mut("AGENT_PID").context("map AGENT_PID ausente")?)?;
    agent_pid_map.set(0, agent_pid, 0)?;
    info!("Self-Defense ativado. PID do agente protegido: {}", agent_pid);

    // Habilita bpf_send_signal no kernel conforme a config. É a CAPACIDADE
    // geral de containment: sem ela, nenhuma heurística nega/kill no kernel.
    let mut signal_map: aya::maps::Array<_, u32> =
        aya::maps::Array::try_from(ebpf.map_mut("SIGNAL_ENABLED").context("map SIGNAL_ENABLED ausente")?)?;
    signal_map.set(0, u32::from(cfg.features.bpf_signal), 0)?;
    if cfg.features.bpf_signal {
        info!("bpf_send_signal habilitado (capacidade de containment no kernel)");
    }

    // Máscara de POLÍTICA: cada heurística de enforcement é gated por um bit
    // individual (default = observar e reportar). O kill_all liga todas de uma
    // vez (modo lab/CTF). Os bits só surtem efeito com bpf_signal=true.
    let policy_mask = if cfg.policy.kill_all {
        antivirus_common::POLICY_KILL_ALL
    } else {
        let mut m = 0u32;
        if cfg.policy.kill_rwx { m |= antivirus_common::POLICY_KILL_RWX; }
        if cfg.policy.kill_memfd { m |= antivirus_common::POLICY_KILL_MEMFD; }
        if cfg.policy.kill_ptrace { m |= antivirus_common::POLICY_KILL_PTRACE; }
        if cfg.policy.kill_c2_ports { m |= antivirus_common::POLICY_KILL_C2_PORTS; }
        m
    };
    {
        let mut pf: aya::maps::Array<_, u32> = aya::maps::Array::try_from(
            ebpf.map_mut("POLICY_FLAGS").context("map POLICY_FLAGS ausente")?,
        )?;
        pf.set(0, policy_mask, 0)?;
    }
    if policy_mask != 0 {
        warn!(
            "POLICY: enforcement síncrono PARCIALMENTE armado (mask={policy_mask:#x}). \
             Heurísticas ativas podem negar/kill no kernel e quebrar software legítimo \
             (JIT/memfd/ptrace/portas). Use apenas em ambiente controlado."
        );
    } else {
        info!("POLICY: modo observação (nenhuma heurística nega no kernel; eventos reportados)");
    }

    // Portas suspeitas de C2/ML: data-driven (não hardcoded no kernel). Popula
    // o map `SUSPICIOUS_PORTS` a partir de [policy].suspicious_ports da config.
    let mut suspicious_ports_map: aya::maps::HashMap<_, u16, u32> = aya::maps::HashMap::try_from(
        ebpf.map_mut("SUSPICIOUS_PORTS").context("map SUSPICIOUS_PORTS ausente")?,
    )?;
    for &port in cfg.policy.suspicious_ports.iter() {
        if port == 0 {
            continue;
        }
        suspicious_ports_map.insert(
            port,
            antivirus_common::PORT_FLAG_REPORT | antivirus_common::PORT_FLAG_KILL,
            0,
        )?;
    }
    if !cfg.policy.suspicious_ports.is_empty() {
        info!(
            "Portas suspeitas C2 carregadas ({:?})",
            cfg.policy.suspicious_ports
        );
    }

    // Política anti-wipe: bloqueio SÍNCRONO no kernel de escrita em block
    // devices (fail-open; independente de SIGNAL_ENABLED).
    {
        let mut dwb: aya::maps::Array<_, u32> = aya::maps::Array::try_from(
            ebpf.map_mut("DEV_WRITE_BLOCK").context("map DEV_WRITE_BLOCK ausente")?,
        )?;
        dwb.set(0, u32::from(cfg.features.block_dev_write), 0)?;
        if cfg.features.block_dev_write {
            info!("Anti-wipe armado: escrita em block device é negada no kernel");
        }
    }

    // Autoproteção do agente (tamper): PR_SET_DUMPABLE=0 + watchdog de
    // TracerPid + canário no mapa TRUST_CANARY contra CAP_BPF.
    match ebpf.take_map("TRUST_CANARY") {
        Some(m) => {
            match aya::maps::Array::try_from(m) {
                Ok(arr) => {
                    crate::self_defense::init_self_defense(arr);
                }
                Err(e) => warn!("SELF-DEFENSE: falha ao abrir TRUST_CANARY: {e}"),
            }
        }
        None => warn!("SELF-DEFENSE: mapa TRUST_CANARY ausente — canário desativado"),
    }

    let lsm_hooks = [
        ("check_security", "bprm_check_security"),
        ("file_open", "file_open"),
        ("file_mprotect", "file_mprotect"),
        ("ptrace_access_check", "ptrace_access_check"),
        ("socket_connect", "socket_connect"),
        ("socket_bind", "socket_bind"),
        ("socket_create", "socket_create"),
        ("file_ioctl", "file_ioctl"),
        ("inode_rename", "inode_rename"),
        ("inode_unlink", "inode_unlink"),
        ("bpf", "bpf"),
        ("task_kill", "task_kill"),
        ("kernel_read_file", "kernel_read_file"),
        ("kernel_load_data", "kernel_load_data"),
        ("task_fix_setuid", "task_fix_setuid"),
        ("userns_create", "userns_create"),
        ("inode_setattr", "inode_setattr"),
        ("path_link", "path_link"),
        ("path_symlink", "path_symlink"),
        ("key_permission", "key_permission"),
        ("mmap_file", "mmap_file"),
        ("capset", "capset"),
        ("sb_mount", "sb_mount"),
        ("shm_alloc_security", "shm_alloc_security"),
    ];

    // FRENTE 1: Registra tracepoints
    let tracepoints = [
        ("sys_enter_execve", "sys_enter_execve", "syscalls"),
        ("sched_process_exit", "sched_process_exit", "sched"),
    ];

    for (prog_name, tp_name, category) in tracepoints {
        match ebpf.program_mut(prog_name) {
            Some(prog) => {
                let prog: &mut aya::programs::TracePoint = match prog.try_into() {
                    Ok(p) => p,
                    Err(e) => {
                        warn!("Falha ao converter tracepoint {}: {}", tp_name, e);
                        continue;
                    }
                };
                if let Err(err) = prog.load() {
                    warn!("Falha ao carregar tracepoint {}: {}", tp_name, err);
                } else if let Err(err) = prog.attach(category, tp_name) {
                    warn!("Falha ao anexar tracepoint {}: {}", tp_name, err);
                } else {
                    debug!("Tracepoint anexado: {}", tp_name);
                }
            }
            None => {
                warn!("Tracepoint não encontrado no ELF: {}", prog_name);
            }
        }
    }

    // Carrega e anexa todos os hooks LSM em um loop para manter o código limpo
    for (prog_name, hook_name) in lsm_hooks {
        match ebpf.program_mut(prog_name) {
            Some(prog) => {
                let prog: &mut aya::programs::Lsm = match prog.try_into() {
                    Ok(p) => p,
                    Err(e) => {
                        warn!("Falha ao converter programa LSM {}: {}", hook_name, e);
                        continue;
                    }
                };
                let result: Result<(), aya::programs::ProgramError> = (|| {
                    prog.load(hook_name, &btf)?;
                    prog.attach()?;
                    Ok(())
                })();
                if let Err(err) = result {
                    warn!("Falha ao anexar LSM hook {}: {}", hook_name, err);
                } else {
                    debug!("LSM Hook anexado: {}", hook_name);
                }
            }
            None => {
                warn!("Programa LSM não encontrado no ELF: {}", prog_name);
            }
        }
    }

    // Após todo o carregamento de eBPF/LSM (que exigia as capabilities), e se
    // `features.cap_drop` estiver habilitado, dropa do bounding set as
    // capabilities irrelevantes — defense-in-depth: reduz o que um atacante
    // consegue escalar mesmo comprometendo o processo. Irreversível; exige root.
    if cfg.features.cap_drop {
        crate::self_defense::drop_unneeded_capabilities();
    }

    // Seccomp-bpf (defense-in-depth): aplica a allowlist de syscalls ao
    // processo TODO (TSYNC, incl. threads do tokio). Chamado APÓS o load dos
    // programas eBPF (que exigia `bpf`). `mode` seleciona dry-run (log) ou
    // enforcement (kill). Fail-open: se a instalação falhar, só loga e continua.
    if cfg.seccomp.enable {
        if let Err(e) = crate::seccomp::lock_self(cfg.seccomp.mode) {
            warn!("SELF-DEFENSE: seccomp habilitado mas não aplicado (fail-open): {e:#}");
        }
    } else {
        debug!("SELF-DEFENSE: seccomp-bpf desabilitado (cfg.seccomp.enable=false)");
    }

    let hyperscan_engine = NetScanEngine::new_net();

    let (net_tx, net_rx) = tokio::sync::mpsc::channel::<ThreatEvent>(4096);
    let (event_tx, event_rx) = tokio::sync::mpsc::channel::<ThreatEvent>(8192);

    let (block_tx, block_rx) = tokio::sync::mpsc::channel::<BlockCmd>(1024);
    let (elif_tx, elif_rx) = tokio::sync::mpsc::channel::<ScanJob>(4096);
    let (yara_tx, yara_rx) = tokio::sync::mpsc::channel::<ScanJob>(4096);

    let (lsm_tx, lsm_rx) = tokio::sync::mpsc::channel::<SignatureEvent>(4096);

    // Portão de confiança on-demand (hash+ELiF+YARA) p/ binários não-pacote.
    let (trust_tx, trust_rx) = tokio::sync::mpsc::channel::<TrustJob>(2048);
    let trust_ttl_secs = cfg.trust.scan_ttl_hours * 3600;
    let package_ttl_secs = cfg.trust.pkg_ttl_days * 24 * 3600;

    let net_events = ebpf.take_map("NET_EVENTS").context("map NET_EVENTS ausente")?;
    let lsm_events = ebpf.take_map("LSM_EVENTS").context("map LSM_EVENTS ausente")?;
    let exec_events = ebpf.take_map("EXEC_DECISION_MAP").context("map EXEC_DECISION_MAP ausente")?;

    let net_ring = RingBuf::try_from(net_events)?;
    let lsm_ring = RingBuf::try_from(lsm_events)?;
    let exec_decision_map: aya::maps::HashMap<_, ExecKey, ExecDecision> = aya::maps::HashMap::try_from(exec_events)?;
    let exec_decision_map = Arc::new(tokio::sync::Mutex::new(exec_decision_map));

    // Mapa de binários confiáveis (ExecKey -> TrustDecision com TTL) para
    // isenção de RWX/memfd no kernel. Opcional: sem o map no ELF, a isenção
    // fica desativada.
    let trusted_exec: Option<Arc<tokio::sync::Mutex<aya::maps::HashMap<MapData, ExecKey, ExecTrust>>>> =
        ebpf.take_map("TRUSTED_EXEC")
            .and_then(|m| aya::maps::HashMap::try_from(m).ok())
            .map(|m| Arc::new(tokio::sync::Mutex::new(m)));
    if trusted_exec.is_none() {
        warn!("map TRUSTED_EXEC ausente; isenção de RWX p/ binários de pacote desativada");
    }

    // Mapa de PIDs confiáveis (para filhos herdarem confiança)
    let trusted_pids: Option<Arc<tokio::sync::Mutex<aya::maps::HashMap<MapData, u32, u8>>>> =
        ebpf.take_map("TRUSTED_PID")
            .and_then(|m| aya::maps::HashMap::try_from(m).ok())
            .map(|m| Arc::new(tokio::sync::Mutex::new(m)));

    // PerCPU counters de descarte em RingBuffers (0=NET,1=LSM,2=exec,3=tp fallback).
    let drop_counts_map: Option<aya::maps::PerCpuArray<MapData, u64>> =
        ebpf.take_map("DROP_COUNTS").and_then(|m| aya::maps::PerCpuArray::try_from(m).ok());

    // Compartilhado com os readers (watchdog/diag) e o task de métricas. O Arc é
    // criado aqui para os readers conseguirem amostrar os drops na cadência da
    // janela de diag (5s), não só no ciclo de métricas (10s).
    let drop_counts_arc = Arc::new(drop_counts_map);

    // Restaura decisões (deny/allow/blocklist) persistidas do boot anterior.
    decision_engine::ensure_decisions_dir();
    match decision_engine_restore(&exec_decision_map, &block_tx).await {
        Ok(n) if n > 0 => info!("{n} decisões restauradas do boot anterior"),
        Ok(_) => {}
        Err(e) => warn!("falha ao restaurar decisões: {e:#}"),
    }

    let xdp_program: &mut Xdp = ebpf.program_mut("xdp_firewall").context("programa xdp_firewall ausente")?.try_into()?;
    xdp_program.load()?;
    xdp_program.attach(&iface, aya::programs::XdpMode::default())
        .context("failed to attach the XDP program with default mode")?;

    let blocklist_map = ebpf.take_map("BLOCKLIST").context("map BLOCKLIST ausente")?;
    let blocklist: BloomFilter<MapData, u32> = BloomFilter::try_from(blocklist_map)?;
    let flow_block_map: Option<aya::maps::HashMap<MapData, antivirus_common::FlowKey, u64>> =
        match ebpf.take_map("FLOW_BLOCK") {
            Some(m) => aya::maps::HashMap::try_from(m).ok(),
            None => {
                warn!("map FLOW_BLOCK ausente no ELF; bloqueio fino por fluxo desativado");
                None
            }
        };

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

    let db = match HashSignatureDB::load(&hash_paths) {
        Ok(d) => Some(d),
        Err(e) => {
            warn!("Falha ao carregar base de assinaturas ClamAV (continuando sem): {e:#}");
            None
        }
    };

    // Carrega as bases de dados dinâmicas (todas opcionais — modo degradado se ausentes)
    let integrity_mode = cfg.integrity.mode;
    let url_bloom = match load_urlhaus_domains("data/urls.txt", integrity_mode).await {
        Ok(b) => Some(std::sync::Arc::new(b)),
        Err(e) => {
            warn!("Falha ao carregar URLhaus (continuando sem): {e:#}");
            None
        }
    };
    let blocked_certs = match load_cscb_thumbprints("data/cscb.csv", integrity_mode).await {
        Ok(c) => Some(std::sync::Arc::new(c)),
        Err(e) => {
            warn!("Falha ao carregar CSCB (continuando sem): {e:#}");
            None
        }
    };

    // Inicializa armazenamento duravel (redb) - substitui decisions.log
    let store = if cfg.store.enabled {
        let store_path = std::path::Path::new(&cfg.store.path);
        match Store::open(store_path) {
            Ok(s) => {
                info!("Store aberto em {}", store_path.display());
                s
            }
            Err(e) => {
                warn!("Falha ao abrir store (continua sem persistencia duravel): {e}");
                Store::open(std::path::Path::new("/tmp/antivirus_fallback.redb"))
                    .expect("store fallback")
            }
        }
    } else {
        // Store desabilitado: abre em tmp para manter API, mas nao persiste nada
        Store::open(std::path::Path::new("/tmp/antivirus_disabled.redb")).expect("store disabled")
    };
    let store = Arc::new(store);

    // Restaura decisoes persistidas (pre-boot)
    match crate::store::Store::open(std::path::Path::new(&cfg.store.path)) {
        Ok(prev) => {
            let decisions = prev.load_decisions().unwrap_or_default();
            let mut restored = 0;
            for d in &decisions {
                match d {
                    Decision::BlockIP(ip) => {
                        let _ = block_tx.blocking_send(BlockCmd::Insert(*ip));
                        restored += 1;
                    }
                    Decision::BlockFlow { ip, port } => {
                        let _ = block_tx.blocking_send(BlockCmd::InsertFlow { ip: *ip, port: *port });
                        restored += 1;
                    }
                    Decision::DenyExec(key) => {
                        let mut map = exec_decision_map.lock().await;
                        let _ = decision_engine::insert_exec_decision(&mut map, *key, 2);
                        restored += 1;
                    }
                    Decision::AllowExec(key) => {
                        let mut map = exec_decision_map.lock().await;
                        let _ = decision_engine::insert_exec_decision(&mut map, *key, 1);
                        restored += 1;
                    }
                    _ => {}
                }
            }
            info!("{restored} decisoes restauradas do boot anterior");
        }
        Err(_) => info!("Sem store previo - primeira execucao ou persistencia desativada"),
    }

    let local = tokio::task::LocalSet::new();
    local.run_until(async {
        // Carrega as regras YARA COMPILADAS UMA única vez (verifica assinatura
        // ed25519 e desserializa a `.yarc`). A mesma cópia via `Arc` é passada
        // ao `trust_scan_actor` e ao `yara_actor` — desserializar em cada actor
        // DUPLICARIA a memória das regras. `None` = desabilitado/arquivo
        // ausente/inválido; os actors seguem sem YARA (degraded).
        let cfg_yara_clone = cfg_yara.clone();
        let integrity_clone = integrity_mode;
        let yara_rules = crate::yara_rules::get_rules(&cfg_yara_clone, integrity_clone).await;

        // Loader do AbuseIPDB
        tokio::spawn(async move {
            match load_abuseipdb(block_tx_abuse, integrity_mode).await {
                Ok(()) => {}
                Err(e) => log::error!(
                    "failed to load abuseipdb (integridade {integrity_mode:?}): {e:#}"
                ),
            }
        });

    tokio::spawn(blocklist_actor(blocklist, flow_block_map, block_rx));
        tokio::spawn(net_reader(net_ring, net_tx.clone(), url_bloom, drop_counts_arc.clone()));
        tokio::spawn(net_scan_actor(hyperscan_engine, net_rx, event_tx.clone()));
        tokio::spawn(lsm_reader(lsm_ring, lsm_tx.clone(), event_tx.clone(), drop_counts_arc.clone(), allowlist.clone(), cfg.policy.suspicious_ports.clone()));
        tokio::spawn(hash_actor(
            db.clone(),
            lsm_rx,
            event_tx.clone(),
            elif_tx.clone(),
            trusted_exec.clone(),
            trust_tx.clone(),
            package_ttl_secs,
        ));
        // Portão de confiança on-demand: scaneia binários não-pacote (1x por
        // TTL) e insere/renova no TRUSTED_EXEC com TTL curto.
        tokio::spawn(trust_scan_actor(
            cfg.trust.scan_on_exec,
            db.clone(),
            yara_rules.clone(),
            allowlist.clone(),
            trusted_exec.clone(),
            event_tx.clone(),
            trust_rx,
            trust_ttl_secs,
        ));
        // Backfill do TRUSTED_EXEC: cobre processos forkados (filhos do
        // Firefox etc.) e vivos no boot; re-varre a cada 60s renovando TTLs.
        tokio::spawn(trusted_exec_backfill(
            trusted_exec.clone(),
            trusted_pids.clone(),
            60,
            package_ttl_secs,
        ));
        // Re-análise periódica/aleatória: cobre bins ainda em processo de
        // verificação / não-verificados (sorteio por ciclo) e, uma vez por dia,
        // re-chaca inclusive os trusteds/verificados (detecção de tampering).
        tokio::spawn(crate::periodic_scan::periodic_reanalysis(
            db.clone(),
            event_tx.clone(),
            yara_tx.clone(),
            allowlist.clone(),
            trusted_exec.clone(),
            cfg.scan.periodic_secs,
            cfg.scan.sample_per_cycle,
            cfg.scan.daily_secs,
            cfg.scan.periodic_enabled,
        ));
        // Hidrata reputação persistida (grace de 72h sobrevive ao reboot)
        match crate::reputation::hydrate(&store, &allowlist) {
            Ok((bins, sessions)) => {
                info!("Reputacao restaurada: {} binarios, {} sessoes", bins, sessions);
            }
            Err(e) => warn!("Falha ao hidratar reputacao: {e}"),
        }
        // Flush periodico de reputacao no store
        tokio::spawn(crate::reputation::flush_periodic(store.clone(), cfg.store.flush_secs));
        tokio::spawn(elif_actor(elif_rx, event_tx.clone(), blocked_certs));
        if cfg_yara.enabled {
            local.spawn_local(async move {
                if let Err(err) = yara_actor(
                    yara_rx,
                    event_tx.clone(),
                    cfg_yara,
                    Duration::from_secs(yara_timeout),
                    yara_rules.clone(),
                ).await {
                    warn!("yara actor exited: {err}");
                }
            });
        } else {
            info!("YARA desativado via configuração.");
        }

        tokio::spawn(decision_engine(
            event_rx,
            block_tx_decision,
            exec_decision_map,
            yara_tx,
            allowlist.clone(),
            store.clone(),
        ));

        // FRENTE 3: Posture Scanner - roda a cada 5 minutos
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(300));
            loop {
                interval.tick().await;
                
                info!("🔍 Iniciando verificação de postura do sistema...");
                
                let alerts = run_posture_scan().await;
                if alerts.is_empty() {
                    info!("✅ Postura do sistema OK - Nenhuma anomalia detectada");
                } else {
                    for alert in &alerts {
                        match alert.severity {
                            AlertSeverity::Critical => warn!(
                                "🚨 POSTURA CRÍTICA [{}]: {} - {}",
                                alert.category, alert.message, alert.path
                            ),
                            AlertSeverity::Warning => warn!(
                                "⚠️ POSTURA WARNING [{}]: {} - {}",
                                alert.category, alert.message, alert.path
                            ),
                            AlertSeverity::Info => debug!(
                                "ℹ️ POSTURA INFO [{}]: {} - {}",
                                alert.category, alert.message, alert.path
                            ),
                        }
                    }
                }
            }
        });

        tokio::spawn(async move {
            // Roda a cada 5 minutos
            let mut interval = tokio::time::interval(Duration::from_secs(300));
            loop {
                interval.tick().await;
                
                let start_time = Instant::now();
                let mut pruned_pids = 0;

                // Limpa processos que já foram encerrados validando se o diretório existe
                PROCESS_TREE.retain(|pk, _| {
                    let exists = Path::new(&format!("/proc/{}", pk.pid)).exists();
                    if !exists { pruned_pids += 1; }
                    exists
                });
                // Observa as identidades (boottime/ns) no mesmo ciclo do GC: a
                // base anti-reciclagem do proc_info::safe_kill fica atualizada
                // também para processos que nunca geraram evento de exec.
                for pk in PROCESS_TREE.iter().map(|kv| *kv.key()) {
                    crate::proc_info::observe(pk.pid);
                }
                
                // Limpa mapeamentos de IP de conexões de processos que já morreram
                IP_TO_PID.retain(|_, pk| {
                    Path::new(&format!("/proc/{}", pk.pid)).exists()
                });

                debug!(
                    "GC finalizado em {:?}. PIDs removidos: {}. Tamanho atual da árvore: {}",
                    start_time.elapsed(), pruned_pids, PROCESS_TREE.len()
                );
            }
        });

        let metrics_drop_map = drop_counts_arc.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            loop {
                interval.tick().await;

                let (rdrops_net, rdrops_lsm, rdrops_exec) = if let Some(ref map) = *metrics_drop_map {
                    let s = |i: u32| -> u64 {
                        map.get(&i, 0).map(|v| v.iter().sum::<u64>()).unwrap_or(0)
                    };
                    (s(0), s(1), s(2))
                } else {
                    (0, 0, 0)
                };
                METRICS.ring_drops_net.store(rdrops_net, Ordering::Relaxed);
                METRICS.ring_drops_lsm.store(rdrops_lsm, Ordering::Relaxed);
                METRICS.ring_drops_exec.store(rdrops_exec, Ordering::Relaxed);

                info!(
                    "Metrics: net_events={} hyperscan_events={} yara_events={} block_ip={} kill_proc={} chan_blocked={} chan_dropped={} file_events={} hash_events={} elif_events={} elif_latency_ns={} ring_drops_net={} ring_drops_lsm={} ring_drops_exec={} kernel_dev_blocks={} kernel_exec_denied={} respawn_events={} kernel_rwx={} kernel_memfd={} kernel_ptrace={} kernel_c2_ports={}",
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
                    METRICS.ring_drops_net.load(Ordering::Relaxed),
                    METRICS.ring_drops_lsm.load(Ordering::Relaxed),
                    METRICS.ring_drops_exec.load(Ordering::Relaxed),
                    METRICS.kernel_dev_blocks.load(Ordering::Relaxed),
                    METRICS.kernel_exec_denied.load(Ordering::Relaxed),
                    METRICS.respawn_events.load(Ordering::Relaxed),
                    METRICS.kernel_rwx.load(Ordering::Relaxed),
                    METRICS.kernel_memfd.load(Ordering::Relaxed),
                    METRICS.kernel_ptrace.load(Ordering::Relaxed),
                    METRICS.kernel_c2_ports.load(Ordering::Relaxed),
                );

                print_memory_usage();
            }
        });

        tokio::signal::ctrl_c().await.expect("failed to listen for ctrl-c");
    }).await;

    info!("Shutting down...");

    Ok(())
}