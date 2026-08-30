use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use sha2::Digest;

use crate::{
    BlockCmd, Decision, ExecDecision, ExecKey, PROCESS_TREE, ThreatEvent, METRICS,
};
use crate::security::{freeze_process, quarantine_file, setup_cgroup_jail};
use crate::store::Store;

const MAX_IP_CACHE: usize = 50_000;
const MAX_FILE_CACHE: usize = 2048;
const FILE_TTL: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone)]
pub struct DecisionCache {
    pub ip: HashMap<u32, (Decision, Instant)>,
    pub file: HashMap<[u8; 32], (Decision, Instant)>,
}

#[derive(Clone)]
pub enum CacheKey {
    IP(u32),
    File([u8; 32]),
}

impl DecisionCache {
    pub fn should_skip(&mut self, key: CacheKey) -> Option<Decision> {
        let now = Instant::now();
        let ttl = Duration::from_secs(300);

        match key {
            CacheKey::IP(ip) => self
                .ip
                .get(&ip)
                .filter(|(_, t)| now.duration_since(*t) < ttl)
                .map(|(d, _)| d.clone()),
            CacheKey::File(hash) => self
                .file
                .get(&hash)
                .filter(|(_, t)| now.duration_since(*t) < ttl)
                .map(|(d, _)| d.clone()),
        }
    }
}

pub fn evict_lru(map: &mut HashMap<u32, (Decision, Instant)>) {
    if map.len() <= MAX_IP_CACHE {
        return;
    }

    if let Some((oldest_ip, _)) = map
        .iter()
        .min_by_key(|(_, (_, t))| *t)
        .map(|(ip, v)| (*ip, v.clone()))
    {
        map.remove(&oldest_ip);
    }
}

pub fn evict_lru_file(cache: &mut HashMap<[u8; 32], (Decision, Instant)>) {
    let now = Instant::now();
    cache.retain(|_, (_, ts)| now.duration_since(*ts) < FILE_TTL);

    if cache.len() <= MAX_FILE_CACHE {
        return;
    }

    let mut entries: Vec<_> = cache.iter().map(|(k, (_, ts))| (*k, *ts)).collect();
    entries.sort_by_key(|(_, ts)| *ts);

    let excess = cache.len() - MAX_FILE_CACHE;
    for (key, _) in entries.into_iter().take(excess) {
        cache.remove(&key);
    }
}

pub fn get_inherited_score(child: antivirus_common::ProcessKey, scores: &HashMap<crate::ScoreKey, crate::ThreatScore>) -> f32 {
    let mut current = child;
    let mut inherited_score = 0.0;
    let mut depth = 1;

    // Caminha na árvore de processos usando a identidade composta
    // (ns, pid, start) — protege contra PID-reuse e namespace confusion:
    // um PID reciclado NÃO resolve para o mesmo nó pai.
    while depth <= 3 {
        if let Some(ppid_ref) = PROCESS_TREE.get(&current) {
            let ppid = *ppid_ref;
            if let Some(parent_score) = scores.get(&crate::ScoreKey::Process(ppid)) {
                inherited_score += parent_score.total() * (0.5_f32.powi(depth));
            }
            if ppid == current {
                break; // guarda contra ciclos
            }
            current = ppid;
            depth += 1;
        } else {
            break;
        }
    }

    inherited_score
}

const DECISIONS_LOG_PATH: &str = "/var/lib/antivirus/decisions.log";

/// Garante que o diretório do log de decisões existe. Sem isso o `persist()`
/// falhava com ENOENT silenciosamente (o `/var/lib/antivirus` nunca era
/// criado) e NENHUMA decisão sobrevivia a um reboot.
pub fn ensure_decisions_dir() {
    if let Some(dir) = std::path::Path::new(DECISIONS_LOG_PATH).parent() {
        if let Err(e) = std::fs::create_dir_all(dir) {
            log::warn!("falha ao criar {}: {e}", dir.display());
        }
    }
}

pub async fn persist(decision: &Decision) -> anyhow::Result<()> {
    let mut f = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(DECISIONS_LOG_PATH)
        .await?;

    let line = serde_json::to_string(decision)?;
    f.write_all(line.as_bytes()).await?;
    f.write_all(b"\n").await?;
    Ok(())
}

/// Restaura as decisões persistentes (`decisions.log`) após um reboot:
/// - `DenyExec`/`AllowExec` são reinseridas em `EXEC_DECISION_MAP`;
/// - `BlockIP` é reenviada ao `blocklist_actor`.
/// Assim malware/IPs bloqueados continuam bloqueados sem nova detecção.
pub async fn restore_from_disk(
    exec_map: &Arc<tokio::sync::Mutex<aya::maps::HashMap<aya::maps::MapData, ExecKey, ExecDecision>>>,
    block_tx: &tokio::sync::mpsc::Sender<BlockCmd>,
) -> anyhow::Result<usize> {
    let content = match std::fs::read_to_string(DECISIONS_LOG_PATH) {
        Ok(c) => c,
        Err(_) => return Ok(0), // primeira execução ou arquivo limpo
    };

    let mut restored = 0usize;
    for line in content.lines().rev().take(10_000) {
        if line.trim().is_empty() {
            continue;
        }
        // Parse tolerante: entradas corrompidas são puladas.
        let Ok(d) = serde_json::from_str::<Decision>(line) else {
            continue;
        };
        match d {
            Decision::DenyExec(key) => {
                // O deny restaurado recebe TTL reduzido (1h, não 24h): após um
                // reboot não é possível comparar ktime (monotônico) com o
                // wall-clock gravado, e re-anudar 24h viraria ban permanente
                // de binário em kill falso-positivo.
                let mut map = exec_map.lock().await;
                let _ = insert_exec_decision_with_ttl(&mut map, key, 2, 60);
                restored += 1;
            }
            Decision::AllowExec(key) => {
                let mut map = exec_map.lock().await;
                let _ = insert_exec_decision(&mut map, key, 1);
                restored += 1;
            }
            Decision::BlockIP(ip) => {
                let _ = block_tx.send(BlockCmd::Insert(ip)).await;
                restored += 1;
            }
            Decision::BlockFlow { ip, port } => {
                let _ = block_tx.send(BlockCmd::InsertFlow { ip, port }).await;
                restored += 1;
            }
            _ => {} // kill/freeze/quarantine não são ações idempotentes
        }
    }

    if restored > 0 {
        log::info!("restauradas {restored} decisões do boot anterior ({DECISIONS_LOG_PATH})");
    }
    Ok(restored)
}

pub fn insert_exec_decision(
    map: &mut aya::maps::HashMap<aya::maps::MapData, ExecKey, ExecDecision>,
    exec_key: ExecKey,
    verdict: u8,
) -> anyhow::Result<()> {
    let ttl_min = match verdict {
        2 => 24 * 60,
        1 => 60,
        _ => return Ok(()),
    };
    insert_exec_decision_with_ttl(map, exec_key, verdict, ttl_min)
}

/// Insere uma decisão com TTL em MINUTOS (a partir de agora). O ktime do
/// kernel é monotônico; aqui usamos a diferença relativa (agora + ttl), que
/// é o mesmo padrão do `insert_exec_decision` original.
pub fn insert_exec_decision_with_ttl(
    map: &mut aya::maps::HashMap<aya::maps::MapData, ExecKey, ExecDecision>,
    exec_key: ExecKey,
    verdict: u8,
    ttl_minutes: u64,
) -> anyhow::Result<()> {
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos() as u64;

    let ttl_ns = ttl_minutes.saturating_mul(60).saturating_mul(1_000_000_000);

    let entry = ExecDecision {
        verdict,
        expires_at: now_ns + ttl_ns,
    };

    map.insert(exec_key, entry, 0)?;
    Ok(())
}

/// Verifica se o evento está na allowlist (paths/hashes conhecidos como
/// confiáveis). Evita punir binários e arquivos legítimos do sistema.
fn event_allowed(event: &ThreatEvent, allow: &crate::allowlist::Allowlist) -> bool {
    match event {
        ThreatEvent::FileExec { path_hash, .. } | ThreatEvent::FileAccess { path_hash, .. } => {
            allow.is_allowed_hash(path_hash)
        }
        ThreatEvent::ElifBinary { scan_job, .. } => allow.is_allowed_path(&scan_job.path),
        ThreatEvent::HashMatch { path, .. } if !path.is_empty() => allow.is_allowed_path(path),
        ThreatEvent::CertificateBlacklisted { path, .. } => allow.is_allowed_path(path),
        _ => false,
    }
}

/// Constrói o `ExecKey` do binário em execução de um PID (via /proc/<pid>/exe),
/// usando a mesma formulação do hook `bprm_check_security` no kernel
/// (inode/dev/size/mtime). Public: também alimenta o backfill do
/// TRUSTED_EXEC (processos forkados nunca geram evento de exec no kernel).
pub fn exec_key_of_pid(pid: u32) -> Option<ExecKey> {
    use std::os::unix::fs::MetadataExt;
    let exe = format!("/proc/{pid}/exe");
    let target = std::fs::read_link(&exe).ok();
    target.as_ref()?; // processo morto/sem permissão → sem key
    let md = std::fs::metadata(&exe).ok()?;
    Some(ExecKey {
        inode: md.ino(),
        dev: md.dev(),
        size: md.size(),
        mtime: md.mtime().max(0) as u64,
    })
}

pub async fn decision_engine(
    mut rx: tokio::sync::mpsc::Receiver<ThreatEvent>,
    block_tx: tokio::sync::mpsc::Sender<BlockCmd>,
    exec_map: Arc<tokio::sync::Mutex<aya::maps::HashMap<aya::maps::MapData, ExecKey, ExecDecision>>>,
    yara_tx: tokio::sync::mpsc::Sender<crate::ScanJob>,
    allowlist: Arc<crate::allowlist::Allowlist>,
    store: Arc<Store>,
) -> anyhow::Result<()> {
    if let Err(e) = setup_cgroup_jail().await {
        log::warn!("Aviso: Falha ao configurar Cgroup Jail, congelamento não funcionará: {}", e);
    }

    let mut scores: HashMap<crate::ScoreKey, crate::ThreatScore> = HashMap::new();
    let mut cache = DecisionCache {
        ip: HashMap::new(),
        file: HashMap::new(),
    };

    let lief_tx = yara_tx.clone();

    // Watchdog/anti-respawn: registro de binários mortos (ExecKey → nº de
    // kills e instante do primeiro). O kernel já nega respawn deles
    // sincronamente (bprm_check_security → EXEC_DECISION_MAP); cada tentativa
    // negada chega como ThreatEvent::ExecDenied e conta aqui.
    let mut killed: HashMap<ExecKey, (u32, Instant)> = HashMap::new();

    while let Some(event) = rx.recv().await {
        // ---- Watchdog: binário MORTO tentou renascer (deny veio do kernel).
        if let ThreatEvent::ExecDenied { pid, exec_key, .. } = &event {
            let kills = {
                let entry = killed.entry(*exec_key).and_modify(|(n, _)| *n += 1).or_insert((1, Instant::now()));
                entry.0
            };
            if kills >= 2 {
                METRICS.respawn_events.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let ppid = PROCESS_TREE.get(&crate::proc_info::observe(*pid)).map(|v| *v);
                log::error!(
                    "🚨 WATCHDOG DETECTADO: binário (inode={} dev={}) renasceu {}x após kill — escalando resposta (ppid={:?})",
                    exec_key.inode, exec_key.dev, kills, ppid.map(|p| p.pid)
                );
                if let Some(ppid) = ppid {
                    if ppid.pid != std::process::id() && ppid.pid > 1 {
                        crate::proc_info::safe_kill(ppid.pid);
                        log::warn!(" pai {} morto: respawn loop cortado na origem", ppid.pid);
                        if let Some(pkey) = exec_key_of_pid(ppid.pid) {
                            let mut map = exec_map.lock().await;
                            let _ = insert_exec_decision(&mut map, pkey, 2);
                            drop(map);
                            let _ = store.save_decision(&Decision::DenyExec(pkey));
                        }
                    }
                }
            }
            continue;
        }
        // ---- Anti-wipe: o kernel já negou; evento é só confirmação/auditoria.
        if let ThreatEvent::DevWriteBlocked { pid, .. } = &event {
            log::warn!("🚨 anti-wipe: PID {} impedido pelo kernel de escrever em block device", pid);
            continue;
        }
        let cache_key = match &event {
            ThreatEvent::Net { src_ip, .. } => Some(CacheKey::IP(*src_ip)),
            ThreatEvent::HyperscanNet(ev) => Some(CacheKey::IP(ev.src_ip)),
            ThreatEvent::FileExec { path_hash, .. } | ThreatEvent::FileAccess { path_hash, .. } => Some(CacheKey::File(*path_hash)),
            ThreatEvent::YaraMatch { file_hash, .. } | ThreatEvent::HashMatch { file_hash, .. } => Some(CacheKey::File(*file_hash)),
            ThreatEvent::ElifBinary { scan_job, .. } => {
                let mut hasher = sha2::Sha256::new();
                hasher.update(scan_job.path.as_bytes());
                Some(CacheKey::File(hasher.finalize().into()))
            }
            _ => None,
        };

        let mut cached_decision = None;
        if let Some(ck) = cache_key {
            cached_decision = cache.should_skip(ck);
        }

        let decision = if let Some(d) = cached_decision {
            Some(d)
        } else {
            let key = event.resolve_key();
            let inherited_score = match &key {
                crate::ScoreKey::Process(pk) => get_inherited_score(*pk, &scores),
                _ => 0.0,
            };
            let score = scores.entry(key).or_insert_with(|| crate::ThreatScore {
                net: 0.0,
                file: 0.0,
                yara: 0.0,
                hyperscan: 0.0,
                hash: 0.0,
                elif: 0.0,
                hyperscan_state: None,
                last_update: Instant::now(),
            });

            crate::types::decay(score);
            crate::threat_engine::decide(&event, score, inherited_score, lief_tx.clone())
        };

        if let Some(d) = decision {
            if event_allowed(&event, &allowlist) {
                log::info!("evento na allowlist; decisão punitiva suprimida: {d:?}");
                continue;
            }
            METRICS.decisions_block_ip.fetch_add(matches!(d, Decision::BlockIP(_)) as u64, std::sync::atomic::Ordering::Relaxed);
            METRICS.decisions_kill_proc.fetch_add(matches!(d, Decision::KillProcess(_)) as u64, std::sync::atomic::Ordering::Relaxed);

            let _ = store.save_decision(&d);

            match d {
                Decision::DenyExec(exec_key) => {
                    let mut map = exec_map.lock().await;
                    let _ = insert_exec_decision(&mut map, exec_key, 2);
                }
                Decision::AllowExec(exec_key) => {
                    let mut map = exec_map.lock().await;
                    let _ = insert_exec_decision(&mut map, exec_key, 1);
                }
                Decision::BlockIP(ip) => {
                    let _ = block_tx.blocking_send(BlockCmd::Insert(ip));
                    cache.ip.insert(ip, (d.clone(), Instant::now()));
                    evict_lru(&mut cache.ip);
                }
                Decision::BlockFlow { ip, port } => {
                    let _ = block_tx.blocking_send(BlockCmd::InsertFlow { ip, port });
                    cache.ip.insert(ip, (d.clone(), Instant::now()));
                    evict_lru(&mut cache.ip);
                }
                Decision::KillProcess(pid) => {
                    if pid as u32 == std::process::id() {
                        log::warn!("EVITADO auto-kill do agente (PID {pid})");
                    } else {
                        // Kill com proteção anti-reciclagem: aborta se o PID
                        // mudou de encarnação (boottime divergente) desde a
                        // observação — evita matar processo inocente que reusou
                        // o PID. Sem observação prévia, mantém o comportamento.
                        crate::proc_info::safe_kill(pid as u32);
                        // Anti-respawn (watchdog): coloca o binário morto em
                        // quarentena SÍNCRONA no kernel (deny 24h no
                        // EXEC_DECISION_MAP + persistência) e registra para o
                        // detector de respawn escalar se ele renascer.
                        if let Some(key) = exec_key_of_pid(pid as u32) {
                            {
                                let mut map = exec_map.lock().await;
                                let _ = insert_exec_decision(&mut map, key, 2);
                            }
                            let _ = store.save_decision(&Decision::DenyExec(key));
                            killed.entry(key)
                                .and_modify(|(n, _)| *n += 1)
                                .or_insert((1, Instant::now()));
                        }
                    }
                }
                Decision::FreezeProcess(pid) => {
                    if pid as u32 == std::process::id() {
                        log::warn!("EVITADO auto-freeze do agente (PID {pid})");
                    } else {
                        let _ = freeze_process(pid).await;
                    }
                }
                Decision::QuarantineFile { path, hash } => {
                    if let Err(e) = quarantine_file(&path, &hash).await {
                        log::warn!("Falha ao mover arquivo {} para quarentena: {}", path, e);
                    } else {
                        cache.file.insert(hash, (Decision::QuarantineFile { path, hash }, Instant::now()));
                        evict_lru_file(&mut cache.file);
                    }
                }
                _ => {}
            }
        }
    }

    Ok(())
}
