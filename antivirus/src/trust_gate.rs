//! Portão de confiança on-demand: "desconfiar por padrão, confiar por evidência".
//!
//! O `hash_actor` envia um `TrustJob` para CADA execução de binário que o
//! gerenciador de pacotes não verifica (paths em /opt, /usr/local, /snap,
//! /home, etc.). Este actor decide, UMA vez por TTL, se o binário pode entrar
//! no `TRUSTED_EXEC` do kernel:
//!
//!   1. Hash sha256 na allowlist explícita   -> confia imediatamente.
//!   2. Hash na base ClamAV (malware)        -> NÃO confia (ScannedDirty).
//!   3. Métricas ELiF (pack/alta-entropia/minimal loader) -> NÃO confia.
//!   4. Regras YARA (qualquer match)         -> NÃO confia.
//!   5. Tudo limpo                           -> insere no TRUSTED_EXEC com TTL
//!      (default 24h), marca `ScannedClean` na reputação, e re-nova o TTL a
//!      cada execução consistente; expira se o binário parar de ser usado.
//!
//! Diretórios temporários (/tmp, /var/tmp, /dev/shm, ~/.cache) são ignоrados:
//! nunca entram no TRUSTED_EXEC por padrão. O custo do scan é 1x por binário
//! (cacheado), não por execução.
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use aya::maps::MapData;
use dashmap::DashMap;
use memmap2::Mmap;
use once_cell::sync::Lazy;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::allowlist::Allowlist;
use crate::signature_db::{HashSignatureDB, ScanContext, ScanVerdict};
use crate::system_legitimacy::{classify_path, verify, Legitimacy, TrustClass};
use crate::types::{ExecKey, ExecTrust};

/// Resultado do último scan de confiança de um binário (cache em memória).
/// Consultada pelo `verify_reason` (log de diagnóstico) e pelo próprio actor
/// para renovar o TTL sem re-hashear o arquivo.
#[derive(Debug, Clone, Copy)]
pub struct TrustScanState {
    pub clean: bool,
    pub dirty: bool,
    pub at: i64,
}

static SCAN_STATE: Lazy<DashMap<String, TrustScanState>> = Lazy::new(DashMap::new);

/// Estado persistido (em memória) do scan de um path — usado por
/// `system_legitimacy::verify_reason` no log de diagnóstico.
pub fn scan_state_of(path: &str) -> Option<TrustScanState> {
    SCAN_STATE.get(path).map(|s| *s)
}

fn set_state(path: &str, st: TrustScanState) {
    SCAN_STATE.insert(path.to_string(), st);
}

#[derive(Debug, Clone)]
pub struct TrustJob {
    pub path: String,
    pub pid: u32,
    pub uid: u32,
    pub exec_key: ExecKey,
}

/// Tamanho máximo de binário submetido ao scan de confiança.
const MAX_TRUST_BYTES: u64 = 64 * 1024 * 1024;
/// Intervalo entre re-scans do MESMO binário. Igual ao TTL padrão inserido no
/// TRUSTED_EXEC: o binário só é re-scanneado depois que a confiança expirar.
const RESCAN_AFTER_SECS: i64 = 24 * 3600;

fn epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Renova o TTL de um binário já confiado (barato: sem re-scan do arquivo).
async fn renew_kernel_trust(
    map: &Option<Arc<tokio::sync::Mutex<aya::maps::HashMap<MapData, ExecKey, ExecTrust>>>>,
    key: ExecKey,
    ttl_secs: u64,
) {
    if let Some(m) = map {
        if let Ok(mut g) = m.try_lock() {
            let _ = g.insert(key, ExecTrust::trusted(ttl_secs), 0);
        } else {
            log::debug!("TRUST_GATE: mapa TRUSTED_EXEC ocupado; renovação adiada");
        }
    }
}

pub async fn trust_scan_actor(
    enabled: bool,
    db: Option<Arc<HashSignatureDB>>,
    cfg: crate::config::YaraConfig,
    allow: Arc<Allowlist>,
    trusted_exec: Option<
        Arc<tokio::sync::Mutex<aya::maps::HashMap<MapData, ExecKey, ExecTrust>>>,
    >,
    event_tx: tokio::sync::mpsc::Sender<crate::types::ThreatEvent>,
    mut rx: mpsc::Receiver<TrustJob>,
    ttl_secs: u64,
) -> anyhow::Result<()> {
    use yara_x::{Rules, Scanner};

    // Observador mantido vivo (mesmo com o scan desativado) para drenar o
    // canal e não inflar o contador de channel_blocked do hash_actor.
    if !enabled {
        log::info!("TRUST_GATE: scan desativado ([trust] scan_on_exec=false); drenando jobs");
        while let Some(_job) = rx.recv().await {}
        return Ok(());
    }

    // Regras YARA carregadas sob demanda (pesadas), uma única vez.
    let mut rules: Option<Arc<Rules>> = None;
    let rules_path = std::path::PathBuf::from(&cfg.rules);
    let mut last_temp_log = Instant::now();

    while let Some(job) = rx.recv().await {
        if job.exec_key.inode == 0 || job.path.is_empty() {
            continue;
        }

        // Diretórios temporários: nunca confiáveis (droppers/malware correm daí).
        if classify_path(&job.path) == TrustClass::Temporary {
            if last_temp_log.elapsed().as_secs() > 5 {
                log::debug!("TRUST_GATE: ignorando caminho temporário: {}", job.path);
                last_temp_log = Instant::now();
            }
            continue;
        }

        // Defesa extra: pacote-verificado (deveria chegar aqui por vazamento)
        // nunca é re-scanneado — a verificação do pacote já vale.
        if matches!(
            verify(&job.path),
            Legitimacy::OwnedIntact | Legitimacy::Owned
        ) {
            continue;
        }

        let now = epoch();

        // Estado conhecido:
        //  - limpo e ainda vigente -> renova o TTL no kernel (uso consistente);
        //  - sujo -> os sinais negativos já foram reportados pelas outras linhas
        //    (elif/yara); não re-scanneia nem confia.
        if let Some(st) = SCAN_STATE.get(&job.path) {
            if st.clean && now.saturating_sub(st.at) < RESCAN_AFTER_SECS {
                renew_kernel_trust(&trusted_exec, job.exec_key, ttl_secs).await;
                continue;
            }
            if st.dirty {
                continue;
            }
        }

        // ---- Scan de confiança (1x por binário por TTL) ----------------------
        // Leitura por openat2(RESOLVE_NO_SYMLINKS): path com symlink/escape é
        // recusado aqui e vira evento suspeito (possível symlink-swap/TOCTOU).
        let bytes = match crate::secure_open::read_analysis(Path::new(&job.path), MAX_TRUST_BYTES) {
            Ok(Some(b)) => b,
            // Arquivo gigante/ilegível: não confia (fica desconhecido).
            Ok(None) => continue,
            Err(escaped) => {
                log::warn!("TRUST_GATE: path recusado por segurança (possível symlink-swap): {escaped}");
                let _ = event_tx.try_send(crate::types::ThreatEvent::SymlinkEscape {
                    pid: job.pid,
                    path: escaped,
                });
                continue;
            }
        };
        let sha256: [u8; 32] = Sha256::digest(&bytes).into();
        let md5: [u8; 16] = md5::compute(&bytes).into();
        let size = bytes.len() as u64;

        let mut scan_clean = true;

        // 1) Allowlist explícita (hash): confia imediatamente.
        if !allow.is_allowed_hash(&sha256) {
            // 2) Base de assinaturas ClamAV: hash conhecido = NÃO confia.
            if let Some(db) = db.as_ref() {
                let ctx = ScanContext {
                    md5: Some(md5),
                    sha1: None,
                    sha256: Some(sha256),
                    size,
                };
                if let Some(ScanVerdict::Malware { name, source }) = db.scan(&ctx).await {
                    set_state(
                        &job.path,
                        TrustScanState {
                            clean: false,
                            dirty: true,
                            at: now,
                        },
                    );
                    crate::reputation::mark_scanned(&job.path, false, now);
                    log::warn!(
                        "TRUST_GATE: {} -> ScannedDirty (signature {name} @ {source}); mantido não-confiável",
                        job.path
                    );
                    continue;
                }
            }

            // 3) Pré-filtragem agressiva (sempre roda): amostra barata + sinais
            //    que corroboram/contradizem as métricas ELiF. Não é gate isolado
            //    (UPX/alta entropia podem ser legítimos); só marca dirty quando o
            //    sinal for forte — e ajuda o ELiF/YARA a confirmar.
            if scan_clean {
                match crate::prefilter::analyze_path(Path::new(&job.path)) {
                    Err(escaped) => {
                        // Path recusado por conter symlink / tentar escapar da
                        // base: provável tentativa de escape (symlink swap).
                        // Pula a análise confiável deste arquivo e loga como
                        // evento suspeito no threat_engine.
                        log::warn!("TRUST_GATE: path recusado por segurança (possível symlink-swap): {escaped}");
                        let _ = event_tx.try_send(crate::types::ThreatEvent::SymlinkEscape {
                            pid: job.pid,
                            path: escaped,
                        });
                        continue;
                    }
                    Ok(None) => {}
                    Ok(Some(pf)) => {
                        use crate::prefilter::Flag as PF;
                        let strong = pf.entropy_bits >= 7.5 && pf.nul_density < 0.2;
                        if pf.flags.contains(&PF::Packed) || strong {
                            scan_clean = false;
                            log::warn!(
                                "TRUST_GATE: {} -> ScannedDirty (prefilter: entropy={:.1} nul={:.2} flags={:?})",
                                job.path, pf.entropy_bits, pf.nul_density, pf.flags
                            );
                        }
                    }
                }
            }

            // 4) Métricas ELiF (pack / entropia / minimal loader).
            match crate::binary_analysis::extract_features(Path::new(&job.path)) {
                Err(escaped) => {
                    log::warn!("TRUST_GATE: path recusado por segurança (possível symlink-swap) ao analisar ELiF: {escaped}");
                    let _ = event_tx.try_send(crate::types::ThreatEvent::SymlinkEscape {
                        pid: job.pid,
                        path: escaped,
                    });
                    continue;
                }
                Ok(Some(f)) => {
                    if f.packed
                        || f.rx_high_entropy
                        || f.text_high_entropy
                        || f.minimal_loader
                        || f.no_libc_but_syscalls
                    {
                        scan_clean = false;
                        log::warn!(
                            "TRUST_GATE: {} -> ScannedDirty (ELiF: packed={} rx_hi={} text_hi={} minimal={} no_libc_syscalls={})",
                            job.path, f.packed, f.rx_high_entropy, f.text_high_entropy,
                            f.minimal_loader, f.no_libc_but_syscalls
                        );
                    }
                }
                Ok(None) => {}
            }

            // 5) YARA: qualquer match = NÃO confia.
            if scan_clean && cfg.enabled {
                if rules.is_none() {
                    match tokio::fs::read(&rules_path).await {
                        Ok(b) => match Rules::deserialize(&b) {
                            Ok(r) => {
                                rules = Some(Arc::new(r));
                                log::info!(
                                    "TRUST_GATE: regras YARA carregadas on-demand ({:?})",
                                    rules_path
                                );
                            }
                            Err(e) => {
                                log::warn!("TRUST_GATE: falha ao desserializar regras YARA: {e}")
                            }
                        },
                        Err(e) => {
                            log::warn!(
                                "TRUST_GATE: falha ao ler regras YARA {:?}: {e}; sem YARA no gate",
                                rules_path
                            );
                        }
                    }
                }
                if let Some(rs) = rules.as_ref() {
                    let opened = match crate::secure_open::open_read_analysis(Path::new(&job.path)) {
                        crate::secure_open::OpenGuard::Ok(f) => Some(f),
                        crate::secure_open::OpenGuard::Io => None,
                        crate::secure_open::OpenGuard::Escape { path } => {
                            // Path trocado entre o hash e o mmap (symlink-swap):
                            // recusado, vira evento suspeito.
                            log::warn!("TRUST_GATE: path recusado por segurança (possível symlink-swap) ao mapear p/ YARA: {path}");
                            let _ = event_tx.try_send(crate::types::ThreatEvent::SymlinkEscape {
                                pid: job.pid,
                                path,
                            });
                            continue;
                        }
                    };
                    if let Some(file) = opened {
                        // SAFETY: mmap somente-leitura de arquivo regular já aberto.
                        if let Ok(mmap) = unsafe { Mmap::map(&file) } {
                            let mut scanner = Scanner::new(rs.as_ref());
                            match scanner.scan(&mmap) {
                                Ok(res) => {
                                    if res.matching_rules().count() > 0 {
                                        scan_clean = false;
                                        let names: Vec<&str> = res
                                            .matching_rules()
                                            .map(|r| r.identifier())
                                            .collect();
                                        log::warn!(
                                            "TRUST_GATE: {} -> ScannedDirty (YARA: {names:?})",
                                            job.path
                                        );
                                    }
                                }
                                Err(e) => {
                                    log::debug!("TRUST_GATE: YARA scan falhou para {}: {e}", job.path)
                                }
                            }
                        }
                    }
                }
            }
        }

        // ---- Registra o veredito ---------------------------------------------
        set_state(
            &job.path,
            TrustScanState {
                clean: scan_clean,
                dirty: !scan_clean,
                at: now,
            },
        );
        crate::reputation::mark_scanned(&job.path, scan_clean, now);

        if scan_clean {
            if let Some(m) = trusted_exec.as_ref() {
                let mut g = m.lock().await;
                let _ = g.insert(job.exec_key, ExecTrust::trusted(ttl_secs), 0);
            }
            log::info!(
                "TRUST_GATE: {} -> ScannedClean (hash+ELiF+YARA limpos); confiado por {}s",
                job.path, ttl_secs
            );
        } else {
            log::warn!(
                "TRUST_GATE: {} -> ScannedDirty; mantido não-confiável (fora do TRUSTED_EXEC)",
                job.path
            );
        }
    }

    Ok(())
}