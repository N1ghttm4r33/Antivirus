//! Re-análise periódica (e aleatória) de binários em execução.
//!
//! O pipeline normal (hash → ELiF → YARA) só roda na PRIMEIRA execução de cada
//! binário por sessão, e o YARA só é disparado quando há score ELIF suspeito o
//! bastante (`threat_engine::decide`). Isso deixa duas lacunas:
//!
//!   1. Binários ainda "em processo de verificação" (não-pacote, recém-vistos,
//!      ou cujo scan on-demand ainda não rodou) podem nunca receber YARA/ELiF
//!      completo se não gerarem score alto.
//!   2. Binários JA confiados (pacote-verificado / trust limpo) nunca são
//!      re-checados, então uma troca de binário (tampering) pós-verificação
//!      passa despercebida.
//!
//! Este actor cobre os dois, sem esperar score/threshold:
//!
//!   - **Periodicamente** (default 60s), varre `/proc/*/exe`, filtra os bins
//!     NÃO-verificados / em-processo e sorteia um subconjunto aleatório a cada
//!     ciclo, reencaminhando-os ao hash (assinatura), ELiF e YARA.
//!   - **Uma vez por dia** (default), faz varredura COMPLETA incluindo os
//!     trusteds/verificados, revalidando o checksum de pacote (`verify`) e
//!     re-rodando hash/ELiF/YARA para pegar binário trocado/modificado.
//!
//! O custo é limitado por amostragem e cadência de cada ciclo; nada aqui
//! bloqueia processos (apenas alimenta o decision_engine com evidência).

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use aya::maps::MapData;
use dashmap::DashSet;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::allowlist::Allowlist;
use crate::signature_db::{HashSignatureDB, ScanContext, ScanVerdict};
use crate::system_legitimacy::Legitimacy;
use crate::types::{ExecKey, ExecTrust, ThreatEvent};

/// Intervalo (s) entre ciclos de varredura dos bins não-verificados.
const DEFAULT_PERIOD_SECS: u64 = 60;
/// Intervalo (s) da varredura completa diária (inclui trusteds).
const DEFAULT_DAILY_SECS: u64 = 24 * 3600;

/// Faz um sorteio (índice) usando o relógio como "aleatoriedade" barata —
/// suficiente para amostragem não-viesada de verificação, sem dependência de RNG.
/// Não repete candidatos dentro do mesmo sorteio.
fn pick(candidates: &[String], salt: u64, sample: usize) -> Vec<String> {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let sample = sample.max(1);
    let mut out = Vec::new();
    let mut h = DefaultHasher::new();
    salt.hash(&mut h);
    Instant::now().elapsed().as_nanos().hash(&mut h);
    let mut seed = h.finish();
    let mut pool: Vec<String> = candidates.to_vec();
    for _ in 0..sample.min(pool.len()) {
        if pool.is_empty() {
            break;
        }
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let idx = (seed as usize) % pool.len();
        out.push(pool.swap_remove(idx));
    }
    out
}

/// Coleta os paths de todos os executáveis vivos em `/proc/*/exe`.
fn live_executables() -> Vec<String> {
    let mut out = Vec::new();
    let dir = match std::fs::read_dir("/proc") {
        Ok(d) => d,
        Err(_) => return out,
    };
    for entry in dir.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.bytes().all(|b| b.is_ascii_digit()) || name.is_empty() {
            continue;
        }
        let exe_link = format!("/proc/{name}/exe");
        // /proc/<pid>/exe é um symlink OBRIGATÓRIO para o binário real; aqui
        // usamos readlink (não secure_open) pois procfs com openat2+NO_SYMLINKS
        // rejeita o próprio link. O alvo resolve para um path absoluto de disco
        // que, quando lido via secure_open, é protegido contra swap.
        let Ok(target) = std::fs::read_link(&exe_link) else {
            continue;
        };
        let p = target.to_string_lossy().into_owned();
        if !p.is_empty() {
            out.push(p);
        }
    }
    out
}

fn build_job(path: &Path) -> Option<crate::ScanJob> {
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::metadata(path).ok()?;
    if !md.is_file() {
        return None;
    }
    Some(crate::ScanJob {
        path: path.display().to_string(),
        pid: 0, // proveniência via re-análise: sem PID associado
        uid: 0,
        exec_key: ExecKey {
            inode: md.ino(),
            dev: md.dev(),
            size: md.size(),
            mtime: md.mtime().max(0) as u64,
        },
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn periodic_reanalysis(
    db: Option<Arc<HashSignatureDB>>,
    event_tx: mpsc::Sender<ThreatEvent>,
    yara_tx: mpsc::Sender<crate::ScanJob>,
    allow: Arc<Allowlist>,
    trusted_exec: Option<Arc<tokio::sync::Mutex<aya::maps::HashMap<MapData, ExecKey, ExecTrust>>>>,
    period_secs: u64,
    sample_per_cycle: usize,
    daily_secs: u64,
    enabled: bool,
) -> anyhow::Result<()> {
    if !enabled {
        log::info!("PERIODIC_SCAN: desativado pela configuração; actor encerrado");
        return Ok(());
    }

    // Dedup global por path (uma re-análise por sessão do agente).
    let all_scanned: DashSet<String> = DashSet::new();
    let mut last_daily = Instant::now();
    let mut salt: u64 = 0x9e3779b97f4a7c15 ^ (Instant::now().elapsed().as_nanos() as u64);
    let period = if period_secs > 0 { period_secs } else { DEFAULT_PERIOD_SECS };
    let daily = if daily_secs > 0 { daily_secs } else { DEFAULT_DAILY_SECS };
    let sample = sample_per_cycle.max(1);

    // Insere um path no TRUSTED_EXEC caso a re-análise confirme que é confiável
    // (pacote-verificado / na allowlist), com TTL de pacote.
    async fn ensure_trusted(
        trusted_exec: &Option<Arc<tokio::sync::Mutex<aya::maps::HashMap<MapData, ExecKey, ExecTrust>>>>,
        job: &crate::ScanJob,
        trusted: bool,
    ) {
        if !trusted || job.exec_key.inode == 0 {
            return;
        }
        if let Some(t) = trusted_exec {
            if let Ok(mut g) = t.try_lock() {
                let _ = g.insert(job.exec_key, ExecTrust::trusted(7 * 24 * 3600), 0);
            }
        }
    }

    // Roda o conjunto de análises (hash-assinatura + ELIF + YARA) num path.
    // `full` = inclui trusteds também (varredura diária).
    async fn analyze_one(
        job: &crate::ScanJob,
        db: &Option<Arc<HashSignatureDB>>,
        event_tx: &mpsc::Sender<ThreatEvent>,
        yara_tx: &mpsc::Sender<crate::ScanJob>,
        allow: &Allowlist,
        trusted_exec: &Option<Arc<tokio::sync::Mutex<aya::maps::HashMap<MapData, ExecKey, ExecTrust>>>>,
        full: bool,
    ) {
        let path = &job.path;
        let p = Path::new(path);

        // Legitimidade de pacote: se íntegro, é trusted; se tampered, sinaliza.
        let legit = crate::system_legitimacy::verify(path);
        let pkg_trusted = matches!(legit, Legitimacy::OwnedIntact | Legitimacy::Owned);
        if let Legitimacy::OwnedTampered = legit {
            log::warn!(
                "PERIODIC_SCAN: TAMPERING em binário de pacote ({}): checksum divergiu",
                path
            );
            let _ = event_tx
                .try_send(ThreatEvent::SymlinkEscape {
                    pid: 0,
                    path: path.to_string(),
                });
            return;
        }

        // Leitura SEGURA do arquivo (openat2 + RESOLVE_NO_SYMLINKS).
        let bytes = match crate::secure_open::read_analysis(p, u64::MAX) {
            Ok(Some(b)) => b,
            // Recusado (symlink/escape/inacessível): sem análise confiável.
            _ => return,
        };

        let sha256: [u8; 32] = Sha256::digest(&bytes).into();
        let md5: [u8; 16] = md5::compute(&bytes).into();
        let size = bytes.len() as u64;
        let hash_clean = allow.is_allowed_hash(&sha256);

        // 1) Hash na base de assinaturas => malware.
        if let Some(d) = db.as_ref() {
            let ctx = ScanContext {
                md5: Some(md5),
                sha1: None,
                sha256: Some(sha256),
                size,
            };
            if let Some(ScanVerdict::Malware { name, source }) = d.scan(&ctx).await {
                log::warn!(
                    "PERIODIC_SCAN: {} -> Malware (signature {name} @ {source})",
                    path
                );
                let _ = event_tx
                    .try_send(ThreatEvent::HashMatch {
                        pid: 0,
                        uid: 0,
                        verdict: ScanVerdict::Malware { name, source },
                        exec_key: job.exec_key,
                        file_hash: sha256,
                        path: path.clone(),
                    });
                return;
            }
        }

        if hash_clean || pkg_trusted {
            // Confia (allowlist hash ou pacote íntegro) e garante no kernel.
            ensure_trusted(trusted_exec, job, true).await;
        }

        // 2) ELiF (análise estrutural) — sempre, independente de score.
        if let Ok(Some(features)) = crate::binary_analysis::extract_features(p) {
            let _ = event_tx
                .try_send(ThreatEvent::ElifBinary {
                    scan_job: job.clone(),
                    elif: features,
                });
            // 3) YARA — implícito no decision_engine para ELiF suspeito, mas
            //    pedimos EXPLICITAMENTE para garantir cobertura periódica mesmo
            //    sem score alto (é o objetivo da re-análise).
            let _ = yara_tx.try_send(job.clone());
        }

        // Varredura diária: loga os bins íntegros que voltaram a passar.
        if full {
            log::debug!(
                "PERIODIC_SCAN (diário): {} revalidado (pkg_trusted={} hash_clean={})",
                path,
                pkg_trusted,
                hash_clean
            );
        }
    }

    log::info!(
        "PERIODIC_SCAN start: period={period}s, sample/cycle={sample}, daily_sweep={daily}s"
    );

    let mut interval = tokio::time::interval(std::time::Duration::from_secs(period));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        interval.tick().await;
        let now = Instant::now();
        let do_daily = now.duration_since(last_daily) >= std::time::Duration::from_secs(daily);
        if do_daily {
            last_daily = now;
        }

        let live = live_executables();
        salt = salt.wrapping_add(live.len() as u64).wrapping_add(1);

        // ----- Candidatos da passada periódica: NÃO-verificados / em-processo.
        let mut candidates: Vec<String> = Vec::new();
        for p in &live {
            if p.starts_with("/proc/") || p.is_empty() {
                continue;
            }
            // Não inclui pacote-verificado (cuidado deles é a varredura diária).
            // `is_owned` é um lookup barato em hashmap (não lê o arquivo).
            if crate::system_legitimacy::is_owned(p) {
                continue;
            }
            // Não re-analisa o que já foi completamente re-scanneado na sessão.
            if all_scanned.contains(p.as_str()) {
                continue;
            }
            candidates.push(p.clone());
        }

        let sampled = pick(&candidates, salt, sample);
        for path in sampled {
            let p = Path::new(&path);
            let Some(job) = build_job(p) else { continue };
            all_scanned.insert(path);
            analyze_one(
                &job,
                &db,
                &event_tx,
                &yara_tx,
                &allow,
                &trusted_exec,
                false,
            )
            .await;
        }

        // ----- Varredura diária completa: inclui trusteds/pacote-verificado.
        if do_daily {
            let mut checked = 0usize;
            for p in &live {
                if p.starts_with("/proc/") || p.is_empty() {
                    continue;
                }
                let Some(job) = build_job(Path::new(p)) else { continue };
                analyze_one(
                    &job,
                    &db,
                    &event_tx,
                    &yara_tx,
                    &allow,
                    &trusted_exec,
                    true,
                )
                .await;
                checked += 1;
            }
            log::info!("PERIODIC_SCAN: varredura diária completa ({checked} bins vivos)");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn str_vec(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn pick_respects_sample_limit() {
        let cands = str_vec(&["/a", "/b", "/c", "/d", "/e", "/f", "/g", "/h", "/i", "/j"]);
        for salt in 0..100u64 {
            let out = pick(&cands, salt, 4);
            assert!(out.len() <= 4, "len {} excede sample", out.len());
            for p in &out {
                assert!(cands.contains(p), "candidato fora da pool: {p}");
            }
        }
    }

    #[test]
    fn pick_does_not_repeat_within_cycle() {
        let cands = str_vec(&["/a", "/b", "/c", "/d", "/e"]);
        for salt in 0..200u64 {
            let out = pick(&cands, salt, 5);
            let uniq: std::collections::HashSet<&String> = out.iter().collect();
            assert_eq!(uniq.len(), out.len(), "repetiu candidato no mesmo ciclo");
        }
    }

    #[test]
    fn pick_sample_greater_than_pool_returns_whole_pool() {
        let cands = str_vec(&["/a", "/b"]);
        let out = pick(&cands, 42, 10);
        assert_eq!(out.len(), 2);
    }
}
