//! Motor de reputação de binários por evidência (não por contagem ingênua).
//!
//! Substitui o modelo "confia após N usos" por avaliação ponderada de sinais:
//!
//!   - Legitimidade forte: pacote-owned íntegro (dpkg/Arch/RPM), hash sha256 na
//!     allowlist, ou caminho de sistema (`/usr/bin`, `/opt`, `/snap`, ...).
//!   - Assinatura (via `lief`/build-id ELF): bônus, nunca gate.
//!   - Baseline temporal do usuário: binário do dono sobe de `Probation` para
//!     `Trusted` só após várias sessões (dias), sem taint e com acesso benigno
//!     consistente. Recém-visto (< grace) nunca promove.
//!   - Sinais negativos: empacotado/alta-entropia e interação multi-categoria
//!     sensível em janela curta (padrão de stealer de credenciais).
//!   - Nunca bloqueia o próprio dono por reputação: nível baixo => `Probation`
//!     (permitido + pontuado). `Blocked` é só acesso cruzado entre UIDs.
use once_cell::sync::Lazy;
use dashmap::DashMap;
use std::path::Path;
use std::sync::Arc;

use crate::allowlist::Allowlist;
use crate::identity_protector::SensitiveCategory;
use crate::system_legitimacy::{classify_path, verify, Legitimacy, TrustClass};
use sha2::{Digest as _, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum TrustLevel {
    /// Confiável (pacote / hash / path system / estabelecido no baseline).
    Trusted,
    /// Do dono, ainda em avaliação: permitido, mas pontuado suave.
    Probation,
    /// Requer atenção (multi-cat / sinais negativos): não bloqueia o dono.
    ManualReview,
    /// Acesso cruzado entre usuários (único caso que bloqueia).
    Blocked,
}

/// Timestamps por categoria (índice = variante) para janela multi-categoria.
#[derive(Debug, Clone)]
struct CatTimestamps([i64; 4]);

impl CatTimestamps {
    fn new() -> Self {
        Self([0; 4])
    }
    fn idx(c: &SensitiveCategory) -> usize {
        match c {
            SensitiveCategory::Browser => 0,
            SensitiveCategory::Crypto => 1,
            SensitiveCategory::Session => 2,
            SensitiveCategory::Hardware => 3,
        }
    }
    fn touch(&mut self, c: &SensitiveCategory, now: i64) {
        self.0[Self::idx(c)] = now;
    }
    /// qtd de categorias distintas na janela, excluindo a atual.
    fn distinct_recent(&self, now: i64, window: i64, exclude: SensitiveCategory) -> usize {
        self.0
            .iter()
            .enumerate()
            .filter(|(i, t)| {
                **t > 0 && now.saturating_sub(**t) <= window && *i != Self::idx(&exclude)
            })
            .count()
    }
}

/// Janela de grace antes de promover (não auto-confia em baixado hoje).
/// Valor padrão 7 dias; sobrescrito uma vez no boot a partir de `[trust]`
/// `grace_hours` (ver `set_grace_secs`).
const DEFAULT_NEW_GRACE_SECS: i64 = 7 * 24 * 3600;
static NEW_GRACE_SECS: std::sync::atomic::AtomicI64 =
    std::sync::atomic::AtomicI64::new(DEFAULT_NEW_GRACE_SECS);

/// Define a janela de grace (segundos), chamada no boot a partir do config.
pub fn set_grace_secs(secs: i64) {
    NEW_GRACE_SECS.store(secs.max(60), std::sync::atomic::Ordering::Relaxed);
}

fn grace_secs() -> i64 {
    NEW_GRACE_SECS.load(std::sync::atomic::Ordering::Relaxed)
}
/// Sessões (dias distintos) necessárias para promoção.
const PROMOTE_MIN_SESSIONS: i32 = 3;
/// Acessos benignos mínimos para promoção.
const PROMOTE_MIN_ACCESSES: u32 = 10;
/// Janela (segundos) em que tocar múltiplas categorias sensíveis é suspeito.
const MULTI_CAT_WINDOW: i64 = 60;
/// Categorias simultâneas (fora a atual) que marcariam taint.
const MULTI_CAT_TAINT: usize = 2;
/// Teto de entradas antes de limpar.
const CACHE_CAP: usize = 32_768;

#[derive(Debug, Clone)]
pub struct BinReputation {
    pub exe: String,
    pub count_seen: u32,
    pub first_seen: i64,
    pub last_seen: i64,
    pub benign_accesses: u32,
    pub tainted: bool,
    pub cats: CatTimestamps,
    /// Passou no scan on-demand (hash + ELiF + YARA) — pré-requisito para
    /// qualquer promoção de binário em /home, /opt, /snap, /usr/local.
    pub scanned_clean: bool,
    /// Falhou (ou foi sinalizado) em algum scan — bloqueia promoção.
    pub scanned_dirty: bool,
    pub scanned_at: i64,
}

impl BinReputation {
    fn new(exe: String, now: i64) -> Self {
        Self {
            exe,
            count_seen: 1,
            first_seen: now,
            last_seen: now,
            benign_accesses: 0,
            tainted: false,
            cats: CatTimestamps::new(),
            scanned_clean: false,
            scanned_dirty: false,
            scanned_at: 0,
        }
    }
}

pub struct ReputationEngine {
    /// exe -> reputação (chave = caminho real do binário).
    bins: DashMap<String, BinReputation>,
    /// uid -> (exe -> último dia de observação).
    user_sessions: DashMap<u32, DashMap<String, i64>>,
}

static ENGINE: Lazy<ReputationEngine> = Lazy::new(|| ReputationEngine {
    bins: DashMap::new(),
    user_sessions: DashMap::new(),
});

fn epoch_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn day_index(now: i64) -> i64 {
    now / 86400
}

/// Caminho de sistema (core do SO) -> alta confiança. Antes `/opt`, `/snap` e
/// `/usr/local` eram incluídos (instalação manual) — agora são tratados como
/// "pode ser legítimo OU malware" e exigem scan on-demand antes de confiar:
/// pacotes .deb/.snap/scripts de terceiros frequentemente caem aí.
fn is_system_path(exe: &str) -> bool {
    crate::system_legitimacy::is_core_system_path(exe)
}

/// Guarda de existência: evita invocar o lief (parser C++) em arquivo
/// inexistente/deletado — ele imprime "Can't open ..." direto no stderr.
fn binary_readable(exe: &str) -> bool {
    std::fs::metadata(exe).map(|m| m.is_file()).unwrap_or(false)
}
/// Sinais negativos de um binário (pack / rx-entropy / minimal loader), cacheado.
fn negative_signals(exe: &str) -> bool {
    if !binary_readable(exe) {
        return false;
    }
    static NEG_CACHE: Lazy<DashMap<String, bool>> = Lazy::new(DashMap::new);
    if let Some(c) = NEG_CACHE.get(exe) {
        return *c;
    }
    let neg = crate::binary_analysis::extract_features(Path::new(exe))
        .ok()
        .flatten()
        .map(|f| {
            f.packed
                || f.rx_high_entropy
                || f.text_high_entropy
                || f.minimal_loader
                || f.no_libc_but_syscalls
        })
        .unwrap_or(false);
    if NEG_CACHE.len() > CACHE_CAP {
        NEG_CACHE.clear();
    }
    NEG_CACHE.insert(exe.to_string(), neg);
    neg
}

/// Legitimidade estática forte (pacote / hash allowlist / path system).
fn strong_legit(exe: &str, allow: &Allowlist) -> bool {
    if is_system_path(exe) {
        return true;
    }
    match verify(exe) {
        Legitimacy::OwnedIntact | Legitimacy::Owned => true,
        Legitimacy::OwnedTampered => false,
        Legitimacy::Unknown => std::fs::read(exe)
            .map(|bytes| {
                let h: [u8; 32] = Sha256::digest(&bytes).into();
                allow.is_allowed_hash(&h)
            })
            .unwrap_or(false),
    }
}

/// Alimenta o baseline a cada acesso a dado sensível. Chamado pelo runtime.
pub fn record_access(uid: u32, exe: &str, category: SensitiveCategory, now: i64) {
    if ENGINE.bins.len() > CACHE_CAP {
        ENGINE.bins.clear();
        ENGINE.user_sessions.clear();
    }

    let mut entry = ENGINE
        .bins
        .entry(exe.to_string())
        .or_insert_with(|| BinReputation::new(exe.to_string(), now));
    entry.last_seen = now;
    entry.count_seen += 1;
    entry.cats.touch(&category, now);

    let day = day_index(now);
    {
        let sessions = ENGINE.user_sessions.entry(uid).or_default();
        let prev = sessions.get(exe).map(|v| *v).unwrap_or(0);
        if prev < day {
            sessions.insert(exe.to_string(), day);
        }
    }
}

/// Marca o binário como visto em acesso benigno (acumula p/ promoção).
pub fn record_benign(uid: u32, exe: &str, category: SensitiveCategory, now: i64) {
    record_access(uid, exe, category, now);
    // incrementa contador benigno (garante que a entrada existe via record_access)
    if let Some(mut e) = ENGINE.bins.get_mut(exe) {
        e.benign_accesses += 1;
    }
}

/// Registra o resultado de um scan on-demand de confiança (trust_gate).
/// `scanned_dirty` vence `scanned_clean`: binário já sinalizado não volta a
/// promover automaticamente sem um novo scan limpo.
pub fn mark_scanned(exe: &str, clean: bool, now: i64) {
    let mut entry = ENGINE
        .bins
        .entry(exe.to_string())
        .or_insert_with(|| BinReputation::new(exe.to_string(), now));
    entry.scanned_at = now;
    if clean {
        entry.scanned_clean = true;
        // um scan limpo recente zera o flag de sujo anterior
        entry.scanned_dirty = false;
    } else {
        entry.scanned_dirty = true;
    }
}

/// `true` se o binário passou no scan de confiança e esse scan ainda vale.
pub fn scanned_clean(exe: &str) -> bool {
    ENGINE
        .bins
        .get(exe)
        .map(|b| b.scanned_clean && !b.scanned_dirty)
        .unwrap_or(false)
}

/// `true` se o binário tocou várias categorias sensíveis distintas na janela
/// curta — sinal clássico de stealer de credenciais (cookies+chaves+sessão).
pub fn is_multi_category(exe: &str, now: i64) -> bool {
    let Some(bin) = ENGINE.bins.get(exe) else {
        return false;
    };
    // Conta categorias vivas na janela; exige MULTI_CAT_TAINT+1 (ex.: 3+).
    bin.cats
        .0
        .iter()
        .filter(|t| **t > 0 && now.saturating_sub(**t) <= MULTI_CAT_WINDOW)
        .count()
        >= MULTI_CAT_TAINT + 1
}

/// Reavalia o nível do binário dado as evidências.
fn reassess(exe: &str, uid: u32, allow: &Allowlist) -> TrustLevel {
    let now = epoch_secs();
    let Some(entry) = ENGINE.bins.get(exe) else {
        return TrustLevel::Probation;
    };

    let class = classify_path(exe);

    // sinais negativos estáticos (pack / rx-entropy / minimal loader): um
    // binário de PACOTE verificado não é renegado por métricas do ELF (ELF
    // empacotado com UPX é comum em apps comerciais legítimos), mas qualquer
    // outro em /home//opt//tmp com essas métricas exige atenção.
    let pkg_owned = matches!(
        verify(exe),
        Legitimacy::OwnedIntact | Legitimacy::Owned
    );
    if !pkg_owned && negative_signals(exe) {
        return TrustLevel::ManualReview;
    }

    // 1) Legitimidade forte (pacote verificado / core do sistema / allowlist).
    if strong_legit(exe, allow) {
        return TrustLevel::Trusted;
    }

    // 2) Diretórios temporários: nunca confiáveis (droppers e malware correm de
    //    /tmp//var/tmp//dev/shm/ e ~/.cache). Mesmo um scan limpo não promove.
    if class == TrustClass::Temporary {
        return TrustLevel::ManualReview;
    }

    // 3) Sem scan de confiança limpo, NINGUÉM promove automaticamente —
    //    nem /home, nem /opt//usr/local//snap (pode ser malware). Sujo =>
    //    ManualReview; sem evidência => Probation (permitido, sob observação).
    if !entry.scanned_clean || entry.scanned_dirty {
        if entry.scanned_dirty {
            return TrustLevel::ManualReview;
        }
        return TrustLevel::Probation;
    }

    // 4) Baseline temporal do usuário (grace 72h + sessões distintas + acessos
    //    benignos) — segunda camada, sempre APÓS o scan limpo.
    let sessions = ENGINE
        .user_sessions
        .get(&uid)
        .and_then(|s| s.get(exe).map(|v| *v))
        .map(|last_day| {
            let first = entry.first_seen / 86400;
            (last_day - first).max(0) as i32 + 1
        })
        .unwrap_or(0);

    let age_secs = now - entry.first_seen;
    if !entry.tainted
        && age_secs >= grace_secs()
        && sessions >= PROMOTE_MIN_SESSIONS
        && entry.benign_accesses >= PROMOTE_MIN_ACCESSES
    {
        TrustLevel::Trusted
    } else {
        TrustLevel::Probation
    }
}

/// Ponto de entrada: nível de confiança para acesso a dado do próprio dono.
/// `multi_cat` é pré-calculado pelo runtime (3+ categorias distintas na janela).
pub fn decide(exe: &str, uid: u32, allow: &Allowlist, multi_cat: bool) -> TrustLevel {
    if multi_cat {
        return TrustLevel::ManualReview;
    }
    reassess(exe, uid, allow)
}

// ---------------------------------------------------------------------------
// Persistência (redb): hidratação + flush periódico
// ---------------------------------------------------------------------------

/// Hidrata o ENGINE a partir do store no boot.
/// - Reputações persistidas viram entradas vivas do `bins`.
/// - Sessões persistidas (uid,exe -> dia) alimentam `user_sessions`.
/// - Retorna o nº de binários restaurados (para logging).
pub fn hydrate(
    store: &crate::store::Store,
    allow: &Allowlist,
) -> anyhow::Result<(usize, usize)> {
    let reputations = store.load_reputations().unwrap_or_default();
    let sessions = store.load_sessions().unwrap_or_default();

    let mut bins_restored = 0usize;

    for (exe, data) in reputations {
        // Só re-hidrata binários que ainda são legítimos: evita restaurar
        // reputação de binário que foi deletado/modificado desde então.
        if !matches!(
            verify(&exe),
            Legitimacy::OwnedIntact | Legitimacy::Owned
        ) && !is_system_path(&exe)
            && !strong_legit(&exe, allow)
        {
            continue;
        }

        let mut entry = BinReputation::new(exe.clone(), data.first_seen);
        entry.count_seen = data.count_seen;
        entry.last_seen = data.last_seen;
        entry.benign_accesses = data.benign_accesses;
        entry.tainted = data.tainted;
        entry.scanned_clean = data.scanned_clean;
        entry.scanned_dirty = data.scanned_dirty;
        entry.scanned_at = data.scanned_at;
        ENGINE.bins.insert(exe, entry);
        bins_restored += 1;
    }

    let mut sessions_restored = 0usize;
    for (uid, exe, day) in sessions {
        ENGINE
            .user_sessions
            .entry(uid)
            .or_default()
            .insert(exe, day);
        sessions_restored += 1;
    }

    Ok((bins_restored, sessions_restored))
}

/// Task de flush periódico: serializa reputação + sessões no store.
/// Roda em background e dorme `intervalo` segundos entre ciclos.
pub async fn flush_periodic(
    store: Arc<crate::store::Store>,
    intervalo: u64,
) {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(intervalo));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        interval.tick().await;

        let mut written = 0usize;
        for kv in ENGINE.bins.iter() {
            let (exe, rep) = (kv.key(), kv.value());
            let data = crate::store::ReputationData {
                count_seen: rep.count_seen,
                first_seen: rep.first_seen,
                last_seen: rep.last_seen,
                benign_accesses: rep.benign_accesses,
                tainted: rep.tainted,
                scanned_clean: rep.scanned_clean,
                scanned_dirty: rep.scanned_dirty,
                scanned_at: rep.scanned_at,
                level: decide(rep.exe.as_str(), 0, &Allowlist::new(), false),
            };
            if store.save_reputation(exe, &data).is_ok() {
                written += 1;
            }
        }

        // Sessões
        for uid_kv in ENGINE.user_sessions.iter() {
            let uid = *uid_kv.key();
            for exe_kv in uid_kv.value().iter() {
                let (exe, day) = (exe_kv.key(), *exe_kv.value());
                let _ = store.save_session(uid, exe, day);
            }
        }

        log::debug!("Store flush: {} reputacoes serializadas", written);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::allowlist::Allowlist;

    fn now() -> i64 {
        epoch_secs()
    }

    #[test]
    fn system_core_is_trusted_but_manual_dirs_are_not() {
        // core do SO: auto-confiança (path).
        assert!(is_system_path("/usr/bin/mkdir"));
        assert!(is_system_path("/bin/ls"));
        // instalação manual (pode ser malware): NÃO é mais auto-confiavel.
        assert!(!is_system_path("/opt/MyBrowser/bin/run"));
        assert!(!is_system_path("/snap/firefox/1234/usr/bin/firefox"));
        assert!(!is_system_path("/usr/local/bin/my-tool"));
        assert!(!is_system_path("/home/u/bin/my-tool"));
        assert!(!is_system_path("/tmp/curl-tool"));
    }

    #[test]
    fn recent_binary_is_not_promoted_despite_repeats() {
        let t = now();
        let exe = "/home/u/Downloads/sus-tool";
        let allow = Allowlist::new();
        // muitos acessos no mesmo dia não promovem (grace < 72h)
        for _ in 0..20 {
            record_benign(1000, exe, SensitiveCategory::Browser, t);
            record_benign(1000, exe, SensitiveCategory::Crypto, t);
        }
        assert_eq!(decide(exe, 1000, &allow, false), TrustLevel::Probation);
    }

    #[test]
    fn multi_category_marks_manual_review() {
        let t = now();
        let exe = "/tmp/stealer-3cat";
        let allow = Allowlist::new();
        record_benign(1000, exe, SensitiveCategory::Browser, t);
        record_benign(1000, exe, SensitiveCategory::Crypto, t);
        record_benign(1000, exe, SensitiveCategory::Session, t);
        assert!(is_multi_category(exe, t));
        assert_eq!(decide(exe, 1000, &allow, true), TrustLevel::ManualReview);
    }

    #[test]
    fn manual_install_requires_scan_before_promotion() {
        let t = now();
        let exe = "/opt/some-app/bin/run";
        let allow = Allowlist::new();
        // baseline completo (9 dias, acima do grace de 7d) SEM scan: não promove —
        // /opt pode ser malware.
        for i in 0..9i64 {
            let day_t = t - (8 - i) * 86400;
            record_benign(1000, exe, SensitiveCategory::Browser, day_t);
            record_benign(1000, exe, SensitiveCategory::Crypto, day_t);
        }
        assert_eq!(decide(exe, 1000, &allow, false), TrustLevel::Probation);
        // Após scan limpo + baseline: promove (grace 7d já cumprida).
        mark_scanned(exe, true, t);
        assert_eq!(decide(exe, 1000, &allow, false), TrustLevel::Trusted);
    }

    #[test]
    fn temp_dir_never_promotes_even_scanned() {
        let t = now();
        let exe = "/tmp/clean-looking-tool";
        let allow = Allowlist::new();
        for i in 0..5i64 {
            record_benign(1000, exe, SensitiveCategory::Browser, t - (4 - i) * 86400);
        }
        mark_scanned(exe, true, t);
        assert_eq!(decide(exe, 1000, &allow, false), TrustLevel::ManualReview);
    }

    #[test]
    fn scanned_dirty_blocks_promotion() {
        let t = now();
        let exe = "/home/u/Downloads/sus-tool";
        let allow = Allowlist::new();
        for i in 0..5i64 {
            record_benign(1000, exe, SensitiveCategory::Browser, t - (4 - i) * 86400);
        }
        mark_scanned(exe, false, t);
        assert_eq!(decide(exe, 1000, &allow, false), TrustLevel::ManualReview);
    }
}
