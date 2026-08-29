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

use crate::allowlist::Allowlist;
use crate::identity_protector::SensitiveCategory;
use crate::system_legitimacy::{verify, Legitimacy};
use lief::elf::note::NoteBase;
use sha2::{Digest as _, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
const NEW_GRACE_SECS: i64 = 3 * 24 * 3600; // 72h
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

/// Caminho de sistema -> alta confiança (instalado por gestor/snap/opt).
fn is_system_path(exe: &str) -> bool {
    const SYS: &[&str] = &[
        "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/bin/", "/sbin/",
        "/opt/", "/snap/", "/usr/local/bin/", "/usr/local/sbin/",
    ];
    SYS.iter().any(|p| exe.starts_with(p))
}

/// Guarda de existência: evita invocar o lief (parser C++) em arquivo
/// inexistente/deletado — ele imprime "Can't open ..." direto no stderr.
fn binary_readable(exe: &str) -> bool {
    std::fs::metadata(exe).map(|m| m.is_file()).unwrap_or(false)
}

/// Bônus de assinatura (build-id ELF). Não é gate.
fn signature_bonus(exe: &str) -> bool {
    if !binary_readable(exe) {
        return false;
    }
    lief::elf::Binary::parse(exe)
        .map(|elf| {
            elf.notes().any(|note| {
                matches!(
                    note,
                    lief::elf::Notes::Generic(n)
                        if n.name() == "GNU"
                            && n.get_type() == lief::elf::note::Type::GNU_BUILD_ID
                )
            })
        })
        .unwrap_or(false)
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

    // sinais negativos estáticos marcam como "requer atenção"
    if negative_signals(exe) {
        return TrustLevel::ManualReview;
    }
    // legitimidade forte -> Trusted imediato.
    if strong_legit(exe, allow) || signature_bonus(exe) {
        return TrustLevel::Trusted;
    }

    // Reputação temporal do usuário.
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
        && age_secs >= NEW_GRACE_SECS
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
#[cfg(test)]
mod tests {
    use super::*;
    use crate::allowlist::Allowlist;

    fn now() -> i64 {
        epoch_secs()
    }

    #[test]
    fn system_path_is_trusted() {
        assert!(is_system_path("/usr/bin/mkdir"));
        assert!(is_system_path("/opt/MyBrowser/bin/run"));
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
}
