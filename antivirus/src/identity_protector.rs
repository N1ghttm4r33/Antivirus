use tracing::{warn, debug};

use crate::allowlist::Allowlist;

/// Categorias de dados sensíveis protegidas
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensitiveCategory {
    Browser,      // Chrome, Firefox, Brave, Opera
    Crypto,       // SSH, GPG, Keyrings, Wallets
    Session,      // Discord, Steam, Lutris
    Hardware,     // Input devices, Webcams, GPU
}

impl SensitiveCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            SensitiveCategory::Browser => "Browser",
            SensitiveCategory::Crypto => "Crypto/Vault",
            SensitiveCategory::Session => "Session/Gaming",
            SensitiveCategory::Hardware => "Hardware",
        }
    }
}

/// Verifica se um path pertence a uma categoria sensível.
///
/// Este passou a ser apenas **classificador**: decide a categoria para fins de
/// auditoria/scoring, mas NÃO é mais o portão de liberação. A liberação agora é
/// dinâmica (dono do dado + legitimidade do binário + reputação), então usar um
/// navegador novo / repo não-oficial não exige recompilar nem listar nomes.
pub fn classify_sensitive_path(path: &str) -> Option<SensitiveCategory> {
    let path_lower = path.to_lowercase();

    // Navegadores
    if path_lower.contains("/.config/google-chrome")
        || path_lower.contains("/.mozilla")
        || path_lower.contains("/bravesoftware")
        || path_lower.contains("/opera")
        || path_lower.contains("/librewolf")
        || path_lower.contains("/.config/zen")
        || path_lower.contains("/.config/vivaldi")
        || path_lower.contains("/chromium")
        || path_lower.contains("/.config/microsoft-edge")
    {
        return Some(SensitiveCategory::Browser);
    }

    // Crypto e Cofres
    if path_lower.contains("/.ssh")
        || path_lower.contains("/.gnupg")
        || path_lower.contains("/.local/share/keyrings")
        || path_lower.contains("/.config/bitwarden")
        || path_lower.contains("/.bitcoin")
        || path_lower.contains("/monero")
        || path_lower.contains("/.ethereum")
    {
        return Some(SensitiveCategory::Crypto);
    }

    // Sessões e Jogos
    if path_lower.contains("/.config/discord")
        || path_lower.contains("/.steam")
        || path_lower.contains("/lutris")
        || path_lower.contains("/.config/teams")
    {
        return Some(SensitiveCategory::Session);
    }

    // Hardware Sensível.
    // NOTA: `/dev/dri` (GPU render — /dev/dri/card*, /dev/dri/renderD*) é acesso
    // ROTINEIRO de browser/compositor (Wayland/X11), jogos e apps gráficos; não
    // há como distinguir render legítimo de abuso no nível do path, então NÃO é
    // escalado como categoria sensível — senão Firefox/browser gera falso
    // positivo ("ACESSO BLOQUEADO") em todo frame renderizado na GPU.
    // Ficam escalados os vetores realmente privados: keylogger (input/hidraw/
    // usb-hid) e webcam/mic (video/snd).
    if path_lower.starts_with("/dev/input")
        || path_lower.starts_with("/dev/video")
        || path_lower.starts_with("/dev/hidraw")
        || path_lower.starts_with("/dev/usb/hid")
        || path_lower.starts_with("/dev/snd/")
    {
        return Some(SensitiveCategory::Hardware);
    }

    None
}

// ---------------------------------------------------------------------------
// Confiança dinâmica (híbrido C)
//
// A decisão de liberar o acesso a dados sensíveis não depende de lista fixa de
// `comm`. É derivada em runtime:
//   1. DONO: o dado sensível pertence a um UID; só quem roda com esse UID (ou
//      root) pode acessá-lo. Acesso cruzado entre usuários => `Block`.
//   2. REPUTAÇÃO do binário (`reputation`): pacote-owned íntegro / hash na
//      allowlist / path system / assinatura => `Trusted`; senão, baseline
//      temporal do usuário decide entre `Trusted` e `Probation`.
//   3. MULTI-CATEGORIA (padrão stealer): tocar várias categorias sensíveis em
//      janela curta puxa para `ManualReview` (reforça, não bloqueia o dono).
// Os detalhes de sinais/ponderação ficam em `reputation.rs`.
// ---------------------------------------------------------------------------

fn exe_path(pid: u32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

/// Verdadeira posse do arquivo: segue o caminho até o ancestral existente mais
/// próximo (o arquivo pode não existir ainda, ex.: criação de `.tmp`), e devolve
/// o UID dono. Usado para detectar ACESSO CRUZADO entre usuários locais.
fn path_owner_uid(path: &str) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    let mut p = std::path::Path::new(path).to_path_buf();
    loop {
        match std::fs::metadata(&p) {
            Ok(md) => return Some(md.uid()),
            Err(_) => {
                if !p.pop() {
                    return None;
                }
            }
        }
    }
}

/// Resolve a decisão de acesso a dados sensíveis.
pub fn process_file_open_event(
    pid: u32,
    uid: u32,
    path: &str,
    allow: &Allowlist,
) -> Option<FileAccessDecision> {
    let category = classify_sensitive_path(path)?;

    // Root e o próprio agente sempre têm acesso.
    if uid == 0 || pid == std::process::id() {
        return Some(FileAccessDecision::Allow);
    }

    // 1) DONO: o dado pertence a um UID; bloquear acesso cruzado entre usuários.
    let owner = path_owner_uid(path);
    let owned_by_self = owner.map_or(true, |o| o == uid);
    if !owned_by_self {
        warn!(
            "🚨 ACESSO CRUZADO (dados de outro usuário): PID {} (UID={}) tentou acessar {} na categoria {}",
            pid,
            uid,
            path,
            category.as_str()
        );
        return Some(FileAccessDecision::Block {
            pid,
            category,
            path: path.to_string(),
        });
    }

    // 2/3/4) Dados do PRÓPRIO usuário: avaliação por reputação do binário.
    let Some(exe) = exe_path(pid) else {
        // processo encerrado/sem caminho → não conseguimos verificar; falha aberta
        // para o próprio dono (AllowWatch) para não quebrar o uso legítimo.
        return Some(FileAccessDecision::AllowWatch {
            pid,
            category,
            path: path.to_string(),
        });
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    crate::reputation::record_benign(uid, &exe, category, now);
    let multi_cat = crate::reputation::is_multi_category(&exe, now);
    let level = crate::reputation::decide(&exe, uid, allow, multi_cat);

    match level {
        crate::reputation::TrustLevel::Trusted => {
            debug!(
                "✅ Acesso autorizado (dono + binário {exe} Trusted): PID {} acessou {} ({})",
                pid,
                path,
                category.as_str()
            );
            Some(FileAccessDecision::Allow)
        }
        crate::reputation::TrustLevel::Probation
        | crate::reputation::TrustLevel::ManualReview => {
            debug!(
                "👀 Acesso do próprio dono, binário {exe} em {:?} (watch/scoring): PID {} acessou {} ({})",
                level,
                pid,
                path,
                category.as_str()
            );
            Some(FileAccessDecision::AllowWatch {
                pid,
                category,
                path: path.to_string(),
            })
        }
        crate::reputation::TrustLevel::Blocked => {
            // Nunca emitido pelo engine para o dono; mantido por integralidade do enum.
            Some(FileAccessDecision::AllowWatch {
                pid,
                category,
                path: path.to_string(),
            })
        }
    }
}

#[derive(Debug, Clone)]
pub enum FileAccessDecision {
    /// Totalmente confiável: segue o fluxo normal (hashing sem scoring).
    Allow,
    /// Do próprio dono, mas binário ainda não-verificado: permite o acesso, mas
    /// é pontuado (scoring) para o decision_engine pesar o comportamento.
    AllowWatch {
        pid: u32,
        category: SensitiveCategory,
        path: String,
    },
    /// Acesso cruzado/outro dono: bloqueia o fluxo normal e pontua alto.
    Block {
        pid: u32,
        category: SensitiveCategory,
        path: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_browser_patterns() {
        assert_eq!(
            classify_sensitive_path("/home/u/.mozilla/firefox/x/cookies.sqlite"),
            Some(SensitiveCategory::Browser)
        );
        assert_eq!(
            classify_sensitive_path("/home/u/.config/librewolf/profiles/p"),
            Some(SensitiveCategory::Browser)
        );
        assert_eq!(
            classify_sensitive_path("/home/u/.ssh/id_rsa"),
            Some(SensitiveCategory::Crypto)
        );
        assert_eq!(classify_sensitive_path("/home/u/Documents/x.txt"), None);
    }

    #[test]
    fn classify_recognizes_extra_paths() {
        assert_eq!(
            classify_sensitive_path("/home/u/.config/vivaldi/Default/Cookies"),
            Some(SensitiveCategory::Browser)
        );
        assert_eq!(
            classify_sensitive_path("/home/u/.local/share/keyrings/login.keyring"),
            Some(SensitiveCategory::Crypto)
        );
        assert_eq!(
            classify_sensitive_path("/dev/input/event3"),
            Some(SensitiveCategory::Hardware)
        );
    }

    #[test]
    fn path_owner_walks_up_to_existing_ancestor() {
        // O ponto é não retornar erro; deve achar algum dono do ancestral mais
        // próximo existente (ex.: /definitivamente/... eventualmente cai em /).
        let owner = path_owner_uid("/definitivamente/inexistente/nao-existe/arquivo.tmp");
        assert!(owner.is_some());
    }
}