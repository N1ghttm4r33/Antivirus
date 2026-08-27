use tracing::{warn, debug};

/// Categorias de dados sensíveis protegidas
#[derive(Debug, Clone, Copy)]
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

/// Verifica se um path pertence a uma categoria sensível
pub fn classify_sensitive_path(path: &str) -> Option<SensitiveCategory> {
    let path_lower = path.to_lowercase();

    // Navegadores
    if path_lower.contains("/.config/google-chrome")
        || path_lower.contains("/.mozilla")
        || path_lower.contains("/bravesoftware")
        || path_lower.contains("/opera")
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

    // Hardware Sensível
    if path_lower.starts_with("/dev/input")
        || path_lower.starts_with("/dev/video")
        || path_lower.starts_with("/dev/dri")
        || path_lower.starts_with("/dev/hidraw")
        || path_lower.starts_with("/dev/usb/hid")
    {
        return Some(SensitiveCategory::Hardware);
    }

    None
}

/// Verifica se um processo é confiável para acessar dados sensíveis
pub fn is_trusted_process(pid: u32, uid: u32, category: SensitiveCategory) -> bool {
    // Root sempre é confiável
    if uid == 0 {
        return true;
    }

    // O próprio agente é confiável
    if pid == std::process::id() {
        return true;
    }

    // Lista de processos confiáveis por categoria
    match category {
        SensitiveCategory::Browser => {
            // O próprio navegador pode acessar seus próprios dados
            if let Ok(comm) = std::fs::read_to_string(format!("/proc/{}/comm", pid)) {
                let comm = comm.trim().to_lowercase();
                return comm.contains("chrome")
                    || comm.contains("firefox")
                    || comm.contains("brave")
                    || comm.contains("opera");
            }
        }
        SensitiveCategory::Hardware => {
            // Processos de vídeo/áudio do sistema são confiáveis
            if let Ok(comm) = std::fs::read_to_string(format!("/proc/{}/comm", pid)) {
                let comm = comm.trim().to_lowercase();
                return comm.contains("pipewire")
                    || comm.contains("pulseaudio")
                    || comm.contains("gdm")
                    || comm.contains("lightdm");
            }
        }
        _ => {}
    }

    false
}

/// Processa um evento de file_open e decide se deve bloquear
pub fn process_file_open_event(
    pid: u32,
    uid: u32,
    path: &str,
) -> Option<FileAccessDecision> {
    let category = classify_sensitive_path(path)?;

    if !is_trusted_process(pid, uid, category) {
        warn!(
            "🚨 ACESSO NÃO AUTORIZADO: PID {} (UID={}) tentou acessar {} na categoria {}",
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

    debug!(
        "✅ Acesso autorizado: PID {} acessou {} ({})",
        pid,
        path,
        category.as_str()
    );

    Some(FileAccessDecision::Allow)
}

#[derive(Debug, Clone)]
pub enum FileAccessDecision {
    Allow,
    Block {
        pid: u32,
        category: SensitiveCategory,
        path: String,
    },
}