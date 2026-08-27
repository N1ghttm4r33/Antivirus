//! Verificação de legitimidade de binários via base de dados do gerenciador
//! de pacotes do sistema (dpkg/apt no Debian/Ubuntu; rpm em Fedora/SUSE).
//!
//! Um binário cujo caminho é "owned" por um pacote e cujo md5 bate com o
//! registrado em `/var/lib/dpkg/info/*.md5sums` é considerado **legítimo e
//! intocado** — alimenta a allowlist automaticamente. Um caminho owned cujo
//! md5 NÃO bate indica **tampering** (score alto).
use once_cell::sync::Lazy;
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Legitimacy {
    /// Caminho não pertence a nenhum pacote conhecido.
    Unknown,
    /// Pertence a um pacote e o conteúdo está intacto (md5 confere).
    OwnedIntact,
    /// Pertence a um pacote mas o conteúdo foi modificado — possível tampering.
    OwnedTampered,
}

struct PkgDb {
    /// path normalizado -> md5 esperado (hex minúsculo)
    checksums: HashMap<String, String>,
}

static PKG_DB: Lazy<Option<PkgDb>> = Lazy::new(load_dpkg_db);

const DPKG_INFO_DIR: &str = "/var/lib/dpkg/info";

fn load_dpkg_db() -> Option<PkgDb> {
    let dir = Path::new(DPKG_INFO_DIR);
    if !dir.is_dir() {
        log::info!("dpkg indisponível ({DPKG_INFO_DIR}); verificação de legitimidade por pacotes desativada");
        return None;
    }

    let mut checksums = HashMap::new();
    let mut files = match std::fs::read_dir(dir) {
        Ok(f) => f,
        Err(e) => {
            log::warn!("falha ao listar {DPKG_INFO_DIR}: {e}");
            return None;
        }
    };

    while let Some(entry) = files.next() {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        // Só os arquivos *.md5sums contêm "md5  path".
        if !name.ends_with(".md5sums") {
            continue;
        }
        let content = match std::fs::read_to_string(entry.path()) {
            Ok(c) => c,
            Err(_) => continue,
        };
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            // formato: "<md5hex>  /caminho/absoluto"
            let mut parts = line.splitn(2, char::is_whitespace);
            let (Some(md5_hex), Some(rest)) = (parts.next(), parts.next()) else {
                continue;
            };
            let path = rest.trim_start();
            if md5_hex.len() != 32 || !path.starts_with('/') {
                continue;
            }
            checksums.insert(path.to_string(), md5_hex.to_lowercase());
        }
    }

    if checksums.is_empty() {
        log::warn!("{DPKG_INFO_DIR} sem entradas .md5sums utilizáveis");
        return None;
    }

    log::info!(
        "Base de legitimidade dpkg carregada: {} arquivos owned",
        checksums.len()
    );
    Some(PkgDb { checksums })
}

/// Retorna `true` se o caminho pertence a algum pacote instalado.
pub fn is_owned(path: &str) -> bool {
    PKG_DB
        .as_ref()
        .map(|db| db.checksums.contains_key(path))
        .unwrap_or(false)
}

/// Todos os caminhos registrados como owned por pacotes — usados para
/// preencher a allowlist com caminhos EXATOS (nunca diretórios-pai, que
/// allowlistariam o sistema inteiro via matching por prefixo).
pub fn owned_paths() -> Vec<String> {
    PKG_DB
        .as_ref()
        .map(|db| db.checksums.keys().cloned().collect())
        .unwrap_or_default()
}

/// Verifica o arquivo em disco contra o checksum registrado pelo pacote.
pub fn verify(path: &str) -> Legitimacy {
    let Some(expected) = PKG_DB
        .as_ref()
        .and_then(|db| db.checksums.get(path).cloned())
    else {
        return Legitimacy::Unknown;
    };

    match std::fs::read(path) {
        Ok(bytes) => {
            let actual = format!("{:x}", md5::compute(&bytes));
            if actual == expected {
                Legitimacy::OwnedIntact
            } else {
                log::warn!(
                    "TAMPERING: {} é owned por pacote mas o md5 divergiu \
                     (esperado {}, atual {})",
                    path, expected, actual
                );
                Legitimacy::OwnedTampered
            }
        }
        Err(_) => Legitimacy::OwnedTampered,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_md5sums_line_format() {
        // valida o split manual usado em load_dpkg_db
        let line = "d41d8cd98f00b204e9800998ecf8427e  /usr/bin/ls";
        let mut parts = line.trim().splitn(2, char::is_whitespace);
        let md5_hex = parts.next().unwrap();
        let path = parts.next().unwrap().trim_start();
        assert_eq!(md5_hex.len(), 32);
        assert_eq!(path, "/usr/bin/ls");
    }
}