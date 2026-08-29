//! Verificação de legitimidade de binários via bases de dados do gerenciador de
//! pacotes do sistema. Suporta múltiplos gerenciadores, pois distros diferentes
//! usam formatos e hashes diferentes:
//!
//! - **dpkg/apt (Debian/Ubuntu/Mint):** `/var/lib/dpkg/info/*.md5sums` -> MD5.
//! - **Arch/pacman (Arch, EndeavourOS, Manjaro):** `/var/lib/pacman/local/<pkg>/.MTREE`
//!   contém um digest sha256 por arquivo.
//! - **RPM (Fedora/RHEL/openSUSE):** `rpm -qa --dump` (quando o binário existe).
//!   Alguns arquivos de dados/CMake não têm checksum; são tratados como `Owned`
//!   (instalado por pacote, sem integridade verificável).
//!
//! Um executável cujo caminho é "owned" por um pacote e cujo hash bate é tratado
//! como **legítimo e intocado**. Um caminho owned cujo hash NÃO bate indica
//! **tampering** (score alto). Isso cobre repos oficiais e não-oficiais — tudo
//! que o gerenciador de pacotes do usuário instalou é automaticamente confiável.
use once_cell::sync::Lazy;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Legitimacy {
    // Caminho não pertence a nenhum pacote conhecido.
    Unknown,
    // Pertence a um pacote e o conteúdo está intacto (hash confere).
    OwnedIntact,
    // Pertence a um pacote mas o conteúdo foi modificado — possível tampering.
    OwnedTampered,
    // Pertence a um pacote, mas nenhum checksum comparável existe (ex.: arquivo
    // de dados/CMake no RPM). Ainda é considerado instalado/legítimo.
    Owned,
}

struct PkgDb {
    // path -> hex do hash sha256 (pacman).
    sha_checksums: HashMap<String, String>,
    // path -> hex do hash md5 (dpkg/rpm).
    md5_checksums: HashMap<String, String>,
    // paths owned sem checksum disponível.
    owned_paths: std::collections::HashSet<String>,
}

static PKG_DB: Lazy<Option<PkgDb>> = Lazy::new(load_installed_db);

const DPKG_INFO_DIR: &str = "/var/lib/dpkg/info";
const PACMAN_DIR: &str = "/var/lib/pacman/local";

// Lê todos os bancos disponíveis e agrega em um único `PkgDb`.
fn load_installed_db() -> Option<PkgDb> {
    let mut db = PkgDb {
        sha_checksums: HashMap::new(),
        md5_checksums: HashMap::new(),
        owned_paths: std::collections::HashSet::new(),
    };
    let mut any = false;

    if load_dpkg(&mut db).is_some() {
        any = true;
    }
    if load_pacman(&mut db).is_some() {
        any = true;
    }
    if load_rpm(&mut db).is_some() {
        any = true;
    }

    if !any {
        log::warn!("nenhum gerenciador de pacotes (dpkg/pacman/rpm) disponível; verificação de legitimidade desativada");
        return None;
    }
    log::info!(
        "Base de legitimidade carregada: {} sha256, {} md5, {} owned (sem checksum)",
        db.sha_checksums.len(),
        db.md5_checksums.len(),
        db.owned_paths.len()
    );
    Some(db)
}

// Debian/Ubuntu: parse de `/var/lib/dpkg/info/*.md5sums`.
fn load_dpkg(db: &mut PkgDb) -> Option<()> {
    let dir = Path::new(DPKG_INFO_DIR);
    if !dir.is_dir() {
        return None;
    }
    let mut files = std::fs::read_dir(dir).ok()?;
    let mut count = 0usize;
    while let Some(entry) = files.next() {
        let entry = entry.ok()?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.ends_with(".md5sums") {
            continue;
        }
        let content = std::fs::read_to_string(entry.path()).ok()?;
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
            if md5_hex.len() != 32 || !path.starts_with('/')
                || !md5_hex.chars().all(|c| c.is_ascii_hexdigit())
            {
                continue;
            }
            db.md5_checksums.insert(path.to_string(), md5_hex.to_lowercase());
            count += 1;
        }
    }
    if count == 0 {
        return None;
    }
    Some(())
}

// Verifica o arquivo em disco contra o checksum registrado pelo pacote.
pub fn verify(path: &str) -> Legitimacy {
    let Some(db) = PKG_DB.as_ref() else {
        return Legitimacy::Unknown;
    };

    // Prioridade: sha256 (pacman) e md5 (dpkg/rpm) podem coexistir; qualquer
    // mismatch é tampering.
    let mut expected: Option<(String, String)> = None;
    if let Some(h) = db.sha_checksums.get(path) {
        expected = Some(("sha256".into(), h.clone()));
    } else if let Some(h) = db.md5_checksums.get(path) {
        expected = Some(("md5".into(), h.clone()));
    }

    let Some((algo, expected_hex)) = expected else {
        if db.owned_paths.contains(path) {
            // Instalado por pacote, mas sem checksum comparável -> confiável.
            return Legitimacy::Owned;
        }
        return Legitimacy::Unknown;
    };

    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(_) => return Legitimacy::OwnedTampered,
    };

    let actual = if algo == "sha256" {
        format!("{:x}", Sha256::digest(&bytes))
    } else {
        format!("{:x}", md5::compute(&bytes))
    };

    if actual == expected_hex {
        Legitimacy::OwnedIntact
    } else {
        log::warn!(
            "TAMPERING: {} é owned por pacote mas o hash ({algo}) divergiu",
            path
        );
        Legitimacy::OwnedTampered
    }
}

// Arch/pacman: parse do digest sha256 no `.MTREE` de cada pacote.
fn load_pacman(db: &mut PkgDb) -> Option<()> {
    let dir = Path::new(PACMAN_DIR);
    if !dir.is_dir() {
        return None;
    }
    let mut count = 0usize;
    let pkg_dirs = std::fs::read_dir(dir).ok()?;
    for pkg in pkg_dirs {
        let pkg = pkg.ok()?;
        let mtree = pkg.path().join(".MTREE");
        if !mtree.is_file() {
            continue;
        }
        let content = std::fs::read_to_string(&mtree).ok()?;
        // O .MTREE usa linhas de entrada estilo tar:
        //   #mtree
        //   ./usr/bin/firefox type=file uid=0 ... sha256digest=0d8f3e...
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('/') {
                continue;
            }
            if !line.starts_with('.') || !line.contains("sha256digest=") {
                continue;
            }
            let Some(path_part) = line.split_whitespace().next() else {
                continue;
            };
            let rel = if let Some(r) = path_part.strip_prefix('.') {
                r
            } else {
                path_part
            };
            if !rel.starts_with('/') {
                continue;
            }
            let digest = extract_kv(line, "sha256digest").map(|s| s.to_lowercase());
            if let Some(digest) = digest {
                if digest.len() == 64 && digest.chars().all(|c| c.is_ascii_hexdigit()) {
                    db.sha_checksums.insert(rel.to_string(), digest);
                    count += 1;
                }
            }
        }
    }
    if count == 0 {
        return None;
    }
    Some(())
}

/// Extrai `key=valor` de um campo "tipo" do .MTREE.
fn extract_kv<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=");
    line.split_whitespace()
        .find(|tok| tok.starts_with(&prefix))
        .map(|tok| &tok[prefix.len()..])
}

/// RPM: consulta `rpm -qa --dump` uma vez. Arquivos sem checksum entram em
// `owned_paths` (tratados como `Owned`).
fn load_rpm(db: &mut PkgDb) -> Option<()> {
    let out = std::process::Command::new("rpm")
        .arg("-qa")
        .arg("--dump")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    // Formato --dump: "path size mtime digest mode ..."
    let mut count = 0usize;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some(path) = line.split_whitespace().next() else {
            continue;
        };
        if !path.starts_with('/') {
            continue;
        }
        let mut n = 0;
        let mut digest = None;
        for token in line.split_whitespace() {
            if n == 3 && token != "-" {
                digest = Some(token.to_lowercase());
            }
            n += 1;
            if n > 4 {
                break;
            }
        }
        match digest {
            Some(d) if d.len() == 32 && d.chars().all(|c| c.is_ascii_hexdigit()) => {
                db.md5_checksums.insert(path.to_string(), d);
                count += 1;
            }
            _ => {
                db.owned_paths.insert(path.to_string());
            }
        }
    }
    if count == 0 {
        return None;
    }
    Some(())
}

// Retorna `true` se o caminho pertence a algum pacote instalado.
pub fn is_owned(path: &str) -> bool {
    let Some(db) = PKG_DB.as_ref() else {
        return false;
    };
    db.sha_checksums.contains_key(path)
        || db.md5_checksums.contains_key(path)
        || db.owned_paths.contains(path)
}

// Todos os caminhos registrados como owned por pacotes — usados para preencher
// a allowlist com caminhos EXATOS (nunca diretórios-pai, que allowlistariam o
// sistema inteiro via matching por prefixo).
pub fn owned_paths() -> Vec<String> {
    let Some(db) = PKG_DB.as_ref() else {
        return Vec::new();
    };
    let mut all: Vec<String> = db.sha_checksums.keys().cloned().collect();
    all.extend(db.md5_checksums.keys().cloned());
    all.extend(db.owned_paths.iter().cloned());
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_md5sums_line_format() {
        let line = "d41d8cd98f00b204e9800998ecf8427e  /usr/bin/ls";
        let mut parts = line.trim().splitn(2, char::is_whitespace);
        let md5_hex = parts.next().unwrap();
        let path = parts.next().unwrap().trim_start();
        assert_eq!(md5_hex.len(), 32);
        assert!(md5_hex.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(path, "/usr/bin/ls");
    }

    #[test]
    fn mtree_extracts_sha256digest() {
        let line = "./usr/bin/firefox type=file uid=0 gid=0 time=1700000000.0 mode=755 sha256digest=abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        assert_eq!(
            extract_kv(line, "sha256digest"),
            Some("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")
        );
    }
}