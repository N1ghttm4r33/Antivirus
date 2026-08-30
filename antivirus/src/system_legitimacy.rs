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

    log::info!("PKG_DB: carregando bases de legitimidade...");
    if load_dpkg(&mut db).is_some() {
        log::debug!("PKG_DB[dpkg]: OK");
        any = true;
    } else {
        log::warn!("PKG_DB[dpkg]: indisponível/vazio");
    }
    if load_pacman(&mut db).is_some() {
        log::debug!("PKG_DB[pacman]: OK");
        any = true;
    } else {
        log::warn!("PKG_DB[pacman]: indisponível/vazio");
    }
    if load_rpm(&mut db).is_some() {
        log::debug!("PKG_DB[rpm]: OK");
        any = true;
    } else {
        log::warn!("PKG_DB[rpm]: indisponível/vazio");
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
//
// ATENÇÃO: o formato dpkg grava o caminho RELATIVO sem a barra inicial
// (ex.: `bin/bash`, `lib/systemd/system/foo.service`). O parser deve prefixar
// `/` — do contrário TODAS as entradas são descartadas, o PKG_DB fica vazio e
// `verify()` retorna `Unknown` para todos os binários do sistema.
fn load_dpkg(db: &mut PkgDb) -> Option<()> {
    let dir = Path::new(DPKG_INFO_DIR);
    if !dir.is_dir() {
        log::warn!("PKG_DB[dpkg]: diretório ausente: {DPKG_INFO_DIR}");
        return None;
    }
    let mut files = std::fs::read_dir(dir).ok()?;
    let mut count = 0usize;
    let mut bad_lines = 0usize;
    while let Some(entry) = files.next() {
        // Um arquivo ilegível (ex.: permissão) não pode derrubar o loader inteiro.
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.ends_with(".md5sums") {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            // formato: "<md5hex>  bin/bash" (relativo) ou "<md5hex>  /absoluto".
            let mut parts = line.splitn(2, char::is_whitespace);
            let (Some(md5_hex), Some(rest)) = (parts.next(), parts.next()) else {
                bad_lines += 1;
                continue;
            };
            let rel = rest.trim_start();
            if md5_hex.len() != 32 || !md5_hex.chars().all(|c| c.is_ascii_hexdigit()) {
                bad_lines += 1;
                continue;
            }
            let path = if rel.starts_with('/') {
                rel.to_string()
            } else {
                format!("/{rel}")
            };
            db.md5_checksums.insert(path, md5_hex.to_lowercase());
            count += 1;
        }
    }
    if count == 0 {
        log::warn!(
            "PKG_DB[dpkg]: 0 checksums md5sums em {DPKG_INFO_DIR} (linhas descartadas: {bad_lines})"
        );
        return None;
    }
    log::debug!(
        "PKG_DB[dpkg]: {} checksums md5 carregados de {DPKG_INFO_DIR}",
        count
    );
    Some(())
}

// Verifica o arquivo em disco contra o checksum registrado pelo pacote.
pub fn verify(path: &str) -> Legitimacy {
    // Snap e instalações manuais (/opt, /usr/local) NÃO são auto-confiavéis:
    // o gerenciador de pacotes não registra (nem verifica) seu conteúdo e os
    // pacotes .snap/.deb de terceiros podem carregar malware. A decisão de
    // confiança para esses caminhos passa por `classify_path` + scan on-demand
    // (hash + ELiF + YARA), nunca por este auto-trust.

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

    // Leitura SEGURA (openat2 + RESOLVE_NO_SYMLINKS): verificar um symlink
    // swap durante a checagem de integridade seria seguir um path adulterado.
    let bytes = match crate::secure_open::read_analysis(Path::new(path), u64::MAX) {
        Ok(Some(b)) => b,
        // Recusado (symlink/escape) ou ilegível => tratar como tampered.
        _ => return Legitimacy::OwnedTampered,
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

// ---------------------------------------------------------------------------
// Filosofia de confiança: "desconfiar por padrão, confiar por evidência".
// ---------------------------------------------------------------------------
//
// Classifica o caminho de um binário numa das classes abaixo para decidir QUANTA
// evidência é exigida antes de confiar nele:
//
//   - Package:   instalado/verificado pelo gerenciador de pacotes (checksum) ->
//                confiança automática.
//   - ManualInstall (/opt, /usr/local, /snap, AppImage): pode ser legítimo OU
//                malware (pacotes .deb/.snap/scripts de terceiros) -> exige um
//                scan (hash + ELiF + YARA) antes de confiar.
//   - UserDir (/home/<uid>): vetor principal de infecção (downloads, scripts,
//                apps portáteis) -> nunca auto-confia; só evolui de Probation
//                após scan limpo + whitelist/baseline.
//   - Temporary (/tmp, /var/tmp, /dev/shm, ~/.cache): droppers e malware
//                gravam aí => nunca confiáveis por padrão.
//   - Other:     precisa de scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustClass {
    Package,
    ManualInstall,
    UserDir,
    Temporary,
    Other,
}

// Diretórios com o `core` do SO. Estes caminhos SÃO auto-confiavéis apenas
// quando o pacote os verifica; um binário nestes diretórios que NÃO pertence a
// nenhum pacote é um forte sinal de infecção/compilação manual (ex.: `make install`
// sobre /usr/bin) e deve ser tratado como suspeito de qualquer forma.
const CORE_SYSTEM_DIRS: [&str; 5] = [
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/lib/",
    "/bin/",
    "/sbin/",
];

pub fn is_core_system_path(path: &str) -> bool {
    CORE_SYSTEM_DIRS.iter().any(|p| path.starts_with(p))
}

pub fn classify_path(path: &str) -> TrustClass {
    if path.starts_with("/snap/")
        || path.starts_with("/opt/")
        || path.starts_with("/usr/local/")
    {
        return TrustClass::ManualInstall;
    }
    if path.starts_with("/tmp/")
        || path.starts_with("/var/tmp/")
        || path.starts_with("/dev/shm/")
        || path.starts_with("/proc/")
        || path.contains("/.cache/")
    {
        return TrustClass::Temporary;
    }
    if path.starts_with("/home/") {
        return TrustClass::UserDir;
    }
    if is_core_system_path(path) {
        return TrustClass::Package;
    }
    TrustClass::Other
}

// Motivo pelo qual um binário é (ou não) considerado confiável. Usado para o
// log de diagnóstico no backfill: `TRUSTED_EXEC: {path} -> {motivo}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustReason {
    // Verificado por checksum do gerenciador de pacotes (intacto ou sem checksum comparável).
    PackageDb,
    // Caminho no core do SO (ex.: /usr/bin/...) — informativo; não é auto-trust sem pacote.
    SystemPath,
    // Passou no scan on-demand (hash + ELiF + YARA).
    ScannedClean,
    // Falhou no scan ou o pacote acusou tampering.
    ScannedDirty,
    // Sem evidência ainda.
    NotVerified,
}

impl TrustReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            TrustReason::PackageDb => "PackageDb",
            TrustReason::SystemPath => "SystemPath",
            TrustReason::ScannedClean => "ScannedClean",
            TrustReason::ScannedDirty => "ScannedDirty",
            TrustReason::NotVerified => "NotVerified",
        }
    }
}

// Diagnóstico: o motivo ATUAL de (des)confiança para um caminho.
// Consulta o estado persistido do scan on-demand (em `trust_gate`) quando não
// há evidência de pacote.
pub fn verify_reason(path: &str) -> TrustReason {
    match verify(path) {
        Legitimacy::OwnedIntact | Legitimacy::Owned => TrustReason::PackageDb,
        // OwnedTampered: o pacote registrou um conteúdo diferente -> evidência
        // negativa, equivalente a um scan sujo.
        Legitimacy::OwnedTampered => TrustReason::ScannedDirty,
        Legitimacy::Unknown => {
            if is_core_system_path(path) {
                // Em /usr/bin mas NÃO verificado por pacote: geralmente indica o
                // PKG_DB vazio (bug do dpkg) ou binário compilado à mão.
                return TrustReason::SystemPath;
            }
            match crate::trust_gate::scan_state_of(path) {
                Some(s) if s.clean => TrustReason::ScannedClean,
                Some(s) if s.dirty => TrustReason::ScannedDirty,
                _ => TrustReason::NotVerified,
            }
        }
    }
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

    #[test]
    fn dpkg_relative_path_is_prefixing_slash() {
        // O formato real do dpkg md5sums NÃO usa a barra inicial:
        //   "d7bc3ce3b6b7ac53ba2918a97d806418  bin/bash"
        let mut db = PkgDb {
            sha_checksums: HashMap::new(),
            md5_checksums: HashMap::new(),
            owned_paths: std::collections::HashSet::new(),
        };
        let tmp = std::env::temp_dir().join("pkgdb_test_md5sums");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(
            tmp.join("bash.md5sums"),
            "d7bc3ce3b6b7ac53ba2918a97d806418  bin/bash\nc129d3a8b3a05e5e1bf5e8a83e2e8d01  usr/bin/ls\n",
        )
        .unwrap();

        let mut files = std::fs::read_dir(&tmp).unwrap();
        while let Some(entry) = files.next() {
            let entry = entry.unwrap();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.ends_with(".md5sums") {
                continue;
            }
            let content = std::fs::read_to_string(entry.path()).unwrap();
            for line in content.lines() {
                let line = line.trim();
                let mut parts = line.splitn(2, char::is_whitespace);
                let (md5_hex, rest) = (parts.next().unwrap(), parts.next().unwrap());
                let rel = rest.trim_start();
                let path = if rel.starts_with('/') {
                    rel.to_string()
                } else {
                    format!("/{rel}")
                };
                db.md5_checksums.insert(path, md5_hex.to_lowercase());
            }
        }
        assert!(db.md5_checksums.contains_key("/bin/bash"));
        assert!(db.md5_checksums.contains_key("/usr/bin/ls"));
        assert_eq!(
            db.md5_checksums.get("/bin/bash").unwrap(),
            "d7bc3ce3b6b7ac53ba2918a97d806418"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn classify_system_dirs() {
        use TrustClass::*;
        assert_eq!(classify_path("/usr/bin/bash"), Package);
        assert_eq!(classify_path("/bin/ls"), Package);
        assert_eq!(classify_path("/usr/lib/x.org"), Package);
        assert_eq!(classify_path("/opt/devkitpro"), ManualInstall);
        assert_eq!(classify_path("/usr/local/bin/foo"), ManualInstall);
        assert_eq!(classify_path("/snap/foo/1/usr/bin/bar"), ManualInstall);
        assert_eq!(classify_path("/home/alice/.local/bin/app"), UserDir);
        assert_eq!(classify_path("/tmp/.mount_app"), Temporary);
        assert_eq!(classify_path("/var/tmp/x"), Temporary);
        assert_eq!(classify_path("/home/alice/.cache/x"), Temporary);
        assert_eq!(classify_path("/srv/www/x"), Other);
    }
}