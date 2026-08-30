//! Abertura segura de arquivos para análise (mitigação TOCTOU / symlink swap).
//!
//! Substitui `std::fs::File::open` / `std::fs::metadata` em caminhos que podem
//! ser manipulados por um atacante entre a checagem e o uso. Usa `openat2(2)`:
//!   - `RESOLVE_NO_SYMLINKS`: recusa QUALQUER symlink no path (componentes e
//!     final), cobrindo o "symlink swap" que apontaria para fora do diretório
//!     esperado. É o flag aplicado a TODO path — a maioria absoluto.
//!   - `RESOLVE_BENEATH`: adicionalmente impede que a resolução escape do
//!     diretório base (`AT_FDCWD` => cwd). Como a semântica do `openat2` rejeita
//!     path ABSOLUTO com BENEATH (EXDEV, dirfd é ignorado), só é usado para
//!     paths RELATIVOS, onde de fato confina ao diretório corrente.
//!
//! Erros de escape (`ELOOP`/`EXDEV`/`EAGAIN`) são distintos de falhas comuns e
//! sinalizados ao caller para que ele logue como evento suspeito no
//! `threat_engine`, em vez de só falhar silenciosamente.
//!
//! Kernel < 5.6 (sem `openat2`): fallback degradado para `open(O_NOFOLLOW)`
//! (protege só o componente final) com aviso único no log.

use nix::errno::Errno;
use nix::fcntl::{openat2, OFlag, OpenHow, ResolveFlag};
use nix::sys::stat::Mode;
use std::fs::File;
use std::io::Read;
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

/// Base directory file descriptor: a raiz do processo (cwd).
pub const AT_FDCWD: RawFd = nix::libc::AT_FDCWD;

/// Resultado de uma abertura de arquivo para leitura/análise.
#[derive(Debug)]
pub enum OpenGuard {
    /// Arquivo aberto com segurança (fd já convertido para `File`).
    Ok(File),
    /// O path foi recusado por conter symlink ou tentar escapar da base —
    /// sinal de possível tentativa de escape (TOCTOU / symlink swap).
    Escape { path: String },
    /// Falha de I/O comum (não-existe, permissão, etc.) — não é evento suspeito.
    Io,
}

/// Escolhe as flags de resolução por pathname:
/// - path ABSOLUTO: `openat2` ignora `dirfd` e BENEATH rejeita absolutos
///   (EXDEV sempre), então fica só `RESOLVE_NO_SYMLINKS` (granularidade total
///   contra o symlink swap);
/// - path RELATIVO: `NO_SYMLINKS | BENEATH` confina ao cwd, recusando também
///   escapes por `..`.
fn resolve_flags(path: &Path) -> ResolveFlag {
    if path.is_absolute() {
        ResolveFlag::RESOLVE_NO_SYMLINKS
    } else {
        ResolveFlag::RESOLVE_NO_SYMLINKS | ResolveFlag::RESOLVE_BENEATH
    }
}

/// Núcleo da abertura segura: `openat2` com flags de resolução, ou fallback
/// degradado (`open(O_NOFOLLOW)`) quando o kernel não tem `openat2` (< 5.6).
fn open_secure(path: &Path, oflag: OFlag) -> Result<File, OpenGuard> {
    let how = OpenHow::new().flags(oflag).resolve(resolve_flags(path));
    match openat2(AT_FDCWD, path, how) {
        Ok(fd) => Ok(unsafe { File::from_raw_fd(fd) }),
        Err(e) if e == Errno::ENOSYS => degraded_open(path, oflag),
        Err(e) if is_escape_errno(&e) => Err(OpenGuard::Escape {
            path: path.display().to_string(),
        }),
        Err(_) => Err(OpenGuard::Io),
    }
}

/// Fallback para kernel sem `openat2` (Linux < 5.6): `open(O_NOFOLLOW)` só
/// recusa o symlink do componente FINAL; symlinks intermediários não são
/// verificados. Avisa uma única vez por processo.
fn degraded_open(path: &Path, oflag: OFlag) -> Result<File, OpenGuard> {
    static WARNED: AtomicBool = AtomicBool::new(false);
    if !WARNED.swap(true, Ordering::Relaxed) {
        log::warn!(
            "secure_open: openat2 indisponível (kernel < 5.6); usando open(O_NOFOLLOW) degradado \
             — symlinks intermediários NÃO são verificados"
        );
    }
    let nflag = OFlag::from_bits_retain(oflag.bits() | OFlag::O_NOFOLLOW.bits());
    match nix::fcntl::open(path, nflag, Mode::empty()) {
        Ok(fd) => Ok(unsafe { File::from_raw_fd(fd) }),
        Err(e) if e == Errno::ELOOP => Err(OpenGuard::Escape {
            path: path.display().to_string(),
        }),
        Err(_) => Err(OpenGuard::Io),
    }
}

/// Abre `path` para leitura/análise com `openat2(O_RDONLY | O_CLOEXEC)` +
/// `RESOLVE_NO_SYMLINKS` (absoluto) ou + `RESOLVE_BENEATH` (relativo).
pub fn open_read_analysis(path: &Path) -> OpenGuard {
    match open_secure(path, OFlag::O_RDONLY | OFlag::O_CLOEXEC) {
        Ok(f) => OpenGuard::Ok(f),
        Err(e) => e,
    }
}

/// Lê o arquivo inteiro (até `max_bytes`) de forma segura.
/// - `Ok(Some(bytes))`: sucesso;
/// - `Ok(None)`: falha comum / ilegível / maior que `max_bytes`;
/// - `Err(path)`: path RECUSADO por symlink/escape (provável symlink-swap —
///   o caller deve logar como evento suspeito no threat_engine).
pub fn read_analysis(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>, String> {
    match open_secure(path, OFlag::O_RDONLY | OFlag::O_CLOEXEC) {
        Ok(mut f) => {
            let md = match f.metadata() {
                Ok(m) => m,
                Err(_) => return Ok(None),
            };
            if md.len() > max_bytes {
                return Ok(None);
            }
            let mut buf = Vec::with_capacity(md.len() as usize);
            match f.read_to_end(&mut buf) {
                Ok(_) => Ok(Some(buf)),
                Err(_) => Ok(None),
            }
        }
        Err(OpenGuard::Escape { path }) => Err(path),
        Err(OpenGuard::Io) => Ok(None),
        Err(OpenGuard::Ok(_)) => unreachable!("open_secure nunca retorna Err(Ok(_))"),
    }
}

/// True se o errno indica tentativa de escape por symlink/fora-da-base.
pub fn is_escape_errno(e: &Errno) -> bool {
    matches!(e, Errno::ELOOP | Errno::EXDEV | Errno::EAGAIN)
}

/// Determina o UID dono do path mais antigo existente, SEM seguir symlinks,
/// usando `openat2(O_PATH | O_CLOEXEC)` + `metadata` (fstat no fd).
///
/// Percorre o path de baixo pra cima (como o antigo `std::fs::metadata` em
/// loop), mas cada componente é aberto com `RESOLVE_NO_SYMLINKS` (e `BENEATH`
/// para relativo), de forma que um symlink para fora NÃO é seguido — a
/// iteração retorna `None` (dono indeterminado) e o módulo loga o escape.
pub fn path_owner_uid_secure(path: &Path) -> Option<u32> {
    let mut p = path.to_path_buf();
    loop {
        match open_secure(&p, OFlag::O_PATH | OFlag::O_CLOEXEC) {
            Ok(f) => return f.metadata().ok().map(|m| m.uid()),
            Err(OpenGuard::Escape { path: escaped }) => {
                log::warn!(
                    "SYMLINK-ESCAPE: possível tentativa de escape ao resolver \
                     dono de '{}' (openat2 O_PATH+NO_SYMLINKS recusado no componente '{}')",
                    path.display(),
                    escaped
                );
                return None;
            }
// Não-existe: sobe um nível (o arquivo pode nem ter sido criado,
            // ex.: `.tmp`), como no comportamento original.
            Err(OpenGuard::Io) => {
                if !p.pop() {
                    return None;
                }
            }
            // Impossível (`open_secure` nunca retorna `Err(OpenGuard::Ok)`).
            Err(OpenGuard::Ok(_)) => {
                unreachable!("open_secure nunca retorna Err(OpenGuard::Ok)")
            }
        }
    }
}

/// Conveniência: lê o dono (UID) sem seguir symlinks, recebendo um `&str`.
pub fn path_owner_uid_secure_str(path: &str) -> Option<u32> {
    path_owner_uid_secure(Path::new(path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("av_secure_open_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn rejects_symlink_escaping_outside() {
        let base = scratch("esc");
        let target = std::env::temp_dir().join(format!(
            "av_secure_open_target_esc_{}",
            std::process::id()
        ));
        {
            let mut f = std::fs::File::create(&target).unwrap();
            f.write_all(b"hello").unwrap();
        }

        // Symlink apontando PARA FORA da base esperada: recusado (não seguido).
        let link = base.join("evil_link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        match open_read_analysis(&link) {
            OpenGuard::Escape { .. } => {}
            OpenGuard::Ok(_) => panic!("não deveria seguir symlink"),
            OpenGuard::Io => panic!("deveria ser Escape, não Io"),
        }

        // Symlink em componente intermediário também é recusado.
        let nested = base.join("sub").join("file");
        std::fs::create_dir_all(base.join("sub")).unwrap();
        std::fs::write(&nested, b"x").unwrap();
        let parent_link = base.join("sub_link");
        std::os::unix::fs::symlink(base.join("sub"), &parent_link).unwrap();
        match open_read_analysis(&parent_link.join("file")) {
            OpenGuard::Escape { .. } => {}
            OpenGuard::Ok(_) => panic!("não deveria seguir symlink intermediário"),
            OpenGuard::Io => panic!("deveria ser Escape"),
        }

        let _ = std::fs::remove_file(&target);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn opens_regular_absolute_file() {
        let base = scratch("ok");
        let file = base.join("ok.txt");
        std::fs::write(&file, b"data").unwrap();

        match open_read_analysis(&file) {
            OpenGuard::Ok(mut f) => {
                let mut buf = String::new();
                f.read_to_string(&mut buf).unwrap();
                assert_eq!(buf, "data");
            }
            OpenGuard::Escape { .. } => panic!("arquivo regular real não é escape"),
            OpenGuard::Io => panic!("arquivo regular deveria abrir"),
        }

        assert_eq!(read_analysis(&file, 1024).unwrap().unwrap(), b"data");
        assert_eq!(read_analysis(&file, 3).unwrap(), None); // maior que max_bytes

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn relative_path_rejects_escape_via_dotdot() {
        // BENEATH confina paths RELATIVOS ao cwd: subir acima do cwd ("..") é
        // escape => EXDEV => Escape.
        let rel = format!(".av_open2_rel_{}", std::process::id());
        let _ = std::fs::remove_dir_all(&rel);
        std::fs::create_dir_all(&rel).unwrap();

        let escaping = format!("{rel}/../../esc_probe");
        match open_read_analysis(Path::new(&escaping)) {
            OpenGuard::Escape { .. } => {}
            other => panic!("esperado Escape (BENEATH), got {other:?}"),
        }

        // Path relativo normal (dentro do cwd) abre sem problema.
        let inside = format!("{rel}/x.txt");
        std::fs::write(&inside, b"z").unwrap();
        match open_read_analysis(Path::new(&inside)) {
            OpenGuard::Ok(_) => {}
            other => panic!("esperado Ok, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&rel);
    }

    #[test]
    fn path_owner_does_not_follow_symlink() {
        let base = scratch("owner");
        let real = base.join("real.txt");
        std::fs::write(&real, b"").unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o644)).unwrap();

        let uid = path_owner_uid_secure(&real).expect("dono deve resolver");
        let md = std::fs::metadata(&real).unwrap();
        assert_eq!(uid, md.uid());

        // Symlink apontando para fora da base: dono NÃO é resolvido (None).
        let outside = std::env::temp_dir().join(format!("av_secure_out_{}", std::process::id()));
        let _ = std::fs::remove_file(&outside);
        std::fs::write(&outside, b"").unwrap();
        let link = base.join("lnk");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        assert!(path_owner_uid_secure(&link).is_none());

        let _ = std::fs::remove_file(&outside);
        let _ = std::fs::remove_dir_all(&base);
    }
}