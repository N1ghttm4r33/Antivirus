//! Isolamento do próprio agente por seccomp-bpf (defense-in-depth).
//!
//! Aplicado APÓS o load dos programas eBPF (que exige a syscall `bpf`). Modelo
//! de **allowlist**: toda syscall que o processo usa em runtime fica em
//! [`allowlist()`]; qualquer outra cai na ação padrão — `SECCOMP_RET_LOG`
//! (dry-run, não bloqueia) ou `SECCOMP_RET_KILL_PROCESS` (enforcement).
//! O filtro é aplicado com `SECCOMP_FILTER_FLAG_TSYNC`, sincronizando as
//! threads do runtime tokio.
//!
//! NOTAS IMPORTANTES
//! -----------------
//! * **`bpf` é mantida na allowlist**: o agente atualiza mapas eBPF do kernel
//!   continuamente em runtime (BLOCKLIST, FLOW_BLOCK, EXEC_DECISION_MAP,
//!   TRUSTED_EXEC, watchdog do canário) pela syscall `bpf`. Bloqueá-la quebraria
//!   o enforcement (bloquear IP / negar exec / restaurar canário).
//! * **Filhos (fork/exec) herdam o filtro**: `try_upx_unpack` spawna o binário
//!   `upx` (binary_analysis.rs). Por isso `fork`/`vfork`/`execve`/`execveat`/
//!   `wait4`/`waitid` ficam na allowlist — e o filho também precisa das demais
//!   syscalls de I/O/memória (processo dinamicamente linkado à glibc).
//! * Processo dinamicamente linkado a glibc + libstdc++ (YARA/LIEF): a superfície
//!   é ampla (loader dinâmico, TLS via `arch_prctl`, `rseq`, `getrandom`, ...).
//!   Por isso, em modo `kill`, qualquer syscall omissa mata o agente — valide
//!   primeiro em modo `log` (dry-run).

use std::collections::BTreeMap;

use log::{info, warn};
use seccompiler::{apply_filter_all_threads, BpfProgram, SeccompAction, SeccompFilter, SeccompRule};

use crate::config::SeccompMode;

/// Syscalls que o agente usa em runtime (x86_64). `None` valor = syscall
/// permitida sem restrição de argumentos.
fn allowlist() -> BTreeMap<i64, Vec<SeccompRule>> {
    let mut m: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    let mut allow = |syscalls: &[i64]| {
        for s in syscalls {
            m.entry(*s).or_default();
        }
    };

    // ---- eBPF (necessário em runtime p/ atualizar mapas do kernel) ----
    allow(&[
        libc::SYS_bpf,
        // MM handlers do ring/perf buffer usam estas mesmas chamadas abaixo.
    ]);

    // ---- Processo / threads (tokio multi-thread, spawn `upx`, GC) ----
    allow(&[
        libc::SYS_clone,
        libc::SYS_clone3,
        libc::SYS_fork,
        libc::SYS_vfork,
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_wait4,
        libc::SYS_waitid,
        libc::SYS_gettid,
        libc::SYS_getpid,
        libc::SYS_getppid,
        libc::SYS_set_tid_address,
        libc::SYS_set_robust_list,
        libc::SYS_futex,
        libc::SYS_futex_waitv,
        libc::SYS_rseq,
        libc::SYS_prlimit64,
        libc::SYS_prctl, // self_defense: PR_SET_DUMPABLE, PR_CAPBSET_DROP, no_new_privs
        libc::SYS_arch_prctl,
        libc::SYS_getrlimit,
        libc::SYS_setrlimit,
    ]);

    // ---- Memória (yara/lief/redb — mmap, scan, regex) ----
    allow(&[
        libc::SYS_brk,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mprotect,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_getrandom,
    ]);

    // ---- Arquivo / FS (config, yara rules, redb, data, /proc) ----
    allow(&[
        libc::SYS_open,
        libc::SYS_openat,
        libc::SYS_close,
        libc::SYS_read,
        libc::SYS_readv,
        libc::SYS_pread64,
        libc::SYS_write,
        libc::SYS_writev,
        libc::SYS_pwrite64,
        libc::SYS_lseek,
        libc::SYS_fstat,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_access,
        libc::SYS_faccessat,
        libc::SYS_faccessat2,
        libc::SYS_readlink,
        libc::SYS_readlinkat,
        libc::SYS_rename,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_unlink,
        libc::SYS_unlinkat,
        libc::SYS_mkdir,
        libc::SYS_mkdirat,
        libc::SYS_rmdir,
        libc::SYS_ftruncate,
        libc::SYS_fsync,
        libc::SYS_fdatasync,
        libc::SYS_dup,
        libc::SYS_dup2,
        libc::SYS_dup3,
        libc::SYS_fcntl,
        libc::SYS_getdents,
        libc::SYS_getdents64,
        libc::SYS_statfs,
        libc::SYS_sysinfo,
        libc::SYS_uname,
        libc::SYS_getcwd,
        libc::SYS_chdir,
        libc::SYS_fchdir,
        libc::SYS_lstat,
        libc::SYS_fchmod,
        libc::SYS_fchown,
        libc::SYS_copy_file_range,
        libc::SYS_splice,
        libc::SYS_tee,
    ]);

    // ---- Rede + eventos/async (tokio, aya perf/ring buffers) ----
    allow(&[
        libc::SYS_socket,
        libc::SYS_socketpair,
        libc::SYS_connect,
        libc::SYS_accept,
        libc::SYS_accept4,
        libc::SYS_bind,
        libc::SYS_listen,
        libc::SYS_getsockname,
        libc::SYS_getpeername,
        libc::SYS_setsockopt,
        libc::SYS_getsockopt,
        libc::SYS_sendto,
        libc::SYS_sendmsg,
        libc::SYS_sendmmsg,
        libc::SYS_recvfrom,
        libc::SYS_recvmsg,
        libc::SYS_recvmmsg,
        libc::SYS_shutdown,
        libc::SYS_epoll_create1,
        libc::SYS_epoll_ctl,
        libc::SYS_epoll_wait,
        libc::SYS_epoll_pwait,
        libc::SYS_poll,
        libc::SYS_ppoll,
        libc::SYS_select,
        libc::SYS_pselect6,
        libc::SYS_eventfd2,
        libc::SYS_timerfd_create,
        libc::SYS_timerfd_settime,
        libc::SYS_timerfd_gettime,
        libc::SYS_clock_gettime,
        libc::SYS_clock_getres,
        libc::SYS_clock_nanosleep,
        libc::SYS_gettimeofday,
        libc::SYS_nanosleep,
    ]);

    // ---- Signals / identidade (glibc / libstdc++) ----
    allow(&[
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_rt_sigtimedwait,
        libc::SYS_rt_sigsuspend,
        libc::SYS_sigaltstack,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_getresuid,
        libc::SYS_getresgid,
        libc::SYS_getgroups,
        libc::SYS_readahead,
        libc::SYS_membarrier,
        libc::SYS_sched_yield,
    ]);

    m
}

/// Aplica o filtro seccomp de allowlist ao processo, sincronizando todas as
/// threads do runtime (TSYNC). `mode` decide a ação para syscalls fora da
/// allowlist: `Log` (dry-run, não bloqueia) ou `Kill` (KILL_PROCESS).
///
/// Segurança/ordem: chamar somente DEPOIS do load dos programas eBPF (que
/// exigia `bpf`) — e, idealmente, logo após, para reduzir a janela em que o
/// processo roda sem filtro.
pub fn lock_self(mode: SeccompMode) -> anyhow::Result<()> {
    let rules = allowlist();
    let (def_action, mode_str) = match mode {
        SeccompMode::Log => (SeccompAction::Log, "log (dry-run, SECCOMP_RET_LOG)"),
        SeccompMode::Kill => (SeccompAction::KillProcess, "enforce (SECCOMP_RET_KILL_PROCESS)"),
    };

    let arch: seccompiler::TargetArch = std::env::consts::ARCH.try_into()?;
    let filter = SeccompFilter::new(rules, def_action, SeccompAction::Allow, arch)?;
    let bpf: BpfProgram = filter.try_into()?;

    info!("SELF-DEFENSE: aplicando seccomp allowlist com {} syscalls, modo {mode_str}", bpf.len());

    // TSYNC: sincroniza o filtro a todas as threads do processo (runtime tokio).
    if let Err(e) = apply_filter_all_threads(&bpf) {
        // Fail-open e loga: não matar o agente por um erro de instalação.
        warn!("SELF-DEFENSE: falha ao aplicar filtro seccomp (TSYNC): {e}");
        return Err(e.into());
    }

    info!("SELF-DEFENSE: seccomp-bpf ativo (TSYNC) em {mode_str}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_contains_runtime_essentials() {
        let rules = allowlist();
        let have = |nr: i64| rules.contains_key(&nr);
        // Runtime enforcement via mapas eBPF.
        assert!(have(libc::SYS_bpf));
        // Async runtime (tokio) + threads.
        assert!(have(libc::SYS_clone));
        assert!(have(libc::SYS_futex));
        assert!(have(libc::SYS_epoll_wait));
        assert!(have(libc::SYS_eventfd2));
        assert!(have(libc::SYS_timerfd_settime));
        // spawn `upx` filho + I/O de arquivo / procfs.
        assert!(have(libc::SYS_fork));
        assert!(have(libc::SYS_execve));
        assert!(have(libc::SYS_wait4));
        assert!(have(libc::SYS_openat));
        assert!(have(libc::SYS_read));
        assert!(have(libc::SYS_readlink));
        // Memória (yara/lief/redb mmap).
        assert!(have(libc::SYS_mmap));
        assert!(have(libc::SYS_mprotect));
        // self_defense prctl + identidade.
        assert!(have(libc::SYS_prctl));
        assert!(have(libc::SYS_getpid));
    }

    #[test]
    fn filter_compiles_no_panic() {
        // Não instala o filtro; apenas verifica que o SeccompFilter é
        // semanticamente válido (match != mismatch) e gera BPF.
        let rules = allowlist();
        let arch: seccompiler::TargetArch = std::env::consts::ARCH.try_into().unwrap();
        let filter = SeccompFilter::new(rules, SeccompAction::KillProcess, SeccompAction::Allow, arch)
            .expect("filter válido");
        let bpf: BpfProgram = filter.try_into().expect("compila BPF");
        assert!(!bpf.is_empty());
        // Dentro do limite do kernel (4096 instruções).
        assert!(bpf.len() <= 4096, "BPF com {} instruções excede 4096", bpf.len());
    }
}
