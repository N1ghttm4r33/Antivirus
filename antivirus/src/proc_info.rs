//! Identidade universal de processo (`ProcessKey`) e kills seguros.
//!
//! PIDs são reciclados pelo kernel: um PID observado como malware pode ser
//! reusado por um processo inocente antes da decisão de kill. A identidade
//! completa é (pid, start_boottime, pid_ns_inum). Resolvemos isso no userspace
//! via procfs — 2 leituras pequenas POR PROCESSO NOVO (cacheado em DashMap),
//! nunca por evento, então o hot-path do ring não paga nada além de um lookup.
use dashmap::DashMap;
use once_cell::sync::Lazy;

use antivirus_common::ProcessKey;

/// Entrada da árvore de processos: pai + boottime da encarnação observada.
#[derive(Debug, Clone, Copy)]
pub struct ProcEntry {
    pub ppid: u32,
    pub start_boottime: u64,
}

/// pid -> boottime da última identidade observada (base p/ anti-reciclagem).
static KNOWN: Lazy<DashMap<u32, u64>> = Lazy::new(DashMap::new);

fn clk_tck() -> f64 {
    // _SC_CLK_TCK é estável no host (tipicamente 100).
    unsafe { libc::sysconf(libc::_SC_CLK_TCK) as f64 }.max(1.0)
}

/// Metadados resolvidos de um PID vivo.
#[derive(Debug, Clone)]
pub struct ProcMeta {
    pub ppid: u32,
    /// ns desde o boot (starttime ticks escalado) — identidade da encarnação.
    pub start_boottime: u64,
    pub pid_ns_inum: u32,
    pub comm: String,
}

/// Resolve os metadados do processo lendo procfs. `None` = morto/ilegível.
pub fn current(pid: u32) -> Option<ProcMeta> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // comm pode conter espaços/parênteses: recorta entre o primeiro '(' e o
    // último ')'; o restante começa no campo 3 (state).
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let comm = stat[open + 1..close].to_string();
    let rest = stat[close + 1..].split_whitespace().collect::<Vec<_>>();
    // rest[0]=state(3) rest[1]=ppid(4) ... rest[19]=starttime(22)
    if rest.len() < 20 {
        return None;
    }
    let ppid: u32 = rest[1].parse().ok()?;
    let start_ticks: u64 = rest[19].parse().ok()?;
    let start_boottime = (start_ticks as f64 * (1e9 / clk_tck())) as u64;

    let pid_ns_inum = std::fs::read_link(format!("/proc/{pid}/ns/pid"))
        .ok()
        .and_then(|l| {
            let s = l.to_string_lossy().into_owned();
            let a = s.find('[')?;
            let b = s.find(']')?;
            s[a + 1..b].parse::<u32>().ok()
        })
        .unwrap_or(0);

    Some(ProcMeta {
        ppid,
        start_boottime,
        pid_ns_inum,
        comm,
    })
}

/// Observa o processo (cacheia a identidade) e devolve o boottime cacheado.
/// Chamado no primeiro contato com o PID (hot-path: 1 lookup no DashMap).
pub fn observe(pid: u32) -> u64 {
    if let Some(b) = KNOWN.get(&pid) {
        return *b;
    }
    let bt = current(pid).map(|m| m.start_boottime).unwrap_or(0);
    KNOWN.insert(pid, bt);
    bt
}

/// Identidade completa (para schemas futuros / correlação entre boots).
pub fn identity(pid: u32) -> Option<ProcessKey> {
    let m = current(pid)?;
    Some(ProcessKey {
        pid,
        start_boottime: m.start_boottime,
        pid_ns_inum: m.pid_ns_inum,
        _pad: 0,
    })
}

/// `true` se o PID ainda é a MESMA encarnação observada (não foi reciclado).
pub fn still_same(pid: u32) -> bool {
    let Some(expected) = KNOWN.get(&pid).map(|v| *v) else {
        return true; // nunca observado: sem base para comparar
    };
    match current(pid) {
        Some(m) => m.start_boottime == expected,
        None => false, // morreu
    }
}

/// Kill com proteção anti-reciclagem: só mata se o PID ainda é a encarnação
/// que observamos (ou se nunca a observamos — comportamento legado).
/// Nunca mata o próprio agente.
pub fn safe_kill(pid: u32) -> bool {
    if pid == std::process::id() || pid <= 1 {
        return false;
    }
    if !still_same(pid) {
        log::warn!(
            "KILL ABORTADO: PID {pid} foi reciclado desde a observação (boottime divergente)"
        );
        return false;
    }
    let rc = unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    if rc != 0 {
        log::warn!("kill(PID {pid}) falhou: {}", std::io::Error::last_os_error());
    }
    rc == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_resolves_self() {
        let me = std::process::id();
        let m = current(me).expect("próprio proc deve ser legível");
        assert!(m.start_boottime > 0);
        assert!(!m.comm.is_empty());
        assert!(identity(me).is_some());
    }

    #[test]
    fn current_rejects_invalid() {
        assert!(current(u32::MAX).is_none());
    }

    #[test]
    fn safe_kill_never_kills_agent_or_init() {
        assert!(!safe_kill(std::process::id()));
        assert!(!safe_kill(1));
    }
}