//! Autoproteção do agente contra tamper por outros processos (adversário com
//! CAP_BPF/ptrace no mesmo host). Camada de DETECÇÃO/endurecimento — nenhuma
//! defesa userland é à prova de um root legítimo; o objetivo é reduzir a
//! superfície e alertar cedo:
//!
//!   1. `PR_SET_DUMPABLE, 0` — impede que outros processos (não unshare/dump)
//!      leiam `/proc/<pid>/mem` via gdb/`PTRACE_ATTACH`/core-dumps e vaze o
//!      estado em memória (hashes/trust).
//!   2. Polling de `TracerPid` em `/proc/self/status` — alerta se um processo
//!      ACHOU de nos anexar com ptrace. Detecção passiva: sinaliza, não previne.
//!   3. Canário no mapa eBPF `TRUST_CANARY` — um adversary com CAP_BPF roda
//!      `bpftool map update` e zera/alter a política (POLICY_FLAGS/SIGNAL_ENABLED)
//!      para nos desarmar. Plantamos N sentinelas neste mapa dedicado e um
//!      watchdog verifica periodicamente: se mudou, restaura e alerta.

use std::sync::atomic::{AtomicU64, Ordering};

use aya::maps::{Array, MapData};
use log::{error, info, warn};
use tokio::time::{self, Duration};

/// Quantidade de sentinelas de canário plantadas (<= max_entries do mapa).
const CANARY_SLOTS: u32 = 4;
/// Valor mágico fixo gravado em cada canário; qualquer desvio = tamper.
const CANARY_MAGIC: u32 = 0xC0FFEE;

#[derive(Default)]
pub struct TamperCounters {
    pub tracer_pid_events: AtomicU64,
    pub canary_restores: AtomicU64,
}

/// Endurecimento único no boot: `PR_SET_DUMPABLE = 0`. Falha silenciosa apenas
/// loga (o agente pode rodar sem a capability de fazer dumpable).
pub fn set_not_dumpable() -> bool {
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) };
    if rc == 0 {
        info!("SELF-DEFENSE: PR_SET_DUMPABLE=0 (processo não-dumpable)");
        true
    } else {
        warn!("SELF-DEFENSE: falha ao setar PR_SET_DUMPABLE=0 (sem privilégio?) rc={rc}");
        false
    }
}

/// Números de capabilities do Linux (estável UAPI, `uapi/linux/capability.h`).
/// O libc recente removeu as constantes `CAP_*`; definimos numericamente.
mod caps {
    pub const SYS_BOOT: u64 = 22;
    pub const SYS_MODULE: u64 = 16;
    pub const SYS_RAWIO: u64 = 17;
    pub const MKNOD: u64 = 27;
    pub const SYS_PTRACE: u64 = 19;
    pub const SYSLOG: u64 = 34;
    pub const WAKE_ALARM: u64 = 35;
    pub const BLOCK_SUSPEND: u64 = 36;
    pub const SYS_RESOURCE: u64 = 24;
    pub const SYS_NICE: u64 = 23;
}

/// Drop do **bounding set** de capabilities que o antivírus nunca precisa.
/// Irreversível e permanente: mesmo um atacante com a nossa memória não
/// consegue re-ganhar estas capabilities depois (nem via root dentro do
/// namespace). Exige `CAP_SETPCAP`; se falhar, loga e continua (fail-open
/// apenas para este endurecimento — não bloqueia nada crítico).
///
/// Nunca tocamos as que o eBPF exige: CAP_BPF(39), CAP_PERFMON(38),
/// CAP_SYS_ADMIN(21), CAP_NET_ADMIN(12), CAP_DAC_OVERRIDE(1), CAP_SETPCAP(8).
pub fn drop_unneeded_capabilities() {
    let to_drop = [
        caps::SYS_BOOT,
        caps::SYS_MODULE,
        caps::SYS_RAWIO,
        caps::MKNOD,
        caps::SYS_PTRACE,
        caps::SYSLOG,
        caps::WAKE_ALARM,
        caps::BLOCK_SUSPEND,
        caps::SYS_RESOURCE,
        caps::SYS_NICE,
    ];
    let mut dropped = 0u32;
    for &cap in &to_drop {
        // PR_CAPBSET_DROP remove de forma permanente do bounding set.
        let rc = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap) };
        if rc == 0 {
            dropped += 1;
        }
        // rc < 0 => sem privilégio/pedido inválido; ignora.
    }
    if dropped == to_drop.len() as u32 {
        info!("SELF-DEFENSE: dropped {} capabilities irrelevantes do bounding set", dropped);
    } else if dropped > 0 {
        warn!("SELF-DEFENSE: parcial — dropped {dropped}/{} capabilities do bounding set", to_drop.len());
    } else {
        warn!("SELF-DEFENSE: não foi possível droppar capabilities (exige CAP_SETPCAP/root)");
    }
}

/// Lê o campo `TracerPid:` do `/proc/self/status`. Retorna 0 quando ninguém
/// nos anexou.
fn read_tracer_pid() -> u32 {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("TracerPid:") {
            return rest.trim().parse().unwrap_or(0);
        }
    }
    0
}

/// Worker periódico que fiscaliza o próprio processo: alerta se `TracerPid`
/// deixar de ser zero. Polling leve (5s).
fn tracer_watchdog(counters: &'static TamperCounters) {
    tokio::spawn(async move {
        let mut interval = time::interval(Duration::from_secs(5));
        interval.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            let tp = read_tracer_pid();
            if tp != 0 {
                counters.tracer_pid_events.fetch_add(1, Ordering::Relaxed);
                warn!(
                    "🛡️ TAMPER DETECTADO: TracerPid={tp} (processo anexado via ptrace). Auto-defesa!"
                );
            }
        }
    });
}

/// Worker que verifica os `CANARY_SLOTS` sentinelas do mapa `TRUST_CANARY` e
/// restaura (rebusca o valor correto) se um adversary com CAP_BPF tiver mexido.
/// Cada índice carrega uma sentinela DIstinta para detectar "re-escrita em
/// branco" e "substituição por outro valor".
async fn canary_watchdog(mut canary: Array<MapData, u32>, counters: &'static TamperCounters) {
    let mut interval = time::interval(Duration::from_secs(10));
    interval.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
    let expect: Vec<u32> =
        (0..CANARY_SLOTS).map(|i| CANARY_MAGIC.wrapping_add(i)).collect();
    loop {
        interval.tick().await;
        for (i, exp) in expect.iter().enumerate() {
            let idx = i as u32;
            let current = canary.get(&idx, 0).unwrap_or(u32::MAX);
            if &current != exp {
                counters.canary_restores.fetch_add(1, Ordering::Relaxed);
                error!(
                    "🛡️ TAMPER eBPF: canário índice {idx} mudou ({current:#x} != {exp:#x}) — restaurando"
                );
                let _ = canary.set(idx, *exp, 0);
            }
        }
    }
}

/// Inicialização completa da autoproteção: endurece o processo, planta os
/// canários no mapa `TRUST_CANARY` e dispara os watchdogs de detecção.
pub fn init_self_defense(mut canary_map: Array<MapData, u32>) -> &'static TamperCounters {
    set_not_dumpable();

    // Planta as sentinelas (índices 0..CANARY_SLOTS).
    for i in 0..CANARY_SLOTS {
        let _ = canary_map.set(i, CANARY_MAGIC.wrapping_add(i), 0);
    }

    let counters: &'static TamperCounters = Box::leak(Box::default());
    tracer_watchdog(counters);
    tokio::spawn(canary_watchdog(canary_map, counters));
    info!("SELF-DEFENSE: canários plantados em TRUST_CANARY ({} slots)", CANARY_SLOTS);
    counters
}
