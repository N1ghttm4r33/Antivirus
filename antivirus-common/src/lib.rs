#![no_std]

// common/lib.rs
pub mod bindings;

/// Chave de fluxo compartilhada entre eBPF e userspace para o bloqueio fino
/// (IP + porta + protocolo). Deve permanecer `#[repr(C)]` e alinhada com a
/// definição em `antivirus-ebpf/src/maps.rs`.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FlowKey {
    pub src_ip: u32,
    pub dst_port_be: u16,
    pub proto: u8,
    pub _pad: u8,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for FlowKey {}

// ---------------------------------------------------------------------------
// Bits da máscara POLICY_FLAGS (compartilhada eBPF <-> userspace).
//
// O userspace escreve a máscara no map `POLICY_FLAGS`; o kernel consulta com
// `policy_bit()`. Cada bit autoriza UMA heurística de enforcement síncrono.
// Todos default OFF (= observar e reportar); o modo agressivo (`kill_all` na
// config) liga todos de uma vez.
// ---------------------------------------------------------------------------
pub const POLICY_KILL_RWX: u32 = 1 << 0;
pub const POLICY_KILL_MEMFD: u32 = 1 << 1;
pub const POLICY_KILL_PTRACE: u32 = 1 << 2;
pub const POLICY_KILL_C2_PORTS: u32 = 1 << 3;

pub const POLICY_KILL_ALL: u32 =
    POLICY_KILL_RWX | POLICY_KILL_MEMFD | POLICY_KILL_PTRACE | POLICY_KILL_C2_PORTS;

// ---------------------------------------------------------------------------
// Flags das portas do map `SUSPICIOUS_PORTS` (porta -> bitmask). O userspace
// popula o map a partir de `[policy].suspicious_ports`; o kernel consulta.
// ---------------------------------------------------------------------------
/// Reportar connect/bind para a porta como suspeito (C2, T1071/T1043).
pub const PORT_FLAG_REPORT: u32 = 1 << 0;
/// Negar o connect no kernel quando `kill_c2_ports` estiver armado.
pub const PORT_FLAG_KILL: u32 = 1 << 1;

/// Identidade universal de processo. PIDs são reciclados pelo kernel, então
/// `pid` sozinho NÃO identifica um processo entre observações. A dupla
/// (pid, start_boottime) identifica a "encarnação" do processo; `pid_ns_inum`
/// desambigua PIDs entre namespaces (containers). Resolvido no userspace via
/// procfs (sem custo no evento do ring).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ProcessKey {
    pub pid: u32,
    /// Ticks desde o boot x ns/tick (monotônico; muda a cada encarnação).
    pub start_boottime: u64,
    /// Inode do /proc/<pid>/ns/pid (namespace).
    pub pid_ns_inum: u32,
    pub _pad: u32,
}
