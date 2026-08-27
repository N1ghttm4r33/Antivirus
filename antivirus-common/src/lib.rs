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
