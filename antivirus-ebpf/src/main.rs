#![no_std]
#![no_main]
#![allow(static_mut_refs)]

// Módulos organizados por funcionalidade
mod maps;
mod xdp;
mod lsm_hooks;
mod tracepoints;

// Re-exporta funções públicas dos módulos
pub use xdp::try_xdp_firewall;
pub use lsm_hooks::*;
pub use tracepoints::*;

// Importa constantes e estruturas do módulo maps
use crate::maps::XDP_DROP;

use aya_ebpf::macros::xdp;
use aya_ebpf::programs::XdpContext;

// Exporta o hook XDP
#[xdp]
pub fn xdp_firewall(ctx: XdpContext) -> u32 {
    match try_xdp_firewall(ctx) {
        Ok(ret) => ret,
        Err(_) => XDP_DROP,
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}