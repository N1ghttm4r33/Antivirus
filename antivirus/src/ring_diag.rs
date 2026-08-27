//! Leitura crua (diagnóstico) do mmap do RingBuffer via `libc::mmap`.
//!
//! Quando o anel está cheio no kernel (drops > 0) mas o leitor vê vazio
//! (`ok == 0`), isto permite distinguir:
//!   * cabeça presa em `BUSY` (slot `reserve` sem `commit`/`discard`) -> head_busy=true;
//!   * produtor lento / anel realmente cheio com dados pendentes;
//!   * consumidor adiantado demais.
//!
//! Layout do anel (kernel BPF ringbuf), coerente com `aya 0.13`:
//!   off 0             : consumer_pos (u64)
//!   off page_size     : producer_pos (u64) + dados (mapeados 2x para wrap)
//!
//! `.pending` é o atraso consumer→producer (bytes), sempre < ring_size.

use aya::maps::{MapData, PerCpuArray};
use std::os::fd::RawFd;
use std::sync::Arc;

pub const BUSY_BIT: u32 = 0x0000_0001;
pub const DISCARD_BIT: u32 = 0x0000_0002;

/// Soma o contador per-CPU de descarte (índice `idx`) diretamente do map.
pub fn drop(map: &Arc<Option<PerCpuArray<MapData, u64>>>, idx: u32) -> u64 {
    match map.as_ref() {
        Some(m) => m
            .get(&idx, 0)
            .map(|v| v.into_iter().sum::<u64>())
            .unwrap_or(0),
        None => 0,
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RingDiag {
    pub producer_pos: u64,
    pub consumer_pos: u64,
    pub pending: u64, // bytes atrasados (producer - consumer), sempre < ring_size
    pub ring_size: u64,
    pub head_len: u32,
    pub head_busy: bool,
    pub head_discard: bool,
}

/// Lê um snapshot do anel a partir do `RawFd` do `RingBuf` (sem tocar em nada).
///
/// # Safety
/// Usa `mmap`/`munmap` do fd do anel. O fd deve ser o de um ringbuf e
/// `ring_size` deve ser a potência de 2 configurada no map.
pub unsafe fn snapshot(fd: RawFd, ring_size: u32) -> Option<RingDiag> {
    if !ring_size.is_power_of_two() {
        return None;
    }

    let page_size = libc::sysconf(libc::_SC_PAGESIZE) as usize;
    if page_size == 0 {
        return None;
    }

    let cons = libc::mmap(
        std::ptr::null_mut(),
        page_size,
        libc::PROT_READ,
        libc::MAP_SHARED,
        fd,
        0,
    );
    if cons == libc::MAP_FAILED {
        return None;
    }

    let prod_len = page_size + 2 * ring_size as usize;
    let prod = libc::mmap(
        std::ptr::null_mut(),
        prod_len,
        libc::PROT_READ,
        libc::MAP_SHARED,
        fd,
        page_size as libc::off_t,
    );
    if prod == libc::MAP_FAILED {
        let _ = libc::munmap(cons, page_size);
        return None;
    }

    let consumer_pos = *(cons as *const u64);
    let producer_pos = *(prod as *const u64);
    // dentro da região do produtor: página de meta na origem, dados logo após.
    let data_ptr = (prod as *const u8).add(page_size);
    let mask = ring_size - 1;
    let pending = producer_pos.wrapping_sub(consumer_pos) & (mask as u64);

    let mut diag = RingDiag {
        producer_pos,
        consumer_pos,
        pending,
        ring_size: ring_size as u64,
        head_len: 0,
        head_busy: false,
        head_discard: false,
    };

    if pending > 0 {
        let off = (consumer_pos & (mask as u64)) as usize;
        let hdr = *(data_ptr.add(off) as *const u32);
        diag.head_len = hdr & mask;
        diag.head_busy = hdr & BUSY_BIT != 0;
        diag.head_discard = hdr & DISCARD_BIT != 0;
    }

    let _ = libc::munmap(cons, page_size);
    let _ = libc::munmap(prod, prod_len);
    Some(diag)
}

/// Ajuda a formata o estado do cabeçalho no log.
pub fn head_fmt(d: &RingDiag) -> String {
    if d.pending == 0 {
        "(vazio)".to_string()
    } else if d.head_busy {
        format!("BUSY len={} (slot `reserve` sem commit/discard)", d.head_len)
    } else if d.head_discard {
        format!("DISCARD len={}", d.head_len)
    } else {
        format!("DADOS len={}", d.head_len)
    }
}