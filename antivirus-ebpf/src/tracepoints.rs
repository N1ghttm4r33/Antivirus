use aya_ebpf::macros::tracepoint;
use aya_ebpf::programs::TracePointContext;
use aya_ebpf::helpers::{bpf_get_current_pid_tgid, bpf_get_current_comm};
use crate::maps::{LSM_EVENT_EXECVE, LSM_EVENT_PROCESS_EXIT, should_emit_throttled};

// FRENTE 1: Captura de argv via tracepoint sys_enter_execve
#[tracepoint(name = "sys_enter_execve", category = "syscalls")]
pub fn sys_enter_execve(_ctx: TracePointContext) -> u32 {
    unsafe {
        let comm = bpf_get_current_comm().unwrap_or([0u8; 16]);
        // Throttle (1/s por CPU): o evento 'x' não é consumido pelo userspace
        // — só saturava o mesmo RingBuffer do LSM gerando ring_drops_exec.
        if should_emit_throttled(LSM_EVENT_EXECVE) {
            emit_lsm_event_str(LSM_EVENT_EXECVE, comm.as_ptr(), 16);
        }
    }
    0
}

// FRENTE 1: Garbage Collector - limpa PIDs mortos dos mapas
#[tracepoint(name = "sched_process_exit", category = "sched")]
pub fn sched_process_exit(_ctx: TracePointContext) -> u32 {
    let pid = bpf_get_current_pid_tgid() as u32;

    unsafe {
        let _ = crate::maps::FS_MOD_COUNTS.remove(&pid);
        let _ = crate::maps::TEMP_BLOCK.remove(&pid);
        
        if should_emit_throttled(LSM_EVENT_PROCESS_EXIT) {
            emit_lsm_event_str(LSM_EVENT_PROCESS_EXIT, core::ptr::null(), 0);
        }
    }

    0
}

#[inline(always)]
unsafe fn emit_lsm_event_str(event_type: u8, src: *const u8, max_len: usize) {
    use crate::maps::{LsmEvent, LSM_EVENTS, record_ring_drop};
    let size = core::mem::size_of::<LsmEvent>();
    let mut event = match LSM_EVENTS.reserve::<LsmEvent>(0) {
        Some(e) => e,
        None => {
            record_ring_drop(2);
            return;
        }
    };

    let data = event.as_mut_ptr() as *mut LsmEvent;
    core::ptr::write_bytes(data as *mut u8, 0, size);

    (*data).ts_ns = aya_ebpf::helpers::bpf_ktime_get_ns();
    (*data).pid = bpf_get_current_pid_tgid() as u32;
    (*data).ppid = 0;
    (*data).uid = aya_ebpf::helpers::bpf_get_current_uid_gid() as u32;
    (*data).event_type = event_type;
    (*data).comm = bpf_get_current_comm().unwrap_or([0u8; 16]);
    let (start_boottime, ns_id) = crate::lsm_hooks::current_process_identity();
    (*data).start_boottime = start_boottime;
    (*data).ns_id = ns_id;
    
    (*data).kind = match event_type {
        b'x' => 7,
        b'z' => 8,
        _ => 0,
    };

    let len = core::cmp::min(max_len, 256);
    if len > 0 && !src.is_null() {
        core::ptr::copy_nonoverlapping(src, (*data).payload.as_mut_ptr(), len);
        (*data).payload_len = len as u16;
    }

    event.submit(0);
}