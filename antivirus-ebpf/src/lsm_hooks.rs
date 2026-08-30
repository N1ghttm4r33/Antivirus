use aya_ebpf::helpers::bpf_send_signal;
use aya_ebpf::macros::lsm;
use aya_ebpf::programs::LsmContext;
use aya_ebpf::helpers::bpf_probe_read_kernel;
use crate::maps::{LSM_EVENT_BPF, LSM_EVENT_COMMIT_CREDS, LSM_EVENT_CAPSET};
use crate::maps::{LSM_EVENT_INODE_SETATTR};
use crate::maps::{LSM_EVENT_KEY_PERMISSION, LSM_EVENT_KERNEL_LOAD_DATA, LSM_EVENT_KERNEL_READ_FILE};
use crate::maps::{LSM_EVENT_MMAP_FILE, LSM_EVENT_OPEN, LSM_EVENT_PATH_LINK, LSM_EVENT_PATH_SYMLINK};
use crate::maps::{LSM_EVENT_SB_MOUNT, LSM_EVENT_SETNS, LSM_EVENT_SHM_ALLOC_SECURITY};
use crate::maps::{LSM_EVENT_SOCKET_BIND, LSM_EVENT_SOCKET_CONNECT, LSM_EVENT_SOCKET_CREATE};
use crate::maps::{LSM_EVENT_TASK_FIX_SETUID, LSM_EVENT_UNSHARE, LSM_EVENT_USERNS_CREATE};
use crate::maps::{LSM_EVENT_FILE_IOCTL, LSM_EVENT_DEV_WRITE, LSM_EVENT_EXEC_DENIED, EXEC_DECISION_MAP, AGENT_PID, DEV_WRITE_BLOCK, SIGNAL_ENABLED, should_emit_throttled, block_ip, is_temp_blocked, is_flow_blocked};
use crate::maps::{policy_bit, is_trusted_exec, is_trusted_pid};
use crate::maps::{LSM_EVENT_RWX, LSM_EVENT_MEMFD_EXEC, LSM_EVENT_PTRACE_BLOCK, LSM_EVENT_SUSPICIOUS_CONNECT};
use antivirus_common::{POLICY_KILL_RWX, POLICY_KILL_MEMFD, POLICY_KILL_PTRACE, POLICY_KILL_C2_PORTS, PORT_FLAG_REPORT, PORT_FLAG_KILL};
use crate::maps::LSM_EVENT_INODE_UNLINK;
use crate::maps::LSM_EVENT_INODE_RENAME;
use crate::maps::{PROT_WRITE, PROT_EXEC, FMODE_WRITE, S_IFBLK};
use aya_ebpf::helpers::{bpf_get_current_uid_gid, bpf_get_current_pid_tgid, bpf_probe_read_kernel_str_bytes, bpf_get_current_task};
use aya_ebpf::helpers::bpf_d_path;
use antivirus_common::bindings::{file, task_struct, linux_binprm, super_block, dentry, inode, mm_struct, nsproxy, pid_namespace};

// Constantes
const AF_INET: u16 = 2;
const SIGKILL: u32 = 9;

/// Envia SIGKILL ao processo atual diretamente do kernel via
/// `bpf_send_signal` (helper 109). Só atua quando o userspace habilitou a
/// feature via mapa SIGNAL_ENABLED e o alvo não é o próprio agente.
#[inline(always)]
fn kill_current_process_bpf() {
    // SAFETY: chamada direta ao helper BPF_FUNC_send_signal, permitida em
    // contexto LSM (sleepable não requerido). Retorna erro em kernels sem
    // suporte, que simplesmente ignoramos (degrada para resposta userspace).
    unsafe {
        let _ = bpf_send_signal(SIGKILL);
    }
}

#[inline(always)]
fn signal_enabled_and_not_agent() -> bool {
    if unsafe { SIGNAL_ENABLED.get(0) }.copied().unwrap_or(0) == 0 {
        return false;
    }
    not_agent()
}

/// Política independente: bloqueio síncrono de escrita em block device
/// (anti-wipe/MBR), habilitada via map DEV_WRITE_BLOCK.
#[inline(always)]
fn dev_write_enforced_and_not_agent() -> bool {
    if unsafe { DEV_WRITE_BLOCK.get(0) }.copied().unwrap_or(0) == 0 {
        return false;
    }
    not_agent()
}

#[inline(always)]
fn not_agent() -> bool {
    let agent_pid = unsafe { AGENT_PID.get(0) }.copied().unwrap_or(0);
    let cur_tgid = bpf_get_current_pid_tgid() as u32;
    agent_pid == 0 || cur_tgid != agent_pid
}

/// ExecKey do binário do processo ATUAL via `task->mm->exe_file->f_inode`,
/// com a mesma formulação de `bprm_check_security` (inode/dev/size/mtime).
/// Usado pelos hooks de RWX para consultar `TRUSTED_EXEC` e não punir JITs
/// legítimos (V8/Electron, JVM, Mesa/llvmpipe). `None` = sem contexto
/// (kernel thread / mm ausente).
#[inline(always)]
unsafe fn current_exec_key() -> Option<crate::maps::ExecKey> {
    let task = aya_ebpf::helpers::bpf_get_current_task() as *const task_struct;
    if task.is_null() { return None; }
    let mm: *mut mm_struct = bpf_probe_read_kernel(&(*task).mm).unwrap_or(core::ptr::null_mut());
    if mm.is_null() { return None; }
    // `exe_file` vive no bloco anônimo gerado pela bindgen.
    let exe_file: *mut file = bpf_probe_read_kernel(&(*mm).__bindgen_anon_1.exe_file).unwrap_or(core::ptr::null_mut());
    if exe_file.is_null() { return None; }
    let f_inode: *mut inode = bpf_probe_read_kernel(&(*exe_file).f_inode).unwrap_or(core::ptr::null_mut());
    if f_inode.is_null() { return None; }
    let i_ino: u64 = bpf_probe_read_kernel(&(*f_inode).i_ino).unwrap_or(0);
    if i_ino == 0 { return None; }
    let i_size: i64 = bpf_probe_read_kernel(&(*f_inode).i_size).unwrap_or(0);
    let mtime: i64 = bpf_probe_read_kernel(&(*f_inode).__i_mtime.tv_sec).unwrap_or(0);
    let sb_ptr: *mut super_block = bpf_probe_read_kernel(&(*f_inode).i_sb).unwrap_or(core::ptr::null_mut());
    if sb_ptr.is_null() { return None; }
    let dev: u64 = bpf_probe_read_kernel(&(*sb_ptr).s_dev).unwrap_or(0).into();
    Some(crate::maps::ExecKey {
        inode: i_ino,
        dev,
        size: i_size as u64,
        mtime: mtime as u64,
    })
}

/// Captura a identidade composta do processo ATUAL:
/// - `start_boottime`: `task_struct.start_boottime` (kernel monotônico) —
///   identifica a encarnação (PID é reciclado; a dupla desambigua).
/// - `ns_id`: inode do pid namespace via
///   `task->nsproxy->pid_ns_for_children->ns.inum` — desambigua PIDs entre
///   containers (namespace confusion).
/// Em falha de leitura retorna (0, 0); a ausência NÃO bloqueia (o userspace
/// re-resolve via procfs quando necessário).
#[inline(always)]
pub unsafe fn current_process_identity() -> (u64, u32) {
    let task = aya_ebpf::helpers::bpf_get_current_task() as *const task_struct;
    if task.is_null() {
        return (0, 0);
    }
    let start_boottime = bpf_probe_read_kernel(&(*task).start_boottime).unwrap_or(0);
    let nsproxy_ptr: *mut nsproxy =
        bpf_probe_read_kernel(&(*task).nsproxy).unwrap_or(core::ptr::null_mut());
    if nsproxy_ptr.is_null() {
        return (start_boottime, 0);
    }
    let pid_ns: *mut pid_namespace =
        bpf_probe_read_kernel(&(*nsproxy_ptr).pid_ns_for_children).unwrap_or(core::ptr::null_mut());
    if pid_ns.is_null() {
        return (start_boottime, 0);
    }
    let inum = bpf_probe_read_kernel(&(*pid_ns).ns.inum).unwrap_or(0);
    (start_boottime, inum)
}

#[repr(C)]
pub struct sockaddr_in {
    pub sin_family: u16,
    pub sin_port: u16,
    pub sin_addr: u32,
    pub sin_zero: [u8; 8],
}

// Filtro de caminhos irrelevantes para evitar flood no RingBuffer
#[inline(always)]
pub fn is_irrelevant_path(buf: &[u8], len: usize) -> bool {
    const IGNORED_PREFIXES: [&[u8]; 8] = [
        b"/usr/lib",
        b"/usr/share",
        b"/usr/include",
        b"/usr/src",
        b"/lib",
        b"/lib64",
        b"/etc",
        b"/proc",
    ];

    for prefix in IGNORED_PREFIXES {
        if len >= prefix.len() && &buf[..prefix.len()] == prefix {
            return true;
        }
    }
    false
}

#[inline(always)]
unsafe fn emit_lsm_event_str(event_type: u8, src: *const u8, max_len: usize) {
    emit_lsm_event_key(event_type, src, max_len, crate::maps::ExecKey { inode: 0, dev: 0, size: 0, mtime: 0 });
}

/// Variante que preenche o `exec_key` do evento (usado pelo detector de
/// respawn no userspace para correlacionar execs negadas ao binário morto).
#[inline(always)]
unsafe fn emit_lsm_event_key(event_type: u8, src: *const u8, max_len: usize, exec_key: crate::maps::ExecKey) {
    use crate::maps::{LsmEvent, LSM_EVENTS, record_ring_drop};
    let size = core::mem::size_of::<LsmEvent>();
    let mut event = match LSM_EVENTS.reserve::<LsmEvent>(0) {
        Some(e) => e,
        None => {
            record_ring_drop(1);
            return;
        }
    };

    let data = event.as_mut_ptr() as *mut LsmEvent;
    core::ptr::write_bytes(data as *mut u8, 0, size);

    let current_task = aya_ebpf::helpers::bpf_get_current_task() as *const task_struct;
    let real_parent = bpf_probe_read_kernel(&(*current_task).real_parent).unwrap_or(core::ptr::null_mut());

    (*data).ts_ns = aya_ebpf::helpers::bpf_ktime_get_ns();
    (*data).pid = bpf_get_current_pid_tgid() as u32;
    (*data).ppid = if !real_parent.is_null() {
        bpf_probe_read_kernel(&(*real_parent).tgid).unwrap_or(0) as u32
    } else {
        0
    };
    let (start_boottime, ns_id) = current_process_identity();
    (*data).start_boottime = start_boottime;
    (*data).ns_id = ns_id;
    (*data).uid = bpf_get_current_uid_gid() as u32;
    (*data).event_type = event_type;
    (*data).comm = aya_ebpf::helpers::bpf_get_current_comm().unwrap_or([0u8; 16]);
    
    (*data).kind = match event_type {
        b'b' => 1,
        b'f' => 2,
        b'c' => 3,
        b'r' => 4,
        b'e' => 5,
        b'p' => 6,
        b'x' => 7,
        b'z' => 8,
        b'F' => 9,
        b'R' => 10,
        b'Q' => 11,
        b'J' => 12,
        _ => 0,
    };

    let len = core::cmp::min(max_len, 256);
    if len > 0 && !src.is_null() {
        core::ptr::copy_nonoverlapping(src, (*data).payload.as_mut_ptr(), len);
        (*data).payload_len = len as u16;
    }
    (*data).exec_key = exec_key;

    event.submit(0);
}

// LSM Hook: bprm_check_security
#[lsm(hook = "bprm_check_security")]
pub fn check_security(ctx: LsmContext) -> i32 {
    unsafe {
        let bprm = ctx.arg::<*const linux_binprm>(0);
        if bprm.is_null() { return 0; }

        let file = (*bprm).file;
        if file.is_null() { return 0; }

        let inode_ptr = (*file).f_inode;
        if inode_ptr.is_null() { return 0; }

        let i_ino: u64 = bpf_probe_read_kernel(&(*inode_ptr).i_ino).unwrap_or(0);
        let i_size: i64 = bpf_probe_read_kernel(&(*inode_ptr).i_size).unwrap_or(0);
        let mtime: i64 = bpf_probe_read_kernel(&(*inode_ptr).__i_mtime.tv_sec).unwrap_or(0);

        let sb_ptr: *mut super_block = bpf_probe_read_kernel(&(*inode_ptr).i_sb).unwrap_or(core::ptr::null_mut());
        if sb_ptr.is_null() { return 0; }

        let dev: u64 = bpf_probe_read_kernel(&(*sb_ptr).s_dev).unwrap_or(0).into();

        let exec_key = crate::maps::ExecKey {
            inode: i_ino,
            dev,
            size: i_size as u64,
            mtime: mtime as u64,
        };

        let now = aya_ebpf::helpers::bpf_ktime_get_ns();

        if let Some(dec) = EXEC_DECISION_MAP.get(&exec_key) {
            if dec.expires_at >= now {
                if dec.verdict == 2 {
                    // Exec negada sincronamente no kernel (ex. binário morto
                    // pelo decision_engine / respawn de watchdog). Notifica o
                    // userspace com o exec_key para correlação e mata a exec.
                    let fdpath = (*bprm).fdpath;
                    if !fdpath.is_null() {
                        let mut buf = [0u8; 256];
                        if let Ok(bytes) = bpf_probe_read_kernel_str_bytes(
                            fdpath as *const u8,
                            core::slice::from_raw_parts_mut(buf.as_mut_ptr(), buf.len()),
                        ) {
                            emit_lsm_event_key(LSM_EVENT_EXEC_DENIED, buf.as_ptr(), bytes.len(), exec_key);
                        } else {
                            emit_lsm_event_key(LSM_EVENT_EXEC_DENIED, core::ptr::null(), 0, exec_key);
                        }
                    } else {
                        emit_lsm_event_key(LSM_EVENT_EXEC_DENIED, core::ptr::null(), 0, exec_key);
                    }
                    return -13;
                }
            } else {
                let _ = EXEC_DECISION_MAP.remove(&exec_key);
            }
        }

        let fdpath = (*bprm).fdpath;
        if fdpath.is_null() { return 0; }

        let mut buf = [0u8; 256];
        let buf_ptr = buf.as_mut_ptr();

        match bpf_probe_read_kernel_str_bytes(
            fdpath as *const u8,
            core::slice::from_raw_parts_mut(buf_ptr, 256),
        ) {
            Ok(bytes) => {
                let len = bytes.len();
                let is_memfd = (len >= 6 && bytes[0] == b'm' && bytes[1] == b'e' && bytes[2] == b'm' && bytes[3] == b'f' && bytes[4] == b'd' && bytes[5] == b':') ||
                           (len >= 7 && bytes[0] == b'/' && bytes[1] == b'm' && bytes[2] == b'e' && bytes[3] == b'm' && bytes[4] == b'f' && bytes[5] == b'd' && bytes[6] == b':');
                
                if is_memfd {
                    // memfd_exec (T1651/T1204): tooling legítimo também usa
                    // (bash/podman/containers, process-substitution; ex.: o
                    // próprio Firefox lança filhos via memfd+fexecve).
                    // SEMPRE reporta ao userspace; só bloqueia com a política
                    // `kill_memfd` armada e fora do agente (modo lab/CTF).
                    emit_lsm_event_str(LSM_EVENT_MEMFD_EXEC, buf_ptr, len);
                    if policy_bit(POLICY_KILL_MEMFD) && signal_enabled_and_not_agent() {
                        return -13;
                    }
                }

                // Carrega o exec_key REAL do binário em execução: sem isso o
                // userspace recebia chave zerada (quebrava a correlação
                // hash/ELiF/YARA e o DenyExec - negava o inode 0!).
                emit_lsm_event_key(b'b', buf_ptr, len, exec_key);
            }
            Err(_) => {}
        }
    }

    0
}

// LSM Hook: file_open
#[lsm(hook = "file_open")]
pub fn file_open(ctx: LsmContext) -> i32 {
    unsafe {
        let file = ctx.arg::<*const file>(0);
        if file.is_null() { return 0; }

        let f_mode = bpf_probe_read_kernel(&(*file).f_mode).unwrap_or(0);
        if (f_mode & FMODE_WRITE) == 0 {
            return 0;
        }

        // ---- Anti-wipe (MEMZ-like): negação SÍNCRONA no kernel de escrita em
        // block device (ex. dd of=/dev/sda, wipefs). Fail-open: só bloqueia com
        // a política DEV_WRITE_BLOCK armada e fora do agente. O evento b'W' vai
        // ao userspace apenas para alerta/auditoria — o deny é imediato aqui.
        let f_inode: *mut inode = bpf_probe_read_kernel(&(*file).f_inode).unwrap_or(core::ptr::null_mut());
        if !f_inode.is_null() {
            let i_mode = bpf_probe_read_kernel(&(*f_inode).i_mode).unwrap_or(0) as u32;
            if (i_mode & S_IFBLK) == S_IFBLK && dev_write_enforced_and_not_agent() {
                let blk_path = core::ptr::addr_of!((*file).f_path);
                let mut blk_buf = [0u8; 256];
                let blk_ret = bpf_d_path(blk_path as *mut _, blk_buf.as_mut_ptr() as *mut _, 256);
                if blk_ret > 0 {
                    emit_lsm_event_str(LSM_EVENT_DEV_WRITE, blk_buf.as_ptr(), blk_ret as usize);
                } else {
                    emit_lsm_event_str(LSM_EVENT_DEV_WRITE, core::ptr::null(), 0);
                }
                return -13; // -EACCES: bloqueado NO kernel, sem round-trip
            }
        }

        let path = core::ptr::addr_of!((*file).f_path);
        let mut buf = [0u8; 256];
        let ret = bpf_d_path(path as *mut _, buf.as_mut_ptr() as *mut _, 256);

        if ret > 0 {
            if is_irrelevant_path(&buf, ret as usize) {
                return 0;
            }
            // Throttle por evento/CPU (1/s) para não alagar o RingBuffer LSM:
            // em máquina ativa os opens-para-escrita são dezenas de milhares/s.
            if !should_emit_throttled(LSM_EVENT_OPEN) {
                return 0;
            }
            emit_lsm_event_str(LSM_EVENT_OPEN, buf.as_mut_ptr(), ret as usize);
        }
    }
    0
}

// LSM Hook: file_mprotect - Prevenção de RWX
//
// Política explícita: RWX é observado (evento `R` com exec_key) e só é
// NEGADO com `policy.kill_rwx` armado. Binários em TRUSTED_EXEC (JITs
// legítimos: V8/Electron, JVM, Mesa/llvmpipe) NUNCA são punidos.
#[lsm(hook = "file_mprotect")]
pub fn file_mprotect(ctx: LsmContext) -> i32 {
    let reqprot = ctx.arg::<u64>(1);

    if (reqprot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC) {
        let cur = unsafe { current_exec_key() };
        let mut trusted = cur
            .as_ref()
            .map(|k| is_trusted_exec(k))
            .unwrap_or(false);
        // Confiança por ancestralidade: se o processo (ou seu pai) é
        // confiável, o RWX do filho (fork do Firefox etc.) passa livre.
        if !trusted {
            let pid = bpf_get_current_pid_tgid() as u32;
            let ppid = unsafe {
                let task = bpf_get_current_task() as *const task_struct;
                if task.is_null() {
                    0
                } else {
                    let rp = bpf_probe_read_kernel(&(*task).real_parent)
                        .unwrap_or(core::ptr::null_mut());
                    if rp.is_null() {
                        0
                    } else {
                        bpf_probe_read_kernel(&(*rp).tgid).unwrap_or(0) as u32
                    }
                }
            };
            trusted = is_trusted_pid(pid, ppid);
        }

        if !trusted {
            let deny = policy_bit(POLICY_KILL_RWX) && signal_enabled_and_not_agent();
            if should_emit_throttled(LSM_EVENT_RWX) {
                let flag: u8 = u8::from(deny);
                let key = cur.unwrap_or(crate::maps::ExecKey {
                    inode: 0, dev: 0, size: 0, mtime: 0,
                });
                unsafe {
                    emit_lsm_event_key(LSM_EVENT_RWX, &flag as *const u8, 1, key);
                }
            }
            if deny {
                return -1;
            }
        }
    }
    0
}

// LSM Hook: ptrace_access_check - Anti-injeção (T1055)
//
// Sempre reporta; só NEGA com `policy.kill_ptrace` armado (e não-agente),
// preservando debuggers/profilers legítimos por padrão.
#[lsm(hook = "ptrace_access_check")]
pub fn ptrace_access_check(_ctx: LsmContext) -> i32 {
    let uid = (bpf_get_current_uid_gid() & 0xFFFFFFFF) as u32;
    if uid != 0 {
        unsafe {
            if should_emit_throttled(LSM_EVENT_PTRACE_BLOCK) {
                emit_lsm_event_str(LSM_EVENT_PTRACE_BLOCK, core::ptr::null(), 0);
            }
        }
        if policy_bit(POLICY_KILL_PTRACE) && signal_enabled_and_not_agent() {
            return -1;
        }
    }
    0
}

// LSM Hook: socket_connect
#[lsm(hook = "socket_connect")]
pub fn socket_connect(ctx: LsmContext) -> i32 {
    unsafe {
        let address = ctx.arg::<*const sockaddr_in>(1);
        if address.is_null() { return 0; }

        if let Ok(family) = bpf_probe_read_kernel(&(*address).sin_family) {
            if family == AF_INET {
                if let (Ok(ip), Ok(port)) = (
                    bpf_probe_read_kernel(&(*address).sin_addr),
                    bpf_probe_read_kernel(&(*address).sin_port)
                ) {
                    let ip_bytes = ip.to_ne_bytes();
                    let dst_ip = u32::from_ne_bytes(ip_bytes);
                    let dst_port = u16::from_be(port);

                    // Bloqueios de inteligência de ameaça (explicitos):
                    // abuseip/temp/flow — hard deny, sem falso positivo.
                    if block_ip(dst_ip)
                        || is_temp_blocked(dst_ip)
                        || is_flow_blocked(&crate::maps::FlowKey {
                            src_ip: dst_ip,
                            dst_port_be: port,
                            proto: 6,
                            _pad: 0,
                        })
                    {
                        return -1;
                    }

                    // Portas típicas de C2 / movimento lateral (T1071/T1043):
                    // a lista é CONFIGURÁVEL (map `SUSPICIOUS_PORTS` populado do
                    // userspace — [policy].suspicious_ports; default = um conjunto
                    // conhecido). SEMPRE reportam (evento `J` com a porta); só
                    // bloqueiam com `policy.kill_c2_ports` armado e quando a porta
                    // tem PORT_FLAG_KILL. Evita quebrar serviços legítimos
                    // (ex.: adb na 5555, jupyter na 8888) por padrão.
                    if let Some(pflags) = unsafe { crate::maps::SUSPICIOUS_PORTS.get(&dst_port) } {
                        if pflags & PORT_FLAG_REPORT != 0 {
                            if should_emit_throttled(LSM_EVENT_SUSPICIOUS_CONNECT) {
                                // payload = ip (4, native) + porta (2, big-endian)
                                let mut payload = [0u8; 6];
                                payload[..4].copy_from_slice(&ip_bytes);
                                payload[4..].copy_from_slice(&dst_port.to_be_bytes());
                                emit_lsm_event_str(LSM_EVENT_SUSPICIOUS_CONNECT, payload.as_ptr(), 6);
                            }
                            if (pflags & PORT_FLAG_KILL != 0)
                                && policy_bit(POLICY_KILL_C2_PORTS)
                                && signal_enabled_and_not_agent()
                            {
                                return -1;
                            }
                        }
                    }

                    let payload = ip_bytes;
                    emit_lsm_event_str(LSM_EVENT_SOCKET_CONNECT, payload.as_ptr(), 4);
                }
            }
        }
    }
    0
}

// LSM Hook: socket_bind
#[lsm(hook = "socket_bind")]
pub fn socket_bind(ctx: LsmContext) -> i32 {
    unsafe {
        let address = ctx.arg::<*const sockaddr_in>(1);
        if address.is_null() { return 0; }

        if let Ok(family) = bpf_probe_read_kernel(&(*address).sin_family) {
            if family == AF_INET {
                if let Ok(port) = bpf_probe_read_kernel(&(*address).sin_port) {
                    let port_be = u16::from_be(port);
                    let payload = port_be.to_ne_bytes();
                    emit_lsm_event_str(LSM_EVENT_SOCKET_BIND, payload.as_ptr(), 2);
                }
            }
        }
    }
    0
}

// LSM Hook: kernel_read_file - Anti-rootkit
#[lsm(hook = "kernel_read_file")]
pub fn kernel_read_file(ctx: LsmContext) -> i32 {
    unsafe {
        let id = ctx.arg::<u32>(1);
        
        if id == 1 {
            let uid = (bpf_get_current_uid_gid() & 0xFFFFFFFF) as u32;
            // Firmware/module load por não-root: só bloqueia com enforcement
            // armado e não-agente (fail-open); senão detecta e deixa passar.
            if uid != 0 && signal_enabled_and_not_agent() {
                if should_emit_throttled(LSM_EVENT_KERNEL_READ_FILE) {
                    emit_lsm_event_str(LSM_EVENT_KERNEL_READ_FILE, core::ptr::null(), 0);
                }
                return -1;
            }
        }
        
        if should_emit_throttled(LSM_EVENT_KERNEL_READ_FILE) {
            emit_lsm_event_str(LSM_EVENT_KERNEL_READ_FILE, core::ptr::null(), 0);
        }
    }
    0
}

// LSM Hook: kernel_load_data
#[lsm(hook = "kernel_load_data")]
pub fn kernel_load_data(_ctx: LsmContext) -> i32 {
    unsafe {
        if should_emit_throttled(LSM_EVENT_KERNEL_LOAD_DATA) {
            emit_lsm_event_str(LSM_EVENT_KERNEL_LOAD_DATA, core::ptr::null(), 0);
        }
    }
    0
}

// LSM Hook: task_fix_setuid
#[lsm(hook = "task_fix_setuid")]
pub fn task_fix_setuid(_ctx: LsmContext) -> i32 {
    unsafe {
        if should_emit_throttled(LSM_EVENT_TASK_FIX_SETUID) {
            emit_lsm_event_str(LSM_EVENT_TASK_FIX_SETUID, core::ptr::null(), 0);
        }
    }
    0
}

// LSM Hook: commit_creds
#[lsm(hook = "commit_creds")]
pub fn commit_creds(_ctx: LsmContext) -> i32 {
    unsafe {
        if should_emit_throttled(LSM_EVENT_COMMIT_CREDS) {
            emit_lsm_event_str(LSM_EVENT_COMMIT_CREDS, core::ptr::null(), 0);
        }
    }
    0
}

// LSM Hook: userns_create
#[lsm(hook = "userns_create")]
pub fn userns_create(_ctx: LsmContext) -> i32 {
    unsafe {
        if should_emit_throttled(LSM_EVENT_USERNS_CREATE) {
            emit_lsm_event_str(LSM_EVENT_USERNS_CREATE, core::ptr::null(), 0);
        }
    }
    0
}

// LSM Hook: setns
#[lsm(hook = "setns")]
pub fn setns(ctx: LsmContext) -> i32 {
    unsafe {
        if should_emit_throttled(LSM_EVENT_SETNS) {
            let flags = ctx.arg::<u64>(0);
            let payload = flags.to_ne_bytes();
            emit_lsm_event_str(LSM_EVENT_SETNS, payload.as_ptr(), 8);
        }
    }
    0
}

// LSM Hook: unshare
#[lsm(hook = "unshare")]
pub fn unshare(ctx: LsmContext) -> i32 {
    unsafe {
        if should_emit_throttled(LSM_EVENT_UNSHARE) {
            let flags = ctx.arg::<u64>(0);
            let payload = flags.to_ne_bytes();
            emit_lsm_event_str(LSM_EVENT_UNSHARE, payload.as_ptr(), 8);
        }
    }
    0
}

// LSM Hook: inode_setattr
#[lsm(hook = "inode_setattr")]
pub fn inode_setattr(_ctx: LsmContext) -> i32 {
    unsafe {
        if should_emit_throttled(LSM_EVENT_INODE_SETATTR) {
            emit_lsm_event_str(LSM_EVENT_INODE_SETATTR, core::ptr::null(), 0);
        }
    }
    0
}

// LSM Hook: path_link
#[lsm(hook = "path_link")]
pub fn path_link(_ctx: LsmContext) -> i32 {
    unsafe {
        if should_emit_throttled(LSM_EVENT_PATH_LINK) {
            emit_lsm_event_str(LSM_EVENT_PATH_LINK, core::ptr::null(), 0);
        }
    }
    0
}

// LSM Hook: path_symlink
#[lsm(hook = "path_symlink")]
pub fn path_symlink(_ctx: LsmContext) -> i32 {
    unsafe {
        if should_emit_throttled(LSM_EVENT_PATH_SYMLINK) {
            emit_lsm_event_str(LSM_EVENT_PATH_SYMLINK, core::ptr::null(), 0);
        }
    }
    0
}

// LSM Hook: key_permission
#[lsm(hook = "key_permission")]
pub fn key_permission(_ctx: LsmContext) -> i32 {
    unsafe {
        if should_emit_throttled(LSM_EVENT_KEY_PERMISSION) {
            emit_lsm_event_str(LSM_EVENT_KEY_PERMISSION, core::ptr::null(), 0);
        }
    }
    0
}

// LSM Hook: mmap_file
//
// Política explícita: RWX é observado (evento `R` com exec_key) e só é
// NEGADO (com kill) com `policy.kill_rwx` armado. Binários em TRUSTED_EXEC
// (JITs legítimos: V8/Electron, JVM, Mesa/llvmpipe) NUNCA são punidos —
// elimina o kill silencioso que derrubava navegadores/apps gráficos.
#[lsm(hook = "mmap_file")]
pub fn mmap_file(ctx: LsmContext) -> i32 {
    unsafe {
        let prot = ctx.arg::<u64>(1);
        if (prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC) {
            let cur = current_exec_key();
            let mut trusted = cur
                .as_ref()
                .map(|k| is_trusted_exec(k))
                .unwrap_or(false);
            // Confiança por ancestralidade (filhos de processo confiável)
            if !trusted {
                let pid = bpf_get_current_pid_tgid() as u32;
                let ppid = {
                    let task = bpf_get_current_task() as *const task_struct;
                    if task.is_null() {
                        0
                    } else {
                        let rp = bpf_probe_read_kernel(&(*task).real_parent)
                            .unwrap_or(core::ptr::null_mut());
                        if rp.is_null() {
                            0
                        } else {
                            bpf_probe_read_kernel(&(*rp).tgid).unwrap_or(0) as u32
                        }
                    }
                };
                trusted = is_trusted_pid(pid, ppid);
            }
            if !trusted {
                let deny = policy_bit(POLICY_KILL_RWX) && signal_enabled_and_not_agent();
                if should_emit_throttled(LSM_EVENT_RWX) {
                    let flag: u8 = u8::from(deny);
                    let key = cur.unwrap_or(crate::maps::ExecKey {
                        inode: 0, dev: 0, size: 0, mtime: 0,
                    });
                    emit_lsm_event_key(LSM_EVENT_RWX, &flag as *const u8, 1, key);
                }
                if deny {
                    kill_current_process_bpf();
                    return -1;
                }
            }
        }
        if should_emit_throttled(LSM_EVENT_MMAP_FILE) {
            emit_lsm_event_str(LSM_EVENT_MMAP_FILE, core::ptr::null(), 0);
        }
    }
    0
}

// LSM Hook: file_ioctl
#[lsm(hook = "file_ioctl")]
pub fn file_ioctl(ctx: LsmContext) -> i32 {
    unsafe {
        if should_emit_throttled(LSM_EVENT_FILE_IOCTL) {
            let cmd = ctx.arg::<u32>(1);
            let payload = cmd.to_ne_bytes();
            emit_lsm_event_str(LSM_EVENT_FILE_IOCTL, payload.as_ptr(), 4);
        }
    }
    0
}

// LSM Hook: socket_create
#[lsm(hook = "socket_create")]
pub fn socket_create(ctx: LsmContext) -> i32 {
    unsafe {
        if should_emit_throttled(LSM_EVENT_SOCKET_CREATE) {
            let family = ctx.arg::<i32>(0);
            let sock_type = ctx.arg::<i32>(1);
            let mut payload = [0u8; 8];
            payload[..4].copy_from_slice(&family.to_ne_bytes());
            payload[4..].copy_from_slice(&sock_type.to_ne_bytes());
            emit_lsm_event_str(LSM_EVENT_SOCKET_CREATE, payload.as_ptr(), 8);
        }
    }
    0
}

// LSM Hook: capset
#[lsm(hook = "capset")]
pub fn capset(_ctx: LsmContext) -> i32 {
    unsafe {
        if should_emit_throttled(LSM_EVENT_CAPSET) {
            emit_lsm_event_str(LSM_EVENT_CAPSET, core::ptr::null(), 0);
        }
    }
    0
}

// LSM Hook: sb_mount
#[lsm(hook = "sb_mount")]
pub fn sb_mount(_ctx: LsmContext) -> i32 {
    unsafe {
        if should_emit_throttled(LSM_EVENT_SB_MOUNT) {
            emit_lsm_event_str(LSM_EVENT_SB_MOUNT, core::ptr::null(), 0);
        }
    }
    0
}

// LSM Hook: shm_alloc_security
#[lsm(hook = "shm_alloc_security")]
pub fn shm_alloc_security(_ctx: LsmContext) -> i32 {
    unsafe {
        if should_emit_throttled(LSM_EVENT_SHM_ALLOC_SECURITY) {
            emit_lsm_event_str(LSM_EVENT_SHM_ALLOC_SECURITY, core::ptr::null(), 0);
        }
    }
    0
}

// LSM Hook: bpf - Monitorar eBPF
#[lsm(hook = "bpf")]
pub fn bpf(ctx: LsmContext) -> i32 {
    unsafe {
        let cmd = ctx.arg::<u32>(0);
        let payload = cmd.to_ne_bytes();
        
        if cmd == 5 || cmd == 0 {
            let uid = (bpf_get_current_uid_gid() & 0xFFFFFFFF) as u32;
            if uid != 0 {
                if should_emit_throttled(LSM_EVENT_BPF) {
                    emit_lsm_event_str(LSM_EVENT_BPF, payload.as_ptr(), 4);
                }
                // Carregar programas eBPF sendo não-root: forte indicador de
                // rootkit. Fail-open: só bloqueia (e mata, se habilitado) com
                // enforcement armado e contra não-agente.
                if signal_enabled_and_not_agent() {
                    kill_current_process_bpf();
                    return -1;
                }
            }
        }
        
        if should_emit_throttled(LSM_EVENT_BPF) {
            emit_lsm_event_str(LSM_EVENT_BPF, payload.as_ptr(), 4);
        }
    }
    0
}

// Self-Defense: task_kill
#[lsm(hook = "task_kill")]
pub fn task_kill(ctx: LsmContext) -> i32 {
    unsafe {
        let target_task = ctx.arg::<*const task_struct>(0);
        if target_task.is_null() { return 0; }
        
        let target_pid = bpf_probe_read_kernel(&(*target_task).tgid).unwrap_or(0) as u32;
        let agent_pid = AGENT_PID.get(0).copied().unwrap_or(0);
        
        if agent_pid > 0 && target_pid == agent_pid {
            let uid = (bpf_get_current_uid_gid() & 0xFFFFFFFF) as u32;
            if uid != 0 {
                return -1; 
            }
        }
    }
    0
}

// LSM Hook: inode_unlink — monitora deleção de arquivos (comportamento típico
// de ransomware: apagar/em massa os alvos antes da criptografia).
#[lsm(hook = "inode_unlink")]
pub fn inode_unlink(ctx: LsmContext) -> i32 {
    unsafe {
        if !should_emit_throttled(LSM_EVENT_INODE_UNLINK) {
            return 0;
        }
        // assinatura: int inode_unlink(struct inode *dir, struct dentry *victim)
        let victim: *const dentry = ctx.arg(1);
        if victim.is_null() {
            emit_lsm_event_str(LSM_EVENT_INODE_UNLINK, core::ptr::null(), 0);
            return 0;
        }
        let name_ptr = bpf_probe_read_kernel(&(*victim).d_name.name)
            .unwrap_or(core::ptr::null());
        let mut buf = [0u8; 64];
        let mut len = 0usize;
        if !name_ptr.is_null() {
            let mut tmp = [0u8; 64];
            if let Ok(read) = bpf_probe_read_kernel_str_bytes(
                name_ptr,
                core::slice::from_raw_parts_mut(tmp.as_mut_ptr(), tmp.len()),
            ) {
                len = core::cmp::min(read.len(), buf.len());
                buf[..len].copy_from_slice(&tmp[..len]);
            }
        }
        emit_lsm_event_str(LSM_EVENT_INODE_UNLINK, buf.as_ptr(), len);
    }
    0
}

// LSM Hook: inode_rename — monitora renomeação em massa (ransomware renomeia
// os arquivos criptografados com uma extensão característica).
#[lsm(hook = "inode_rename")]
pub fn inode_rename(ctx: LsmContext) -> i32 {
    unsafe {
        if !should_emit_throttled(LSM_EVENT_INODE_RENAME) {
            return 0;
        }
        // assinatura: int inode_rename(struct inode *old_dir,
        //     struct dentry *old_dentry, struct inode *new_dir,
        //     struct dentry *new_dentry)
        let new_dentry: *const dentry = ctx.arg(3);
        if new_dentry.is_null() {
            emit_lsm_event_str(LSM_EVENT_INODE_RENAME, core::ptr::null(), 0);
            return 0;
        }
        let name_ptr = bpf_probe_read_kernel(&(*new_dentry).d_name.name)
            .unwrap_or(core::ptr::null());
        let mut buf = [0u8; 64];
        let mut len = 0usize;
        if !name_ptr.is_null() {
            let mut tmp = [0u8; 64];
            if let Ok(read) = bpf_probe_read_kernel_str_bytes(
                name_ptr,
                core::slice::from_raw_parts_mut(tmp.as_mut_ptr(), tmp.len()),
            ) {
                len = core::cmp::min(read.len(), buf.len());
                buf[..len].copy_from_slice(&tmp[..len]);
            }
        }
        emit_lsm_event_str(LSM_EVENT_INODE_RENAME, buf.as_ptr(), len);
    }
    0
}