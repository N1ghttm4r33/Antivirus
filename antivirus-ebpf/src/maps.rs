use aya_ebpf::macros::map;
use aya_ebpf::maps::{Array, BloomFilter, HashMap, LruHashMap, PerCpuArray, RingBuf};
use aya_ebpf::helpers::bpf_ktime_get_ns;

// Constantes de eventos LSM
pub const LSM_EVENT_OPEN: u8 = b'f';
pub const LSM_EVENT_SOCKET_CONNECT: u8 = b'c';
pub const LSM_EVENT_SOCKET_BIND: u8 = b'd';
pub const LSM_EVENT_INODE_RENAME: u8 = b'r';
pub const LSM_EVENT_INODE_UNLINK: u8 = b'e';
pub const LSM_EVENT_KERNEL_READ_FILE: u8 = b'k';
pub const LSM_EVENT_KERNEL_LOAD_DATA: u8 = b'l';
pub const LSM_EVENT_TASK_FIX_SETUID: u8 = b't';
pub const LSM_EVENT_COMMIT_CREDS: u8 = b'v';
pub const LSM_EVENT_USERNS_CREATE: u8 = b'u';
pub const LSM_EVENT_SETNS: u8 = b's';
pub const LSM_EVENT_UNSHARE: u8 = b'n';
pub const LSM_EVENT_INODE_SETATTR: u8 = b'a';
pub const LSM_EVENT_PATH_LINK: u8 = b'K';
pub const LSM_EVENT_PATH_SYMLINK: u8 = b'S';
pub const LSM_EVENT_KEY_PERMISSION: u8 = b'P';
pub const LSM_EVENT_MMAP_FILE: u8 = b'm';
pub const LSM_EVENT_FILE_IOCTL: u8 = b'I';
pub const LSM_EVENT_SOCKET_CREATE: u8 = b'o';
pub const LSM_EVENT_CAPSET: u8 = b'C';
pub const LSM_EVENT_SB_MOUNT: u8 = b'M';
pub const LSM_EVENT_SHM_ALLOC_SECURITY: u8 = b'H';
pub const LSM_EVENT_BPF: u8 = b'p';
pub const LSM_EVENT_EXECVE: u8 = b'x';
pub const LSM_EVENT_PROCESS_EXIT: u8 = b'z';
/// Bloqueio síncrono no kernel: open para ESCRITA em block device.
pub const LSM_EVENT_DEV_WRITE: u8 = b'W';
/// Exec negada sincronamente pelo kernel via EXEC_DECISION_MAP (respawn).
pub const LSM_EVENT_EXEC_DENIED: u8 = b'X';
/// mmap/mprotect RWX observado (binário não-verificado; staging de código).
pub const LSM_EVENT_RWX: u8 = b'R';
/// Execução via memfd_create+fexecve observada (payload sem arquivo em disco).
pub const LSM_EVENT_MEMFD_EXEC: u8 = b'F';
/// Tentativa de ptrace sobre processo alheio (anti-injeção) observada.
pub const LSM_EVENT_PTRACE_BLOCK: u8 = b'Q';
/// Connect para porta tipicamente associada a C2 (observado).
pub const LSM_EVENT_SUSPICIOUS_CONNECT: u8 = b'J';
/// Rate-limit de eventos ARP (respostas) emitidos pelo XDP.
pub const EVENT_ARP_SPOOF: u8 = b'A';

// Constantes de eventos de rede
pub const REASON_PORT_SCAN: u8 = 1;
pub const REASON_XMAS_SCAN: u8 = 3;
pub const REASON_MALFORMED: u8 = 4;
pub const REASON_SUSPICIOUS_PAYLOAD: u8 = 5;
pub const REASON_ARP_SPOOF: u8 = 6;
pub const REASON_ICMPV6_REDIRECT: u8 = 7;
pub const REASON_NON_IPV4: u8 = 8;

#[map(name = "AYA_LOGS")]
pub static mut AYA_LOGS: RingBuf = RingBuf::with_byte_size(1 << 17, 0);

// Hashmap de IPs bloqueados do AbuseIPDB
#[map]
pub static mut BLOCKLIST: BloomFilter<u32> = BloomFilter::with_max_entries(400000, 0);

#[repr(C)]
#[derive(Copy, Clone)]
pub struct TempBlock {
    pub until: u64,
}

#[map(name = "temp_block")]
pub static mut TEMP_BLOCK: LruHashMap<u32, TempBlock> =
    LruHashMap::with_max_entries(8192, 0);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ExecKey {
    pub inode: u64,
    pub dev: u64,
    pub size: u64,
    pub mtime: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ExecDecision {
    pub verdict: u8,      // 0 = unknown, 1 = allow, 2 = deny
    pub expires_at: u64,  // ktime_ns
}

#[map(name = "EXEC_DECISION_MAP")]
pub static mut EXEC_DECISION_MAP: LruHashMap<ExecKey, ExecDecision> =
    LruHashMap::<ExecKey, ExecDecision>::with_max_entries(16384, 0);

#[repr(C)]
pub struct NetEvent {
    pub timestamp_ns: u64,
    pub kind: u8,
    pub src_ip: u32,
    pub dst_port: u16,
    pub proto: u8,
    pub reason: u8,
    pub payload_len: u8,
    pub payload: [u8; 256],
    // ---- campos aditivos p/ não-IPv4 (mantêm os offsets acima intactos) ----
    /// IPv6 source (16 bytes). [0;16] em eventos IPv4.
    pub src_ip6: [u8; 16],
    /// 1 se o evento é de dimensão IPv6 (senão 0 = IPv4/ARP).
    pub is_ipv6: u8,
}

#[repr(C)]
pub struct LsmEvent {
    pub ts_ns: u64,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub event_type: u8,
    pub payload_len: u16,
    pub comm: [u8; 16],
    pub payload: [u8; 256],
    pub kind: u8, // 1 = bprm_check_security, 2 = file_open, 3 = execve
    pub exec_key: ExecKey,
    // ---- campos aditivos p/ identidade composta (híbrido) ----
    // Adicionados no FIM para manter compatibilidade de offsets com o mirror
    // userspace (networking::LsmEventBin); a captura é feita no kernel via
    // task_struct (start_boottime) e nsproxy->pid_ns_for_children->ns.inum.
    /// Início do processo (kernel monotônico) — identifica a encarnação
    /// (PID é reciclado; (pid, start_boottime) desambigua encarnações).
    pub start_boottime: u64,
    /// Inode do pid namespace do processo (desambigua PIDs entre containers).
    pub ns_id: u32,
    pub _pad: u32,
}

#[map(name = "LSM_EVENTS")]
pub static mut LSM_EVENTS: RingBuf = RingBuf::with_byte_size(1 << 24, 0);

#[map(name = "NET_EVENTS")]
pub static mut NET_EVENTS: RingBuf = RingBuf::with_byte_size(1 << 24, 0);

#[map(name = "AGENT_PID")]
pub static mut AGENT_PID: Array<u32> = Array::with_max_entries(1, 0);

/// Flag (0/1) que habilita a política de bloqueio síncrono de escrita em
/// block devices (anti-wipe/MBR). Independente de SIGNAL_ENABLED; definida
/// pelo userspace conforme `features.block_dev_write` da config.
#[map(name = "DEV_WRITE_BLOCK")]
pub static mut DEV_WRITE_BLOCK: Array<u32> = Array::with_max_entries(1, 0);

/// Flag (0/1) que habilita o `bpf_send_signal` no kernel. Definida pelo
/// userspace conforme `features.bpf_signal` da config. Hoje funciona como
/// CAPACIDADE (autoriza kills heurísticos gated pelos bits de POLICY_FLAGS).
#[map(name = "SIGNAL_ENABLED")]
pub static mut SIGNAL_ENABLED: Array<u32> = Array::with_max_entries(1, 0);

/// Máscara de bits de POLÍTICA de enforcement síncrono (ver
/// `antivirus_common::POLICY_KILL_*`). Cada bit autoriza UMA heurística;
/// sem o bit correspondente, o hook apenas observa/emite evento. Escrita
/// pelo userspace conforme a seção `[policy]` da config.
#[map(name = "POLICY_FLAGS")]
pub static mut POLICY_FLAGS: Array<u32> = Array::with_max_entries(1, 0);

/// Canário anti-tamper: um adversary com CAP_BPF pode rodar `bpftool map update`
/// e zerar/alterar nossa política (POLICY_FLAGS/SIGNAL_ENABLED) para desarmar o
/// agente sem tocar o processo. O userspace planta um valor sentinela nesta
/// faixa de índices e um watchdog lê periodicamente: se divergir, restaura e
/// alerta. `max_entries(32)` dá faixa suficiente para N sentinelas separadas.
#[map(name = "TRUST_CANARY")]
pub static mut TRUST_CANARY: Array<u32> = Array::with_max_entries(32, 0);

/// Portas suspeitas de C2 / movimento lateral, CONFIGURÁVEIS (não mais uma
/// lista mágica hardcoded). `port -> bitmask` usando `PORT_FLAG_*` de
/// `antivirus_common`. Populado pelo userspace a partir da seção
/// `[policy].suspicious_ports` da config. Permite ampliar a cobertura para
/// qualquer porta sem recompilar o kernel.
#[map(name = "SUSPICIOUS_PORTS")]
pub static mut SUSPICIOUS_PORTS: HashMap<u16, u32> =
    HashMap::<u16, u32>::with_max_entries(256, 0);

/// Consulta um bit específico da máscara de política. Fail-open: mapa
/// indisponível = política desarmada (apenas observar).
#[inline(always)]
pub fn policy_bit(bit: u32) -> bool {
    unsafe {
        match POLICY_FLAGS.get(0) {
            Some(f) => (*f & bit) != 0,
            None => false,
        }
    }
}

/// Decisão de confiança para um binário, com expiração (TTL).
/// O userspace insere `trusted` com um `expires_at` (ktime_ns = CLOCK_MONOTONIC):
/// a confiança RENOVA a cada execução consistente (recebe TTL novo) e expira se
/// o binário parar de ser usado — o hook volta a observá-lo e o userspace
/// re-executa o scan on-demand.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TrustDecision {
    pub trusted: u8,
    pub expires_at: u64, // ktime_ns (CLOCK_MONOTONIC)
}

/// Binários confiáveis (ExecKey -> TrustDecision). Alimentado pelo userspace
/// quando o binário é verificado: pacote-owned íntegro (TTL longo) ou scan
/// on-demand limpo (hash + ELiF + YARA, TTL curto). O hook RWX consulta este
/// mapa para NUNCA punir JITs legítimos (V8, JVM, Mesa). Entradas expiram e
/// são removidas; sem confiança o binário é tratado como não verificado.
#[map(name = "TRUSTED_EXEC")]
pub static mut TRUSTED_EXEC: LruHashMap<ExecKey, TrustDecision> =
    LruHashMap::with_max_entries(16384, 0);

#[inline(always)]
pub fn is_trusted_exec(key: &ExecKey) -> bool {
    unsafe {
        match TRUSTED_EXEC.get(key) {
            Some(v) => {
                let now = bpf_ktime_get_ns();
                if v.expires_at >= now {
                    v.trusted != 0
                } else {
                    // Expirado: remove para manter o mapa enxuto e volta a
                    // observar o binário até o userspace renovar.
                    let _ = TRUSTED_EXEC.remove(key);
                    false
                }
            }
            None => false,
        }
    }
}

/// PIDs de processos confiáveis (cujo binário foi verificado como legítimo).
/// Quando um processo confiável faz fork, os filhos herdam a confiança via
/// `is_trusted_pid` (verifica PID atual + parent). Isso captura filhos do
/// Firefox (`Web Content`, `DOM Worker`, etc.), que nunca geram exec mas
/// fazem RWX via JIT.
#[map(name = "TRUSTED_PID")]
pub static mut TRUSTED_PID: aya_ebpf::maps::HashMap<u32, u8> =
    aya_ebpf::maps::HashMap::with_max_entries(16384, 0);

#[inline(always)]
pub fn is_trusted_pid(pid: u32, parent_tgid: u32) -> bool {
    unsafe {
        if TRUSTED_PID.get(&pid).map(|v| *v != 0).unwrap_or(false) {
            return true;
        }
        if parent_tgid > 0 && parent_tgid != pid {
            TRUSTED_PID.get(&parent_tgid).map(|v| *v != 0).unwrap_or(false)
        } else {
            false
        }
    }
}

#[inline(always)]
pub fn mark_trusted_pid(pid: u32) {
    unsafe {
        let _ = TRUSTED_PID.insert(&pid, &1u8, 0);
    }
}

/// Contadores de descarte por RingBuf (per-CPU):
/// 0 = NET_EVENTS, 1 = LSM_EVENTS, 2 = tracepoints.
/// Lido pelo userspace a cada ciclo de métricas para detectar perda sob carga.
#[map(name = "DROP_COUNTS")]
pub static mut DROP_COUNTS: PerCpuArray<u64> = PerCpuArray::with_max_entries(4, 0);

#[inline(always)]
pub fn record_ring_drop(idx: u32) {
    unsafe {
        if let Some(c) = DROP_COUNTS.get_ptr_mut(idx) {
            *c = (*c).wrapping_add(1);
        }
    }
}

// Rate-limit (throttle) para evitar flood no RingBuffer
#[map]
pub static mut EVENT_THROTTLE: PerCpuArray<u64> = PerCpuArray::with_max_entries(32, 0);

// Contador de modificações de arquivo por processo
#[map]
pub static mut FS_MOD_COUNTS: LruHashMap<u32, u32> = LruHashMap::with_max_entries(4096, 0);

/// Chave de fluxo para bloqueio fino (IP + porta + protocolo), evitando
/// bloquear IPs inteiros compartilhados (NAT/CDN).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FlowKey {
    pub src_ip: u32,
    pub dst_port_be: u16,
    pub proto: u8,
    pub _pad: u8,
}

/// TTL do bloqueio por fluxo (1 hora em ns).
pub const FLOW_BLOCK_TTL_NS: u64 = 60 * 60 * 1_000_000_000;

#[map(name = "FLOW_BLOCK")]
pub static mut FLOW_BLOCK: LruHashMap<FlowKey, u64> = LruHashMap::with_max_entries(16384, 0);

#[inline(always)]
unsafe fn now_ns() -> u64 {
    aya_ebpf::helpers::bpf_ktime_get_ns()
}

/// Verifica se o fluxo está bloqueado e ainda dentro do TTL.
#[inline(always)]
pub fn is_flow_blocked(key: &FlowKey) -> bool {
    unsafe {
        match FLOW_BLOCK.get(key) {
            Some(ts) => now_ns().saturating_sub(*ts) < FLOW_BLOCK_TTL_NS,
            None => false,
        }
    }
}

// Intervalo mínimo entre eventos do mesmo tipo (1 segundo em ns)
pub const THROTTLE_NS: u64 = 1_000_000_000;

// Constantes úteis para os filtros
pub const PROT_WRITE: u64 = 2;
pub const PROT_EXEC: u64 = 4;
pub const FMODE_WRITE: u32 = 0x2; // Flag de arquivo aberto para escrita
/// Máscara de tipo de arquivo: block device (S_IFBLK).
pub const S_IFBLK: u32 = 0o060000;

// Constantes XDP
pub const XDP_DROP: u32 = 1;
pub const XDP_PASS: u32 = 2;

// Constante para tamanho máximo de payload
pub const MAX_PAYLOAD: usize = 256;

#[inline(always)]
pub fn block_ip(address: u32) -> bool {
    unsafe { BLOCKLIST.contains(&address).is_ok() }
}

#[inline(always)]
pub fn is_temp_blocked(ip: u32) -> bool {
    let now = unsafe { bpf_ktime_get_ns() };

    if let Some(e) = unsafe { TEMP_BLOCK.get(&ip) } {
        if now < e.until {
            return true;
        }
    }
    false
}

#[inline(always)]
pub fn should_emit_throttled(event_type: u8) -> bool {
    unsafe {
        let now = bpf_ktime_get_ns();
        let idx = event_type as u32 % 32;

        if let Some(last_ts_ptr) = EVENT_THROTTLE.get_ptr_mut(idx) {
            let last_ts = *last_ts_ptr;
            if now.saturating_sub(last_ts) < THROTTLE_NS {
                return false;
            }
            *last_ts_ptr = now;
            return true;
        }
    }
    // Se falhar ao acessar o mapa, permite emitir (fail-open)
    true
}