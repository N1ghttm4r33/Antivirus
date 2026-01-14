#![feature(array_ptr_get)]
#![no_std]
#![no_main]

//BIBLIOTECAS NECESSÁRIAS
use antivirus_common::bindings::{file, linux_binprm};
use network_types::arp::ArpHdr;
use network_types::tcp::TcpHdr;
use core::mem;

use aya_ebpf;
use aya_ebpf::maps::{LruHashMap, BloomFilter};
use aya_ebpf::{bindings::xdp_action, macros::{xdp, map, lsm}};
use aya_ebpf::bindings::xdp_action::{XDP_DROP, XDP_PASS};
use aya_ebpf::helpers::{bpf_d_path, bpf_probe_read_kernel_str_bytes};
use aya_ebpf::programs::{LsmContext, XdpContext};
use network_types::{
    eth::{EthHdr, EtherType},
    ip::{Ipv4Hdr, Ipv6Hdr},
};
use aya_ebpf::helpers::{bpf_ktime_get_ns, bpf_get_current_comm};

use network_types::icmp::IcmpHdr;
use network_types::ip::IpProto;
use network_types::udp::UdpHdr;

use core::net::Ipv4Addr;

use aya_ebpf::maps::RingBuf;

use aya_ebpf::helpers::bpf_get_current_pid_tgid;
use aya_ebpf::helpers::bpf_get_current_uid_gid;

#[map(name = "AYA_LOGS")]
static mut AYA_LOGS: RingBuf = RingBuf::with_byte_size(1 << 20, 0);

//hashmap de ips bloqueados do abuseipd
#[map]
static mut BLOCKLIST: BloomFilter<u32> = BloomFilter::with_max_entries(400000, 0);

#[repr(C)]
#[derive(Copy, Clone)]
struct TempBlock {
    until: u64,
}

#[map(name = "temp_block")]
static mut TEMP_BLOCK: LruHashMap<u32, TempBlock> =
    LruHashMap::with_max_entries(8192, 0);

fn is_temp_blocked(ip: u32) -> bool {
    let now = unsafe { bpf_ktime_get_ns() };

    if let Some(e) = unsafe { TEMP_BLOCK.get(&ip) } {
        if now < e.until {
            return true;
        }
    }
    false
}

//Função que vai bloquear Ips maliciosos
#[xdp]
pub fn xdp_firewall(ctx: XdpContext) -> u32 {
    
    match try_xdp_firewall(ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_DROP,
    }
}

//verifica e retorna o ponteiro
#[inline(always)]
unsafe fn ptr_at<T>(
    ctx: &XdpContext, offset: usize
) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = size_of::<T>();

    if start + offset + len > end {
        return Err(());
    }

    let ptr = (start + offset) as *const T;
    Ok(&*ptr)
}

//recupera um ip da lista caso haja
fn block_ip(address: u32) -> bool {
    unsafe { BLOCKLIST.contains(&address).is_ok() }
}

//função que verifica se é um endereço interno
#[inline(always)]
fn is_internal_ip(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();

    // RFC1918
    let is_rfc1918 = (a == 10)
        || (a == 192 && b == 168)
        || (a == 172 && (16..=31).contains(&b));

    // Endereços especiais comuns em ambientes fechados
    let is_special_reserved = a == 127 // loopback
        || a == 0   // "This" network, usado localmente
        || a == 169 && b == 254; // link-local (APIPA)

    is_rfc1918 || is_special_reserved
}

fn try_xdp_firewall(ctx: XdpContext) -> Result<u32, ()> {
    let ethhdr: *const EthHdr = unsafe { ptr_at(&ctx, 0)? };

    //pega o início do ethernet header
    let mut offset = ETH_HDR_LEN;

    //verifica se o tamanho não é superior ao tamanho total do contexto
    if ctx.data() + offset > ctx.data_end() {
        emit_net_event(0, 0, 0, 0, REASON_MALFORMED);
        return Ok(0);
    }

    let ether_type = unsafe { (*ethhdr).ether_type };

    //para cada tipo de ethernet adiciona seu offset
    match ether_type {
        EtherType::Ipv4 => {offset += IPV4_HDR_LEN},
        EtherType::Ipv6 => {offset += IPV6_HDR_LEN},
        EtherType::Arp => {offset += ARP_HDR_LEN},
        EtherType::Infiniband => {offset += INFINIBAND_HDR_LEN},
        EtherType::FibreChannel => {offset += FCOE_HDR_LEN},
        EtherType::Loop => {offset += LOOPBACK_HDR_LEN},
        EtherType::LoopbackIeee8023 => {offset += IEEE8023_HDR_LEN},
    }

    //se for diferente do Ipv4 deixa passar
    //falta implementar ainda para os outros
    if ether_type != EtherType::Ipv4 {
        return Ok(XDP_PASS);
    }

    //verifica se o tamanho não é superior ao tamanho total do contexto
    if ctx.data() + offset > ctx.data_end() {
        emit_net_event(0, 0, 0, 0 as u8, REASON_MALFORMED);
        return Ok(0);
    }

    let source;
    let ipv4hdr: *const Ipv4Hdr = unsafe { ptr_at(&ctx, offset)? };

    let proto = unsafe { (*ipv4hdr).proto };

    source = unsafe { u32::from_be((*ipv4hdr).src_addr) };

    let src_ip = Ipv4Addr::from(source);

    if is_internal_ip(src_ip) {
        return Ok(XDP_PASS);
    }

    if block_ip(source) || is_temp_blocked(source) {
        return Ok(XDP_DROP);
    }

    if process_port_scanning(&ctx, ipv4hdr, source)? == XDP_DROP {
        return Ok(XDP_DROP);
    }

    let _ = ip_process(&ctx, source, proto, offset);

    Ok(XDP_PASS)
}

const ETH_HDR_LEN: usize = mem::size_of::<EthHdr>();
const IPV4_HDR_LEN: usize = mem::size_of::<Ipv4Hdr>();
const IPV6_HDR_LEN: usize = mem::size_of::<Ipv6Hdr>();
const ARP_HDR_LEN: usize = mem::size_of::<ArpHdr>();
const FCOE_HDR_LEN: usize = 24;
const INFINIBAND_HDR_LEN: usize = 24;
const LOOPBACK_HDR_LEN: usize = 4;
const IEEE8023_HDR_LEN: usize = 14;

const TCP_HDR_LEN: usize = mem::size_of::<TcpHdr>();
const UDP_HDR_LEN: usize = mem::size_of::<UdpHdr>();
const ICMP_HDR_LEN: usize = mem::size_of::<IcmpHdr>();

#[repr(u8)]
enum TcpAnomaly {
    None = 0,
    SynOnly = 1,
    FinScan = 2,
    NullScan = 3,
    XmasScan = 4,
}

#[inline(always)]
unsafe fn analyze_ports(tcp: *const TcpHdr) -> TcpAnomaly {
    if (*tcp).syn() != 0 && (*tcp).ack() == 0 {
        return TcpAnomaly::SynOnly;
    }

    if (*tcp).fin() != 0 && (*tcp).syn() == 0 && (*tcp).rst() == 0 &&
       (*tcp).ack() == 0 && (*tcp).psh() == 0 {
        return TcpAnomaly::FinScan;
    }

    if (*tcp).syn() == 0 && (*tcp).ack() == 0 && (*tcp).rst() == 0 &&
       (*tcp).fin() == 0 && (*tcp).psh() == 0 && (*tcp).urg() == 0 {
        return TcpAnomaly::NullScan;
    }

    if (*tcp).fin() != 0 && (*tcp).psh() != 0 && (*tcp).urg() != 0 &&
       (*tcp).syn() == 0 && (*tcp).ack() == 0 && (*tcp).rst() == 0 {
        return TcpAnomaly::XmasScan;
    }

    TcpAnomaly::None
}

pub const MAX_PAYLOAD: usize = 256;

#[repr(C)]
pub struct NetEvent {
    pub timestamp_ns: u64,
    pub kind: u8,
    pub src_ip: u32,
    pub dst_port: u16,
    pub proto: u8,
    pub reason: u8,
    pub payload_len: u8,
    pub payload: [u8; MAX_PAYLOAD],
}

pub const REASON_PORT_SCAN: u8 = 1;
pub const REASON_SYN_FLOOD: u8 = 2;
pub const REASON_XMAS_SCAN: u8 = 3;
pub const REASON_MALFORMED: u8 = 4;
pub const REASON_SUSPICIOUS_PAYLOAD: u8 = 5;

#[map(name = "NET_EVENTS")]
static mut NET_EVENTS: RingBuf = RingBuf::with_byte_size(1 << 24, 0);

#[inline(always)]
fn copy_payload(
    ctx: &XdpContext,
    offset: usize,
    buf: &mut [u8; MAX_PAYLOAD],
) -> u8 {
    let data = ctx.data();
    let data_end = ctx.data_end();

    if data + offset > data_end {
        return 0;
    }

    let mut copied: u8 = 0;

    // Loop de bound FIXO — o verifier gosta disso
    let mut i = 0;
    while i < MAX_PAYLOAD {
        let ptr = data + offset + i;

        // check explícito por iteração
        if ptr + 1 > data_end {
            break;
        }

        unsafe {
            buf[i] = *(ptr as *const u8);
        }

        copied += 1;
        i += 1;
    }

    copied
}

#[inline(always)]
fn emit_net_event_with_payload(
    ctx: &XdpContext,
    src_ip: u32,
    dst_port: u16,
    proto: u8,
    reason: u8,
    payload_offset: usize,
) {
    unsafe {
        let mut event = match NET_EVENTS.reserve(
            core::mem::size_of::<NetEvent>() as u64
        ) {
            Some(e) => e,
            None => return,
        };

        let ev = &mut *(event.as_mut_ptr() as *mut NetEvent);

        ev.timestamp_ns = bpf_ktime_get_ns();
        ev.kind = 1; // NetObserved
        ev.proto = proto;
        ev.reason = reason;
        ev.src_ip = src_ip;
        ev.dst_port = dst_port;

        ev.payload_len = copy_payload(ctx, payload_offset, &mut ev.payload);

        event.submit(0);
    }
}

#[inline(always)]
fn emit_net_event(
    kind: u8,
    src_ip: u32,
    dst_port: u16,
    proto: u8,
    reason: u8,
) {
    unsafe {
        let mut event = match NET_EVENTS.reserve(core::mem::size_of::<NetEvent>() as u64) {
            Some(e) => e,
            None => return, // ring cheio → drop silencioso
        };

        let data = event.as_mut_ptr() as *mut NetEvent;

        (*data).kind = kind;
        (*data).timestamp_ns = bpf_ktime_get_ns();
        (*data).src_ip = src_ip;
        (*data).dst_port = dst_port;
        (*data).proto = proto;
        (*data).reason = reason;

        event.submit(0);
    }
}

//função que verifica port scanning
fn process_port_scanning(
    ctx: &XdpContext,
    ip: *const Ipv4Hdr,
    ip_src: u32,
) -> Result<u32, ()> {

    let proto = unsafe { (*ip).proto };

    match proto {
        IpProto::Tcp => {
            let tcp_offset = ETH_HDR_LEN + IPV4_HDR_LEN;
            let tcp: *const TcpHdr = unsafe { ptr_at(ctx, tcp_offset)? };

            match unsafe { analyze_ports(tcp) } {
                TcpAnomaly::SynOnly => {
                    emit_net_event(
                        1,
                        ip_src,
                        unsafe { (*tcp).dest.to_be() },
                        proto as u8,
                        REASON_PORT_SCAN,
                    );
                }
                TcpAnomaly::XmasScan | TcpAnomaly::NullScan => {
                    emit_net_event(
                        1,
                        ip_src,
                        unsafe { (*tcp).dest.to_be() },
                        proto as u8,
                        REASON_XMAS_SCAN,
                    );
                    return Ok(XDP_DROP);
                }
                TcpAnomaly::FinScan => {
                    emit_net_event(
                        1,
                        ip_src,
                        unsafe { (*tcp).dest.to_be() },
                        proto as u8,
                        REASON_PORT_SCAN,
                    );
                }
                TcpAnomaly::None => {}

                _ => {}
            }
        }

        IpProto::Udp => {
            let udp_offset = ETH_HDR_LEN + IPV4_HDR_LEN;
            let udp: *const UdpHdr = unsafe { ptr_at(ctx, udp_offset)? };
            let _ = unsafe { (*udp).dest.to_be() };
        }

        _ => return Ok(XDP_PASS),
    };

    Ok(XDP_PASS)
}

//analisa se tem um ping death
#[inline(always)]
fn analyse_icmp(ctx: &XdpContext) -> Result<u32, u32> {
    let pkt_len = ctx.data_end() - ctx.data();

    const MAX_ICMP_SIZE: usize = ETH_HDR_LEN + IPV4_HDR_LEN + 576;

    if pkt_len > MAX_ICMP_SIZE {
        return Ok(XDP_DROP);
    }

    Ok(XDP_PASS)
}

fn ip_process(ctx: &XdpContext, src_ip: u32, proto: IpProto, offset: usize) -> Result<u32, u32> {
    let mut resp = Ok(XDP_PASS);
    let l4_offset = offset + match proto {
        IpProto::Tcp => TCP_HDR_LEN,
        IpProto::Udp => UDP_HDR_LEN,
        IpProto::Icmp => ICMP_HDR_LEN,
        _ => 0,
    };

    //adiciona offset em função do tipo de pacote
    match proto {
        IpProto::Icmp => resp = analyse_icmp(&ctx), //analisa ping death junto
        //ainda não implementado para outros
        _ => {},
    }

    if proto == IpProto::Icmp && resp == Ok(XDP_DROP) {
        if ctx.data() + l4_offset < ctx.data_end() {
            emit_net_event_with_payload(
                ctx,
                src_ip,
                0,
                proto as u8,
                REASON_SUSPICIOUS_PAYLOAD,
                l4_offset,
            );
        } else {
            emit_net_event(
                1,
                src_ip,
                0,
                proto as u8,
                REASON_SUSPICIOUS_PAYLOAD,
            );
        }
    }

    let mut dst_port = 0u16;

    match proto {
        IpProto::Tcp => {
            let tcp_offset = ETH_HDR_LEN + IPV4_HDR_LEN;
            let tcp: *const TcpHdr = match unsafe { ptr_at(ctx, tcp_offset) } {
                Ok(p) => p,
                Err(_) => return resp,
            };

            dst_port = unsafe { (*tcp).dest.to_be() };
        }
        IpProto::Udp => {
            let udp_offset = ETH_HDR_LEN + IPV4_HDR_LEN;
            let udp: *const UdpHdr = match unsafe { ptr_at(ctx, udp_offset) } {
                Ok(p) => p,
                Err(_) => return resp,
            };
            dst_port = unsafe { (*udp).dest.to_be() };
        }
        _ => {},
    }

    let mut buf = [0u8; MAX_PAYLOAD];
    let payload_len = copy_payload(ctx, offset, &mut buf);

    if payload_len <= 8 {
        emit_net_event_with_payload(
            ctx,
            src_ip,
            dst_port,
            proto as u8,
            REASON_MALFORMED,
            l4_offset,
        );
    }

    return resp;
}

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
static mut EXEC_DECISION_MAP: LruHashMap<ExecKey, ExecDecision> =
    LruHashMap::<ExecKey, ExecDecision>::with_max_entries(65536, 0);

#[repr(C)]
pub struct LsmEvent {
    pub ts_ns: u64,
    pub pid: u32,
    pub uid: u32,
    pub event_type: u8,
    pub payload_len: u16,
    pub comm: [u8; 16],
    pub payload: [u8; 256],
    pub kind: u8, // 1 = bprm_check_security, 2 = file_open
    pub exec_key: ExecKey,
}

#[map(name = "LSM_EVENTS")]
static mut LSM_EVENTS: RingBuf = RingBuf::with_byte_size(1 << 22, 0);

#[inline(always)]
unsafe fn emit_lsm_event_str(event_type: u8, src: *const u8, max_len: usize) {
    let size = core::mem::size_of::<LsmEvent>();
    let mut event = match LSM_EVENTS.reserve(size as u64) {
        Some(e) => e,
        None => return,
    };

    let data = event.as_mut_ptr() as *mut LsmEvent;
    core::ptr::write_bytes(data as *mut u8, 0, size);

    (*data).ts_ns = bpf_ktime_get_ns();
    (*data).pid = bpf_get_current_pid_tgid() as u32;
    (*data).uid = bpf_get_current_uid_gid() as u32;
    (*data).event_type = event_type;
    (*data).comm = bpf_get_current_comm().unwrap_or([0u8; 16]);
    (*data).kind = match event_type {
        b'b' => 1,
        b'f' => 2,
        _ => 0,
    };

    let len = core::cmp::min(max_len, 256);
    if len > 0 {
        core::ptr::copy_nonoverlapping(src, (*data).payload.as_mut_ptr(), len);
        (*data).payload_len = len as u16;
    }

    event.submit(0);
}

const MAX_EVENTS: usize = 128;

use aya_ebpf::helpers::bpf_probe_read_kernel;
use aya_ebpf::maps::PerCpuArray;

#[map]
static SCRATCH: PerCpuArray<[u8; 256]> = PerCpuArray::with_max_entries(1, 0);

#[lsm(hook = "bprm_check_security")]
pub fn check_security(ctx: LsmContext) -> i32 {
    unsafe {
        let bprm = ctx.arg::<*const linux_binprm>(0);

        if bprm.is_null() {
            return 0;
        }

        let file = (*bprm).file;

        if file.is_null() {
            return 0;
        }

        let inode_ptr = (*file).f_inode;

        if inode_ptr.is_null() {
            return 0;
        }
        
        // 2. Lê os campos do inode
        let inode_ptr = (*file).f_inode;

        if inode_ptr.is_null() {
            return 0;
        }

        let i_ino: u64 = bpf_probe_read_kernel(&(*inode_ptr).i_ino).unwrap_or(0);
        let i_size: i64 = bpf_probe_read_kernel(&(*inode_ptr).i_size).unwrap_or(0);
        let mtime: i64 =
            bpf_probe_read_kernel(&(*inode_ptr).__i_mtime.tv_sec).unwrap_or(0);

        let sb_ptr = bpf_probe_read_kernel(&(*inode_ptr).i_sb).unwrap_or(core::ptr::null_mut());
        if sb_ptr.is_null() {
            return 0;
        }

        let dev: u64 = bpf_probe_read_kernel(&(*sb_ptr).s_dev).unwrap_or(0).into();

        let exec_key = ExecKey {
            inode: i_ino as u64,
            dev: dev,  
            size: i_size as u64,
            mtime: mtime as u64,
        };

        let now = bpf_ktime_get_ns();

        if let Some(dec) = EXEC_DECISION_MAP.get(&exec_key) {
            if dec.expires_at >= now {
                if dec.verdict == 2 {
                    return -13; //EACCES
                }
            } else {
                EXEC_DECISION_MAP.remove(&exec_key);
            }
        }

        // fdpath é o path resolvido do executável real
        let fdpath = (*bprm).fdpath;
        if fdpath.is_null() {
            return 0;
        }

        let mut buf = [0u8; 256];
        let buf_ptr = buf.as_mut_ptr();

        match bpf_probe_read_kernel_str_bytes(
            fdpath as *const u8,
            core::slice::from_raw_parts_mut(buf_ptr, 256),
        ) {
            Ok(bytes) => {
                emit_lsm_event_str(b'b', buf_ptr as *const u8, bytes.len());
            }
            Err(_) => {}
        }
    }

    0
}

#[lsm(hook = "file_open")]
pub fn file_open(ctx: LsmContext) -> i32 {
    unsafe {
        let file = ctx.arg::<*const file>(0);
        let path = core::ptr::addr_of!((*file).f_path);

        let mut buf = [0u8; 256];
        let ret = bpf_d_path(path as *mut _, buf.as_mut_ptr() as *mut _, 256);

        if ret > 0 {
            emit_lsm_event_str(b'f', buf.as_mut_ptr(), ret as usize);
        }
    }
    0
}


#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}