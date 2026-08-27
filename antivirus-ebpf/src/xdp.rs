use aya_ebpf::programs::XdpContext;
use aya_ebpf::helpers::bpf_ktime_get_ns;
use crate::maps::{NetEvent, MAX_PAYLOAD, XDP_DROP, XDP_PASS, block_ip, is_temp_blocked, is_flow_blocked, record_ring_drop};
use crate::maps::{REASON_PORT_SCAN, REASON_XMAS_SCAN, REASON_SUSPICIOUS_PAYLOAD, REASON_MALFORMED};
use network_types::{eth::{EthHdr, EtherType}, ip::{Ipv4Hdr}, tcp::TcpHdr, udp::UdpHdr, icmp::IcmpHdr, ip::IpProto};
use core::net::Ipv4Addr;
use core::mem;

pub const ETH_HDR_LEN: usize = mem::size_of::<EthHdr>();
pub const IPV4_HDR_LEN: usize = mem::size_of::<Ipv4Hdr>();
pub const IPV6_HDR_LEN: usize = mem::size_of::<network_types::ip::Ipv6Hdr>();
pub const ARP_HDR_LEN: usize = mem::size_of::<network_types::arp::ArpHdr>();
pub const FCOE_HDR_LEN: usize = 24;
pub const INFINIBAND_HDR_LEN: usize = 24;
pub const LOOPBACK_HDR_LEN: usize = 4;
pub const IEEE8023_HDR_LEN: usize = 14;

pub const TCP_HDR_LEN: usize = mem::size_of::<TcpHdr>();
pub const UDP_HDR_LEN: usize = mem::size_of::<UdpHdr>();
pub const ICMP_HDR_LEN: usize = mem::size_of::<IcmpHdr>();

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

#[inline(always)]
unsafe fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = core::mem::size_of::<T>();

    if start + offset + len > end {
        return Err(());
    }

    let ptr = (start + offset) as *const T;
    Ok(&*ptr)
}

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

#[inline(always)]
fn copy_payload(ctx: &XdpContext, offset: usize, buf: &mut [u8; MAX_PAYLOAD]) -> u8 {
    let data = ctx.data();
    let data_end = ctx.data_end();

    if data + offset > data_end {
        return 0;
    }

    let mut copied: u8 = 0;
    let mut i = 0;
    while i < MAX_PAYLOAD {
        let ptr = data + offset + i;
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
        let mut event = match crate::maps::NET_EVENTS.reserve::<NetEvent>(0) {
            Some(e) => e,
            None => {
                record_ring_drop(0);
                return;
            }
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
        let mut event = match crate::maps::NET_EVENTS.reserve::<NetEvent>(0) {
            Some(e) => e,
            None => {
                record_ring_drop(0);
                return;
            }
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

    match proto {
        IpProto::Icmp => resp = analyse_icmp(&ctx),
        _ => {}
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
        _ => {}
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

    resp
}

pub fn try_xdp_firewall(ctx: XdpContext) -> Result<u32, ()> {
    let ethhdr: *const EthHdr = unsafe { ptr_at(&ctx, 0)? };

    let mut offset = ETH_HDR_LEN;

    if ctx.data() + offset > ctx.data_end() {
        emit_net_event(0, 0, 0, 0, REASON_MALFORMED);
        return Ok(0);
    }

    let ether_type = unsafe { (*ethhdr).ether_type };

    match ether_type {
        EtherType::Ipv4 => {offset += IPV4_HDR_LEN},
        EtherType::Ipv6 => {offset += IPV6_HDR_LEN},
        EtherType::Arp => {offset += ARP_HDR_LEN},
        EtherType::Infiniband => {offset += INFINIBAND_HDR_LEN},
        EtherType::FibreChannel => {offset += FCOE_HDR_LEN},
        EtherType::Loop => {offset += LOOPBACK_HDR_LEN},
        EtherType::LoopbackIeee8023 => {offset += IEEE8023_HDR_LEN},
    }

    if ether_type != EtherType::Ipv4 {
        return Ok(XDP_PASS);
    }

    if ctx.data() + offset > ctx.data_end() {
        emit_net_event(0, 0, 0, 0 as u8, REASON_MALFORMED);
        return Ok(0);
    }

    let ipv4hdr: *const Ipv4Hdr = unsafe { ptr_at(&ctx, offset)? };

    let proto = unsafe { (*ipv4hdr).proto };
    let source = unsafe { u32::from_be((*ipv4hdr).src_addr) };
    let src_ip = Ipv4Addr::from(source);

    if is_internal_ip(src_ip) {
        return Ok(XDP_PASS);
    }

    if block_ip(source) || is_temp_blocked(source) {
        return Ok(XDP_DROP);
    }

    // Bloqueio por fluxo: IP+porta+proto (não derruba IP inteiro).
    if proto as u32 == 6 || proto as u32 == 17 {
        let port_off = offset + 2; // campo dst port no TCP/UDP header
        if ctx.data() + port_off + 2 <= ctx.data_end() {
            let dst_port_be =
                unsafe { core::ptr::read_volatile((ctx.data() + port_off) as *const u16) };
            if is_flow_blocked(&crate::maps::FlowKey {
                src_ip: source,
                dst_port_be,
                proto: proto as u8,
                _pad: 0,
            }) {
                return Ok(XDP_DROP);
            }
        }
    }

    if process_port_scanning(&ctx, ipv4hdr, source)? == XDP_DROP {
        return Ok(XDP_DROP);
    }

    let _ = ip_process(&ctx, source, proto, offset);

    Ok(XDP_PASS)
}