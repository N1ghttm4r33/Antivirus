use aya_ebpf::programs::XdpContext;
use aya_ebpf::helpers::bpf_ktime_get_ns;
use crate::maps::{NetEvent, MAX_PAYLOAD, XDP_DROP, XDP_PASS, block_ip, is_temp_blocked, is_flow_blocked, record_ring_drop, should_emit_throttled, EVENT_ARP_SPOOF};
use crate::maps::{REASON_PORT_SCAN, REASON_XMAS_SCAN, REASON_SUSPICIOUS_PAYLOAD, REASON_MALFORMED, REASON_ARP_SPOOF, REASON_ICMPV6_REDIRECT};
use network_types::{eth::{EthHdr, EtherType}, ip::{Ipv4Hdr, Ipv6Hdr}, tcp::TcpHdr, udp::UdpHdr, icmp::IcmpHdr, ip::IpProto, arp::ArpHdr};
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
        ev.src_ip6 = [0u8; 16];
        ev.is_ipv6 = 0;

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
        (*data).payload_len = 0;
        (*data).src_ip6 = [0u8; 16];
        (*data).is_ipv6 = 0;

        event.submit(0);
    }
}

/// Evento de rede IPv6: carrega o endereço de origem 128-bit em `src_ip6`
/// (o campo `src_ip` u32 fica 0, pois não comporta IPv6).
#[inline(always)]
fn emit_ipv6_net_event(
    ctx: &XdpContext,
    kind: u8,
    src_ip6: [u8; 16],
    dst_port: u16,
    proto: u8,
    reason: u8,
    l4_offset: usize,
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
        (*data).src_ip = 0;
        (*data).dst_port = dst_port;
        (*data).proto = proto;
        (*data).reason = reason;
        (*data).src_ip6 = src_ip6;
        (*data).is_ipv6 = 1;
        // NOTA: não copiamos payload aqui. O `l4_offset` IPv6 é dinâmico
        // (depende da cadeia de extension headers) e o verifier eBPF só prova
        // acesso a pacote com offset CONSTANTE — copiar com offset variável
        // causa "invalid access to packet" no BPF_PROG_LOAD. Emitimos só os
        // metadados (reason já carrega a classe analítica: scan/redirect/etc).
        let _ = (ctx, l4_offset);
        (*data).payload_len = 0;

        event.submit(0);
    }
}

/// Offset do header L4 IPv4 levando em conta o IHL (options). O IHL vem em
/// palavras de 32 bits; se vier menor que o mínimo (20 bytes / IHL=5) é
/// cabeçalho malformado e caímos de volta no mínimo para não ler o L4 errado.
#[inline(always)]
unsafe fn ipv4_l4_offset(ip: *const Ipv4Hdr) -> usize {
    let ihl = ((*ip).ihl() as usize) * 4;
    if ihl < IPV4_HDR_LEN {
        IPV4_HDR_LEN
    } else {
        ihl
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
            let tcp_offset = ETH_HDR_LEN + unsafe { ipv4_l4_offset(ip) };
            let tcp: *const TcpHdr = unsafe { ptr_at(ctx, tcp_offset)? };

            match unsafe { analyze_ports(tcp) } {
                // SYN-only NÃO é sinalizado como scan: um único SYN (sem
                // frequência/estado) é o handshake legítimo de qualquer conexão,
                // e sinalizá-lo geraria FP massivo. XMAS/NULL/FIN são
                // inequívocos e seguem sendo detectados.
                TcpAnomaly::SynOnly => {}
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
            let udp_offset = ETH_HDR_LEN + unsafe { ipv4_l4_offset(ip) };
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

fn ip_process(ctx: &XdpContext, src_ip: u32, proto: IpProto) -> Result<u32, u32> {
    let mut resp = Ok(XDP_PASS);

    match proto {
        IpProto::Icmp => resp = analyse_icmp(&ctx),
        _ => {}
    }

    if proto == IpProto::Icmp && resp == Ok(XDP_DROP) {
        // Offset do payload ICMP é CONSTANTE (Ethernet + IPv4 mínimo + ICMP)
        // de propósito: o verifier eBPF só prova acesso a pacote com offset
        // constante — copiar com offset variável (IHL) quebraria o load em
        // "invalid access to packet". Options IPv4 não afetam esta heurística.
        let icmp_payload_off = ETH_HDR_LEN + IPV4_HDR_LEN + ICMP_HDR_LEN;
        if ctx.data() + icmp_payload_off < ctx.data_end() {
            emit_net_event_with_payload(
                ctx,
                src_ip,
                0,
                proto as u8,
                REASON_SUSPICIOUS_PAYLOAD,
                icmp_payload_off,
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

    // REMOVIDO: a heurística antiga marcava como MALFORMED qualquer L4 com
    // payload <= 8 bytes — o que flagra SYN/NULL-ACK legítimos (payload 0),
    // gerando falso positivo massivo. O mesmo raciocínio já está documentado
    // no caminho IPv6. Detecção de pacote malformado real exige validação de
    // comprimentos de header, não de tamanho de payload.

    resp
}

// ---------------------------------------------------------------------------
// Cobertura de protocolos NÃO-IPv4. Historicamente o XDP só analisava IPv4;
// estes caminhos dão visibilidade/análise a IPv6, ARP, UDP e ICMPv6. A
// BLOCAGEM de endereço/fluxo nessas camadas depende de refatorar os maps
// (BLOCKLIST/TEMP_BLOCK/FLOW_BLOCK são IPv4-u32); aqui fazemos ANÁLISE e
// detecção (port-scan, payload, ARP spoof, ICMPv6 redirect) + eventos ao
// userspace, que correlaciona (ex.: Mack/sets descrevendo quem-anuncia-o-IP).
// ---------------------------------------------------------------------------

/// Percorre a cadeia de extension headers IPv6 para encontrar o protocolo L4
/// e a posição do header L4 (`l4_off`). Limite de 16 saltos contra loop em
/// pacote malicioso/truncado. Retorna `Err` em borda/truncado.
#[inline(always)]
unsafe fn parse_ipv6_l4(ctx: &XdpContext, l3: usize) -> Result<(u8, usize), ()> {
    const HOPOPT: u8 = 0;
    const ROUTING: u8 = 43;
    const FRAGMENT: u8 = 44;
    const AH: u8 = 51;
    const DSTOPTS: u8 = 60;
    const NONE: u8 = 59;
    const ESP: u8 = 50;

    let hdr: *const Ipv6Hdr = ptr_at(ctx, l3)?;
    let mut next = (*hdr).next_hdr as u8;
    let mut off = l3 + IPV6_HDR_LEN;

    for _ in 0..16 {
        match next {
            HOPOPT | ROUTING | DSTOPTS => {
                // byte 0 = next header; byte 1 = (comprimento em 8-octetos) - 1
                if off + 2 > ctx.data_end() {
                    return Err(());
                }
                let nh_p: *const u8 = ptr_at(ctx, off)?;
                let l_p: *const u8 = ptr_at(ctx, off + 1)?;
                let nh = *nh_p;
                let l = *l_p as usize;
                let total = (l + 1) * 8;
                if off + total > ctx.data_end() {
                    return Err(());
                }
                next = nh;
                off += total;
            }
            FRAGMENT => {
                // header de fragmentação é fixo (8 bytes); byte 0 = next header.
                // Fragmento NÃO-inicial (fragment offset > 0) não carrega header
                // L4 neste pacote — sem nada a analisar (proto 0 = sem L4).
                if off + 8 > ctx.data_end() {
                    return Err(());
                }
                let frag_meta = u16::from_be(*ptr_at(ctx, off + 2)?);
                // 13 bits superiores = fragment offset (em unidades de 8 bytes).
                if (frag_meta >> 3) != 0 {
                    return Ok((0, 0));
                }
                next = *ptr_at(ctx, off)?;
                off += 8;
            }
            // NoNextHeader (59): fim legítimo da cadeia, sem L4 a analisar.
            // Não é erro de parse — nunca deve virar DROP.
            NONE => return Ok((0, off)),
            // ESP/AH (criptografia/integridade): não analisamos atrás deles,
            // mas o pacote é legítimo — optamos por não bloquear (pass).
            ESP | AH => return Ok((0, 0)),
            _ => return Ok((next, off)),        // L4 (TCP=6, UDP=17, ICMPv6=58...)
        }
    }
    Err(())
}

/// Análise de um pacote IPv6 já validado: port-scan TCP, ICMPv6 (limite de
/// tamanho e descarte de redirect), payload/malformado. Emite eventos ao
/// userspace carregando o endereço de origem 128-bit em `src_ip6`.
#[inline(always)]
unsafe fn ipv6_process(ctx: &XdpContext, src6: [u8; 16], proto: u8, l4: usize) {
    // proto==0 (NoNextHeader) ou l4==0 (ESP/AH): sem L4 a analisar.
    if proto == 0 || l4 == 0 {
        return;
    }
    // dst_port no TCP/UDP header (bytes off+2..off+4, big-endian).
    let dst_port = match proto {
        6 | 17 if l4 + 4 <= ctx.data_end() => {
            let p: *const u16 = match ptr_at(ctx, l4 + 2) {
                Ok(p) => p,
                Err(_) => return,
            };
            u16::from_be(*p)
        }
        _ => 0,
    };

    if proto == 58 {
        // ICMPv6
        if l4 + 1 > ctx.data_end() {
            return;
        }
        let icmp6 = *match ptr_at::<u8>(ctx, l4) {
            Ok(p) => p,
            Err(_) => return,
        };
        // Redirect (tipo 137) = anúncio de rota maliciosa -> evento.
        if icmp6 == 137 {
            emit_ipv6_net_event(
                ctx, 1, src6, 0, proto, REASON_ICMPV6_REDIRECT, l4,
            );
        }
        // ICMPv6 com corpo muito grande pode indicar abuso; marca malformado.
        let pkt_len = ctx.data_end() - ctx.data();
        if pkt_len > ETH_HDR_LEN + IPV6_HDR_LEN + 1024 {
            emit_ipv6_net_event(ctx, 1, src6, 0, proto, REASON_MALFORMED, l4);
        }
        return;
    }

    // TCP: port-scanning (SYN-only, XMAS, NULL, FIN).
    if proto == 6 && l4 + TCP_HDR_LEN <= ctx.data_end() {
        let tcp: *const TcpHdr = ptr_at(ctx, l4).unwrap_or(core::ptr::null());
        if !tcp.is_null() {
            match analyze_ports(tcp) {
                // Mesmo critério do IPv4: SYN-only é handshake legítimo (FP).
                TcpAnomaly::SynOnly => {}
                TcpAnomaly::XmasScan | TcpAnomaly::NullScan => {
                    emit_ipv6_net_event(ctx, 1, src6, dst_port, proto, REASON_XMAS_SCAN, l4);
                }
                TcpAnomaly::FinScan => {
                    emit_ipv6_net_event(ctx, 1, src6, dst_port, proto, REASON_PORT_SCAN, l4);
                }
                TcpAnomaly::None => {}
            }
        }
    }

    // Payload L4 anormalmente curto (<=8 bytes) para TCP/UDP = malformado? Na
    // real um SYN válido tem 0 payload; não alarmar SYN limpo. Só marcamos se
    // o header não fecha (bounds). Para evitar FP, registramos apenas scans.
}

/// Emite metadados de uma resposta ARP (oper=2) para o userspace correlacionar
/// spoofing de MAC/IP: o userspace mantém (SPA -> conjunto de MACs que o
/// anunciam); divergência de MAC = alerta. `src_ip` leva o SPA (4 bytes) e o
/// payload leva o sender-MAC (6 bytes).
#[inline(always)]
unsafe fn arp_process(ctx: &XdpContext, l3: usize) -> Result<(), ()> {
    let arp: *const ArpHdr = ptr_at(ctx, l3)?;
    let oper = u16::from_be((*arp).oper);
    if oper != 2 {
        return Ok(()); // só respostas interessam (quem anuncia um IP)
    }
    let spa = (*arp).spa; // [u8;4] IPv4 que o host afirma possuir
    let sha = (*arp).sha; // [u8;6] MAC do anunciante
    let src_ip = u32::from_be_bytes(spa);

    // Rate-limit: respostas ARP são frequentes em redes locais; sem isso o
    // ring enche e força record_ring_drop sob tráfego normal.
    if !should_emit_throttled(EVENT_ARP_SPOOF) {
        return Ok(());
    }

    let mut event = match crate::maps::NET_EVENTS.reserve::<NetEvent>(0) {
        Some(e) => e,
        None => {
            record_ring_drop(0);
            return Ok(());
        }
    };
    let data = event.as_mut_ptr() as *mut NetEvent;
    (*data).kind = 1; // NetObserved
    (*data).timestamp_ns = bpf_ktime_get_ns();
    (*data).src_ip = src_ip;
    (*data).dst_port = 0;
    (*data).proto = 0;
    (*data).reason = REASON_ARP_SPOOF;
    (*data).src_ip6 = [0u8; 16];
    (*data).is_ipv6 = 0;
    (*data).payload_len = 6;
    (*data).payload = [0u8; 256];
    for i in 0..6 {
        *((*data).payload.as_mut_ptr().add(i)) = sha[i];
    }
    event.submit(0);
    Ok(())
}

/// Dispatcher IPv6: lê o header base + cadeia de extension headers e faz a
/// análise (port-scan, ICMPv6, payload). NÃO faz blocagem de endereço (os maps
/// de bloqueio são IPv4-u32; estender para 128-bit é refactor separado).
#[inline(always)]
unsafe fn xdp_ipv6(ctx: &XdpContext, l3: usize) -> u32 {
    // IPv6 é tratado como ANÁLISE (não-blocagem): qualquer falha de parse ou
    // bounds aqui resulta em XDP_PASS, nunca em DROP, para não derrubar
    // tráfego IPv6 legítimo (o `Err` do try_xdp_firewall viraria DROP).
    let hdr: *const Ipv6Hdr = match ptr_at(ctx, l3) {
        Ok(p) => p,
        Err(_) => return XDP_PASS,
    };
    let src6 = (*hdr).src_addr.in6_u.u6_addr8;
    let (proto, l4) = match parse_ipv6_l4(ctx, l3) {
        Ok(r) => r,
        Err(_) => return XDP_PASS,
    };
    ipv6_process(ctx, src6, proto, l4);
    XDP_PASS
}

/// Dispatcher ARP (não-IP/puramente L2): emite metadados das respostas ARP
/// para o userspace correlacionar spoofing de MAC/IP.
#[inline(always)]
unsafe fn xdp_arp(ctx: &XdpContext, l3: usize) -> Result<u32, ()> {
    let _ = arp_process(ctx, l3);
    Ok(XDP_PASS)
}


pub fn try_xdp_firewall(ctx: XdpContext) -> Result<u32, ()> {
    let ethhdr: *const EthHdr = unsafe { ptr_at(&ctx, 0)? };

    let offset = ETH_HDR_LEN;

    if ctx.data() + offset > ctx.data_end() {
        emit_net_event(0, 0, 0, 0, REASON_MALFORMED);
        return Ok(0);
    }

    let ether_type = unsafe { (*ethhdr).ether_type };

    // Dispatch por camada: hoje analisamos IPv4 (completo), IPv6 (análise) e
    // ARP (metadados p/ detecção de spoofing MAC/IP). Os demais EtherTypes
    // (Infiniband, FibreChannel, Loop, Loopback) são links especializados sem
    // heurística de L3/L4 — passam sem análise.
    match ether_type {
        EtherType::Ipv4 => {}
        EtherType::Ipv6 => return Ok(unsafe { xdp_ipv6(&ctx, offset) }),
        EtherType::Arp => return unsafe { xdp_arp(&ctx, offset) },
        _ => return Ok(XDP_PASS),
    }

    // ---- caminho IPv4 (inalterado) ----
    if ctx.data() + offset + IPV4_HDR_LEN > ctx.data_end() {
        emit_net_event(0, 0, 0, 0 as u8, REASON_MALFORMED);
        return Ok(0);
    }

    // `ipv4off` = início do header IPv4 (após Ethernet).
    let ipv4off = offset;
    let ipv4hdr: *const Ipv4Hdr = unsafe { ptr_at(&ctx, ipv4off)? };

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
    // dst port fica após o header L4 (offset + IHL*4 + 2).
    if proto as u32 == 6 || proto as u32 == 17 {
        let port_off = ipv4off + unsafe { ipv4_l4_offset(ipv4hdr) } + 2;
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

    let _ = ip_process(&ctx, source, proto);

    Ok(XDP_PASS)
}