#![feature(array_ptr_get)]
#![no_std]
#![no_main]

//BIBLIOTECAS NECESSÁRIAS
use antivirus_common::bindings::{file, linux_binprm};
use network_types::arp::ArpHdr;
use network_types::tcp::TcpHdr;
use core::mem;

use aya_ebpf;
use aya_ebpf::maps::{HashMap, PerCpuArray, PerfEventArray, LruHashMap, BloomFilter};
use aya_ebpf::{bindings, bindings::xdp_action, macros::{xdp, map, lsm}, EbpfContext};
use aya_ebpf::bindings::xdp_action::{XDP_DROP, XDP_PASS};
use aya_ebpf::cty::c_char;
use aya_ebpf::helpers::{bpf_d_path, bpf_probe_read_kernel_str_bytes};
use aya_log_ebpf::info;
use aya_ebpf::programs::{LsmContext, XdpContext};
use network_types::{
    eth::{EthHdr, EtherType},
    ip::Ipv4Hdr,
};
use aya_ebpf::helpers::{bpf_ktime_get_ns, bpf_get_current_comm};
use network_types::ip::{IpHdr};

use network_types::icmp::IcmpHdr;
use network_types::ip::IpProto;
use network_types::udp::UdpHdr;

use core::net::Ipv4Addr;

use aya_ebpf::maps::Array;

//hashmap de ips bloqueados do abuseipd
#[map]
static mut BLOCKLIST: BloomFilter<u32> = BloomFilter::with_max_entries(400000, 0);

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

#[map(name = "RISK_CHECK_REQUESTS")]
static mut RISK_CHECK_REQUESTS: HashMap<u32, ReputationScore> = HashMap::with_max_entries(100000, 0);

#[derive(Clone, Copy, Debug, PartialEq, PartialOrd)]
pub enum RiskLevel {
    Safe,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Clone, Copy, Debug)]
pub struct ReputationScore {
    pub score: u32,             // de 0 a 100
    pub last_seen: u32,
    pub first_seen: u32,
    pub first_ttl: Option<u8>,
    pub ttl_variance: u8,
    pub burst_count: u32,
    pub burst_events: u8,
    pub last_burst_event: u32,
    pub last_burst_update: u32,
    pub invalid_packets: u32,
    pub port_scans: u32,
    pub spoofing_suspected: u8,
    pub os_fingerprint_mismatch: u8,
    pub known_scanner_signature: u8,
    pub tarpitted: u8,
    pub is_signed: u8,
    pub matched_rules: u32,
    pub ping_of_death: u8,
}

const TRESHOLD: u32 = 1500;

impl ReputationScore {
    pub const fn new() -> ReputationScore {
        ReputationScore { 
            score: 0, 
            last_seen: 0, 
            first_seen: 0, 
            first_ttl: Some(0),
            ttl_variance: 0, 
            burst_count: 0, 
            burst_events: 0,
            last_burst_event: 0,
            last_burst_update: 0,
            invalid_packets: 0, 
            port_scans: 0, 
            spoofing_suspected: 0, 
            os_fingerprint_mismatch: 0, 
            known_scanner_signature: 0, 
            tarpitted: 0,
            is_signed: 0,
            matched_rules: 0,
            ping_of_death: 0,
        }
    }

    pub fn update_ttl_variation(&mut self, current_ttl: u8) {
        if let Some(first) = self.first_ttl {
            let diff = if current_ttl > first {
                current_ttl - first
            } else {
                first - current_ttl
            };
    
            if diff >= 5 {
                self.ttl_variance += 1;
            }
        } else {
            self.first_ttl = Some(current_ttl);
        }
    }

    pub fn update_burst(&mut self, now: u64) {
        // Aplica decaimento ao contador
        let elapsed = now - self.last_burst_update as u64;
        if elapsed > 1_000_000_000 {
            let decay_factor = (elapsed / 1_000_000_000) as u32;
            self.burst_count = self.burst_count.saturating_sub(decay_factor);
            self.last_burst_update = now as u32;
        }
    
        self.burst_count += 1;
    
        // Detecta se houve burst real
        if self.burst_count >= TRESHOLD {
            // Só incrementa burst_events se o último burst foi há mais de 10s
            if now - self.last_burst_event as u64 > 10_000_000_000 {
                self.burst_events = self.burst_events.saturating_add(1);
                self.last_burst_event = now as u32;
            }
    
            // Opcional: Reset o burst_count após reconhecer um burst
            self.burst_count = 0;
        }
    }

    pub fn risk_level(&self) -> RiskLevel {
        match self.score {
            x if x >= 800 => RiskLevel::Critical,  // 800-1000
            x if x >= 600 => RiskLevel::High,     // 600-799
            x if x >= 400 => RiskLevel::Medium,   // 400-599
            x if x >= 200 => RiskLevel::Low,      // 200-399
            _ => RiskLevel::Safe,                 // 0-199
        }
    }

    pub fn update_score(&mut self) {
        self.score = 0;

        if self.ttl_variance > 2 {
            self.score += 150;
        }

        if self.burst_events > 5 {
            self.score += 250;
        } else if self.burst_events > 2 {
            self.score += 120;
        }

        if self.invalid_packets > 0 {
            self.score += (self.invalid_packets).min(50) * 2;
        }

        if self.port_scans > 0 {
            self.score += (self.port_scans).min(10) * 50;
        }

        if self.spoofing_suspected == 1 {
            self.score += 200;
        }

        if self.os_fingerprint_mismatch == 1 {
            self.score += 150;
        }

        if self.known_scanner_signature == 1 {
            self.score += 300;
        }

        if self.tarpitted == 1 {
            self.score += 100;
        }

        if self.is_signed == 1 {
            self.score += 300;
        }

        if self.matched_rules > 0 {
            self.score += self.matched_rules * 100;
        }

        if self.ping_of_death == 1 {
            self.score += 250;
        }

        self.score = self.score.clamp(0, 1000);
    }
}

fn try_xdp_firewall(ctx: XdpContext) -> Result<u32, ()> {
    let ethhdr: *const EthHdr = unsafe { ptr_at(&ctx, 0)? };

    //pega o início do ethernet header
    let mut offset = ETH_HDR_LEN;

    //verifica se o tamanho não é superior ao tamanho total do contexto
    if ctx.data() + offset > ctx.data_end() {
        info!(&ctx, "offset out of bounds1");
        return Ok(0);
    }

    let ether_type = unsafe { (*ethhdr).ether_type };

    //para cada tipo de ethernet adiciona seu offset
    match ether_type {
        EtherType::Ipv4 => {offset += IP_HDR_LEN},
        EtherType::Ipv6 => {offset += IP_HDR_LEN},
        EtherType::Arp => {offset += ARP_HDR_LEN},
        EtherType::Infiniband => {offset += INFINIBAND_HDR_LEN},
        EtherType::FibreChannel => {offset += FCOE_HDR_LEN},
        EtherType::Loop => {offset += LOOPBACK_HDR_LEN},
        EtherType::LoopbackIeee8023 => {offset += IEEE8023_HDR_LEN},
    }

    //se for diferente do Ipv4 ou v6 deixa passar
    //falta implementar ainda para os outros
    if ether_type != EtherType::Ipv4 && ether_type != EtherType::Ipv6 {
        return Ok(XDP_PASS);
    }

    //verifica se o tamanho não é superior ao tamanho total do contexto
    if ctx.data() + offset > ctx.data_end() {
        info!(&ctx, "offset out of bounds2");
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

    if block_ip(source) {
        info!(&ctx, "SRC: {:i}, ACTION: {}, está na lista de ips bloqueados", src_ip, XDP_DROP);
        return Ok(XDP_DROP);
    }

    //análise de risco do pacote
    let mut risk = unsafe { RISK_CHECK_REQUESTS.get(&source).copied().unwrap_or(DEFAULT) };

    let mut now = unsafe { bpf_ktime_get_ns() };

    if risk.first_seen == 0 {
        risk.first_seen = now as u32;
    }

    if risk.first_ttl == Some(0) {
        risk.first_ttl = Some(unsafe { (*ipv4hdr).ttl });
    } else {
        risk.update_ttl_variation(unsafe { (*ipv4hdr).ttl });
    }

    let _ = unsafe { RISK_CHECK_REQUESTS.insert(&source, &risk, 0) };
    risk = unsafe { RISK_CHECK_REQUESTS.get(&source).copied().unwrap_or(DEFAULT) };

    if risk.ttl_variance > 2 {
        info!(&ctx, "possível ataque de spoofing pelo ip: {}", Ipv4Addr::from(source));
    }

    //funcao de analise de burst
    risk.update_burst(now);

    let _ = unsafe { RISK_CHECK_REQUESTS.insert(&source, &risk, 0) };
    risk = unsafe { RISK_CHECK_REQUESTS.get(&source).copied().unwrap_or(DEFAULT) };

    if risk.burst_events > 2 {
        info!(&ctx, "possível ataque de ddos pelo ip: {}", Ipv4Addr::from(source));
    }

    let _ = process_port_scanning(&ctx, ipv4hdr, source)?;

    let _ = unsafe { RISK_CHECK_REQUESTS.insert(&source, &risk, 0) };

    //função principal do payload
    let _ = ip_process(&ctx, &mut offset, proto, source);

    risk = unsafe { RISK_CHECK_REQUESTS.get(&source).copied().unwrap_or(DEFAULT) };

    risk.update_score();
    let risk_level = risk.risk_level();

    if risk_level == RiskLevel::Safe {
        let _ = unsafe { RISK_CHECK_REQUESTS.remove(&source) };
        return Ok(XDP_PASS); 
    } else {
        now = unsafe { bpf_ktime_get_ns() };

        risk.last_seen = now as u32;
        let _ = unsafe { RISK_CHECK_REQUESTS.insert(&source, &risk, 0) };
    }

    match risk_level {
        RiskLevel::Safe => { 
            return Ok(XDP_PASS); 
        },
        RiskLevel::Low => { info!(&ctx, "SRC: {:i} considerado risco LOW", src_ip); },
        RiskLevel::Medium => { info!(&ctx, "SRC: {:i} considerado risco MEDIUM — ativando monitoramento reforçado", src_ip); },
        //aqui no medium eu deveria de fazer ele analisar pelo yara-x o payload provavelmente invés de sempre enviar e analisar talvez
        //ou analisar apenas o hash e dai no high analisar o payload com yara_x
        RiskLevel::High => {
            info!(&ctx, "SRC: {:i} considerado risco HIGH — possível ataque em curso", src_ip);
                risk.tarpitted = 1;
                return Ok(XDP_DROP);

            //aqui deveria fazer a questão do tarpit ou enviar respostas falsas
        },
        RiskLevel::Critical => {
            info!(&ctx, "SRC: {:i} considerado risco CRITICAL — ataque confirmado", src_ip);
            unsafe { let _ = BLOCKLIST.insert(&source, 0); }
        },
    }

    Ok(XDP_PASS)
}

//CONSTANTES NECESSÁRIAS    
use aya_ebpf::bindings::{TC_ACT_OK, TC_ACT_SHOT};

const ETH_HDR_LEN: usize = mem::size_of::<EthHdr>();
const IP_HDR_LEN: usize = mem::size_of::<IpHdr>();
const ARP_HDR_LEN: usize = mem::size_of::<ArpHdr>();
const FCOE_HDR_LEN: usize = 24;
const INFINIBAND_HDR_LEN: usize = 24;
const LOOPBACK_HDR_LEN: usize = 4;
const IEEE8023_HDR_LEN: usize = 14;

const TCP_HDR_LEN: usize = mem::size_of::<TcpHdr>();
const UDP_HDR_LEN: usize = mem::size_of::<UdpHdr>();
const ICMP_HDR_LEN: usize = mem::size_of::<IcmpHdr>();

//struct para enviar o payload para o yara-x
#[repr(C)]
pub struct PacketEvent {
    pub len: u32,
    pub payload: [u8; 128],
}

//mapa para enviar o PacketEvent
#[map(name = "SOCKET_EVENTS")]
static mut SOCKET_EVENTS: PerfEventArray<PacketEvent> = PerfEventArray::new(0);

//analisa os tipos de flags recebidas para bloquear ataques como SYN flood
#[inline(always)]
unsafe fn analyze_ports(tcp: *const TcpHdr) -> Result<i32, ()> {
    if (*tcp).syn() != 0 && (*tcp).ack() == 0 {
        return Ok(TC_ACT_SHOT) //SYN
    }

    if (*tcp).fin() != 0 && (*tcp).syn() == 0 && (*tcp).rst() == 0 && (*tcp).ack() == 0 && (*tcp).psh() == 0 {
        return Ok(TC_ACT_SHOT) //FIN
    }

    if (*tcp).syn() == 0 && (*tcp).ack() == 0 && (*tcp).rst() == 0 &&
       (*tcp).fin() == 0 && (*tcp).psh() == 0 && (*tcp).urg() == 0 {
        return Ok(TC_ACT_SHOT) //NULL
    }

    if (*tcp).fin() != 0 && (*tcp).psh() != 0 && (*tcp).urg() != 0 &&
       (*tcp).syn() == 0 && (*tcp).ack() == 0 && (*tcp).rst() == 0 {
        return Ok(TC_ACT_SHOT) //XMAS
    }

    Ok(TC_ACT_OK)
}

//CONSTANTES NECESSÁRIAS PARA ANALISAR SCAN DE PORTAS
const MAX_PORTS: usize = 10;
const SCAN_NS: u64 = 5_000_000_000; // 5 segundos

//struct para porta em função do tempo (5 segundos)
#[repr(C)]
#[derive(Copy, Clone)]
struct PortAccessEntry {
    port: u16,
    timestamp: u32,
}

const DEFAULT: ReputationScore = ReputationScore::new();

#[map(name = "port_access")]
static mut PORT_ACCESS: LruHashMap<u32, [PortAccessEntry; 10]> = LruHashMap::with_max_entries(8192, 0);

//função que verifica port scanning
fn process_port_scanning(ctx: &XdpContext, ip: *const Ipv4Hdr, ip_src: u32) -> Result<i32, ()>{
    let proto = unsafe { (*ip).proto };

    //análise de risco do pacote
    let mut risk = unsafe { RISK_CHECK_REQUESTS.get(&ip_src).copied().unwrap_or(DEFAULT) };

    //verifica o tipo do pacote e devolve a porta TCP ou UDP
    let dest_port = match proto {
        IpProto::Tcp => { 
            let tcp_offset = ETH_HDR_LEN + IP_HDR_LEN; // IP_HDR_LEN pode variar (options)
            let tcp: *const TcpHdr = unsafe { ptr_at(ctx, tcp_offset)? };
            
            //analisa se tem um ataque SYN flood ou outros
            match unsafe { analyze_ports(tcp)? } {
                0 => {},
                3 => { 
                    info!(ctx, "ip suspeito de port scannig: {}", Ipv4Addr::from(ip_src));
                    risk.invalid_packets += 1;
                    let _ = unsafe { RISK_CHECK_REQUESTS.insert(&ip_src, &risk, 0) };
                },
                _ => {},
            }

            unsafe { (*tcp).source } // Porta TCP (network -> host order)
        },
        IpProto::Udp => { 
            let udp_offset = ETH_HDR_LEN + IP_HDR_LEN;
            let udp: *const UdpHdr = unsafe { ptr_at(ctx, udp_offset)? };
            unsafe { (*udp).source.to_be() }
        },
        //ainda não implementado para outros pacotes
        _ => { return Ok(TC_ACT_OK) },
    };

    //inicio da analise em função do tempo
    let now = unsafe { bpf_ktime_get_ns() };
    let key = ip_src;

    let default = &[PortAccessEntry { port: 0, timestamp: 0 }; MAX_PORTS];
    let old_ports = unsafe { PORT_ACCESS.get(&key).unwrap_or(default) };
    let mut ports = [PortAccessEntry { port: 0, timestamp: 0 }; MAX_PORTS];
    ports.copy_from_slice(old_ports);

    let mut match_found = false;
    let mut insert_index: Option<usize> = None;
    let mut valid_count = 0;

    //macro para não repetir a verificação das portas. As portas não podem
    //ser analisadas com for por estoura o ebpf
    macro_rules! check_slot {
        ($i:expr) => {
            if ports[$i].port == dest_port && now - ports[$i].timestamp as u64 <= SCAN_NS {
                match_found = true;
            } else if insert_index.is_none() && (ports[$i].port == 0 || now - ports[$i].timestamp as u64 > SCAN_NS) {
                insert_index = Some($i);
            } else if ports[$i].port != 0 && now - ports[$i].timestamp as u64 <= SCAN_NS {
                valid_count += 1;
            }
        };
    }

    //chamada das funções
    check_slot!(0);
    check_slot!(1);
    check_slot!(2);
    check_slot!(3);
    check_slot!(4);
    check_slot!(5);
    check_slot!(6);
    check_slot!(7);
    check_slot!(8);
    check_slot!(9);

    //verificações dos resultados
    if match_found {
        return Ok(TC_ACT_OK);
    }

    //muda o timestamp para a porta
    if let Some(index) = insert_index {
        ports[index] = PortAccessEntry { port: dest_port, timestamp: now as u32 };
    }

    risk = unsafe { RISK_CHECK_REQUESTS.get(&ip_src).copied().unwrap_or(DEFAULT) };

    //valida quantas portas acessou e bloqueia
    if valid_count + 1 >= MAX_PORTS {
        //info!(ctx, "Port scan detectado: IP {}", Ipv4Addr::from(ip_src));
        risk.port_scans += 1;
        let _ = unsafe { RISK_CHECK_REQUESTS.insert(&ip_src, &risk, 0) };
    }

    unsafe {
        let _ = PORT_ACCESS.insert(&key, &ports, 0);
    }

    Ok(TC_ACT_OK)
}

//analisa se tem um ping death
#[inline(always)]
fn analyse_icmp(ctx: &XdpContext, content: usize) -> Result<i32, i32> {
    const MAX_ICMP_SIZE: usize = ETH_HDR_LEN + IP_HDR_LEN + 576;

    if content > MAX_ICMP_SIZE {
        info!(ctx, "ICMP com payload de ping of death indentificado.");
        return Ok(TC_ACT_SHOT);
    }

    Ok(TC_ACT_OK)
}

//função para processar o payload
fn ip_process(ctx: &XdpContext, offset: &mut usize, proto: IpProto, src_addr: u32) -> Result<i32, i32> {
    //dados iniciais
    let data = ctx.data();
    let data_end = ctx.data_end();
    let mut resp =  Ok(TC_ACT_OK);

    //adiciona offset em função do tipo de pacote
    match proto {
        IpProto::Tcp => {*offset += TCP_HDR_LEN},
        IpProto::Udp => {*offset += UDP_HDR_LEN},
        IpProto::Icmp => {*offset += ICMP_HDR_LEN; resp = analyse_icmp(ctx, *offset)}, //analisa ping death junto
        //ainda não implementado para outros
        _ => { return Ok(TC_ACT_OK) },
    }

    //se houve ping death bloqueia
    if proto == IpProto::Icmp && resp == Ok(TC_ACT_SHOT) {

        let default = ReputationScore::new();

        //análise de risco do pacote
        let mut risk = unsafe { RISK_CHECK_REQUESTS.get(&src_addr).copied().unwrap_or(default) };

        risk.ping_of_death = 1;

        risk.update_score();

        let _ = unsafe { RISK_CHECK_REQUESTS.insert(&src_addr, &risk, 0) };
    }

    //se o offset for maior da erro (problema no pacote ou lógica)
    /*if data.add(*offset) > data_end {
        info!(ctx, "offset maior que tamanho total");
        return Err(TC_ACT_SHOT);
    }

    //tamanho padrão
    let mut size: usize = 128;

    //faz verificações e muda o tamanho dinâmicamente (por causa do ICMP principalmente)
    if data.add(*offset) + size > data_end {
        //info!(ctx, "payload maior que tamanho total({}). Proto: {}", size, proto as i32);
        size = 64;
    }

    if data.add(*offset) + size > data_end {
        //info!(ctx, "payload maior que tamanho total({}). Proto: {}", size, proto as i32);
        size = 32;
    }

    if data.add(*offset) + size > data_end {
        //info!(ctx, "payload maior que tamanho total({}). Proto: {}", size, proto as i32);
        size = 16;
    }

    if data.add(*offset) + size > data_end {
        //info!(ctx, "payload maior que tamanho total({}). Proto: {}", size, proto as i32);
        size = 8;
    }

    if data.add(*offset) + size > data_end {
        //info!(ctx, "payload maior que tamanho total({}). Proto: {}", size, proto as i32);
        size = 4;
    }

    if data.add(*offset) + size > data_end {
        //info!(ctx, "payload maior que tamanho total({}). Proto: {}", size, proto as i32);
        size = 2;
    }

    if data.add(*offset) + size > data_end {
        info!(ctx, "payload maior que tamanho total({}). Proto: {}. Erro!", size, proto as i32);
        return Err(TC_ACT_SHOT);
    }

    //buffer padrão
    let mut buf: [u8; 128] = [0; 128];

    //info!(&ctx, "outro, ip: {}, ether type: {}", mac_str, port);

    //copia os dados do payload para o buffer
    unsafe {
        core::ptr::copy_nonoverlapping(data.add(*offset) as *const u8, buf[0..size].as_mut_ptr(), size);
    }

    //envia o pacote para o userspace
    let event = PacketEvent {
        len: size as u32,
        payload: buf,
    };

    unsafe {
        SOCKET_EVENTS.output(ctx, &event, 0);
    }*/

    Ok(TC_ACT_OK)
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct LsmEventBin {
    pub id: u64,
    pub pid: u32,
    pub uid: u32,
    pub comm: [u8; 16],
    pub payload: [u8; 128],
    pub payload_len: u32,
    pub event_type: u8,
}

const MAX_EVENTS: usize = 128;

#[lsm(hook = "bprm_check_security")]
pub fn check_security(ctx: LsmContext) -> i32 {
    unsafe { handle_security(ctx) }.unwrap_or(1)
}

const EVENT_SIZE: usize = core::mem::size_of::<LsmEventBin>();

const FILE_SIZE: usize = MAX_EVENTS * EVENT_SIZE;

#[map(name = "EVENTS_PTR_MAP")]
static mut EVENTS_PTR_MAP: Array<[LsmEventBin; MAX_EVENTS]> = Array::with_max_entries(1, 0);

#[map(name = "EVENT_COUNTER_MAP")]
static mut EVENT_COUNTER_MAP: Array<u64> = Array::with_max_entries(1, 0);

#[map(name = "EVENT_TMP_BUFFER_MAP")]
static mut EVENT_TMP_BUFFER_MAP: PerCpuArray<[u8; EVENT_SIZE]> = PerCpuArray::with_max_entries(1, 0);

unsafe fn handle_security(ctx: LsmContext) -> Result<i32, i32> {
    let pid = ctx.pid();
    let uid = ctx.uid();
    let comm = bpf_get_current_comm().unwrap_or([0u8; 16]);

    let bprm = ctx.arg::<*const linux_binprm>(0);
    let filename_ptr = (*bprm).filename as *const u8;

    // Pega o ponteiro para o array de LsmEventBin diretamente
    let events_array_ptr = EVENTS_PTR_MAP.get_ptr_mut(0).ok_or(1)? as *mut [LsmEventBin; MAX_EVENTS];

    // Pega o contador de eventos
    let counter = EVENT_COUNTER_MAP.get_ptr_mut(0).ok_or(1)?;

    // Pega buffer temporário para construir o evento
    let event_ptr = EVENT_TMP_BUFFER_MAP.get_ptr_mut(0).ok_or(1)? as *mut LsmEventBin;
    core::ptr::write_bytes(event_ptr as *mut u8, 0, core::mem::size_of::<LsmEventBin>());

    (*event_ptr).pid = pid;
    (*event_ptr).uid = uid;
    (*event_ptr).comm = comm;
    (*event_ptr).event_type = b'a';

    // Copia a string filename para o payload do evento
    match bpf_probe_read_kernel_str_bytes(filename_ptr, &mut (*event_ptr).payload) {
        Ok(bytes) => (*event_ptr).payload_len = bytes.len() as u32,
        Err(_) => return Err(0),
    }

    // Atualiza o índice circular de inserção do evento
    let current = *counter;

    // Proteção contra overflow teórico (opcional)
    if current as usize >= usize::MAX - MAX_EVENTS {
        *counter = 0;
    }

    let index = (current as usize) % MAX_EVENTS;
    (*event_ptr).id = current;

    // Escreve o evento no mapa diretamente, usando ponteiro para o array e índice
    let dst = (*events_array_ptr).as_mut_ptr().add(index);
    dst.write_volatile(*event_ptr);

    *counter = current.wrapping_add(1);

    Ok(0)
}

//função para arquivos abertos
#[lsm(hook = "file_open")]
pub fn file_open(ctx: LsmContext) -> i32 {
    unsafe { handle_file_open(ctx) }.unwrap_or_else(|ret| ret)
}

//buffer para leitura
#[map(name = "SCRATCH_BUFFER")]
static mut SCRATCH_BUFFER: PerCpuArray<[u8; 128]> = PerCpuArray::with_max_entries(1, 0);

unsafe fn handle_file_open(ctx: LsmContext) -> Result<i32, i32> {
    let pid = ctx.pid();
    let uid = ctx.uid();
    let comm = ctx.command().unwrap_or([0u8; 16]);

    let file_ptr = ctx.arg::<*const file>(0);
    let path_ptr = core::ptr::addr_of!((*file_ptr).f_path) as *mut bindings::path;

    let buf = SCRATCH_BUFFER.get_ptr_mut(0).ok_or(1)?;
    let buf_ptr = buf.as_mut_ptr() as *mut c_char;
    let buf_len = (*buf).len();

    let ret = bpf_d_path(path_ptr, buf_ptr, buf_len as u32);

    let mut path_len = 0;
    if ret <= 0 {
        let dentry_ptr = (*file_ptr).f_path.dentry;
        let name_ptr = (*dentry_ptr).d_name.name;

        match bpf_probe_read_kernel_str_bytes(name_ptr as *const u8, &mut *buf) {
            Ok(bytes) => path_len = bytes.len(),
            Err(_) => return Err(1),
        }
    } else {
        path_len = core::slice::from_raw_parts(buf_ptr as *const u8, buf_len)
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(buf_len);
    }

    let path_len = core::cmp::min(path_len, 128);

    // Aqui pega o array de eventos
    let events_array_ptr = EVENTS_PTR_MAP.get_ptr_mut(0).ok_or(1)? as *mut [LsmEventBin; MAX_EVENTS];
    let counter = EVENT_COUNTER_MAP.get_ptr_mut(0).ok_or(1)?;

    // Buffer temporário para construir o evento
    let event_ptr = EVENT_TMP_BUFFER_MAP.get_ptr_mut(0).ok_or(1)? as *mut LsmEventBin;
    core::ptr::write_bytes(event_ptr as *mut u8, 0, core::mem::size_of::<LsmEventBin>());

    (*event_ptr).pid = pid;
    (*event_ptr).uid = uid;
    (*event_ptr).comm = comm;
    (*event_ptr).event_type = b'a';
    (*event_ptr).payload_len = path_len as u32;

    core::ptr::copy_nonoverlapping(buf_ptr as *const u8, (*event_ptr).payload.as_mut_ptr(), path_len);

    let current = *counter;

    if current as usize >= usize::MAX - MAX_EVENTS {
        *counter = 0;
    }

    let index = (current as usize) % MAX_EVENTS;
    (*event_ptr).id = current;

    let dst = (*events_array_ptr).as_mut_ptr().add(index);
    dst.write_volatile(*event_ptr);

    *counter = current.wrapping_add(1);

    Ok(0)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}