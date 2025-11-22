use anyhow::Context as _;
use aya::programs::{Lsm, Xdp, XdpFlags};
use clap::Parser;
#[rustfmt::skip]
use log::{debug, warn};
use std::net::Ipv4Addr;

use std::fs::File;
use aya::{Btf, Ebpf};
use aya::maps::{BloomFilter, MapData};

use aya::maps::perf::{PerfEventArray};
use bytes::BytesMut;
use aya::util::online_cpus;
use bytemuck::{Pod, Zeroable};

use memmap2::{Mmap, MmapMut};

use sha2::{Sha256, Digest};

use std::mem::size_of;

use std::fs::OpenOptions;

use aya::maps::Array;

#[repr(C)]
#[derive(Copy, Clone, Pod, Zeroable)]
pub struct PacketEvent {
    pub len: u32,
    pub payload: [u8; 128], // ou menos se quiser otimizar
}

#[derive(Debug, Parser)]
struct Opt {
    #[clap(short, long, default_value = "wlp3s0")]
    iface: String,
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
    pub requires_scan: u8,
    pub _pad: [u8; 2], // padding para alinhamento
}

pub fn scan_lsm_events(scanner: &mut yara_x::Scanner, mmap: &mut MmapMut) -> anyhow::Result<()> {
    let event_size = size_of::<LsmEventBin>();
    let total = mmap.len() / event_size;

    for i in 0..total {
        let ptr = unsafe { mmap.as_mut_ptr().add(i * event_size) as *mut LsmEventBin };
        let event = unsafe { ptr.read_volatile() };

        if event.requires_scan == 0 {
            continue;
        }

        let payload = unsafe {
            std::slice::from_raw_parts(event.payload.as_ptr(), event.payload_len as usize)
        };

        let hash = Sha256::digest(payload);
        let hash_hex = hex::encode(hash);

        let results = scanner.scan(payload)?;
        for rule in results.matching_rules() {
            println!(
                "🚨 EVENT {} PID {} UID {} LEN {} | Rule: {} | SHA256: {}",
                event.id, event.pid, event.uid, event.payload_len,
                rule.identifier(), hash_hex
            );
        }

        // Marca como escaneado (requires_scan = 0)
        unsafe {
            (*ptr).requires_scan = 0;
        }
    }

    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let opt = Opt::parse();

    env_logger::init();

    // Bump the memlock rlimit. This is needed for older kernels that don't use the
    // new memcg based accounting, see https://lwn.net/Articles/837122/
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {}", ret);
    }

    // This will include your eBPF object file as raw bytes at compile-time and load it at
    // runtime. This approach is recommended for most real-world use cases. If you would
    // like to specify the eBPF program at runtime rather than at compile-time, you can
    // reach for `Bpf::load_file` instead.
    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/antivirus"
    )))?;
    if let Err(e) = aya_log::EbpfLogger::init(&mut ebpf) {
        // This can happen if you remove all log statements from your eBPF program.
        warn!("failed to initialize eBPF logger: {}", e);
    }

    let btf = Btf::from_sys_fs()?;
    let cs: &mut Lsm = ebpf.program_mut("check_security").unwrap().try_into()?;
    cs.load("bprm_check_security", &btf)?;
    cs.attach()?;

    let of: &mut Lsm = ebpf.program_mut("file_open").unwrap().try_into()?;
    of.load("file_open", &btf)?;
    of.attach()?;

    let Opt { iface } = opt;

    //let mut process_events_map = ebpf.take_map("LSM_EVENTS").unwrap();
    let mut socket_events = ebpf.take_map("SOCKET_EVENTS").unwrap();

    //let mut process_events = PerfEventArray::try_from(&mut process_events_map)?;
    let mut socket_array = PerfEventArray::try_from(&mut socket_events)?;

    let xdp_program: &mut Xdp = ebpf.program_mut("xdp_firewall").unwrap().try_into()?;
    xdp_program.load()?;
    xdp_program.attach(&iface, XdpFlags::default())
        .context("failed to attach the XDP program with default flags - try changing XdpFlags::default() to XdpFlags::SKB_MODE")?;

        let mut blocklist: BloomFilter<&mut MapData, u32> = BloomFilter::try_from(
            ebpf.map_mut("BLOCKLIST").ok_or("Mapa BLOCKLIST não encontrado").unwrap()
        ).unwrap();


    let file = File::open("data/abuseipdb-s100-30d.ipv4")?;
    let mmap = unsafe { Mmap::map(&file)? };
    
    for line in mmap.split(|&b| b == b'\n') {
        let line = std::str::from_utf8(line)?;
        let clean_ip = line.split('#').next().unwrap_or("").trim();
        
        if let Ok(ip) = clean_ip.parse::<Ipv4Addr>() {
            blocklist.insert(&ip.into(), 0)?;
        }
    }

    let rules_path = "/media/n1ghtm4r33/Disco Local (E)/RustroverProjects/antivirus/data/yara-rules-full.yar";
    let mut compiler = yara_x::Compiler::new();

    let rules_content = std::fs::read_to_string(rules_path)
        .expect("Falha ao ler o arquivo de regras");

    compiler.add_source(&*rules_content)?;

    let rules = compiler.build();

    // Create a scanner that uses the compiled rules.
    let mut scanner = yara_x::Scanner::new(&rules);

    /*let mut perf_buffers2 = Vec::new();
    for cpu_id in online_cpus().map_err(|(_, error)| error)? {
        // this perf buffer will receive events generated on the CPU with id cpu_id
        perf_buffers2.push(process_events.open(cpu_id, None)?);
    }

    let mut out_bufs2 = vec![BytesMut::with_capacity(1024); 16];*/

    let mut perf_buffers3 = Vec::new();
    for cpu_id in online_cpus().map_err(|(_, error)| error)? {
        // this perf buffer will receive events generated on the CPU with id cpu_id
        perf_buffers3.push(socket_array.open(cpu_id, None)?);
    }

    let mut out_bufs3 = [BytesMut::with_capacity(1024)];

    /*loop {
        if let Err(e) = scan_lsm_events(&mut scanner, &mut lsm_mmap) {
            eprintln!("Erro no process_socket_events: {e:?}");
        }
    }*/

    loop {}
}