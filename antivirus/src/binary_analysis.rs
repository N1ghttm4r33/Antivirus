use std::path::Path;

use dashmap::DashSet;
use lief::elf::dynamic::Entries;
use lief::elf::dynamic::Tag;
use lief::elf::note::NoteBase;
use lief::elf::section::Flags as SecFlags;
use lief::elf::segment::Type;
use lief::elf::Binary;
use lief::pe::Binary as PeBinary;
use lief::generic::{Binary as GenericBinary, Section as GenericSection};
use lief::generic::Symbol;
use lief::Relocation;
use sysinfo::System;

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }

    let mut freq = [0u32; 256];
    for &b in data {
        freq[b as usize] += 1;
    }

    let len = data.len() as f64;
    let mut entropy = 0.0;

    for &count in freq.iter() {
        if count == 0 {
            continue;
        }
        let p = count as f64 / len;
        entropy -= p * p.log2();
    }

    entropy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_empty_is_zero() {
        assert_eq!(shannon_entropy(&[]), 0.0);
    }

    #[test]
    fn entropy_constant_is_zero() {
        assert_eq!(shannon_entropy(&[0x41; 64]), 0.0);
    }

    #[test]
    fn entropy_max_for_even_distribution() {
        let data: Vec<u8> = (0u8..=255).collect();
        // Uniform distribution over 256 symbols → entropy == 8.0
        let e = shannon_entropy(&data);
        assert!((e - 8.0).abs() < 1e-9, "expected 8.0, got {e}");
    }

    #[test]
    fn entropy_mixed_is_between() {
        let data = b"hello world hello world hello world";
        let e = shannon_entropy(data);
        assert!(e > 0.0 && e < 8.0);
    }
}

#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum TechniqueClass {
    Exploitation,
    Execution,
    CommandAndControl,
    LateralMovement,
    Persistence,
    ResourceAbuse,
    Recon,
}

#[derive(Debug, Clone)]
pub struct BinaryFeatures {
    pub section_count: usize,
    pub suspicious_section_names: u32,
    pub entry_outside_text: bool,
    pub imported_symbol_count: usize,
    pub suspicious_imports: u32,
    pub uses_dlopen: bool,
    pub uses_dlsym: bool,
    pub has_interpreter: bool,
    pub suspicious_interpreter: bool,
    pub has_text_relocations: bool,
    pub low_addr_relocs: usize,
    pub excessive_relocations: bool,
    pub rwx_segments: u32,
    pub exec_stack: bool,
    pub tiny_exec_segments: usize,
    pub has_rpath: bool,
    pub has_runpath: bool,
    pub stripped: bool,
    pub symbol_ratio: f32,
    pub suspicious_symbol_names: usize,
    pub has_build_id: bool,
    pub very_few_functions: bool,
    pub exec_non_text: u32,
    pub relocation_count: usize,
    pub rel_density: f32,
    pub suspicious_abi: bool,
    pub has_init_array: bool,
    pub no_exports: bool,
    pub libc_dep: bool,
    pub low_dep_count: bool,
    pub suspicious_lib_names: bool,
    pub suspicious_init_array: bool,
    pub no_libc_but_syscalls: bool,
    pub is_pie: bool,
    pub is_static: bool,
    pub overlapping_segments: bool,
    pub rx_high_entropy: bool,
    pub text_high_entropy: bool,
    pub suspicious_early_exec: bool,
    pub minimal_loader: bool,
    pub write_exec_staging: bool,
    pub close_wx_segments: bool,
    /// Binário empacotado (UPX/packer genérico detectado pelas seções).
    pub packed: bool,
    /// Sha256 do payload descompactado (quando o unpack foi possível).
    pub unpacked_sha256: Option<[u8; 32]>,
}

#[derive(Debug)]
pub struct ElifScore {
    pub total: f32,
    pub structural: f32,
    pub symbols: f32,
    pub relocations: f32,
    pub segments: f32,
    pub entropy: f32,
    pub loader: f32,
    pub deps: f32,
}

pub fn score_binary_features(f: &BinaryFeatures) -> f32 {
    let mut s = ElifScore {
        total: 0.0,
        structural: 0.0,
        symbols: 0.0,
        relocations: 0.0,
        segments: 0.0,
        entropy: 0.0,
        loader: 0.0,
        deps: 0.0,
    };

    if f.entry_outside_text { s.structural += 10.0; }
    if f.very_few_functions { s.structural += 10.0; }
    if f.minimal_loader { s.structural += 15.0; }
    if f.suspicious_early_exec { s.structural += 20.0; }
    if f.stripped { s.symbols += 10.0; }
    if f.symbol_ratio < 0.3 { s.symbols += 10.0; }
    s.symbols += (f.suspicious_symbol_names.min(5) as f32) * 4.0;
    s.symbols += (f.suspicious_imports.min(5) as f32) * 5.0;
    if f.no_exports { s.symbols += 5.0; }
    if f.has_text_relocations { s.relocations += 20.0; }
    if f.excessive_relocations { s.relocations += 10.0; }
    if f.low_addr_relocs > 0 { s.relocations += 10.0; }
    if f.rel_density > 3.0 { s.relocations += 10.0; }
    s.relocations += (f.exec_non_text.min(5) as f32) * 4.0;
    if f.exec_stack { s.segments += 25.0; }
    s.segments += (f.rwx_segments.min(2) as f32) * 20.0;
    s.segments += (f.tiny_exec_segments.min(3) as f32) * 10.0;
    if f.overlapping_segments { s.segments += 20.0; }
    if f.write_exec_staging { s.segments += 25.0; }
    if f.close_wx_segments { s.segments += 15.0; }
    if f.text_high_entropy { s.entropy += 20.0; }
    if f.rx_high_entropy { s.entropy += 25.0; }
    if f.has_init_array && f.suspicious_init_array { s.loader += 20.0; }
    if f.uses_dlopen { s.loader += 10.0; }
    if f.uses_dlsym { s.loader += 10.0; }
    if f.suspicious_interpreter { s.loader += 15.0; }
    if f.has_rpath { s.loader += 5.0; }
    if f.has_runpath { s.loader += 5.0; }
    if !f.libc_dep { s.deps += 10.0; }
    if f.no_libc_but_syscalls { s.deps += 25.0; }
    if f.low_dep_count { s.deps += 10.0; }
    if f.suspicious_lib_names { s.deps += 15.0; }
    if f.is_static { s.deps += 5.0; }
    if f.suspicious_abi { s.structural += 10.0; }
    if !f.has_build_id { s.structural += 5.0; }
    // Empacotado é forte indicador de evasão, mas UPX legítimo existe;
    // somatório moderado, elevado quando o unpack falhou (não confirmado).
    if f.packed { s.structural += 25.0; }

    s.total = s.structural + s.symbols + s.relocations + s.segments + s.entropy + s.loader + s.deps;
    if s.total > 100.0 { s.total = 100.0; }
    s.total
}

/// Análise estrutural de um binário, com validação segura do path ANTES de
/// invocar o parser LIEF. `Err(path)` = path recusado por conter symlink /
/// tentar escapar (possível symlink-swap — o caller deve logar como evento
/// suspeito). O parser LIEF reabre o arquivo pelo path (janela residual
/// pequena após a validação), mas o path já foi confirmado como não-symlink.
pub fn extract_features(path: &Path) -> Result<Option<BinaryFeatures>, String> {
    match crate::secure_open::open_read_analysis(path) {
        crate::secure_open::OpenGuard::Escape { path } => return Err(path),
        crate::secure_open::OpenGuard::Io => return Ok(None),
        crate::secure_open::OpenGuard::Ok(_) => {}
    }
    extract_features_impl(path)
}

/// Implementação original (parse LIEF pelo path), sem a validação de segurança.
fn extract_features_impl(path: &Path) -> Result<Option<BinaryFeatures>, String> {
    let elf = match path.to_str() {
        Some(name) => match Binary::parse(name) {
            Some(e) => e,
            None => return Ok(None),
        },
        None => return Ok(None),
    };

    let mut suspicious_section_names = 0;
    let sections: Vec<_> = elf.sections().collect();
    let section_count = sections.len();
    for sec in &sections {
        let name = sec.name().to_lowercase();
        if matches!(name.as_str(), ".upx" | ".packed" | ".crypt" | ".stub" | ".loader") {
            suspicious_section_names += 1;
        }
    }

    let entry = elf.entrypoint();
    let entry_section = elf.section_from_virtual_address(entry, true);
    let entry_outside_text = entry_section
        .as_ref()
        .map(|s| s.name() != ".text")
        .unwrap_or(true);

    let mut suspicious_imports = 0;
    let imported_symbols: Vec<_> = elf.imported_symbols().collect();
    for sym in &imported_symbols {
        let name = sym.name().to_lowercase();
        if matches!(name.as_str(), "ptrace" | "process_vm_writev" | "process_vm_readv" | "dlopen" | "dlsym" | "memfd_create") {
            suspicious_imports += 1;
        }
    }
    let imported_symbol_count = imported_symbols.len();
    let uses_dlopen = imported_symbols.iter().any(|s| s.name() == "dlopen");
    let uses_dlsym = imported_symbols.iter().any(|s| s.name() == "dlsym");

    let mut needed_libs = Vec::new();
    for entry in elf.dynamic_entries() {
        if let Entries::Library(lib_) = entry {
            needed_libs.push(lib_.name().to_string());
        }
    }
    let needed_count = needed_libs.len();
    let low_dep_count = needed_count < 2;
    let suspicious_lib_names = needed_libs.iter().any(|l| {
        let l = l.to_lowercase();
        l.contains("tmp") || l.contains("payload") || l.contains("random") || l.contains("inject")
    });

    let has_interpreter = !elf.interpreter().is_empty();
    let interp = elf.interpreter().to_lowercase();
    let suspicious_interpreter = !interp.is_empty() && !interp.contains("ld-linux") && !interp.contains("ld-musl");

    let mut exec_non_text = 0;
    let mut has_text_relocations = false;
    for rel in elf.relocations() {
        if let Some(sec) = elf.section_from_virtual_address(rel.address(), true) {
            if sec.name() == ".text" {
                has_text_relocations = true;
                break;
            } else {
                exec_non_text += 1;
            }
        }
    }

    let mut text_high_entropy = false;
    if let Some(text) = elf.section_by_name(".text") {
        let content = text.content();
        if content.len() > 4096 {
            let entropy = shannon_entropy(content);
            if entropy > 7.2 { text_high_entropy = true; }
        }
    }

    let mut rx_high_entropy = false;
    for sec in elf.sections() {
        let flags = sec.flags();
        if flags.contains(SecFlags::EXECINSTR) && flags.contains(SecFlags::ALLOC) {
            let content = sec.content();
            if content.len() > 4096 {
                let entropy = shannon_entropy(content);
                if entropy > 7.2 {
                    rx_high_entropy = true;
                    break;
                }
            }
        }
    }

    let relocation_count = elf.relocations().count();
    let excessive_relocations = relocation_count > 500;
    let low_addr_relocs = elf.relocations().filter(|r| r.address() < 0x1000).count();
    let rel_density = relocation_count as f32 / (elf.virtual_size().max(1) as f32 / 1024.0);

    let mut rwx_segments = 0;
    for seg in elf.segments() {
        let flags = seg.flags();
        let is_r = flags & 0x4 != 0;
        let is_w = flags & 0x2 != 0;
        let is_x = flags & 0x1 != 0;
        if is_r && is_w && is_x { rwx_segments += 1; }
    }

    let tiny_exec_segments = elf.segments().filter(|s| (s.flags() & 0x1 != 0) && s.virtual_size() < 0x2000).count();

    let mut exec_stack = false;
    let mut write_exec_staging = false;
    let mut close_wx_segments = false;
    let segments: Vec<_> = elf.segments().collect();
    for w in &segments {
        let wf = w.flags();
        let is_w = wf & 0x2 != 0;
        let is_x = wf & 0x1 != 0;
        if is_w && !is_x && w.virtual_size() < 0x8000 {
            for x in &segments {
                let xf = x.flags();
                let x_is_x = xf & 0x1 != 0;
                if x_is_x && x.virtual_size() < 0x8000 {
                    let dist = if w.virtual_address() > x.virtual_address() { w.virtual_address() - x.virtual_address() } else { x.virtual_address() - w.virtual_address() };
                    if dist < 0x20000 {
                        close_wx_segments = true;
                        if elf.relocations().any(|r| {
                            let addr = r.address();
                            addr >= x.virtual_address() && addr < x.virtual_address() + x.virtual_size()
                        }) {
                            write_exec_staging = true;
                        }
                    }
                }
            }
        }
    }
    for seg in elf.segments() {
        if seg.p_type() == Type::GNU_STACK && seg.flags() & 0x1 != 0 {
            exec_stack = true;
        }
    }

    let mut overlapping_segments = false;
    for (i, a) in segments.iter().enumerate() {
        let a_start = a.virtual_address();
        let a_end = a_start + a.virtual_size();
        for b in segments.iter().skip(i + 1) {
            let b_start = b.virtual_address();
            let b_end = b_start + b.virtual_size();
            if a_start < b_end && b_start < a_end {
                overlapping_segments = true;
                break;
            }
        }
        if overlapping_segments { break; }
    }

    let stripped = elf.symtab_symbols().next().is_none();
    let dyn_sym = elf.dynamic_symbols().count();
    let symtab = elf.symtab_symbols().count();
    let symbol_ratio = if symtab > 0 { dyn_sym as f32 / symtab as f32 } else { 0.0 };
    let suspicious_symbol_names = elf.dynamic_symbols().filter(|s| {
        let n = s.name();
        n.contains("decrypt") || n.contains("payload") || n.contains("shellcode")
    }).count();

    let has_build_id = elf.notes().any(|note| {
        matches!(note, lief::elf::Notes::Generic(n) if n.name() == "GNU" && n.get_type() == lief::elf::note::Type::GNU_BUILD_ID)
    });
    let suspicious_abi = elf.notes().any(|note| matches!(note, lief::elf::Notes::Generic(n) if n.name().contains("Android") || n.name().contains("Custom")));

    let init_array = elf.get_relocated_dynamic_array(Tag::INIT_ARRAY);
    let has_init_array = !init_array.is_empty();
    let exported_count = elf.exported_symbols().count();
    let no_exports = exported_count == 0;
    let suspicious_init_array = init_array.len() > 4;
    let suspicious_early_exec = entry_outside_text && has_init_array && stripped;

    let mut has_rpath = false;
    let mut has_runpath = false;
    for entry in elf.dynamic_entries() {
        match entry {
            Entries::Rpath(_) => has_rpath = true,
            Entries::RunPath(_) => has_runpath = true,
            _ => {}
        }
    }

    let libc_dep = elf.get_library("libc.so.6").is_some();
    let no_libc_but_syscalls = !libc_dep && imported_symbols.iter().any(|s| matches!(s.name().as_str(), "syscall" | "__syscall" | "__syscall_cp"));
    let is_pie = elf.header().file_type() == lief::elf::header::FileType::DYN;
    let is_static = !has_interpreter && !libc_dep;
    let minimal_loader = stripped && !libc_dep && low_dep_count && (rx_high_entropy || suspicious_early_exec);
    let function_count = elf.symtab_symbols().filter(|s| s.get_type() == lief::elf::symbol::Type::FUNC).count();
    let very_few_functions = function_count < 5;

    Ok(Some(BinaryFeatures {
        section_count,
        suspicious_section_names,
        entry_outside_text,
        imported_symbol_count,
        suspicious_imports,
        uses_dlopen,
        uses_dlsym,
        has_interpreter,
        suspicious_interpreter,
        has_text_relocations,
        low_addr_relocs,
        excessive_relocations,
        rwx_segments,
        exec_stack,
        tiny_exec_segments,
        has_rpath,
        has_runpath,
        stripped,
        symbol_ratio,
        suspicious_symbol_names,
        has_build_id,
        very_few_functions,
        exec_non_text,
        relocation_count,
        rel_density,
        suspicious_abi,
        has_init_array,
        no_exports,
        libc_dep,
        low_dep_count,
        suspicious_lib_names,
        suspicious_init_array,
        no_libc_but_syscalls,
        is_pie,
        is_static,
        overlapping_segments,
        rx_high_entropy,
        text_high_entropy,
        suspicious_early_exec,
        minimal_loader,
        write_exec_staging,
        close_wx_segments,
        packed: suspicious_section_names > 0,
        unpacked_sha256: None,
    }))
}

/// Tenta descompactar um binário UPX para um arquivo temporário.
/// Requer o utilitário `upx` instalado. Retorna `None` quando:
/// - `upx` não está disponível;
/// - o arquivo não está empacotado (upx sai com erro).
pub fn try_upx_unpack(path: &Path) -> Option<std::path::PathBuf> {
    let out = std::env::temp_dir().join(format!(
        "av_unpacked_{}_{}",
        std::process::id(),
        path.file_name()?.to_string_lossy()
    ));
    let _ = std::fs::remove_file(&out);

    let status = std::process::Command::new("upx")
        .arg("-d")
        .arg("-o")
        .arg(&out)
        .arg(path)
        .output()
        .ok()?;

    if !status.status.success() {
        return None;
    }
    if !out.exists() {
        return None;
    }
    Some(out)
}

pub fn check_pe_signature(path: &Path, blocked_thumbprints: &DashSet<String>) -> bool {
    if let Some(pe) = path.to_str().and_then(PeBinary::parse) {
        for sig in pe.signatures() {
            for cert in sig.certificates() {
                let cert_bytes = cert.raw();
                use sha2::{Digest, Sha256};
                let mut hasher = Sha256::new();
                hasher.update(cert_bytes);
                let result = hasher.finalize();
                let thumbprint_hex = hex::encode(result).to_lowercase();
                if blocked_thumbprints.contains(&thumbprint_hex) {
                    log::warn!("CERTIFICADO ROUBADO DETECTADO: Thumbprint {}", thumbprint_hex);
                    return true;
                }
            }
        }
    }
    false
}

#[derive(Debug, Clone)]
pub struct MemoryThreat {
    pub pid: u32,
    pub offset: u64,
    pub entropy: f64,
    pub reason: String,
}

pub async fn memory_scan_process(pid: u32, threat_score: f32) -> anyhow::Result<Vec<MemoryThreat>> {
    if threat_score < 55.0 { return Ok(Vec::new()); }

    let mem_path = format!("/proc/{}/mem", pid);
    let mut file = match tokio::fs::File::open(&mem_path).await {
        Ok(f) => f,
        Err(_) => return Ok(Vec::new()),
    };

    let mut threats = Vec::new();
    let chunk_size = 1024 * 1024;
    let mut buffer = vec![0u8; chunk_size];

    use tokio::io::AsyncReadExt;
    let mut offset = 0u64;
    loop {
        let n = file.read(&mut buffer).await?;
        if n == 0 { break; }

        let chunk = &buffer[..n];
        let entropy = shannon_entropy(chunk);
        if entropy > 7.5 {
            threats.push(MemoryThreat { pid, offset, entropy, reason: "High entropy chunk (possible packed/encrypted)".to_string() });
        }
        if let Some(pattern_threat) = scan_for_suspicious_patterns(chunk, pid, offset) {
            threats.push(pattern_threat);
        }
        offset += n as u64;
        if offset > 100 * 1024 * 1024 { break; }
    }

    Ok(threats)
}

fn scan_for_suspicious_patterns(data: &[u8], pid: u32, offset: u64) -> Option<MemoryThreat> {
    let patterns: &[&[u8]] = &[
        b"\x90\x90\x90\x90\x90",
        b"\x31\xc0\x50\x68",
        b"\x48\x31\xd2",
        b"curl", b"wget", b"nc -e",
        b"AES", b"RSA", b"openssl",
    ];

    for pattern in patterns.iter() {
        if let Some(pos) = data.windows(pattern.len()).position(|window| window == *pattern) {
            return Some(MemoryThreat {
                pid,
                offset: offset + pos as u64,
                entropy: shannon_entropy(data),
                reason: format!("Suspicious pattern found: {:02x?}", pattern),
            });
        }
    }

    None
}

pub fn print_memory_usage() {
    // Custo baixo: cria um System vazio e atualiza APENAS o processo do próprio
    // AV. `System::new_all()` + `refresh_all()` enumerava todos os processos do
    // sistema a cada chamada (6x/min) só para ler a memória de um PID.
    use sysinfo::{Pid, ProcessesToUpdate};
    let pid = Pid::from_u32(std::process::id());
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
    if let Some(process) = sys.process(pid) {
        log::info!(
            "memory: rss={:.2}MB virt={:.2}MB",
            process.memory() as f64 / 1024.0 / 1024.0,
            process.virtual_memory() as f64 / 1024.0 / 1024.0
        );
    }
}
