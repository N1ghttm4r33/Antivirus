//! Pré-filtragem agressiva e SEMPRE ativa. Diferente do sniff de magic simples,
//! esta etapa lê uma janela de bytes do arquivo (não só os primeiros) e produz
//! sinais baratos e rápidos — pensado no throughput: hyperscan faz ~1M scans/s,
//! então estes hebristicas de ~KBs não são gargalo. O objetivo é dar ao pipeline
//! informação de qualidade ANTES das análises caras (LIEF/ELiF, YARA, mmap+hash
//! de arquivos grandes) e sinalizar suspeitos de graça.
//!
//! IMPORTANTE: esta etapa ROTEIA e SINALIZA; não é decisão final de segurança.
//! Os hashes (ClamAV) continuam rodando para tudo; aqui economizamos análise
//! estrutural onde não se aplica e levantamos flags que alimentam o gate de
//! confiança (ex.: EntropiaAlta, UPX, Polyglot).

use std::io::Read;

/// Formato reconhecido.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileFormat {
    /// ELF (Linux) — o parser LIEF (`extract_features`) entende e valida.
    Elf,
    /// PE (Windows, `MZ`).
    Pe,
    /// Mach-O (macOS).
    MachO,
    /// Script com shebang (`#!`).
    Script,
    /// Nenhum formato executável conhecido (texto, dados, config, etc.).
    Other,
}

/// Sinais heurísticos "sempre ativos". Nenhum é prova de malware; juntos
/// sobem/descem a suspeita no gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flag {
    /// Entropia de Shannon alta (>=6.5 bits/byte) numa janela — sinal de
    /// payload compactado/criptografado/escondido. Legítimos podem ter (UPX,
    /// assets), usamos como apoio.
    HighEntropy,
    /// Intervalo de bytes quase todo NUL (bloco alinhado/padded) sem conteúdo.
    NullFill,
    /// PE/Mach-O/ELF com magic + assinatura de packer (UPX). Binários
    /// empacotados merecem atenção (mas UPX é comum em apps comerciais).
    Packed,
    /// Cabeçalho ELF com e_machine fora do conjunto comum (arquitetura
    /// estranha no host) — pode ser cross-compilado/obfuscado.
    UnusualArch,
}

/// Janela amostrada para entropia/densidade (primeiros ~64KB).
const SAMPLE_LEN: usize = 65536;

/// Resultado da pré-análise de um arquivo.
#[derive(Debug, Clone)]
pub struct PrefilterReport {
    pub format: FileFormat,
    /// Entropia de Shannon (bits/byte) na amostra. Binários compilados ~4.5-6,
    /// texto ~4.4, compress/cripto —-> 7.9.
    pub entropy_bits: f64,
    /// Fração de bytes NUL na amostra (0..=1).
    pub nul_density: f64,
    /// Shebang do script (ex. `bin/bash`, `bin/python3`) quando `format==Script`.
    pub shebang: Option<String>,
    pub flags: Vec<Flag>,
}

impl PrefilterReport {
    /// `true` se o arquivo é claramente um binário ELF saudável (provavelmente
    /// candidato a análise estrutural. usado para rotear para o elif_actor).
    pub fn is_elf(&self) -> bool {
        self.format == FileFormat::Elf
    }
}

/// Leituras: entropia de Shannon em bits/byte.
fn shannon(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let n = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c == 0 {
            continue;
        }
        let p = c as f64 / n;
        entropy -= p * p.log2();
    }
    entropy
}

/// Fração de bytes NUL (0x00) na amostra.
fn nul_density(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let nul = bytes.iter().filter(|&&b| b == 0).count();
    nul as f64 / bytes.len() as f64
}

/// Detecta assinatura de packer conhecida nos primeiros bytes/cabeçalho.
/// UPX grava "UPX!" na seção do loader (procuramos pelo texto "UPX").
fn looks_packed(sample: &[u8]) -> bool {
    if sample.len() < 4 {
        return false;
    }
    sample.windows(4).any(|w| w == b"UPX!")
}

/// e_machine do ELF (offset 0x12, 2 bytes little-endian) dentro do conjunto
/// comum de desktops/servidores (além de x86/arm, aceita alguns casos).
fn elf_machine_sane(sample: &[u8]) -> bool {
    if sample.len() < 0x14 {
        return true; // amostra curta demais p/ julgar — não acusa
    }
    let m = u16::from_le_bytes([sample[0x12], sample[0x13]]);
    matches!(
        m,
        3   // EM_386
        | 62  // EM_X86_64
        | 40  // EM_ARM
        | 183 // EM_AARCH64
        | 8   // EM_MIPS
        | 20  // EM_PPC
        | 21  // EM_PPC64
        | 243 // EM_RISCV
        | 50  // EM_IA_64
    )
}

fn shebang_of(sample: &[u8]) -> Option<String> {
    if !sample.starts_with(b"#!") {
        return None;
    }
    let end = sample.iter().position(|&b| b == b'\n').unwrap_or(sample.len());
    let line = &sample[..end];
    let line_str = String::from_utf8_lossy(line).into_owned();
    // Normaliza "/usr/bin/env python3" -> "python3"; "/bin/sh" -> "bin/sh".
    let after = line_str.trim_start_matches("#!").trim();
    let args: Vec<&str> = after.split_whitespace().collect();
    if args.is_empty() {
        return None;
    }
    let base = args[0];
    if base.ends_with("/env") {
        args.get(1).map(|s| s.to_string())
    } else {
        Some(base.to_string())
    }
}

/// Pré-análise completa a partir de uma amostra de bytes.
pub fn analyze(sample: &[u8]) -> PrefilterReport {
    let format = sniff_bytes(sample);
    let entropy_bits = shannon(sample);
    let nul = nul_density(sample);
    let shebang = shebang_of(sample);

    let mut flags = Vec::new();

    if format == FileFormat::Elf && null_density_is_padded(sample) {
        flags.push(Flag::NullFill);
    }
    if entropy_bits >= 6.5 {
        // Binários ELF legítimos com .rodata grande às vezes passam de 6.5;
        // usamos o flag apenas como apoio (não é condenatório).
        flags.push(Flag::HighEntropy);
    }

    // UPX/densidade alta + compressão: assina "pode ser empacotado".
    if looks_packed(sample) {
        flags.push(Flag::Packed);
    } else if entropy_bits >= 7.5 && nul < 0.2 {
        // Conteúdo quase todo "preenchido" com alto entropia sem NULs = fortemente
        // compresso/criptografado, marca para atenção.
        flags.push(Flag::HighEntropy);
    }

    if format == FileFormat::Elf && !elf_machine_sane(sample) {
        flags.push(Flag::UnusualArch);
    }

    PrefilterReport {
        format,
        entropy_bits,
        nul_density: nul,
        shebang,
        flags,
    }
}

/// `true` se grande fração do arquivo é "padding" de NULs (bloco alinhado), o
/// que em binário empacotado/apensado é comum mas em ELF sadio não é excessivo.
fn null_density_is_padded(sample: &[u8]) -> bool {
    nul_density(sample) > 0.5
}

/// Snifar formato pelos primeiros bytes (magic).
pub fn sniff_bytes(bytes: &[u8]) -> FileFormat {
    if bytes.len() >= 4 && &bytes[..4] == b"\x7fELF" {
        return FileFormat::Elf;
    }
    if bytes.len() >= 2 && &bytes[..2] == b"MZ" {
        return FileFormat::Pe;
    }
    if bytes.len() >= 4
        && (&bytes[..4] == b"\xfe\xed\xfa\xcf" || &bytes[..4] == b"\xcf\xfa\xed\xfe")
    {
        return FileFormat::MachO;
    }
    if bytes.len() >= 2 && &bytes[..2] == b"#!" {
        return FileFormat::Script;
    }
    FileFormat::Other
}

/// Pré-análise lendo uma amostra do arquivo em disco (não o arquivo todo).
/// Retorna `None` se ilegível; `Err(path)` se o path foi recusado por
/// conter symlink / tentar escapar da base (provável tentativa de escape
/// via symlink swap — o caller deve logar isso como evento suspeito).
pub fn analyze_path(path: &std::path::Path) -> Result<Option<PrefilterReport>, String> {
    let mut f = match crate::secure_open::open_read_analysis(path) {
        crate::secure_open::OpenGuard::Ok(f) => f,
        crate::secure_open::OpenGuard::Escape { path } => return Err(path),
        crate::secure_open::OpenGuard::Io => return Ok(None),
    };
    let mut buf = vec![0u8; SAMPLE_LEN];
    let n = f.read(&mut buf).ok().ok_or_else(|| "falha ao ler amostra".to_string())?;
    buf.truncate(n);
    Ok(Some(analyze(&buf)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_formats() {
        assert_eq!(sniff_bytes(b"\x7fELF\x02\x01\x01\x00"), FileFormat::Elf);
        assert_eq!(sniff_bytes(b"MZ\x90\x00"), FileFormat::Pe);
        assert_eq!(sniff_bytes(b"\xfe\xed\xfa\xcfxxxx"), FileFormat::MachO);
        assert_eq!(sniff_bytes(b"#!/bin/sh\n"), FileFormat::Script);
        assert_eq!(sniff_bytes(b"hello plain text\n"), FileFormat::Other);
    }

    #[test]
    fn entropy_text_vs_binary() {
        let text: Vec<u8> = b"the quick brown fox jumps over the lazy dog 0123456789"
            .repeat(100);
        let rep = analyze(&text);
        assert!(rep.entropy_bits < 5.0, "texto deve ter entropia baixa: {}", rep.entropy_bits);
        assert!(!rep.flags.contains(&Flag::HighEntropy));

        let mut rng = 12345u64;
        let mut rnd = Vec::with_capacity(1000);
        for _ in 0..1000 {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            rnd.push((rng >> 33) as u8);
        }
        let rep2 = analyze(&rnd);
        assert!(rep2.entropy_bits > 7.0, "aleatório deve ter entropia alta: {}", rep2.entropy_bits);
        assert!(rep2.flags.contains(&Flag::HighEntropy));
    }

    #[test]
    fn detects_upx_and_shebang() {
        let mut upx = b"\x7fELF\x02\x01\x01".to_vec();
        upx.extend_from_slice(b"\x00\x00\x00\x00UPX!loader");
        let rep = analyze(&upx);
        assert!(rep.flags.contains(&Flag::Packed));

        let rep2 = analyze(b"#!/usr/bin/env python3\nprint(1)");
        assert_eq!(rep2.format, FileFormat::Script);
        assert_eq!(rep2.shebang.as_deref(), Some("python3"));

        let rep3 = analyze(b"#!/bin/bash\necho hi");
        assert_eq!(rep3.shebang.as_deref(), Some("/bin/bash"));
    }
}
