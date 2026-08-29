//! Fingerprinting TLS (JA3/JA3S) para identificar C2s criptografados.
//!
//! Parseia o ClientHello/ServerHello presente no payload capturado pelo XDP
//! e compõe o fingerprint canônico JA3/JA3S. Compara contra uma blacklist
//! carregada de `data/ja3_blacklist.txt` (uma entrada md5 ou string JA3 por
//! linha). Carga resiliente: arquivo ausente = feature apenas observacional.
use once_cell::sync::Lazy;
use std::collections::HashSet;

/// Informação extraída de um ClientHello.
#[derive(Debug, Clone)]
pub struct TlsInfo {
    /// versão TLS do handshake (ex.: 0x0303 = TLS 1.2)
    pub version: u16,
    pub sni: Option<String>,
    /// String canônica JA3
    pub ja3: String,
}

struct ParsedHandshake<'a> {
    version: u16,
    ciphers: Vec<u16>,
    ext_types: Vec<u16>,
    supported_groups: Vec<u16>,
    ec_point_formats: Vec<u8>,
    sni: Option<&'a [u8]>,
    is_client_hello: bool,
}

fn u16be(b: &[u8], off: usize) -> Option<u16> {
    if b.len() < off + 2 { return None; }
    Some(u16::from_be_bytes([b[off], b[off + 1]]))
}

/// Parseia a primeira mensagem de handshake do primeiro record TLS de `payload`.
fn parse_handshake(payload: &[u8]) -> Option<ParsedHandshake<'_>> {
    // Record header: content_type(1)==0x16, version(2), len(2)
    if payload.first() != Some(&0x16) {
        return None;
    }
    let record_version = u16be(payload, 1)?;
    let mut off = 5usize;

    let hs_type = *payload.get(off)?;
    let hs_len = ((payload.get(off + 1).copied()? as usize) << 16)
        | ((payload.get(off + 2).copied()? as usize) << 8)
        | (payload.get(off + 3).copied()? as usize);
    let hs_end = core::cmp::min(off + 4 + hs_len, payload.len());
    off += 4;

    match hs_type {
        0x01 => parse_client_hello_body(&payload[off..hs_end], record_version),
        0x02 => parse_server_hello_body(&payload[off..hs_end], record_version),
        _ => None,
    }
}

fn parse_client_hello_body(body: &[u8], record_version: u16) -> Option<ParsedHandshake<'_>> {
    // version(2) random(32) session_id_len(1) sid cipher_len(2) ciphers comp...
    let mut off = 2 + 32;
    let sid_len = *body.get(off)? as usize;
    off += 1 + sid_len;
    let cs_len = u16be(body, off)? as usize;
    off += 2;
    let cs_end = core::cmp::min(off + cs_len, body.len());
    let mut ciphers = Vec::with_capacity(cs_len / 2);
    let mut p = off;
    while p + 2 <= cs_end {
        ciphers.push(u16be(body, p)?);
        p += 2;
    }
    if ciphers.is_empty() { return None; } // payload truncado
    off = cs_end;
    let comp_len = *body.get(off)? as usize;
    off += 1 + comp_len;

    // Extensões podem ter sido truncadas pela captura de 256B — usamos o que
    // houver (JA3 parcial ainda é discriminativo para blacklist).
    let ext_len = u16be(body, off).unwrap_or(0) as usize;
    off += 2;
    let ext_end = core::cmp::min(off + ext_len, body.len());

    let mut ext_types = Vec::new();
    let mut groups = Vec::new();
    let mut formats = Vec::new();
    let mut sni = None;
    let mut q = off;
    while q + 4 <= ext_end {
        let etype = u16be(body, q)?;
        let elen = u16be(body, q + 2)? as usize;
        let s = core::cmp::min(q + 4, body.len());
        let e = core::cmp::min(q + 4 + elen, body.len());
        let edata = &body[s..e];
        match etype {
            0x0000 => {
                // SNI list: list_len(2), type(1)=0 host_name, len(2), name
                if edata.len() >= 5 && edata[2] == 0 {
                    let nlen = u16be(edata, 3).unwrap_or(0) as usize;
                    let b = edata.get(5..core::cmp::min(5 + nlen, edata.len()));
                    sni = b.filter(|x| std::str::from_utf8(x).is_ok());
                }
            }
            0x000a => {
                let mut gq = 2usize;
                while gq + 2 <= edata.len() {
                    groups.push(u16be(edata, gq).unwrap_or(0));
                    gq += 2;
                }
            }
            0x000b => {
                formats.extend(edata.iter().skip(1).take(32).copied());
            }
            _ => {}
        }
        ext_types.push(etype);
        q += 4 + elen;
    }

    // JA3 canônico usa a versão anunciada no corpo do ClientHello (ex.: 0x0303),
    // não a do record (frequentemente 0x0301 por compatibilidade de handshake).
    // Fallback para a versão do record se o corpo estiver truncado (captura 256B).
    let version = u16be(body, 0).unwrap_or(record_version);
    Some(ParsedHandshake {
        version,
        ciphers,
        ext_types,
        supported_groups: groups,
        ec_point_formats: formats,
        sni,
        is_client_hello: true,
    })
}

fn parse_server_hello_body(body: &[u8], record_version: u16) -> Option<ParsedHandshake<'_>> {
    let svr_version = u16be(body, 0)?;
    let mut off = 2 + 32;
    let sid_len = *body.get(off).unwrap_or(&0) as usize;
    off += 1 + sid_len;
    let cipher = u16be(body, off)?;
    off += 2;

    let mut ext_types = Vec::new();
    if let Some(ext_len) = u16be(body, off).map(|v| v as usize) {
        let mut q = off + 2;
        let end = core::cmp::min(off + 2 + ext_len, body.len());
        while q + 4 <= end {
            let etype = u16be(body, q)?;
            let elen = u16be(body, q + 2)? as usize;
            ext_types.push(etype);
            q += 4 + elen;
        }
    }

    Some(ParsedHandshake {
        version: svr_version.max(record_version),
        ciphers: vec![cipher],
        ext_types,
        supported_groups: Vec::new(),
        ec_point_formats: Vec::new(),
        sni: None,
        is_client_hello: false,
    })
}

fn join_u16(vals: &[u16]) -> String {
    vals.iter().map(|v| v.to_string()).collect::<Vec<_>>().join("-")
}
fn join_u8(vals: &[u8]) -> String {
    vals.iter().map(|v| v.to_string()).collect::<Vec<_>>().join("-")
}

/// Compõe a string canônica JA3.
fn ja3_string(h: &ParsedHandshake) -> String {
    format!(
        "{},{},{},{},{}",
        h.version,
        join_u16(&h.ciphers),
        join_u16(&h.ext_types),
        join_u16(&h.supported_groups),
        join_u8(&h.ec_point_formats),
    )
}

pub fn ja3_md5(ja3: &str) -> String {
    format!("{:x}", md5::compute(ja3.as_bytes()))
}

/// Parseia um ClientHello do payload capturado. Retorna `None` se o payload
/// estiver truncado além do recuperável ou não for TLS handshake válido.
pub fn parse_client_hello(payload: &[u8]) -> Option<TlsInfo> {
    let h = parse_handshake(payload)?;
    if !h.is_client_hello {
        return None;
    }
    let ja3 = ja3_string(&h);
    Some(TlsInfo {
        version: h.version,
        sni: h.sni.and_then(|b| std::str::from_utf8(b).ok()).map(|s| s.to_string()),
        ja3,
    })
}

/// Parseia um ServerHello e gera a string JA3S ("version,cipher,ext_types").
pub fn parse_server_hello_ja3s(payload: &[u8]) -> Option<String> {
    let h = parse_handshake(payload)?;
    if h.is_client_hello {
        return None;
    }
    Some(format!(
        "{},{},{}",
        h.version,
        join_u16(&h.ciphers),
        join_u16(&h.ext_types)
    ))
}

static JA3_BLACKLIST: Lazy<HashSet<String>> = Lazy::new(|| {
    const PATH: &str = "data/ja3_blacklist.txt";
    match std::fs::read_to_string(PATH) {
        Ok(content) => content
            .lines()
            .map(|l| l.trim().to_lowercase())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect(),
        Err(_) => {
            log::info!("blacklist JA3 ausente ({PATH}); fingerprinting só observacional");
            HashSet::new()
        }
    }
});

/// Verifica se um fingerprint (md5 hex ou string JA3 completa) está blacklistado.
pub fn is_blacklisted(fingerprint: &str) -> bool {
    let fp = fingerprint.to_lowercase();
    JA3_BLACKLIST.contains(&fp) || JA3_BLACKLIST.contains(&ja3_md5(&fp))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins() {
        assert_eq!(join_u16(&[0x1301, 0x1302]), "4865-4866");
        assert_eq!(join_u8(&[0, 1]), "0-1");
    }

    #[test]
    fn rejects_non_tls() {
        assert!(parse_client_hello(b"GET / HTTP/1.1\r\n").is_none());
        assert!(parse_client_hello(&[]).is_none());
    }

    #[test]
    fn parses_minimal_client_hello_and_builds_ja3() {
        // ClientHello mínimo: 2 ciphers (TLS1.3 + RSA), sem extensões.
        let body_ver = [0x03u8, 0x03];
        let random = [0u8; 32];
        let sid_len = [0u8];
        let ciphers = [
            0x13, 0x01, // 4865
            0x00, 0x2f, // 47
        ];
        let comp_len_val = [0x01u8, 0x00];
        let ext_len = 0u16.to_be_bytes();

        let body: Vec<u8> = body_ver.iter()
            .chain(random.iter())
            .chain(sid_len.iter())
            .chain((ciphers.len() as u16).to_be_bytes().iter())
            .chain(ciphers.iter())
            .chain(comp_len_val.iter())
            .chain(ext_len.iter())
            .copied().collect();

        let mut full = vec![0x16u8, 0x03, 0x01];
        full.extend_from_slice(&(body.len() as u16).to_be_bytes());
        full.push(0x01); // ClientHello
        full.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..4]);
        full.extend_from_slice(&body);

        let info = parse_client_hello(&full).expect("deve parsear");
        assert_eq!(info.version, 0x0303);
        assert_eq!(
            info.ja3,
            "771,4865-47,,,",
            "sem extensões/grupos/formatos (5 campos: v,c,ext,grupos,formatos)"
        );
        assert_eq!(ja3_md5(&info.ja3).len(), 32);
    }
}