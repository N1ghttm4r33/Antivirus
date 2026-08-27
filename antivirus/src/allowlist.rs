use dashmap::DashSet;
use std::path::Path;

/// Lista de permissões (allowlist) usada para reduzir falsos positivos e
/// evitar "punir" binários/paths confiáveis.
///
/// Formato do arquivo (uma entrada por linha):
/// - linhas vazias ou que começam com `#` são ignoradas;
/// - entradas que começam com `!` são **paths** (prefixo; permite o path e
///   qualquer descendente);
/// - entradas que começam com `@` são **nomes de comando** (`comm` do `/proc`);
/// - entradas que começam com `=` são **hashes sha256** hexadecimais.
pub struct Allowlist {
    pub paths: DashSet<String>,
    pub comms: DashSet<String>,
    pub hashes: DashSet<[u8; 32]>,
}

impl Default for Allowlist {
    fn default() -> Self {
        Self::new()
    }
}

impl Allowlist {
    pub fn new() -> Self {
        Self {
            paths: DashSet::new(),
            comms: DashSet::new(),
            hashes: DashSet::new(),
        }
    }

    /// Carrega as entradas de um arquivo. Se `path` for `None` ou o arquivo não
    /// existir, retorna uma lista vazia (sem erro) — a allowlist é opcional.
    pub fn load(path: Option<&Path>) -> anyhow::Result<Self> {
        let allow = Self::new();
        let Some(p) = path else { return Ok(allow) };
        let Ok(content) = std::fs::read_to_string(p) else {
            log::warn!("allowlist ausente ({p:?}); operando sem allowlist");
            return Ok(allow);
        };

        for raw in content.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(rest) = line.strip_prefix('!') {
                allow.paths.insert(rest.trim().to_string());
            } else if let Some(rest) = line.strip_prefix('=') {
                if let Some(bytes) = parse_array::<32>(rest.trim()) {
                    allow.hashes.insert(bytes);
                }
            } else if let Some(rest) = line.strip_prefix('@') {
                allow.comms.insert(rest.trim().to_string());
            } else {
                // Padrão: tratado como path.
                allow.paths.insert(line.to_string());
            }
        }

        log::info!(
            "Allowlist carregada: {} paths, {} comms, {} hashes",
            allow.paths.len(),
            allow.comms.len(),
            allow.hashes.len()
        );
        Ok(allow)
    }

    pub fn is_allowed_path(&self, path: &str) -> bool {
        self.paths
            .iter()
            .any(|prefix| path == prefix.as_str() || path.starts_with(prefix.as_str()))
    }

    pub fn is_allowed_comm(&self, comm: &str) -> bool {
        self.comms.contains(comm)
    }

    pub fn is_allowed_hash(&self, sha256: &[u8; 32]) -> bool {
        self.hashes.contains(sha256)
    }
}

fn parse_array<const N: usize>(hex: &str) -> Option<[u8; N]> {
    if hex.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = (hex.as_bytes()[i * 2] as char).to_digit(16)? as u8;
        let lo = (hex.as_bytes()[i * 2 + 1] as char).to_digit(16)? as u8;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_hex_array_roundtrip() {
        let hex = "a0b1c2d3e4f5061728394a5b6c7d8e9fa0b1c2d3e4f5061728394a5b6c7d8e9f";
        let arr = parse_array::<32>(hex).expect("should parse");
        assert_eq!(hex::encode(arr), hex);
    }

    #[test]
    fn parse_hex_array_rejects_bad_len() {
        assert!(parse_array::<32>("abcd").is_none());
    }

    #[test]
    fn is_allowed_path_prefix() {
        let a = Allowlist::new();
        a.paths.insert("/usr/bin".into());
        assert!(a.is_allowed_path("/usr/bin/ls"));
        assert!(a.is_allowed_path("/usr/bin"));
        assert!(!a.is_allowed_path("/usr/local/bin"));
    }
}