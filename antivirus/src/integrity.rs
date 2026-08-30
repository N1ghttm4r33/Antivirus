//! Verificação de integridade (assinatura ed25519) das fontes de dados do agente.
//!
//! Cada fonte (config.toml, blocklists, regras YARA) é distribuída com um
//! arquivo `.sig` (64 bytes brutos, assinatura ed25519 sobre os bytes EXATOS do
//! arquivo). Em runtime, antes de usar o conteúdo, o agente valida a assinatura
//! contra a chave pública embutida aqui (const `PUBKEY_HEX`).
//!
//! A chave privada correspondente NUNCA entra no repositório; é usada apenas no
//! momento do build/release pelo binário auxiliar `antivirus-signer`.

use crate::config::IntegrityMode;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use once_cell::sync::Lazy;
use std::path::Path;

/// Chave PÚBLICA ed25519 (hex, 64 chars) embutida no binário.
///
/// Gerada com `antivirus-signer keygen`. Se esta chave for trocada, TODOS os
/// arquivos de dados precisam ser re-assinados com a privada correspondente e o
/// `.sig` atualizado. Não commitar a privada.
const PUBKEY_HEX: &str = include_str!("integrity_pubkey.hex");

static VERIFY_KEY: Lazy<VerifyingKey> = Lazy::new(|| {
    let bytes = hex::decode(PUBKEY_HEX.trim())
        .expect("integrity_pubkey.hex deve conter 64 chars hexa (32 bytes)");
    VerifyingKey::from_bytes(
        &bytes.as_slice().try_into().expect("chave pública deve ter 32 bytes"),
    )
    .expect("chave pública ed25519 inválida")
});

/// Resultado da verificação de um único arquivo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyOutcome {
    /// Assinatura presente e válida.
    Verified,
    /// Assinatura presente, mas NÃO confere (conteúdo adulterado ou .sig errado).
    Invalid,
    /// Arquivo `.sig` ausente.
    Missing,
    /// Falha de I/O ao ler o arquivo ou a assinatura.
    Io,
}

/// Verifica `arquivo.sig` contra os bytes de `arquivo`.
pub fn verify_file(path: &Path) -> VerifyOutcome {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(_) => return VerifyOutcome::Io,
    };

    let sig_path = format!("{}.sig", path.display());
    let sig_bytes = match std::fs::read(&sig_path) {
        Ok(s) => s,
        Err(_) => return VerifyOutcome::Missing,
    };

    let sig_arr: [u8; 64] = match sig_bytes.as_slice().try_into() {
        Ok(a) => a,
        Err(_) => return VerifyOutcome::Invalid,
    };
    let signature = Signature::from_bytes(&sig_arr);

    match VERIFY_KEY.verify(&data, &signature) {
        Ok(()) => VerifyOutcome::Verified,
        Err(_) => VerifyOutcome::Invalid,
    }
}

/// Aplica a política de integridade a um arquivo, conforme `mode`.
///
/// - `IntegrityMode::Strict`: assinatura ausente/inválida -> `Err` (o caller deve
///   RECUSAR carregar o conteúdo).
/// - `IntegrityMode::Degraded`: assinatura ausente/inválida -> loga `warn` e
///   retorna `Ok` (o caller carrega mesmo assim, em modo degradado).
///
/// Em ambos os modos, uma assinatura VÁLIDA loga em nível `debug`/`info`.
pub fn verify_or(path: &Path, mode: IntegrityMode) -> anyhow::Result<()> {
    match verify_file(path) {
        VerifyOutcome::Verified => {
            log::debug!("Integridade OK: {}", path.display());
            Ok(())
        }
        outcome => {
            let action = match outcome {
                VerifyOutcome::Invalid => "assinatura INVALIDADA",
                VerifyOutcome::Missing => "assinatura AUSENTE",
                VerifyOutcome::Io => "falha de I/O na leitura",
                VerifyOutcome::Verified => unreachable!(),
            };
            match mode {
                IntegrityMode::Strict => Err(anyhow::anyhow!(
                    "INTEGRIDADE [strict]: {} em {} — recusando o carregamento",
                    action,
                    path.display()
                )),
                IntegrityMode::Degraded => {
                    log::warn!(
                        "INTEGRIDADE [degraded]: {} em {} — carregando sem garantia",
                        action,
                        path.display()
                    );
                    Ok(())
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pubkey_const_is_valid_ed25519() {
        // Certifica que a chave embutida parseia como VerifyingKey (o Lazy
        // explodiria no primeiro uso se fosse inválida).
        let _ = VERIFY_KEY.clone();
        // 32 bytes de chave pública -> 64 chars hex.
        assert_eq!(PUBKEY_HEX.trim().len(), 64);
    }

    #[test]
    fn missing_sig_is_strict_error() {
        let tmp = std::env::temp_dir().join("antivirus_no_such_file_xyz");
        let out = verify_or(&tmp, IntegrityMode::Strict);
        assert!(out.is_err());
    }

    #[test]
    fn signed_data_roundtrip_verifies() {
        // Valida o loop completo signer -> chave embutida -> verify contra um
        // arquivo real assinado pelo `antivirus-signer`. Pula se `data/` não
        // estiver presente (é gitignored; em CI recrie com o signer).
        let path = Path::new("data/abuseipdb-s100-30d.ipv4");
        let sig = Path::new("data/abuseipdb-s100-30d.ipv4.sig");
        if !path.exists() || !sig.exists() {
            eprintln!("pulando: data/ ausente (gitignored)");
            return;
        }
        assert_eq!(
            verify_file(path),
            VerifyOutcome::Verified,
            "assinatura real deve conferir contra a chave embutida"
        );
    }

    #[test]
    fn tampered_content_is_invalid() {
        // Corrompe um byte do arquivo assinado real e garante que a verificação
        // passa de Verified -> Invalid (detecção de adulteração).
        let path = Path::new("data/urls.txt");
        let sig = Path::new("data/urls.txt.sig");
        if !path.exists() || !sig.exists() {
            eprintln!("pulando: data/ ausente (gitignored)");
            return;
        }
        let mut bytes = std::fs::read(path).expect("ler urls.txt");
        // Garante que há ao menos 1 byte para corromper.
        assert!(!bytes.is_empty());
        bytes[0] ^= 0x01;

        let tampered_dir = std::env::temp_dir().join("antivirus_integrity_tamper");
        std::fs::create_dir_all(&tampered_dir).expect("criar dir temp");
        let tampered = tampered_dir.join("urls.txt");
        std::fs::write(&tampered, &bytes).expect("escrever arquivo adulterado");
        std::fs::copy(sig, tampered_dir.join("urls.txt.sig")).expect("copiar sig");

        assert_eq!(
            verify_file(&tampered),
            VerifyOutcome::Invalid,
            "conteúdo adulterado deve ser detectado como Invalid"
        );
        // E em modo estrito, recusa o carregamento.
        assert!(verify_or(&tampered, IntegrityMode::Strict).is_err());

        let _ = std::fs::remove_dir_all(&tampered_dir);
    }
}
