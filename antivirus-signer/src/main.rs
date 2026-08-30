use anyhow::Context;
use clap::{Parser, Subcommand};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;

/// Assina fontes de dados do agente antivirus com ed25519.
#[derive(Parser)]
#[command(name = "antivirus-signer", about = "Assinatura ed25519 dos dados distribuídos com o agente")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Gera um par de chaves ed25519. A privada é escrita em <arquivo_saida>
    /// (hex, 32 bytes / 64 chars); a pública é impressa no stdout.
    ///
    /// A chave PÚBLICA impressa deve ser embutida no agente
    /// (integridade.rs, PUBKEY_HEX). A PRIVADA NUNCA entra no repositório.
    Keygen {
        /// Caminho onde gravar a chave PRIVADA (ex.: ~/.config/antivirus/sign.key)
        #[arg(long)]
        output: String,
    },

    /// Assina <arquivo> e grava a assinatura em <arquivo>.sig (64 bytes brutos).
    ///
    /// O <arquivo>.sig cobre os bytes EXATOS de <arquivo> (raw). O agente lê o
    /// mesmo arquivo e o .sig correspondente para validar.
    Sign {
        /// Arquivo de dados a assinar.
        file: String,
        /// Caminho do arquivo contendo a chave PRIVADA (gerada por `keygen`).
        private_key: String,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Keygen { output } => keygen(&output),
        Cmd::Sign { file, private_key } => sign(&file, &private_key),
    }
}

fn keygen(output: &str) -> anyhow::Result<()> {
    let mut csprng = OsRng;
    let signing_key = SigningKey::generate(&mut csprng);
    let verifying_key = signing_key.verifying_key();

    let priv_hex = hex::encode(signing_key.to_bytes());
    let pub_hex = hex::encode(verifying_key.to_bytes());

    std::fs::write(output, &priv_hex)
        .with_context(|| format!("falha ao gravar chave privada em {output}"))?;

    println!("Chave PRIVADA gravada em: {output}");
    println!("Chave PÚBLICA (embuta no binário — PUBKEY_HEX): {pub_hex}");
    eprintln!("ATENÇÃO: mantenha a chave privada fora do repositório e protegida.");
    Ok(())
}

fn sign(file: &str, private_key: &str) -> anyhow::Result<()> {
    let priv_hex = std::fs::read_to_string(private_key)
        .with_context(|| format!("falha ao ler chave privada de {private_key}"))?;
    let priv_hex = priv_hex.trim();
    let seed = hex::decode(priv_hex)
        .map_err(|e| anyhow::anyhow!("chave privada deve ser hex de 64 chars (32 bytes): {e}"))?;
    let signing_key = SigningKey::from_bytes(
        &seed.as_slice().try_into().map_err(|_| anyhow::anyhow!("seed deve ter 32 bytes"))?,
    );

    let data = std::fs::read(file).with_context(|| format!("falha ao ler {file}"))?;
    let signature = signing_key.sign(&data);

    let sig_path = format!("{file}.sig");
    std::fs::write(&sig_path, signature.to_bytes())
        .with_context(|| format!("falha ao gravar assinatura em {sig_path}"))?;

    println!("Assinado {file} -> {sig_path} ({} bytes)", signature.to_bytes().len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Verifier;

    #[test]
    fn roundtrip_sign_verify() {
        // Gera par, assina dados em memória, verifica com a pública.
        let mut csprng = OsRng;
        let sk = SigningKey::generate(&mut csprng);
        let pk = sk.verifying_key();
        let data = b"data/abuseipdb-s100-30d.ipv4\n1.2.3.4\n";
        let sig = sk.sign(data);
        pk.verify(data, &sig).expect("assinatura válida");
        // Dado adulterado não verifica:
        let bad = b"data/abuseipdb-s100-30d.ipv4\n1.2.3.5\n";
        assert!(pk.verify(bad, &sig).is_err());
    }
}
