//! Carregamento compartilhado (uma única cópia) das regras YARA compiladas.
//!
//! O arquivo compilado (`.yarc`, ex.: `data/packers.yarc`) ao ser desserializado
//! produz um objeto `yara_x::Rules` que ocupa MUITO mais RAM que o arquivo em
//! disco (regex/autômatos compilados). Se cada actor carregasse a própria cópia
//! (`yara_actor` + `trust_scan_actor`), esse custo dobraria. Aqui as regras são
//! carregadas uma única vez (atômico entre chamadas concorrentes) e
//! compartilhadas via `Arc`, além de passarem pela verificação de integridade
//! (assinatura ed25519) antes de serem usadas.

use std::sync::Arc;

use yara_x::Rules;

use crate::config::{IntegrityMode, YaraConfig};

/// Regras já desserializadas, compartilhadas entre os actors.
static CACHE: std::sync::OnceLock<Arc<Rules>> = std::sync::OnceLock::new();
/// Serializa o carregamento inicial: só o primeiro caller desserializa.
static LOADING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Retorna as regras YARA compiladas (uma única cópia global) ou `None` se
/// YARA estiver desabilitado, o arquivo estiver ausente/inválido ou a
/// assinatura for recusada em modo estrito.
///
/// O caller (actor) deve apenas seguir SEM YARA quando receber `None` — nunca
/// travar a inicialização por causa disso.
pub async fn get_rules(cfg: &YaraConfig, mode: IntegrityMode) -> Option<Arc<Rules>> {
    if !cfg.enabled {
        return None;
    }
    if let Some(r) = CACHE.get() {
        return Some(r.clone());
    }

    // Dois callers podem chamar ao mesmo tempo; o lock impede desserializar 2x.
    let _guard = LOADING.lock().await;
    if let Some(r) = CACHE.get() {
        return Some(r.clone());
    }

    let loaded = load_uncached(&cfg.rules, mode).await;
    if let Some(r) = loaded {
        if CACHE.set(r.clone()).is_ok() {
            log::info!("Regras YARA carregadas (cópia única compartilhada): {}", cfg.rules);
        }
        Some(r)
    } else {
        None
    }
}

/// Leitura + verificação de integridade + desserialização (bloqueante).
async fn load_uncached(rules_path: &str, mode: IntegrityMode) -> Option<Arc<Rules>> {
    let path = std::path::PathBuf::from(rules_path);
    let mode = mode;

    tokio::task::spawn_blocking(move || {
        // 1) Integridade (assinatura ed25519) das regras compiladas.
        use crate::integrity::VerifyOutcome;
        match crate::integrity::verify_file(&path) {
            VerifyOutcome::Verified => {
                log::debug!("Integridade YARA OK: {}", path.display());
            }
            outcome => {
                let action = match outcome {
                    VerifyOutcome::Invalid => "assinatura INVALIDADA",
                    VerifyOutcome::Missing => "assinatura AUSENTE",
                    VerifyOutcome::Io => "falha de I/O na leitura",
                    VerifyOutcome::Verified => unreachable!(),
                };
                match mode {
                    IntegrityMode::Strict => {
                        log::error!(
                            "INTEGRIDADE [strict]: {action} em {} — recusando YARA",
                            path.display()
                        );
                        return None;
                    }
                    IntegrityMode::Degraded => {
                        log::warn!(
                            "INTEGRIDADE [degraded]: {action} em {} — carregando sem garantia",
                            path.display()
                        );
                    }
                }
            }
        }

        // 2) Leitura do arquivo compilado.
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                log::warn!("falha ao ler regras YARA {:?}: {e}; YARA desativado", path);
                return None;
            }
        };

        // 3) Tenta desserializar um `.yarc` compilado. Se o arquivo for uma
        // regra em texto (ex.: `.yar`/`.yara`) ou um arquivo YARA 3.x que foi
        // renomeado para `.yarc`, compilamos em runtime para manter compatibilidade.
        if let Ok(rs) = Rules::deserialize(&bytes) {
            return Some(Arc::new(rs));
        }

        match std::str::from_utf8(&bytes) {
            Ok(src) => {
                let mut compiler = yara_x::Compiler::new();
                match compiler.add_source(src) {
                    Ok(_) => {
                        let rs = compiler.build();
                        log::warn!(
                            "arquivo de regras YARA carregado via compilação em runtime: {}",
                            path.display()
                        );
                        Some(Arc::new(rs))
                    }
                    Err(e) => {
                        log::warn!(
                            "falha ao adicionar regras YARA em runtime: {e}; YARA desativado"
                        );
                        None
                    }
                }
            }
            Err(e) => {
                log::warn!(
                    "falha ao desserializar regras YARA: {e}; e o arquivo não é UTF-8 válido para compilação em runtime; YARA desativado"
                );
                None
            }
        }
    })
    .await
    .ok()
    .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_config_yields_none() {
        // get_rules é async; testamos apenas a invariante via um runtime curto.
        let cfg = crate::config::YaraConfig {
            rules: "data/packers.yarc".into(),
            max_scan_bytes: 64 * 1024 * 1024,
            enabled: false,
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let got = rt.block_on(get_rules(&cfg, IntegrityMode::Degraded));
        assert!(got.is_none(), "YARA desabilitado deve retornar None");
    }

    #[test]
    fn missing_file_yields_none_without_panic() {
        let cfg = crate::config::YaraConfig {
            rules: "nao/existe/regras.yarc".into(),
            max_scan_bytes: 64 * 1024 * 1024,
            enabled: true,
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let got = rt.block_on(get_rules(&cfg, IntegrityMode::Degraded));
        assert!(got.is_none());
    }

    #[test]
    fn source_yara_rule_file_compiles() {
        use std::fs;

        let dir = std::env::temp_dir().join(format!("yara-source-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sample.yar");
        fs::write(
            &path,
            r#"rule test { strings: $a = "foo" condition: $a }"#,
        )
        .unwrap();

        let rules = load_uncached(path.to_str().unwrap(), IntegrityMode::Degraded);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert!(rt.block_on(rules).is_some());

        let _ = fs::remove_dir_all(dir);
    }
}