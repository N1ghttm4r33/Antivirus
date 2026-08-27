use serde::Deserialize;
use std::path::PathBuf;

/// Configuração central do agente. Carregada de um arquivo TOML opcional;
/// quando o arquivo não existe (ou um campo é omitido), usa-se os `Default`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Interface de rede na qual o programa XDP será anexado.
    pub iface: String,
    pub data_dir: String,
    pub quarantine_dir: String,
    pub jail_path: String,
    pub decisions_log: String,
    pub hash_db: HashDbConfig,
    pub yara: YaraConfig,
    pub policy: PolicyConfig,
    pub limits: LimitsConfig,
    pub scoring: ScoringConfig,
    pub features: FeatureConfig,
    pub allowlist_path: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            iface: "wlp3s0".into(),
            data_dir: "data".into(),
            quarantine_dir: "/var/lib/antivirus/quarantine".into(),
            jail_path: "/sys/fs/cgroup/antivirus_jail".into(),
            decisions_log: "/var/lib/antivirus/decisions.log".into(),
            hash_db: HashDbConfig::default(),
            yara: YaraConfig::default(),
            policy: PolicyConfig::default(),
            limits: LimitsConfig::default(),
            scoring: ScoringConfig::default(),
            features: FeatureConfig::default(),
            allowlist_path: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct HashDbConfig {
    pub main_hdb: String,
    pub main_mdb: String,
    pub main_hsb: String,
    pub daily_hdb: String,
    pub daily_mdb: String,
    pub daily_hsb: String,
}

impl Default for HashDbConfig {
    fn default() -> Self {
        Self {
            main_hdb: "data/main.hdb".into(),
            main_mdb: "data/main.mdb".into(),
            main_hsb: "data/main.hsb".into(),
            daily_hdb: "data/daily.hdb".into(),
            daily_mdb: "data/daily.mdb".into(),
            daily_hsb: "data/daily.hsb".into(),
        }
    }
}

/// Configuração do YARA (que roda on-demand, veja `features.yara_lazy`).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct YaraConfig {
    pub rules: String,
    /// Arquivos acima deste tamanho são ignorados pelo scanner YARA.
    pub max_scan_bytes: u64,
    pub enabled: bool,
}

impl Default for YaraConfig {
    fn default() -> Self {
        Self {
            rules: "data/yara/rules.compiled".into(),
            max_scan_bytes: 64 * 1024 * 1024,
            enabled: true,
        }
    }
}

/// Política de falha dos hooks LSM. Define se, quando a checagem de um hook
/// não consegue ler os dados do kernel (ex.: `bpf_probe_read_kernel` falha),
/// o kernel deve bloquear (`deny_on_error = true`, fail-closed) ou deixar
/// passar (`deny_on_error = false`, fail-open).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    pub deny_on_error: bool,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self { deny_on_error: false }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct LimitsConfig {
    pub net_ring_bytes: u32,
    pub lsm_ring_bytes: u32,
    pub yara_scan_timeout_secs: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            net_ring_bytes: 1 << 20,
            lsm_ring_bytes: 1 << 19,
            yara_scan_timeout_secs: 10,
        }
    }
}

/// Thresholds de pontuação usados pelo mecanismo de decisão.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ScoringConfig {
    pub hard_block_score: f64,
    pub soft_block_score: f64,
}

impl Default for ScoringConfig {
    fn default() -> Self {
        Self {
            hard_block_score: 90.0,
            soft_block_score: 65.0,
        }
    }
}

/// Liga/desliga features experimentais.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct FeatureConfig {
    pub ja3: bool,
    pub upx_unpack: bool,
    pub bpf_signal: bool,
    /// Anti-wipe (MEMZ-like): negação SÍNCRONA no kernel de open-para-escrita
    /// em block devices (dd of=/dev/sda, wipefs...). Default OFF porque quebra
    /// ferramentas legítimas de disco (dd/partclone) quando armada.
    pub block_dev_write: bool,
    pub yara_lazy: bool,
    pub dns_pointer_compression: bool,
}

impl Default for FeatureConfig {
    fn default() -> Self {
        Self {
            ja3: true,
            upx_unpack: false,
            bpf_signal: false,
            block_dev_write: false,
            yara_lazy: true,
            dns_pointer_compression: true,
        }
    }
}

impl Config {
    /// Carrega a configuração de um caminho opcional. Se `path` for `None` ou o
    /// arquivo não existir, retorna `Config::default()`.
    pub fn load(path: Option<&str>) -> anyhow::Result<Self> {
        let mut cfg = Config::default();
        if let Some(p) = path {
            let content = std::fs::read_to_string(p)
                .map_err(|e| anyhow::anyhow!("falha ao ler config {p}: {e}"))?;
            cfg = toml::from_str(&content)
                .map_err(|e| anyhow::anyhow!("falha ao parsear config {p}: {e}"))?;
        }
        Ok(cfg)
    }

    /// Resolve um caminho relativo contra `data_dir`.
    pub fn data_path(&self, file: &str) -> PathBuf {
        PathBuf::from(&self.data_dir).join(file)
    }
}

/// Flags globais espelhando a config, para acesso barato de qualquer módulo
/// (actors comuns não recebem o `Config` completo).
pub static UPX_UNPACK_ENABLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
pub static JA3_ENABLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);