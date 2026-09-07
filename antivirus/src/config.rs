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
    pub trust: TrustConfig,
    pub scan: ScanConfig,
    pub allowlist_path: Option<String>,
    pub store: StoreConfig,
    pub seccomp: SeccompConfig,
    pub integrity: IntegrityConfig,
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
            trust: TrustConfig::default(),
            scan: ScanConfig::default(),
            allowlist_path: None,
            store: StoreConfig::default(),
            seccomp: SeccompConfig::default(),
            integrity: IntegrityConfig::default(),
        }
    }
}

/// Política de verificação de integridade (assinatura ed25519) das fontes de
/// dados carregadas pelo agente.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default)]
pub struct IntegrityConfig {
    /// Modo de falha quando a assinatura está ausente ou inválida.
    pub mode: IntegrityMode,
}

impl Default for IntegrityConfig {
    fn default() -> Self {
        Self {
            // Seguro por padrão: sem assinatura, o agente opera em modo
            // degradado (carrega mas loga warning), não quebra a inicialização.
            mode: IntegrityMode::Degraded,
        }
    }
}

/// Modo de comportamento diante de uma fonte sem/variação de assinatura.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IntegrityMode {
    /// Recusa carregar a fonte e loga erro crítico.
    Strict,
    /// Carrega a fonte, mas loga warning (sem garantia de integridade).
    Degraded,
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
            rules: "data/packers.yarc".into(),
            max_scan_bytes: 64 * 1024 * 1024,
            enabled: true,
        }
    }
}

/// Política de falha dos hooks LSM e das heurísticas de enforcement síncrono.///
/// `deny_on_error`: quando a checagem de um hook não consegue ler os dados do
/// kernel (ex.: `bpf_probe_read_kernel` falha), o kernel deve bloquear
/// (`true`, fail-closed) ou deixar passar (`false`, fail-open).
///
/// Os flags `kill_*` autorizam UMA heurística específica de bloqueio/kill
/// síncrono no kernel. Todos default OFF (= observar e reportar evento ao
/// userspace), porque cada uma quebra software legítimo quando armada:
/// - `kill_rwx`: RWX é usado por JITs legítimos (V8/Electron, JVM, Mesa/llvmpipe).
/// - `kill_memfd`: memfd+fexecve é usado por lançadores legítimos (ex. Firefox).
/// - `kill_ptrace`: quebra debuggers/profilers legítimos.
/// - `kill_c2_ports`: portas 4444/1337/8888/1234/5555 têm usos legítimos.
/// - `kill_all`: modo agressivo (lab/CTF) — liga todos de uma vez.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    pub deny_on_error: bool,
    pub kill_rwx: bool,
    pub kill_memfd: bool,
    pub kill_ptrace: bool,
    pub kill_c2_ports: bool,
    pub kill_all: bool,
    /// Portas suspeitas de C2/movimento lateral (reportadas; e negadas se
    /// `kill_c2_ports` estiver armado). Data-driven: o userspace popula o map
    /// eBPF `SUSPICIOUS_PORTS` — adicionar portas aqui não exige recompilar o
    /// kernel. Default: um conjunto típico (todas têm usos legítimos).
    pub suspicious_ports: Vec<u16>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            deny_on_error: false,
            kill_rwx: false,
            kill_memfd: false,
            kill_ptrace: false,
            kill_c2_ports: false,
            kill_all: false,
            suspicious_ports: vec![4444, 1337, 4445, 8888, 1234, 5555],
        }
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
    /// Drop de capabilities irrelevantes do bounding set (defense-in-depth):
    /// se perder o processo, o atacante não consegue re-ganhar grandes
    /// capacidades (CAP_SYS_BOOT/PTRACE/RAWIO/...). Default OFF: é irreversível
    /// e exige root; rode a partir do systemd depois de validar em VM/lab. Nunca
    /// dropp as que o eBPF precisa (BPF/PERFMON/SYS_ADMIN/NET_ADMIN/DAC_OVERRIDE).
    pub cap_drop: bool,
}

impl Default for FeatureConfig {
    fn default() -> Self {
        Self {
            ja3: true,
            upx_unpack: true,
            bpf_signal: true,
            block_dev_write: true,
            yara_lazy: true,
            dns_pointer_compression: true,
            cap_drop: false,
        }
    }
}

/// Configuração do armazenamento durável (redb).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct StoreConfig {
    pub enabled: bool,
    pub path: String,
    /// Intervalo (em segundos) para flush periódico da reputação.
    pub flush_secs: u64,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: "/var/lib/antivirus/state.redb".into(),
            flush_secs: 30,
        }
    }
}

/// Isolation do próprio agente por seccomp-bpf (defense-in-depth contra
/// execução de código malicioso dentro do processo, ex.: bug em
/// binary_analysis/scan_engine). Aplicado APÓS o load dos programas eBPF.
///
/// Modelo: **allowlist** — as syscalls que o processo precisa em runtime são
/// permitidas; tudo o mais cai em `mode`:
/// - `log` (DRY-RUN, default): `SECCOMP_RET_LOG` — NÃO bloqueia, apenas loga no
///   kernel (audit) o que seria negado. Use para validar sem quebrar produção.
/// - `kill`: `SECCOMP_RET_KILL_PROCESS` — mata o agente se chamar syscall fora
///   da allowlist. Ative só depois de validar em lab/log.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct SeccompConfig {
    /// Liga/desliga o filtro seccomp.
    pub enable: bool,
    /// `log` (dry-run, não bloqueia) ou `kill` (enforcement).
    pub mode: SeccompMode,
}

/// Modo de ação padrão do filtro seccomp para syscalls fora da allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SeccompMode {
    /// SECCOMP_RET_LOG — loga, não bloqueia (dry-run).
    Log,
    /// SECCOMP_RET_KILL_PROCESS — mata o agente (enforcement).
    Kill,
}

impl Default for SeccompConfig {
    fn default() -> Self {
        Self {
            enable: false,
            mode: SeccompMode::Log,
        }
    }
}

/// Política de confiança de binários ("desconfiar por padrão, confiar por
/// evidência").
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct TrustConfig {
    /// Roda o scan on-demand (hash + ELiF/YARA) para binários não-verificados
    /// em /opt, /usr/local, /snap, /home etc. O custo é 1x por binário
    /// (cacheado com TTL), não por execução.
    pub scan_on_exec: bool,
    /// TTL (horas) da confiança de um binário aprovado por scan on-demand.
    pub scan_ttl_hours: u64,
    /// TTL (dias) da confiança de um binário verificado pelo gerenciador de
    /// pacotes. Renovado a cada uso enquanto o agente roda.
    pub pkg_ttl_days: u64,
    /// Janela de grace (horas) da reputação: um binário recém-visto só promove
    /// após esse tempo de uso consistente, mesmo com scan limpo. Default 168h (7d).
    pub grace_hours: u64,
}

impl Default for TrustConfig {
    fn default() -> Self {
        Self {
            scan_on_exec: true,
            scan_ttl_hours: 24,
            pkg_ttl_days: 7,
            grace_hours: 168,
        }
    }
}

/// Configuração da re-análise periódica (e aleatória) de binários em execução.
/// Cobre os bins ainda em processo de verificação / não-verificados (passada
/// periódica aleatória) e, diariamente, também re-chaca os trusteds/verificados
/// para detectar troca de binário (tampering).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ScanConfig {
    /// Liga/desliga o actor de re-análise periódica.
    pub periodic_enabled: bool,
    /// Intervalo (s) entre ciclos de amostragem aleatória dos não-verificados.
    pub periodic_secs: u64,
    /// Qtd máxima de bins amostrados por ciclo.
    pub sample_per_cycle: usize,
    /// Intervalo (s) da varredura completa diária que inclui os trusteds.
    pub daily_secs: u64,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            periodic_enabled: true,
            periodic_secs: 300, // 5 min entre ciclos de amostragem aleatória
            sample_per_cycle: 8,
            daily_secs: 24 * 3600,
        }
    }
}

impl Config {
    /// Carrega a configuração de um caminho opcional. Se `path` for `None` ou o
    /// arquivo não existir, retorna `Config::default()`.
    ///
    /// Integridade: o próprio `config.toml` é verificado em modo DEGRADED antes
    /// do parse (bootstrap — o `[integrity].mode` mora dentro do próprio
    /// arquivo e só é conhecido após lê-lo). Uma assinatura inválida loga
    /// `warn`, mas o agente ainda sobe; o modo lido passa a governar as demais
    /// fontes (blocklists/YARA) via `Config::integrity`.
    pub fn load(path: Option<&str>) -> anyhow::Result<Self> {
        let mut cfg = Config::default();
        if let Some(p) = path {
            let p_path = std::path::Path::new(p);
            // Verificação de integridade do próprio config (degraded/bootstrap).
            crate::integrity::verify_or(p_path, crate::config::IntegrityMode::Degraded)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Config {
        toml::from_str(s).expect("toml válido")
    }

    #[test]
    fn seccomp_defaults_to_disabled_log() {
        let cfg = Config::default();
        assert!(!cfg.seccomp.enable);
        assert_eq!(cfg.seccomp.mode, SeccompMode::Log);
    }

    #[test]
    fn seccomp_section_parses_log_mode() {
        let cfg = parse("[seccomp]\nenable = true\nmode = \"log\"\n");
        assert!(cfg.seccomp.enable);
        assert_eq!(cfg.seccomp.mode, SeccompMode::Log);
    }

    #[test]
    fn seccomp_section_parses_kill_mode() {
        let cfg = parse("[seccomp]\nenable = true\nmode = \"kill\"\n");
        assert!(cfg.seccomp.enable);
        assert_eq!(cfg.seccomp.mode, SeccompMode::Kill);
    }

    #[test]
    fn seccomp_section_invalid_mode_rejected() {
        assert!(toml::from_str::<Config>("[seccomp]\nmode = \"banana\"\n").is_err());
    }

    #[test]
    fn integrity_defaults_to_degraded() {
        let cfg = Config::default();
        assert_eq!(cfg.integrity.mode, IntegrityMode::Degraded);
    }

    #[test]
    fn integrity_section_parses_strict() {
        let cfg = parse("[integrity]\nmode = \"strict\"\n");
        assert_eq!(cfg.integrity.mode, IntegrityMode::Strict);
    }

    #[test]
    fn integrity_section_parses_degraded() {
        let cfg = parse("[integrity]\nmode = \"degraded\"\n");
        assert_eq!(cfg.integrity.mode, IntegrityMode::Degraded);
    }

    #[test]
    fn integrity_section_invalid_mode_rejected() {
        assert!(toml::from_str::<Config>("[integrity]\nmode = \"nope\"\n").is_err());
    }
}