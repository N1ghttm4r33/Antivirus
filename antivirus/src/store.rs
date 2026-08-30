//! Persistencia duravel via redb (KV embutido, ACID, crash-safe).
//!
//! Substitui o `decisions.log` caseiro (JSON-Lines que silenciosamente
//! falhava com ENOENT) e da sobrevencia ao baseline de reputacao entre
//! reboots (a "grace" de 72h nao mais zera a cada reinicio).

use std::path::Path;
use std::sync::Arc;

use redb::{Database, ReadableTable, TableDefinition};

use crate::reputation::TrustLevel;
use crate::{BlockCmd, Decision, ExecKey};

const TABLE_DECISIONS: TableDefinition<&str, &str> = TableDefinition::new("decisions");
const TABLE_REPUTATION: TableDefinition<&str, &str> = TableDefinition::new("reputation");
const TABLE_SESSIONS: TableDefinition<&str, &str> = TableDefinition::new("sessions");
/// Estado duravel por processo, chaveado pela identidade COMPOSTA
/// (ns, pid, start). Sobrevive a reboots: o pid é reciclado e o namespace pode
/// ser refeito, mas a dupla (start_boottime, pid_ns_inum) identifica a mesma
/// encarnação. Mantida como `&str` key (format determinístico) por consistência
/// com as demais tabelas do banco.
const TABLE_PROC_STATE: TableDefinition<&str, &str> = TableDefinition::new("proc_state");

/// Dados serializaveis da reputacao de um binario.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ReputationData {
    pub count_seen: u32,
    pub first_seen: i64,
    pub last_seen: i64,
    pub benign_accesses: u32,
    pub tainted: bool,
    pub level: TrustLevel,
    /// Passou no scan on-demand (hash + ELiF + YARA) pelo menos uma vez.
    /// Campo novo; registros antigos (sem ele) desserializam como `false`.
    pub scanned_clean: bool,
    /// Falhou em algum scan (ou foi sinalizado) — bloqueia qualquer promoção.
    pub scanned_dirty: bool,
    /// Epoch do último scan de confiança.
    pub scanned_at: i64,
}

impl Default for ReputationData {
    fn default() -> Self {
        Self {
            count_seen: 0,
            first_seen: 0,
            last_seen: 0,
            benign_accesses: 0,
            tainted: false,
            level: crate::reputation::TrustLevel::Probation,
            scanned_clean: false,
            scanned_dirty: false,
            scanned_at: 0,
        }
    }
}

/// Comando para o blocklist_actor re-inserir um fluxo bloqueado.
#[derive(Debug, Clone)]
pub enum RestoreAction {
    BlockIp(u32),
    BlockFlow { ip: u32, port: u16 },
}

/// Estado duravel de um processo, indexado pela identidade composta.
/// Persistido por `save_proc_state` e lido em boot para correlação/auditoria
/// de encarnações que sobrevivem a reciclagem de PID e reinício do agente.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ProcStateData {
    /// Identidade da encarnação capturada no kernel (ver `LsmEvent`).
    pub start_boottime: u64,
    /// Inode do pid namespace do processo.
    pub pid_ns_inum: u32,
    /// Caminho executável resolvido (quando disponível).
    pub exe: String,
    /// Última vez que o processo foi observado (epoch).
    pub last_seen: i64,
    /// Score agregado de ameaça no momento da persistência.
    pub threat: f32,
}

impl Default for ProcStateData {
    fn default() -> Self {
        Self {
            start_boottime: 0,
            pid_ns_inum: 0,
            exe: String::new(),
            last_seen: 0,
            threat: 0.0,
        }
    }
}

/// Handle para o banco duravel.
pub struct Store {
    db: Arc<Database>,
}

impl Store {
    /// Abre (ou cria) o banco no caminho especificado.
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let db = Database::create(path)?;
        let tx = db.begin_write()?;
        let _ = tx.open_table(TABLE_DECISIONS)?;
        let _ = tx.open_table(TABLE_REPUTATION)?;
        let _ = tx.open_table(TABLE_SESSIONS)?;
        let _ = tx.open_table(TABLE_PROC_STATE)?;
        tx.commit()?;

        Ok(Self { db: Arc::new(db) })
    }

    // -------------------------------------------------------------------------
    // Decisoes
    // -------------------------------------------------------------------------

    /// Persiste uma decisao punitiva.
    pub fn save_decision(&self, decision: &Decision) -> anyhow::Result<()> {
        let (key, value) = match decision {
            Decision::DenyExec(key) => {
                let k = format!("exec:{}", exec_key_to_string(key));
                let v = serde_json::to_string(decision)?;
                (k, v)
            }
            Decision::AllowExec(key) => {
                let k = format!("exec:{}", exec_key_to_string(key));
                let v = serde_json::to_string(decision)?;
                (k, v)
            }
            Decision::BlockIP(ip) => {
                let k = format!("ip:{ip}");
                let v = serde_json::to_string(decision)?;
                (k, v)
            }
            Decision::BlockFlow { ip, port } => {
                let k = format!("flow:{ip}-{port}");
                let v = serde_json::to_string(decision)?;
                (k, v)
            }
            _ => return Ok(()),
        };

        let tx = self.db.begin_write()?;
        {
            let mut table = tx.open_table(TABLE_DECISIONS)?;
            table.insert(key.as_str(), value.as_str())?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Carrega todas as decisoes persistidas.
    pub fn load_decisions(&self) -> anyhow::Result<Vec<Decision>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(TABLE_DECISIONS)?;
        let mut decisions = Vec::new();

        for entry in table.iter()? {
            let (_key, value) = entry?;
            if let Ok(d) = serde_json::from_str::<Decision>(value.value()) {
                decisions.push(d);
            }
        }
        Ok(decisions)
    }

    /// Remove uma decisao persistida (ex.: AllowExec revogado).
    pub fn remove_decision(&self, decision: &Decision) -> anyhow::Result<()> {
        let key = match decision {
            Decision::DenyExec(key) | Decision::AllowExec(key) => {
                format!("exec:{}", exec_key_to_string(key))
            }
            Decision::BlockIP(ip) => format!("ip:{ip}"),
            Decision::BlockFlow { ip, port } => format!("flow:{ip}-{port}"),
            _ => return Ok(()),
        };

        let tx = self.db.begin_write()?;
        {
            let mut table = tx.open_table(TABLE_DECISIONS)?;
            let _ = table.remove(key.as_str())?;
        }
        tx.commit()?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Reputacao
    // -------------------------------------------------------------------------

    /// Salva (ou sobrescreve) a reputacao de um binario.
    pub fn save_reputation(&self, exe: &str, data: &ReputationData) -> anyhow::Result<()> {
        let value = serde_json::to_string(data)?;
        let tx = self.db.begin_write()?;
        {
            let mut table = tx.open_table(TABLE_REPUTATION)?;
            table.insert(exe, value.as_str())?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Carrega todas as reputacoes persistidas.
    pub fn load_reputations(&self) -> anyhow::Result<Vec<(String, ReputationData)>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(TABLE_REPUTATION)?;
        let mut results = Vec::new();

        for entry in table.iter()? {
            let (key, value) = entry?;
            if let Ok(data) = serde_json::from_str::<ReputationData>(value.value()) {
                results.push((key.value().to_string(), data));
            }
        }
        Ok(results)
    }

    // -------------------------------------------------------------------------
    // Sessoes (baseline temporal)
    // -------------------------------------------------------------------------

    /// Registra que o usuario `uid` usou o binario `exe` no dia `day_epoch`.
    pub fn save_session(&self, uid: u32, exe: &str, day_epoch: i64) -> anyhow::Result<()> {
        let key = format!("{uid}:{exe}");
        let value = day_epoch.to_string();
        let tx = self.db.begin_write()?;
        {
            let mut table = tx.open_table(TABLE_SESSIONS)?;
            table.insert(key.as_str(), value.as_str())?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Carrega todas as sessoes persistidas.
    pub fn load_sessions(&self) -> anyhow::Result<Vec<(u32, String, i64)>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(TABLE_SESSIONS)?;
        let mut results = Vec::new();

        for entry in table.iter()? {
            let (key, value) = entry?;
            let key_str = key.value();
            let value_str = value.value();

            if let Some((uid_str, exe)) = key_str.split_once(':') {
                if let Ok(uid) = uid_str.parse::<u32>() {
                    if let Ok(day) = value_str.parse::<i64>() {
                        results.push((uid, exe.to_string(), day));
                    }
                }
            }
        }
        Ok(results)
    }

    // -------------------------------------------------------------------------
    // Estado de processo (identidade composta → estado duravel)
    // -------------------------------------------------------------------------

    /// Persiste o estado de um processo, chaveado pela identidade composta.
    /// Usado para lembrar encarnações entre reboots (PID reciclado ou
    /// namespace refeito produzem chave diferente → não há confusão).
    pub fn save_proc_state(
        &self,
        key: &antivirus_common::ProcessKey,
        data: &ProcStateData,
    ) -> anyhow::Result<()> {
        let key_str = process_key_to_string(key);
        let value = serde_json::to_string(data)?;
        let tx = self.db.begin_write()?;
        {
            let mut table = tx.open_table(TABLE_PROC_STATE)?;
            table.insert(key_str.as_str(), value.as_str())?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Carrega todo o estado persistido de processos.
    pub fn load_proc_states(&self) -> anyhow::Result<Vec<(antivirus_common::ProcessKey, ProcStateData)>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(TABLE_PROC_STATE)?;
        let mut results = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            if let (Some(k), Ok(data)) =
                (string_to_process_key(key.value()), serde_json::from_str::<ProcStateData>(value.value()))
            {
                results.push((k, data));
            }
        }
        Ok(results)
    }

    /// Remove o estado persistido de uma encarnação (GC).
    pub fn remove_proc_state(&self, key: &antivirus_common::ProcessKey) -> anyhow::Result<()> {
        let key_str = process_key_to_string(key);
        let tx = self.db.begin_write()?;
        {
            let mut table = tx.open_table(TABLE_PROC_STATE)?;
            let _ = table.remove(key_str.as_str())?;
        }
        tx.commit()?;
        Ok(())
    }
}

/// Serializa um `ExecKey` em string deterministica.
fn exec_key_to_string(key: &ExecKey) -> String {
    format!("{}-{}-{}-{}", key.inode, key.dev, key.size, key.mtime)
}

/// Reconstrói um `ExecKey` a partir da string serializada.
fn string_to_exec_key(s: &str) -> Option<ExecKey> {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 4 {
        return None;
    }
    Some(ExecKey {
        inode: parts[0].parse().ok()?,
        dev: parts[1].parse().ok()?,
        size: parts[2].parse().ok()?,
        mtime: parts[3].parse().ok()?,
    })
}

/// Serializa uma `ProcessKey` em string deterministica para a TABLE_PROC_STATE.
fn process_key_to_string(key: &antivirus_common::ProcessKey) -> String {
    format!("proc:{}:{}:{}", key.pid, key.start_boottime, key.pid_ns_inum)
}

/// Reconstrói uma `ProcessKey` a partir da string serializada.
fn string_to_process_key(s: &str) -> Option<antivirus_common::ProcessKey> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 4 || parts[0] != "proc" {
        return None;
    }
    Some(antivirus_common::ProcessKey {
        pid: parts[1].parse().ok()?,
        start_boottime: parts[2].parse().ok()?,
        pid_ns_inum: parts[3].parse().ok()?,
        _pad: 0,
    })
}

/// Traduz uma decisão restaurada em ação concreta para o blocklist_actor.
pub fn decision_to_restore_action(d: &Decision) -> Option<RestoreAction> {
    match d {
        Decision::BlockIP(ip) => Some(RestoreAction::BlockIp(*ip)),
        Decision::BlockFlow { ip, port } => Some(RestoreAction::BlockFlow {
            ip: *ip,
            port: *port,
        }),
        _ => None,
    }
}

/// Traduz um `BlockCmd` em decisão para persistência.
pub fn blockcmd_to_decision(cmd: &BlockCmd) -> Option<Decision> {
    match cmd {
        BlockCmd::Insert(ip) => Some(Decision::BlockIP(*ip)),
        BlockCmd::InsertFlow { ip, port } => Some(Decision::BlockFlow {
            ip: *ip,
            port: *port,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_store() -> (Store, std::path::PathBuf) {
        let dir = std::env::temp_dir();
        let name = format!(
            "av_store_test_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = dir.join(name);
        let store = Store::open(&path).unwrap();
        (store, path)
    }

    #[test]
    fn exec_key_roundtrip() {
        let key = ExecKey {
            inode: 12345,
            dev: 678,
            size: 999999,
            mtime: 1700000000,
        };
        let s = exec_key_to_string(&key);
        let parsed = string_to_exec_key(&s).unwrap();
        assert_eq!(parsed.inode, key.inode);
        assert_eq!(parsed.dev, key.dev);
        assert_eq!(parsed.size, key.size);
        assert_eq!(parsed.mtime, key.mtime);
    }

    #[test]
    fn save_and_load_decisions() {
        let (store, _path) = temp_store();

        let decisions = vec![
            Decision::DenyExec(ExecKey {
                inode: 1,
                dev: 2,
                size: 3,
                mtime: 4,
            }),
            Decision::BlockIP(0x0100_007F),
            Decision::BlockFlow {
                ip: 0x0200_007F,
                port: 4444,
            },
        ];

        for d in &decisions {
            store.save_decision(d).unwrap();
        }

        let loaded = store.load_decisions().unwrap();
        assert_eq!(loaded.len(), 3);
    }

    #[test]
    fn save_and_load_reputation() {
        let (store, _path) = temp_store();

        let data = ReputationData {
            count_seen: 42,
            first_seen: 1700000000,
            last_seen: 1700100000,
            benign_accesses: 30,
            tainted: false,
            level: TrustLevel::Trusted,
            scanned_clean: true,
            scanned_dirty: false,
            scanned_at: 1700000100,
        };

        store
            .save_reputation("/usr/bin/firefox", &data)
            .unwrap();

        let loaded = store.load_reputations().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].0, "/usr/bin/firefox");
        assert_eq!(loaded[0].1.count_seen, 42);
        assert_eq!(loaded[0].1.level, TrustLevel::Trusted);
    }

    #[test]
    fn save_and_load_sessions() {
        let (store, _path) = temp_store();

        store.save_session(1000, "/usr/bin/firefox", 19700).unwrap();
        store.save_session(1000, "/usr/bin/vim", 19701).unwrap();

        let loaded = store.load_sessions().unwrap();
        assert_eq!(loaded.len(), 2);
    }

    #[test]
    fn decision_to_restore_action_block_ip() {
        let d = Decision::BlockIP(42);
        let action = decision_to_restore_action(&d);
        assert!(matches!(action, Some(RestoreAction::BlockIp(42))));
    }

    #[test]
    fn blockcmd_to_decision_block_ip() {
        let cmd = BlockCmd::Insert(99);
        let decision = blockcmd_to_decision(&cmd);
        assert!(matches!(decision, Some(Decision::BlockIP(99))));
    }
}
