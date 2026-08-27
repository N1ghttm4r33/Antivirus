use std::collections::HashMap;
use std::time::{Duration, Instant};

use regex::bytes::{Regex, RegexBuilder, RegexSetBuilder};

use crate::{
    HyperscanNetEvent, HyperscanRule, NetEventKind, Severity, ThreatEvent,
};
use crate::security::METRICS;

#[derive(Clone, Copy)]
pub enum CompileFlags {
    CASELESS,
}

#[derive(Hash, Eq, PartialEq, Clone)]
pub struct FlowKey {
    pub src_ip: u32,
    pub dst_port: u16,
    pub proto: u8,
}

pub struct StreamState {
    buf: Vec<u8>,
    bytes_seen: u64,
    last_seen: Instant,
    reported: HashMap<HyperscanRule, u64>,
}

pub struct NetScanEngine {
    set: regex::bytes::RegexSet,
    rules: Vec<(Regex, HyperscanRule)>,
    overlap: usize,
    pub streams: HashMap<FlowKey, StreamState>,
}

impl NetScanEngine {
    pub fn new_net() -> Self {
        fn pat(expr: &str, _flags: CompileFlags, id: HyperscanRule) -> (&str, HyperscanRule) {
            (expr, id)
        }

        let mut patterns = Vec::new();

        // ============================================================
        // 1. UNIX SHELL / COMMAND EXECUTION
        // ============================================================

        // MITRE ATT&CK: T1059.004 - Unix Shell
        // Source: MITRE ATT&CK
        // https://attack.mitre.org/techniques/T1059/004/
        //
        // Detecta uso explícito do interpretador com -c, mas não
        // considera "bash" isoladamente malicioso.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:bash|sh|dash|zsh|ksh)\s+-c\s+['"]?[^\r\n]{8,}"#,
                CompileFlags::CASELESS,
                HyperscanRule::RemoteShell,
            )
        );

        // MITRE ATT&CK: T1059.004
        // Source: MITRE ATT&CK
        // https://attack.mitre.org/techniques/T1059/004/
        //
        // Shell interativa.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:bash|sh|dash|zsh|ksh)\s+(?:-i|--interactive)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::RemoteShell,
            )
        );

        // ============================================================
        // 2. WEB COMMAND INJECTION / WEB SHELL
        // ============================================================

        // OWASP WSTG-INPV-12 - Testing for Command Injection
        // Source: OWASP Web Security Testing Guide
        // https://owasp.org/www-project-web-security-testing-guide/
        //
        // Input HTTP chegando diretamente a funções de execução no PHP.
        // FP Risk: Low-Medium
        patterns.push(
            pat(
                r#"\b(?:system|exec|shell_exec|passthru|proc_open|popen)\s*\(\s*(?:base64_decode\s*\(\s*)?\$_(?:GET|POST|REQUEST|COOKIE)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::CommandInjection,
            )
        );

        // OWASP WSTG-INPV-12
        // Input HTTP utilizado diretamente em eval/assert.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:eval|assert)\s*\(\s*(?:base64_decode\s*\(\s*)?\$_(?:GET|POST|REQUEST|COOKIE)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::CommandInjection,
            )
        );

        // MITRE ATT&CK: T1505.003 - Web Shell
        // Source: MITRE ATT&CK
        // https://attack.mitre.org/techniques/T1505/003/
        //
        // Execução através de HTTP_* headers em aplicações PHP.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:system|exec|passthru|shell_exec|popen)\s*\(\s*(?:base64_decode\s*\(\s*)?\$_SERVER\s*\[\s*['"]HTTP_[A-Z0-9_]+['"]\s*\]"#,
                CompileFlags::CASELESS,
                HyperscanRule::WebAttack,
            )
        );

        // ============================================================
        // 3. INGRESS TOOL TRANSFER
        // ============================================================

        // MITRE ATT&CK: T1105 - Ingress Tool Transfer
        // Source: MITRE ATT&CK
        // https://attack.mitre.org/techniques/T1105/
        //
        // Download isolado é mantido como indicador de baixa confiança.
        // FP Risk: High
        patterns.push(
            pat(
                r#"\b(?:curl|wget)\b[^\r\n]{0,160}\bhttps?://[^\s'"]+"#,
                CompileFlags::CASELESS,
                HyperscanRule::PayloadDownload,
            )
        );

        // T1105 + execução via pipe.
        // FP Risk: Medium-High
        patterns.push(
            pat(
                r#"\b(?:curl|wget)\b[^\r\n]{0,200}\bhttps?://[^\s'"]+[^\r\n]{0,100}\|\s*(?:bash|sh|dash|zsh|ksh|python[23]?|perl|ruby)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::PayloadExecution,
            )
        );

        // T1105
        // Arquivo externo baixado diretamente para local temporário.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:curl|wget)\b[^\r\n]{0,180}\bhttps?://[^\s'"]+[^\r\n]{0,100}(?:-o|--output|-O)\s*/(?:tmp|var/tmp|dev/shm)/[^\s]+"#,
                CompileFlags::CASELESS,
                HyperscanRule::PayloadDownload,
            )
        );

        // ============================================================
        // 4. REVERSE SHELL
        // ============================================================

        // MITRE ATT&CK: T1095 - Non-Application Layer Protocol
        // + T1059.004 Unix Shell
        //
        // Bash /dev/tcp.
        // FP Risk: Low
        patterns.push(
            pat(
                r#"/dev/tcp/(?:\d{1,3}\.){3}\d{1,3}/\d{1,5}"#,
                CompileFlags::CASELESS,
                HyperscanRule::ReverseShell,
            )
        );

        // Bash/sh usando redirecionamento para /dev/tcp.
        // FP Risk: Low
        patterns.push(
            pat(
                r#"\b(?:bash|sh|dash|zsh)\b[^\r\n]{0,120}(?:<>|>|<)[^\r\n]{0,40}/dev/tcp/(?:\d{1,3}\.){3}\d{1,3}/\d{1,5}"#,
                CompileFlags::CASELESS,
                HyperscanRule::ReverseShell,
            )
        );

        // Execução direta por nc/ncat.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:nc|ncat|netcat)\b[^\r\n]{0,100}\s-e\s+(?:/bin/(?:sh|bash|dash|zsh|ash)|cmd(?:\.exe)?)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::ReverseShell,
            )
        );

        // FIFO + netcat.
        // FP Risk: Low
        patterns.push(
            pat(
                r#"\bmkfifo\s+/tmp/[A-Za-z0-9_.-]+\s*;\s*(?:cat|nc|ncat)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::ReverseShell,
            )
        );

        // ============================================================
        // 5. SSH / LATERAL MOVEMENT
        // ============================================================

        // MITRE ATT&CK: T1021.004 - SSH
        // https://attack.mitre.org/techniques/T1021/004/
        //
        // Uso de SSH com destino remoto explícito.
        // Mantido como telemetry candidate.
        // FP Risk: High
        patterns.push(
            pat(
                r#"\bssh\b(?:\s+-[A-Za-z0-9]+(?:\s+[^\s]+)?){0,8}\s+[A-Za-z0-9_.-]+@[A-Za-z0-9_.:-]+\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::LateralMovement,
            )
        );

        // T1021.004
        // SSH remoto seguido de comando.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bssh\b[^\r\n]{0,120}\s+[A-Za-z0-9_.-]+@[A-Za-z0-9_.:-]+\s+(?:sudo\b|bash\b|sh\b|python[23]?\b|perl\b|curl\b|wget\b|chmod\b|systemctl\b)"#,
                CompileFlags::CASELESS,
                HyperscanRule::LateralMovement,
            )
        );

        // SSH Dynamic Forward.
        // MITRE ATT&CK: T1572 - Protocol Tunneling
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bssh\b[^\r\n]{0,100}\s-D\s+\d{2,5}\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::SshTunneling,
            )
        );

        // SSH Local/Remote forwarding.
        // T1572
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bssh\b[^\r\n]{0,100}\s-(?:L|R)\s+\d{2,5}:[^\s]+"#,
                CompileFlags::CASELESS,
                HyperscanRule::SshTunneling,
            )
        );

        // Secure copy / remote transfer.
        // MITRE: T1105 / T1570 dependendo do contexto.
        // FP Risk: High
        patterns.push(
            pat(
                r#"\b(?:scp|sftp|rsync)\b[^\r\n]{0,160}(?:@[A-Za-z0-9_.:-]+:|[A-Za-z0-9_.-]+:[0-9]{2,5}\b)"#,
                CompileFlags::CASELESS,
                HyperscanRule::LateralMovement,
            )
        );

        // ============================================================
        // 6. DISCOVERY
        // ============================================================

        // MITRE ATT&CK: T1082 - System Information Discovery
        // https://attack.mitre.org/techniques/T1082/
        //
        // BAIXA CONFIANÇA / TELEMETRY.
        // Não tratar como malware isoladamente.
        // FP Risk: High
        patterns.push(
            pat(
                r#"\b(?:uname(?:\s+-[A-Za-z0-9_-]+)*|hostname(?:ctl)?|lscpu|lsb_release)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::Discovery,
            )
        );

        // MITRE ATT&CK: T1033 - System Owner/User Discovery
        // FP Risk: High
        patterns.push(
            pat(
                r#"\b(?:whoami|id|users|who|w)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::Discovery,
            )
        );

        // MITRE ATT&CK: T1057 - Process Discovery
        // FP Risk: High
        patterns.push(
            pat(
                r#"\b(?:ps\s+(?:aux|elf|-ef|-e)|pstree|pgrep)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::Discovery,
            )
        );

        // Network configuration discovery.
        // MITRE: T1016
        // FP Risk: High
        patterns.push(
            pat(
                r#"\b(?:ip\s+(?:addr|address|route|link)|ifconfig|route\s+-n)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::Discovery,
            )
        );

        // Network connection discovery.
        // MITRE: T1049
        // FP Risk: High
        patterns.push(
            pat(
                r#"\b(?:ss|netstat)\b[^\r\n]{0,80}(?:-[A-Za-z]*[tulnpa]|--tcp|--udp|--listening)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::Discovery,
            )
        );

        // Software discovery.
        // MITRE: T1518
        // FP Risk: High
        patterns.push(
            pat(
                r#"\b(?:rpm\s+-qa|dpkg\s+-l|apt\s+(?:list|policy)|dnf\s+(?:list|repoquery)|yum\s+(?:list|repolist))\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::Discovery,
            )
        );

        // SUID discovery.
        // MITRE: T1548.001 explicitly documents find for locating SUID/SGID.
        // Não é privilege escalation por si só.
        // FP Risk: High
        patterns.push(
            pat(
                r#"\bfind\b[^\r\n]{0,160}-perm\s+(?:[+/])?(?:4000|2000|[0-7]*[2467]000)"#,
                CompileFlags::CASELESS,
                HyperscanRule::Discovery,
            )
        );

        // ============================================================
        // 7. PRIVILEGE ESCALATION
        // ============================================================

        // MITRE ATT&CK: T1548.001 - Setuid and Setgid
        // https://attack.mitre.org/techniques/T1548/001/
        //
        // chmod 4xxx / u+s / g+s.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bchmod\s+(?:4[0-7]{3}|[ug]\+s)\s+[^\r\n]+"#,
                CompileFlags::CASELESS,
                HyperscanRule::PrivilegeEscalation,
            )
        );

        // SUID/SGID especificamente em diretórios temporários.
        // FP Risk: Low-Medium
        patterns.push(
            pat(
                r#"\bchmod\s+(?:4[0-7]{3}|[ug]\+s)\s+/(?:tmp|var/tmp|dev/shm)/[^\s]+"#,
                CompileFlags::CASELESS,
                HyperscanRule::PrivilegeEscalation,
            )
        );

        // MITRE ATT&CK: T1548.003 - Sudo and Sudo Caching
        // Não alerta para sudo isolado.
        // FP Risk: Medium-High
        patterns.push(
            pat(
                r#"\bsudo\s+(?:-n\s+)?(?:su\b|bash\b|sh\b|zsh\b|env\b|python[23]?\b|perl\b|ruby\b)"#,
                CompileFlags::CASELESS,
                HyperscanRule::PrivilegeEscalation,
            )
        );

        // Criação de usuário privilegiado.
        // MITRE: T1136.001 + contexto de T1098
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:useradd|adduser)\b[^\r\n]{0,120}(?:-u\s*0|--uid\s*0|-G\s*(?:sudo|wheel|root))"#,
                CompileFlags::CASELESS,
                HyperscanRule::PrivilegeEscalation,
            )
        );

        // Inclusão em grupo privilegiado.
        // MITRE: Account Manipulation
        // FP Risk: Medium-High
        patterns.push(
            pat(
                r#"\b(?:usermod|gpasswd)\b[^\r\n]{0,120}(?:-aG|-G)\s*(?:sudo|wheel|root)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::PrivilegeEscalation,
            )
        );

        // ============================================================
        // 8. CREDENTIAL ACCESS
        // ============================================================

        // MITRE ATT&CK: T1003.008
        // https://attack.mitre.org/wiki/Technique/T1003/
        //
        // /etc/shadow / gshadow.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:cat|head|tail|less|more|grep|awk|sed|cp|tar)\b[^\r\n]{0,100}/etc/(?:shadow|gshadow)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::CredentialAccess,
            )
        );

        // MITRE ATT&CK: T1552.004 - Private Keys
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:cat|head|tail|less|more|cp|tar|zip|rsync|scp)\b[^\r\n]{0,120}/\.ssh/id_(?:rsa|dsa|ecdsa|ed25519)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::CredentialAccess,
            )
        );

        // Private key search.
        // MITRE: T1552.004
        // FP Risk: Medium-High
        patterns.push(
            pat(
                r#"\bgrep\b[^\r\n]{0,120}(?:BEGIN (?:OPENSSH|RSA|EC|DSA) PRIVATE KEY|PRIVATE KEY)"#,
                CompileFlags::CASELESS,
                HyperscanRule::CredentialAccess,
            )
        );

        // Cloud instance metadata.
        // MITRE ATT&CK: T1552.005
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:curl|wget)\b[^\r\n]{0,160}(?:169\.254\.169\.254|metadata\.google\.internal)"#,
                CompileFlags::CASELESS,
                HyperscanRule::CredentialAccess,
            )
        );

        // ============================================================
        // 9. PERSISTENCE
        // ============================================================

        // MITRE ATT&CK: T1053.003 - Cron
        // https://attack.mitre.org/techniques/T1053/003/
        //
        // Modificação explícita do crontab.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bcrontab\s+-e\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::Persistence,
            )
        );

        // Escrita direta de cron.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"(?:echo|printf)\s+['"][^\r\n]+['"]\s*>>\s*(?:/etc/cron\.(?:d|daily|hourly|weekly|monthly)|/var/spool/cron(?:tabs)?)/"#,
                CompileFlags::CASELESS,
                HyperscanRule::Persistence,
            )
        );

        // @reboot.
        // T1053.003
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"@reboot\s+[^\r\n]+"#,
                CompileFlags::CASELESS,
                HyperscanRule::Persistence,
            )
        );

        // MITRE ATT&CK: T1574.006 - Dynamic Linker Hijacking
        // https://attack.mitre.org/techniques/T1574/
        //
        // LD_PRELOAD não deve gerar alerta automaticamente; aqui detectamos
        // configuração explícita de biblioteca.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:export|env)\s+LD_PRELOAD\s*=\s*/[^\s]+"#,
                CompileFlags::CASELESS,
                HyperscanRule::Persistence,
            )
        );

        // Global /etc/ld.so.preload.
        // T1574.006
        // FP Risk: Low-Medium
        patterns.push(
            pat(
                r#"(?:echo|printf|cat|tee)\b[^\r\n]*\.so(?:\.[0-9]+)?[^\r\n]*>\s*>?\s*/etc/ld\.so\.preload\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::Persistence,
            )
        );

        // Systemd service.
        // MITRE ATT&CK: T1543.002
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bsystemctl\s+(?:enable|start|link)\s+[^\r\n]+\.service\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::Persistence,
            )
        );

        // Systemd unit em diretório temporário.
        // T1543.002
        // FP Risk: Low-Medium
        patterns.push(
            pat(
                r#"\bsystemctl\s+(?:start|enable|link)\s+/(?:tmp|var/tmp|dev/shm)/[A-Za-z0-9_.-]+\.service\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::Persistence,
            )
        );

        // SSH authorized_keys.
        // MITRE ATT&CK: T1021.004 / Account Manipulation context
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"(?:echo|printf|cat)\b[^\r\n]*(?:ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp)[^\r\n]*>>\s*(?:/home/[A-Za-z0-9_.-]+/)?\.ssh/authorized_keys\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::Persistence,
            )
        );

        // ============================================================
        // 10. DEFENSE EVASION
        // ============================================================

        // MITRE ATT&CK: T1562.001 - Impair Defenses
        // auditctl -e 0 desabilita regras de auditoria.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bauditctl\s+-e\s+0\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::DefenseEvasion,
            )
        );

        // auditd stop/disable.
        // Red Hat audit subsystem.
        // MITRE: T1562.001
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:systemctl|service)\s+(?:stop|disable|mask)\s+auditd(?:\.service)?\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::DefenseEvasion,
            )
        );

        // rsyslog stop/disable.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bsystemctl\s+(?:stop|disable|mask)\s+rsyslog(?:\.service)?\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::DefenseEvasion,
            )
        );

        // SELinux.
        // Red Hat SELinux administration.
        // MITRE: T1562.001
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bsetenforce\s+0\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::DefenseEvasion,
            )
        );

        // AppArmor.
        // MITRE: T1562.001
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:apparmor_parser\s+-R|aa-disable)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::DefenseEvasion,
            )
        );

        // Firewall.
        // MITRE: T1562.004 - Disable or Modify System Firewall
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:ufw\s+disable|systemctl\s+(?:stop|disable|mask)\s+firewalld(?:\.service)?)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::DefenseEvasion,
            )
        );

        // ============================================================
        // 11. ANTI-FORENSICS
        // ============================================================

        // MITRE: T1070.003 - Clear Command History
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:unset\s+HISTFILE|history\s+-c|history\s+--clear)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::AntiForensics,
            )
        );

        patterns.push(
            pat(
                r#"\bexport\s+HISTFILE\s*=\s*/dev/null\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::AntiForensics,
            )
        );

        // T1070.002 - Clear Linux or Mac System Logs
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:rm|shred|truncate)\b[^\r\n]{0,120}/var/log/(?:auth\.log|secure|messages|syslog|audit/audit\.log)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::AntiForensics,
            )
        );

        // Timestamp modification.
        // MITRE: T1070.006 - Timestomp
        // FP Risk: Medium-High
        patterns.push(
            pat(
                r#"\btouch\s+-[actm]+\s+-t\s+\d{8,14}\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::AntiForensics,
            )
        );

        // chattr immutable/append.
        // MITRE: T1222.002
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bchattr\s+\+[ia]\s+[^\r\n]+"#,
                CompileFlags::CASELESS,
                HyperscanRule::DefenseEvasion,
            )
        );

        // ============================================================
        // 12. COLLECTION / ARCHIVING
        // ============================================================

        // MITRE ATT&CK: T1560.001 - Archive via Utility
        // https://attack.mitre.org/techniques/T1560/001/
        //
        // Arquivamento de diretórios potencialmente sensíveis.
        // Não alerta para tar genérico.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:tar|7z|7za|zip)\b[^\r\n]{0,180}(?:/home/|/var/www/|/etc/|/opt/)"#,
                CompileFlags::CASELESS,
                HyperscanRule::Collection,
            )
        );

        // Automated Collection.
        // MITRE: T1119
        // FP Risk: High
        patterns.push(
            pat(
                r#"\bfind\s+(?:/home|/var/www|/etc|/opt)\b[^\r\n]{0,180}(?:-name|-iname)\s+['"]?\*(?:\.env|\.pem|\.key|\.sql|\.bak|\.conf|\.config)"#,
                CompileFlags::CASELESS,
                HyperscanRule::Collection,
            )
        );

        // Config / secret collection.
        // FP Risk: High
        patterns.push(
            pat(
                r#"\bgrep\b[^\r\n]{0,120}(?:password|passwd|secret|api[_-]?key|token|private[_ -]?key)\b[^\r\n]{0,120}(?:/etc/|/home/|/var/www/|/opt/)"#,
                CompileFlags::CASELESS,
                HyperscanRule::Collection,
            )
        );

        // ============================================================
        // 13. EXFILTRATION
        // ============================================================

        // HTTP POST/upload.
        // MITRE: T1048 / T1567 context dependent.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bcurl\b[^\r\n]{0,180}(?:-X\s+(?:POST|PUT)|--upload-file|-T\s+|--data-binary\s+@)"#,
                CompileFlags::CASELESS,
                HyperscanRule::Exfiltration,
            )
        );

        // Upload de arquivos locais.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bcurl\b[^\r\n]{0,180}(?:--upload-file|-T|--data-binary\s+@)[^\r\n]*(?:/tmp/|/var/tmp/|/home/|/var/www/|/opt/)"#,
                CompileFlags::CASELESS,
                HyperscanRule::Exfiltration,
            )
        );

        // Cloud storage upload.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\baws\s+s3\s+(?:cp|sync)\s+[^\r\n]+\bs3://"#,
                CompileFlags::CASELESS,
                HyperscanRule::Exfiltration,
            )
        );

        // rclone remote copy/sync/move.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\brclone\s+(?:copy|sync|move)\s+[^\r\n]+:[^\s]+"#,
                CompileFlags::CASELESS,
                HyperscanRule::Exfiltration,
            )
        );

        // ============================================================
        // 14. DNS TUNNELING
        // ============================================================

        // MITRE ATT&CK: T1048.003
        //
        // Indicador de baixa/média confiança: label longo de alta entropia.
        // Não considerar qualquer domínio longo malicioso.
        // FP Risk: High
        patterns.push(
            pat(
                r#"\b(?:dig|nslookup|host)\s+[A-Za-z0-9+/=_-]{40,}\.[A-Za-z0-9.-]{2,}\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::DnsTunneling,
            )
        );

        // iodine.
        // Técnica de DNS tunneling documentada.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\biodine\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::DnsTunneling,
            )
        );

        // ============================================================
        // 15. PROXY / C2 / TUNNEL
        // ============================================================

        // MITRE ATT&CK: T1572 - Protocol Tunneling
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:proxychains(?:4)?|chisel)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::ApiC2,
            )
        );

        // ngrok TCP.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bngrok\s+tcp\s+\d+\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::ApiC2,
            )
        );

        // socat listener.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bsocat\b[^\r\n]{0,120}\btcp-listen:\d+\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::ReverseShell,
            )
        );

        // ============================================================
        // 16. DECODE + EXECUTION
        // ============================================================

        // MITRE ATT&CK: T1140 - Deobfuscate/Decode Files or Information
        // + T1059.004 Unix Shell
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bbase64\s+-(?:d|decode)\b[^\r\n]{0,100}\|\s*(?:bash|sh|dash|zsh|python[23]?|perl|ruby)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::PayloadExecution,
            )
        );

        // OpenSSL base64 decode + shell.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bopenssl\s+enc\s+-d[^\r\n]{0,100}-base64[^\r\n]{0,60}\|\s*(?:bash|sh|dash|zsh)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::PayloadExecution,
            )
        );

        // Python PTY.
        // MITRE: T1059.006 Python
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bpython[23]?\s+-c\s+['"][^\r\n]*\bpty\.spawn\s*\(\s*['"]/bin/(?:sh|bash|zsh)['"]\s*\)"#,
                CompileFlags::CASELESS,
                HyperscanRule::RemoteShell,
            )
        );

        // ============================================================
        // 17. PAM / AUTHENTICATION MODIFICATION
        // ============================================================

        // MITRE ATT&CK: T1556.003 - Pluggable Authentication Modules
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"(?:echo|printf|sed|perl|python[23]?)\b[^\r\n]{0,200}/etc/pam\.d/[A-Za-z0-9_.-]+"#,
                CompileFlags::CASELESS,
                HyperscanRule::Persistence,
            )
        );

        // Insertion of PAM shared object.
        // FP Risk: Low-Medium
        patterns.push(
            pat(
                r#"(?:echo|printf)\s+[^\r\n]*(?:pam_[A-Za-z0-9_.-]+\.so)[^\r\n]*>>\s*/etc/pam\.d/[A-Za-z0-9_.-]+"#,
                CompileFlags::CASELESS,
                HyperscanRule::Persistence,
            )
        );

        // ============================================================
        // 18. CONTAINER ESCAPE / HOST ESCAPE
        // ============================================================

        // MITRE ATT&CK: T1611 - Escape to Host
        // cgroup release_agent.
        // FP Risk: Low
        patterns.push(
            pat(
                r#"(?:echo|printf)\s+[^\r\n]{1,300}>\s*/sys/fs/cgroup/[^\r\n]*/release_agent\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::PrivilegeEscalation,
            )
        );

        // T1611
        // core_pattern abuse.
        // FP Risk: Low-Medium
        patterns.push(
            pat(
                r#"(?:echo|printf)\s+[^\r\n]{1,200}>\s*/proc/sys/kernel/core_pattern\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::PrivilegeEscalation,
            )
        );

        // Docker socket.
        // Container breakout / privileged Docker API candidate.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:curl|wget|docker|python[23]?|socat)\b[^\r\n]{0,180}/var/run/docker\.sock\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::PrivilegeEscalation,
            )
        );

        // ============================================================
        // 19. KERNEL / MODULE EXECUTION
        // ============================================================

        // Kernel module execution from temporary locations.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:insmod|modprobe)\s+[^\r\n]*(?:/tmp/|/var/tmp/|/dev/shm/)[^\r\n]*\.ko\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::MemoryExploit,
            )
        );

        // Não detectar rmmod isoladamente como malicioso.
        // Apenas quando combinado com segurança/EDR em correlação.
        // Aqui mantido como telemetria.
        // FP Risk: High
        patterns.push(
            pat(
                r#"\b(?:rmmod|modprobe\s+-r)\s+[A-Za-z0-9_.-]+\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::DefenseEvasion,
            )
        );

        // ============================================================
        // 20. PROCESS TRACING / CREDENTIAL ACCESS
        // ============================================================

        // tracing de sshd com read/write.
        // MITRE: Credential Access / Input Capture context.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bstrace\b[^\r\n]{0,120}(?:-e\s+(?:trace=)?(?:read|recvfrom|recvmsg|write))\b[^\r\n]{0,120}\bsshd?\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::CredentialAccess,
            )
        );

        // ============================================================
        // 21. RESOURCE HIJACKING / CRYPTOMINING
        // ============================================================

        // MITRE ATT&CK: T1496 - Resource Hijacking
        // https://attack.mitre.org/techniques/T1496/
        //
        // Identificadores de miners conhecidos.
        // FP Risk: Low-Medium
        patterns.push(
            pat(
                r#"\b(?:xmrig|xmr-stak|cpuminer|cgminer|bfgminer|ethminer|minerd)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::CryptoMining,
            )
        );

        // Stratum.
        // T1496
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bstratum\+(?:tcp|ssl)://[A-Za-z0-9_.:-]+\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::CryptoMining,
            )
        );

        // ============================================================
        // 22. IMPACT / DISK WIPE
        // ============================================================

        // MITRE ATT&CK: T1561.002 - Disk Structure Wipe
        // Não classificar como ExploitCVE.
        // FP Risk: Low
        patterns.push(
            pat(
                r#"\bdd\b[^\r\n]{0,120}\bof=/dev/(?:sd[a-z]|vd[a-z]|xvd[a-z]|nvme\d+n\d+(?:p\d+)?|mmcblk\d+)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::Impact,
            )
        );

        // Destruição explícita de dispositivo.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:shred|wipefs)\b[^\r\n]{0,120}/dev/(?:sd[a-z]|vd[a-z]|xvd[a-z]|nvme\d+n\d+(?:p\d+)?|mmcblk\d+)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::Impact,
            )
        );

        // ============================================================
        // 23. CVE / WEB EXPLOIT SIGNATURES
        // ============================================================

        // CVE-2021-44228 - Log4Shell
        // MITRE: T1190
        // Source: Apache / CISA / NVD
        // FP Risk: Low
        patterns.push(
            pat(
                r#"\$\{jndi:(?:ldap|ldaps|rmi|dns|iiop)://[^\s\}\r\n]+"#,
                CompileFlags::CASELESS,
                HyperscanRule::ExploitCVE,
            )
        );

        // CVE-2014-6271 - Shellshock
        // MITRE: T1190
        // Source: NVD / Red Hat / CISA
        // FP Risk: Low
        patterns.push(
            pat(
                r#"\(\s*\)\s*\{\s*:\s*;\s*\}\s*;"#,
                CompileFlags::CASELESS,
                HyperscanRule::ExploitCVE,
            )
        );

        // CVE-2022-22965 - Spring4Shell
        // MITRE: T1190
        // Source: NVD / CISA
        // FP Risk: Low
        patterns.push(
            pat(
                r#"class\.module\.classLoader\.resources\.context\.parent\.pipeline\.first\.pattern"#,
                CompileFlags::CASELESS,
                HyperscanRule::ExploitCVE,
            )
        );

        // ============================================================
        // 24. OWASP - SQL INJECTION
        // ============================================================

        // OWASP WSTG-INPV-05 - Testing for SQL Injection
        // https://owasp.org/www-project-web-security-testing-guide/
        //
        // FP Risk: Medium-High
        patterns.push(
            pat(
                r#"(?i)(?:['"]\s*(?:or|and)\s+['"]?\d+['"]?\s*=\s*['"]?\d+|union\s+(?:all\s+)?select\b|select\s+.*\s+from\s+.*(?:where|--|#))"#,
                CompileFlags::CASELESS,
                HyperscanRule::WebAttack,
            )
        );

        // Time based SQLi.
        // OWASP WSTG-INPV-05
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\("#,
                CompileFlags::CASELESS,
                HyperscanRule::WebAttack,
            )
        );

        // ============================================================
        // 25. OWASP - XSS
        // ============================================================

        // OWASP XSS testing.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"(?i)<script\b[^>]*>.*?</script\s*>|javascript:\s*[^ \r\n]+|on(?:error|load|click|mouseover)\s*=\s*['"]?"#,
                CompileFlags::CASELESS,
                HyperscanRule::WebAttack,
            )
        );

        // ============================================================
        // 26. OWASP - PATH TRAVERSAL
        // ============================================================

        // OWASP WSTG - Path Traversal.
        // Não classificar como CredentialAccess/CommandInjection.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"(?:\.\./){3,}(?:etc/passwd|etc/shadow|proc/self/environ|windows/win\.ini)"#,
                CompileFlags::CASELESS,
                HyperscanRule::WebAttack,
            )
        );

        // URL encoded traversal.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"(?:%2e%2e%2f|%2e%2e/|%252e%252e%252f){2,}"#,
                CompileFlags::CASELESS,
                HyperscanRule::WebAttack,
            )
        );

        // ============================================================
        // 27. OWASP - SSRF / METADATA
        // ============================================================

        // AWS metadata endpoint.
        // OWASP SSRF + MITRE T1552.005
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:curl|wget)\b[^\r\n]{0,180}(?:169\.254\.169\.254/latest/meta-data|169\.254\.169\.254/)"#,
                CompileFlags::CASELESS,
                HyperscanRule::WebAttack,
            )
        );

        // Internal loopback / metadata targets.
        // Telemetry candidate.
        // FP Risk: High
        patterns.push(
            pat(
                r#"\b(?:curl|wget)\b[^\r\n]{0,160}(?:https?://)?(?:127\.0\.0\.1|localhost|metadata\.google\.internal)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::WebAttack,
            )
        );

        // ============================================================
        // 28. FILELESS / MEMFD
        // ============================================================

        // memfd_create é mecanismo, não indicador suficiente de malware.
        // FP Risk: High
        patterns.push(
            pat(
                r#"\b(?:memfd_create|fexecve)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::MemoryExploit,
            )
        );

        // Python ctypes + memfd-like runtime execution.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bpython[23]?\b[^\r\n]{0,160}\bctypes\b[^\r\n]{0,160}\b(?:memfd_create|fexecve)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::MemoryExploit,
            )
        );

        // ============================================================
        // 29. TEMPORARY EXECUTABLE
        // ============================================================

        // Arquivo executável em /tmp após chmod.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bchmod\s+\+x\s+/(?:tmp|var/tmp|dev/shm)/[A-Za-z0-9_.-]+\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::PayloadExecution,
            )
        );

        // ============================================================
        // 30. SYSTEMD VOLATILE PAYLOAD
        // ============================================================

        // T1543.002
        // Serviço systemd vindo de tmpfs/temporary directory.
        // FP Risk: Low-Medium
        patterns.push(
            pat(
                r#"(?:cp|mv|install|cat|printf|echo)\b[^\r\n]*(?:/tmp|/var/tmp|/dev/shm)/[^\r\n]*\.service\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::Persistence,
            )
        );

        // ============================================================
        // 31. SSH CONTROL SOCKET ABUSE
        // ============================================================

        // MITRE: T1563.001 - SSH Hijacking
        // Mantido como candidato; requer contexto de ownership/socket.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bssh\b[^\r\n]{0,160}(?:ControlPath|ControlMaster)[^\r\n]{0,120}\s+-O\s+(?:check|forward|proxy)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::LateralMovement,
            )
        );

        // ============================================================
        // 32. SYSTEM WIDE CREDENTIAL / SECRET FILE ACCESS
        // ============================================================

        // Busca ampla de secrets.
        // Telemetry candidate.
        // FP Risk: High
        patterns.push(
            pat(
                r#"\bgrep\b[^\r\n]{0,160}(?:password|passwd|secret|token|api[_-]?key|private[_ -]?key)\b[^\r\n]{0,160}/(?:etc|home|opt|var/www)/"#,
                CompileFlags::CASELESS,
                HyperscanRule::CredentialAccess,
            )
        );

        // .env / application configuration.
        // FP Risk: High
        patterns.push(
            pat(
                r#"\b(?:cat|head|tail|less|more)\b[^\r\n]{0,100}(?:/\.env\b|/config\.json\b|/settings\.py\b)"#,
                CompileFlags::CASELESS,
                HyperscanRule::CredentialAccess,
            )
        );

        // ============================================================
        // 33. RCLONE / CLOUD EXFIL
        // ============================================================

        // T1567/T1048 context.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\brclone\s+(?:copy|sync|move)\b[^\r\n]{0,180}(?:s3|b2|drive|dropbox|onedrive|mega|webdav):"#,
                CompileFlags::CASELESS,
                HyperscanRule::Exfiltration,
            )
        );

        // ============================================================
        // 34. NETWORK SCANNING
        // ============================================================

        // MITRE: T1046 - Network Service Scanning
        // Indicador de telemetria, não alerta isolado.
        // FP Risk: High
        patterns.push(
            pat(
                r#"\b(?:nmap|masscan)\b[^\r\n]{0,160}\s-(?:sS|sT|sU|sA|p|Pn)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::Discovery,
            )
        );

        // ARP scanning.
        // FP Risk: High
        patterns.push(
            pat(
                r#"\b(?:arping|arp-scan)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::Discovery,
            )
        );

        // ============================================================
        // 35. FILELESS / SHELL PROCESS CHAIN CANDIDATES
        // ============================================================

        // Processamento de payload sem tocar disco:
        // downloader -> interpreter
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\b(?:curl|wget)\b[^\r\n]{0,180}\|\s*(?:bash|sh|dash|zsh|python[23]?|perl|ruby)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::PayloadExecution,
            )
        );

        // openssl decoder -> shell.
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bopenssl\b[^\r\n]{0,180}\|\s*(?:bash|sh|dash|zsh)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::PayloadExecution,
            )
        );

        // ============================================================
        // 36. MALWARE MASQUERADING
        // ============================================================

        // Processo com nome de daemon comum criado via exec -a.
        // MITRE: T1036 - Masquerading
        // FP Risk: Medium
        patterns.push(
            pat(
                r#"\bexec\s+-a\s+['"]?(?:kworker|systemd|rsyslogd|sshd|cron|udevd|dbus-daemon)['"]?"#,
                CompileFlags::CASELESS,
                HyperscanRule::DefenseEvasion,
            )
        );

        // ============================================================
        // 37. SUSPICIOUS TEMPORARY HIDDEN FILE
        // ============================================================

        // Não tratar qualquer hidden file como malware.
        // Apenas candidato para correlação.
        // FP Risk: High
        patterns.push(
            pat(
                r#"/(?:tmp|var/tmp|dev/shm)/\.[A-Za-z0-9_.-]{3,}\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::UnixLolbin,
            )
        );

        // ============================================================
        // 38. DIRECT DESTRUCTIVE COMMANDS
        // ============================================================

        // Disk/filesystem destruction.
        // FP Risk: Low-Medium
        patterns.push(
            pat(
                r#"\bmkfs\.[A-Za-z0-9_-]+\s+/dev/(?:sd[a-z]|vd[a-z]|xvd[a-z]|nvme\d+n\d+|mmcblk\d+)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::Impact,
            )
        );

        patterns.push(
            pat(
                r#"\bdd\s+if=/dev/zero\b[^\r\n]{0,120}\bof=/dev/(?:sd[a-z]|vd[a-z]|xvd[a-z]|nvme\d+n\d+|mmcblk\d+)\b"#,
                CompileFlags::CASELESS,
                HyperscanRule::Impact,
            )
        );
        // ============================================================
        // 39. COMPILATION (regex::bytes)
        // ============================================================

        let mut set_builder = RegexSetBuilder::new(patterns.iter().map(|(e, _)| *e));
        set_builder.case_insensitive(true).unicode(false);
        let set = set_builder.build().expect("RegexSet de rede falhou ao compilar");

        let mut rules = Vec::with_capacity(patterns.len());
        for (expr, rule) in patterns {
            let re = RegexBuilder::new(expr)
                .case_insensitive(true)
                .unicode(false)
                .build()
                .unwrap_or_else(|e| panic!("regex de rede falhou ao compilar ({:?}): {}", rule, e));
            rules.push((re, rule));
        }

        Self {
            set,
            rules,
            overlap: 2048,
            streams: HashMap::new(),
        }
    }
}

fn hyperscan_rule_severity(rule: HyperscanRule) -> Severity {
    match rule {
        HyperscanRule::MemoryExploit => Severity::Critical,
        HyperscanRule::ReverseShell => Severity::Critical,
        HyperscanRule::PowerShell => Severity::High,
        HyperscanRule::PayloadExecution => Severity::High,
        HyperscanRule::ApiC2 => Severity::High,
        HyperscanRule::DnsTunneling => Severity::Medium,
        HyperscanRule::PayloadDownload => Severity::Medium,
        HyperscanRule::CommandInjection => Severity::High,
        HyperscanRule::CryptoMining => Severity::Low,
        _ => Severity::Medium,
    }
}

pub async fn net_scan_actor(
    mut engine: NetScanEngine,
    mut rx: tokio::sync::mpsc::Receiver<ThreatEvent>,
    tx: tokio::sync::mpsc::Sender<ThreatEvent>,
) {
    const STREAM_TIMEOUT: Duration = Duration::from_secs(30);
    const MAX_STREAM_BYTES: u64 = 64 * 1024;
    /// Janela re-escaneada por pacote: payload novo + margem para matches que
    /// cruzam a fronteira do pacote. Sem isso, o RegexSet varria o buffer
    /// inteiro (2048B) a CADA pacote, re-escaneando bytes já analisados.
    const SCAN_TAIL_MARGIN: usize = 1024;
    /// GC do mapa de fluxos: em vez de `retain` a cada evento (O(fluxos) por
    /// pacote), expurga a cada GC_EVERY eventos.
    const GC_EVERY: u32 = 4096;

    let mut since_gc: u32 = 0;

    while let Some(ev) = rx.recv().await {
        if let ThreatEvent::Net {
            src_ip,
            dst_port,
            proto,
            payload,
            kind: NetEventKind::NetObserved,
            ..
        } = ev
        {
            let key = FlowKey { src_ip, dst_port, proto };

            let state = engine.streams.entry(key.clone()).or_insert_with(|| StreamState {
                buf: Vec::with_capacity(engine.overlap),
                bytes_seen: 0,
                last_seen: Instant::now(),
                reported: HashMap::new(),
            });

            let boundary = state.bytes_seen;
            state.bytes_seen += payload.len() as u64;
            state.last_seen = Instant::now();

            state.buf.extend_from_slice(&payload);
            if state.buf.len() > engine.overlap {
                let drop = state.buf.len() - engine.overlap;
                state.buf.drain(..drop);
            }

            let buffer_start = state.bytes_seen - state.buf.len() as u64;

            // Escaneia somente a cauda do buffer (payload novo + margem).
            let scan_from = state.buf.len().saturating_sub(payload.len() + SCAN_TAIL_MARGIN);
            let window = &state.buf[scan_from..];
            let scan_start = buffer_start + scan_from as u64;

            let matched: Vec<usize> = engine.set.matches(window).iter().collect();

            for idx in matched {
                let (re, rule) = &engine.rules[idx];

                for m in re.find_iter(window) {
                    let start_offset = scan_start + m.start() as u64;
                    let end_offset = scan_start + m.end() as u64;

                    let last = state.reported.get(rule).copied().unwrap_or(0);
                    if end_offset <= boundary || end_offset <= last {
                        continue;
                    }
                    state.reported.insert(*rule, end_offset);

                    let mut buf = [0u8; 256];
                    let slice_len = (m.end() - m.start()).min(256);
                    buf[..slice_len].copy_from_slice(&window[m.start()..m.start() + slice_len]);

                    let event = ThreatEvent::HyperscanNet(HyperscanNetEvent {
                        src_ip,
                        dst_port,
                        proto,
                        rule: *rule,
                        severity: hyperscan_rule_severity(*rule),
                        matched_text: buf,
                        start_offset,
                        end_offset,
                    });

                    METRICS.hyperscan_events.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if tx.try_send(event).is_err() {
                        METRICS.channel_dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }

            if state.bytes_seen > MAX_STREAM_BYTES {
                engine.streams.remove(&key);
            }
        }

        since_gc = since_gc.wrapping_add(1);
        if since_gc >= GC_EVERY {
            since_gc = 0;
            engine.streams.retain(|_, s| s.last_seen.elapsed() <= STREAM_TIMEOUT);
        }
    }
}

