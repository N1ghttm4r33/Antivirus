use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use crate::{
    HyperscanRule, HyperscanScoreState, NetObservation,
    ScanJob, ThreatEvent, ThreatScore, METRICS,
};
use crate::binary_analysis::TechniqueClass;

// ============================================================
// CONFIGURAÇÃO DE SCORING
// ============================================================
//
// A ideia aqui é separar:
//
// 1. indicador observado;
// 2. confiança;
// 3. correlação;
// 4. condição de bloqueio.
//
// Discovery/Collection/etc. isolados não devem virar bloqueio
// automaticamente.
//
// O MITRE atual frequentemente recomenda correlação de:
//
// processo + parent + rede + filesystem + contexto.
//
// ============================================================

const HYPERSCAN_CORRELATION_WINDOW: Duration = Duration::from_secs(300);

// Pontuação para bloqueio duro.
pub const HARD_BLOCK_SCORE: f64 = 95.0;

// Pontuação intermediária.
// Não bloqueia sozinha: requer combinação contextual.
pub const SOFT_BLOCK_SCORE: f64 = 70.0;

// Para um alerta contextual de alta confiança.
pub const HIGH_CONFIDENCE_SCORE: f64 = 80.0;


// ============================================================
// CLASSIFICAÇÃO
// ============================================================

/// Converte uma assinatura Hyperscan em uma classe comportamental
/// utilizada pelo motor de correlação.
///
/// IMPORTANTE:
/// `TechniqueClass` atualmente possui um conjunto menor de classes
/// que `HyperscanRule`. Por isso algumas regras são agrupadas na
/// classe comportamental mais próxima.
///
/// Isso pode ser refinado futuramente adicionando:
/// Collection / Exfiltration / DefenseEvasion / CredentialAccess
/// diretamente ao enum TechniqueClass.
pub fn classify_rule(rule: HyperscanRule) -> TechniqueClass {
    use HyperscanRule::*;

    match rule {
        // --------------------------------------------------------
        // Execution
        // --------------------------------------------------------
        RemoteShell
        | ReverseShell
        | CommandInjection
        | PayloadExecution
        | PowerShell
        | WindowsLolbin
        | UnixLolbin => TechniqueClass::Execution,

        // --------------------------------------------------------
        // Exploitation
        // --------------------------------------------------------
        MemoryExploit
        | ExploitCVE
        | PrivilegeEscalation
        | WebAttack => TechniqueClass::Exploitation,

        // --------------------------------------------------------
        // Command & Control
        // --------------------------------------------------------
        Beaconing
        | DnsTunneling
        | ApiC2
        | PayloadDownload => TechniqueClass::CommandAndControl,

        // --------------------------------------------------------
        // Lateral Movement
        // --------------------------------------------------------
        SshTunneling
        | LateralMovement => TechniqueClass::LateralMovement,

        // --------------------------------------------------------
        // Recon / Discovery
        // --------------------------------------------------------
        Discovery => TechniqueClass::Recon,

        // --------------------------------------------------------
        // Persistence
        // --------------------------------------------------------
        Persistence => TechniqueClass::Persistence,

        // --------------------------------------------------------
        // Resource abuse
        // --------------------------------------------------------
        CryptoMining => TechniqueClass::ResourceAbuse,

        // --------------------------------------------------------
        // Categorias sem classe própria no TechniqueClass atual.
        //
        // Evitamos `todo!()` e usamos a classe mais próxima.
        //
        // CredentialAccess:
        // comportamento ofensivo relacionado a obtenção/uso de
        // credenciais => tratado como Exploitation para scoring.
        //
        // Collection:
        // coleta isolada é fraca => Recon.
        //
        // Exfiltration:
        // comportamento de saída de dados => C2.
        //
        // DefenseEvasion / AntiForensics:
        // evasão deve ser contextual; usamos Execution para permitir
        // correlação sem criar uma pontuação absurda.
        //
        // Impact:
        // comportamento destrutivo => Exploitation.
        // --------------------------------------------------------
        Collection => TechniqueClass::Recon,

        Exfiltration => TechniqueClass::CommandAndControl,

        CredentialAccess => TechniqueClass::Exploitation,

        DefenseEvasion
        | AntiForensics => TechniqueClass::Execution,

        Impact => TechniqueClass::Exploitation,
    }
}


// ============================================================
// SCORE BASE
// ============================================================

pub fn base_score(class: TechniqueClass) -> f64 {
    match class {
        // Muito grave quando realmente confirmado, mas ainda requer
        // contexto em várias assinaturas.
        TechniqueClass::Exploitation => 50.0,

        // Shell / command execution.
        TechniqueClass::Execution => 35.0,

        // C2 / transfer / exfil.
        TechniqueClass::CommandAndControl => 40.0,

        // Lateral movement.
        TechniqueClass::LateralMovement => 35.0,

        // Persistência.
        TechniqueClass::Persistence => 35.0,

        // Discovery é deliberadamente baixo.
        //
        // MITRE Detection Strategies recomendam contexto/análise de
        // ancestry/origem em vez de considerar `ps`, `whoami`, etc.
        TechniqueClass::Recon => 10.0,

        // Mineração / resource abuse.
        TechniqueClass::ResourceAbuse => 25.0,
    }
}


// ============================================================
// SEVERIDADE
// ============================================================

pub fn severity_multiplier(sev: crate::Severity) -> f64 {
    match sev {
        crate::Severity::Critical => 1.65,
        crate::Severity::High => 1.35,
        crate::Severity::Medium => 1.00,
        crate::Severity::Low => 0.55,
    }
}


// ============================================================
// REPETIÇÃO
// ============================================================
//
// Repetição da mesma assinatura não pode escalar infinitamente.
// Caso contrário:
//
// whoami
// whoami
// whoami
// whoami
//
// poderia eventualmente virar bloqueio.
//
// ============================================================

pub fn repetition_decay(count: &mut u32) -> f64 {
    match count {
        0 | 1 => 1.00,
        2 => 0.65,
        3 => 0.45,
        4 | 5 => 0.30,
        _ => 0.15,
    }
}


// ============================================================
// CORRELAÇÃO
// ============================================================

pub fn correlation_bonus(
    seen: &HashSet<TechniqueClass>,
    new: TechniqueClass,
) -> f64 {
    use TechniqueClass::*;

    let has_exec = seen.contains(&Execution);
    let has_persistence = seen.contains(&Persistence);
    let has_lateral = seen.contains(&LateralMovement);
    let has_exploit = seen.contains(&Exploitation);

    match new {
        // Execution -> C2
        CommandAndControl if has_exec => 1.45,

        // Execution -> Persistence
        Persistence if has_exec => 1.40,

        // Exploitation -> Execution
        Execution if has_exploit => 1.35,

        // Lateral Movement -> Execution
        Execution if has_lateral => 1.25,

        // Execution + C2 + Persistence
        CommandAndControl if has_exec && has_persistence => 1.65,

        // C2 depois de exploração
        CommandAndControl if has_exploit => 1.30,

        _ => 1.0,
    }
}


// ============================================================
// COMBINAÇÕES PERIGOSAS
// ============================================================

pub fn dangerous_combo(classes: &HashSet<TechniqueClass>) -> bool {
    use TechniqueClass::*;

    let exec = classes.contains(&Execution);
    let c2 = classes.contains(&CommandAndControl);
    let persistence = classes.contains(&Persistence);
    let lateral = classes.contains(&LateralMovement);
    let exploit = classes.contains(&Exploitation);

    // ----------------------------------------------------------
    // 1. Exploitation + Execution
    // ----------------------------------------------------------
    if exploit && exec {
        return true;
    }

    // ----------------------------------------------------------
    // 2. Execution + C2
    // ----------------------------------------------------------
    if exec && c2 {
        return true;
    }

    // ----------------------------------------------------------
    // 3. Execution + Persistence
    // ----------------------------------------------------------
    if exec && persistence {
        return true;
    }

    // ----------------------------------------------------------
    // 4. Lateral Movement + Execution
    // ----------------------------------------------------------
    if lateral && exec {
        return true;
    }

    // ----------------------------------------------------------
    // 5. C2 + Persistence
    // ----------------------------------------------------------
    if c2 && persistence {
        return true;
    }

    false
}


// ============================================================
// REGRAS DE BLOQUEIO DIRETO
// ============================================================
//
// NÃO transforme toda assinatura em "terminal".
//
// Um `memfd_create`, `rmmod`, `ps`, `curl`, etc. não deve matar
// processo isoladamente.
//
// ReverseShell é a exceção mais forte entre as assinaturas
// atuais.
// ============================================================

pub fn is_terminal(rule: HyperscanRule) -> bool {
    matches!(
        rule,
        HyperscanRule::ReverseShell
    )
}


// ============================================================
// REGRAS QUE PODEM PARTICIPAR DE BLOQUEIO
// ============================================================

fn rule_can_block(rule: HyperscanRule) -> bool {
    matches!(
        rule,

        // Alta confiança
        HyperscanRule::ReverseShell
        | HyperscanRule::ExploitCVE

        // Execução com forte contexto
        | HyperscanRule::PayloadExecution
        | HyperscanRule::CommandInjection

        // Persistência ofensiva
        | HyperscanRule::Persistence

        // Escalação real
        | HyperscanRule::PrivilegeEscalation

        // Impacto
        | HyperscanRule::Impact
    )
}


// ============================================================
// REGRAS DE BAIXA CONFIANÇA
// ============================================================
//
// Essas assinaturas podem somar ao contexto, mas não devem
// disparar bloqueio sozinhas.
//
// ============================================================

fn is_low_confidence(rule: HyperscanRule) -> bool {
    matches!(
        rule,

        HyperscanRule::Discovery
        | HyperscanRule::Collection
        | HyperscanRule::LateralMovement
        | HyperscanRule::PayloadDownload
        | HyperscanRule::UnixLolbin
        | HyperscanRule::MemoryExploit
        | HyperscanRule::CryptoMining
        | HyperscanRule::SshTunneling
    )
}


// ============================================================
// SCORE EFETIVO DA REGRA
// ============================================================

fn effective_rule_score(
    rule: HyperscanRule,
    class: TechniqueClass,
    severity: crate::Severity,
    decay: f64,
    correlation: f64,
) -> f64 {
    let mut score =
        base_score(class)
        * severity_multiplier(severity)
        * decay
        * correlation;

    // Discovery/Collection etc. não podem ganhar peso exagerado
    // apenas por repetição.
    if is_low_confidence(rule) {
        score *= 0.65;
    }

    // Assinaturas explicitamente fortes podem usar o score inteiro.
    if rule_can_block(rule) {
        score *= 1.10;
    }

    score
}


// ============================================================
// RESET DE JANELA DE CORRELAÇÃO
// ============================================================
//
// Sem isso, um servidor pode acumular eventos legítimos ao longo
// de horas e eventualmente atingir o bloqueio.
//
// ============================================================

fn reset_if_expired(state: &mut HyperscanScoreState) {
    if state.last_seen.elapsed() > HYPERSCAN_CORRELATION_WINDOW {
        state.total = 0.0;
        state.rule_hits.clear();
        state.seen_classes.clear();
    }

    state.last_seen = Instant::now();
}


// ============================================================
// SHOULD BLOCK
// ============================================================

pub fn should_block(
    state: &HyperscanScoreState,
    last_rule: HyperscanRule,
) -> bool {
    // ----------------------------------------------------------
    // Terminal
    // ----------------------------------------------------------
    if is_terminal(last_rule) {
        return true;
    }

    // ----------------------------------------------------------
    // Score extremamente alto.
    //
    // Ainda exigimos que o último evento seja de uma categoria
    // que faça sentido para bloqueio.
    // ----------------------------------------------------------
    if state.total >= HARD_BLOCK_SCORE && rule_can_block(last_rule) {
        return true;
    }

    // ----------------------------------------------------------
    // Score intermediário + cadeia Execution/C2.
    // ----------------------------------------------------------
    if state.total >= SOFT_BLOCK_SCORE
        && rule_can_block(last_rule)
        && state.seen_classes.contains(&TechniqueClass::Execution)
        && state
            .seen_classes
            .contains(&TechniqueClass::CommandAndControl)
    {
        return true;
    }

    // ----------------------------------------------------------
    // Cadeias perigosas.
    // ----------------------------------------------------------
    if state.total >= SOFT_BLOCK_SCORE
        && rule_can_block(last_rule)
        && dangerous_combo(&state.seen_classes)
    {
        return true;
    }

    false
}


// ============================================================
// DECISION ENGINE
// ============================================================

pub fn decide(
    event: &ThreatEvent,
    score: &mut ThreatScore,
    inherited_score: f32,
    yara_tx: tokio::sync::mpsc::Sender<ScanJob>,
) -> Option<crate::Decision> {

    let current_total = score.total() + inherited_score;

    match event {

        // ======================================================
        // NETWORK
        // ======================================================

        ThreatEvent::SuspiciousBind { pid, port: _ } => {
            score.net += 60.0;

            if score.total() + inherited_score >= 70.0 {
                return Some(crate::Decision::KillProcess(*pid));
            }
        }

        ThreatEvent::RansomwareBehavior { pid } => {
            score.file += 100.0;

            return Some(crate::Decision::KillProcess(*pid));
        }

        // ======================================================
        // ENFORCEMENT OBSERVADO NO KERNEL (política gated)
        // ======================================================
        // RWX de binário NÃO-verificado: sinal forte de staging de código
        // (T1620), mas JITs legítimos fazem RWX — por isso o sinal só decide
        // com contexto (score acumulado do processo) e nunca mata sozinho.
        ThreatEvent::RwxAttempt { pid, exec_key, .. } => {
            score.elif += 25.0;

            // Deny preventivo só com evidência acumulada: o binário volta a
            // ser negado no kernel (EXEC_DECISION_MAP), que é exatamente o
            // caso de uso do containment "analisa agora, executa a sentença
            // na próxima execução".
            if current_total >= 60.0 {
                return Some(crate::Decision::DenyExec(*exec_key));
            }
            // Processo repetitivo de RWX sem base legítima: escala para kill
            // direto do processo (a quarentena do binário acontece no kill).
            if current_total >= 90.0 {
                return Some(crate::Decision::KillProcess(*pid));
            }
        }

        ThreatEvent::MemfdExec { .. } => {
            // Execução sem arquivo em disco: legítimo em tooling (containers,
            // process-substitution), suspeito em cadeia com outros sinais.
            score.file += 10.0;
        }

        ThreatEvent::PtraceObserved { .. } => {
            // T1055: probing de injeção. Baixo peso sozinho (debuggers),
            // relevante em correlação.
            score.file += 8.0;
        }

        ThreatEvent::SymlinkEscape { pid, path } => {
            // Path recusado por conter symlink / escapar da base de análise
            // (TOCTOU / symlink swap). Sinal de adversário ativo: marca o
            // processo, mas não mata sozinho (pode ser path legítimo com
            // link que o sistema cria).
            log::warn!("SYMLINK-ESCAPE observado: pid={pid} path={path}");
            score.file += 12.0;
        }

        ThreatEvent::SuspiciousConnect { src_ip, port, .. } => {
            score.net += 20.0;

            // Connect para porta de C2 com score acumulado: bloqueia o fluxo
            // (não o IP inteiro — pode ser compartilhado).
            if current_total >= 50.0 {
                return Some(crate::Decision::BlockFlow {
                    ip: *src_ip,
                    port: *port,
                });
            }
        }

        ThreatEvent::TlsFingerprint { src_ip, .. } => {
            // JA3/JA4 blacklist conhecido.
            score.net += 70.0;

            if score.total() + inherited_score >= 70.0 {
                return Some(crate::Decision::BlockFlow {
                    ip: *src_ip,
                    port: 443,
                });
            }
        }

        ThreatEvent::Net { src_ip, reason, .. } => {
            score.net += match reason {
                NetObservation::DroppedByXdp(..) => 0.0,
                NetObservation::Malformed => 15.0,
                NetObservation::SuspiciousPayload => 25.0,
                NetObservation::Unknown(..) => 15.0,
                _ => 5.0,
            };

            if current_total >= 75.0 {
                return Some(crate::Decision::BlockIP(*src_ip));
            }
        }

        ThreatEvent::Ipv6Net { reason, .. } => {
            // IPv6: sem mapas de bloqueio por endereço (128-bit). Registra
            // observações úteis para correlação, sem decidir sozinho.
            score.net += match reason {
                NetObservation::SuspiciousPayload => 20.0,
                NetObservation::Ipv6Redirect => 40.0,
                NetObservation::NonIpv4 => 0.0,
                _ => 5.0,
            };
            log::warn!("⚠️ VPN/NAT v6 observado: reason={:?}", reason);
        }

        ThreatEvent::ArpSpoof { spa, .. } => {
            // Spoofing de MAC/IP dentro da LAN = sinal forte de MiTM/ARP-poison.
            score.net += 70.0;
            if current_total >= 70.0 {
                return Some(crate::Decision::BlockIP(*spa));
            }
        }

        // ======================================================
        // HYPERSCAN
        // ======================================================

        ThreatEvent::HyperscanNet(event) => {

            let class = classify_rule(event.rule);

            // --------------------------------------------------
            // Cria/recupera estado.
            // --------------------------------------------------

            let hs = score
                .hyperscan_state
                .get_or_insert_with(|| HyperscanScoreState {
                    total: 0.0,
                    rule_hits: HashMap::new(),
                    seen_classes: HashSet::new(),
                    last_seen: Instant::now(),
                });

            // --------------------------------------------------
            // Expiração da janela de correlação.
            // --------------------------------------------------

            reset_if_expired(hs);

            // --------------------------------------------------
            // Conta hits.
            // --------------------------------------------------

            let hits = hs
                .rule_hits
                .entry(event.rule)
                .or_insert(0);

            *hits += 1;

            // --------------------------------------------------
            // IMPORTANTE:
            //
            // Calculamos correlação ANTES de adicionar a nova
            // classe. Caso contrário Execution + C2 nunca teria
            // o bonus correto.
            // --------------------------------------------------

            let corr =
                correlation_bonus(
                    &hs.seen_classes,
                    class,
                );

            let decay =
                repetition_decay(hits);

            // --------------------------------------------------
            // Pontuação.
            // --------------------------------------------------

            let rule_score =
                effective_rule_score(
                    event.rule,
                    class,
                    event.severity.clone(),
                    decay,
                    corr,
                );

            score.hyperscan += rule_score as f32;

            hs.total += rule_score;

            // --------------------------------------------------
            // AGORA registra a classe.
            //
            // Isso corrige o bug principal do código original.
            // --------------------------------------------------

            hs.seen_classes.insert(class);

            // --------------------------------------------------
            // Log de debug opcional.
            // --------------------------------------------------

            if should_block(hs, event.rule) {
                return Some(crate::Decision::BlockIP(event.src_ip));
            }

            // --------------------------------------------------
            // Caso específico:
            //
            // Execution + C2 já detectados dentro da janela.
            //
            // Usamos score + classes, não somente o último evento.
            // --------------------------------------------------

            let has_execution =
                hs.seen_classes.contains(
                    &TechniqueClass::Execution
                );

            let has_c2 =
                hs.seen_classes.contains(
                    &TechniqueClass::CommandAndControl
                );

            if hs.total >= HIGH_CONFIDENCE_SCORE
                && has_execution
                && has_c2
                && rule_can_block(event.rule)
            {
                return Some(
                    crate::Decision::BlockIP(event.src_ip)
                );
            }
        }

        // ======================================================
        // YARA
        // ======================================================

        ThreatEvent::YaraMatch { exec_key, .. } => {

            score.yara += 90.0;

            if current_total >= 80.0 {
                return Some(
                    crate::Decision::DenyExec(*exec_key)
                );
            }
        }

        // ======================================================
        // FILE EVENTS
        // ======================================================

        ThreatEvent::FileExec { .. } => {
            score.file += 10.0;
        }

        ThreatEvent::FileAccess { .. } => {
            score.file += 5.0;
        }

        ThreatEvent::HashMatch {
            verdict,
            file_hash,
            path,
            ..
        } => {
            if let crate::signature_db::ScanVerdict::Malware { .. } = verdict {
                score.hash += 90.0;

                return Some(
                    crate::Decision::QuarantineFile {
                        path: path.clone(),
                        hash: *file_hash,
                    }
                );
            }
        }

        // ======================================================
        // ELIF / BINARY ANALYSIS
        // ======================================================

        ThreatEvent::ElifBinary {
            scan_job,
            elif,
            ..
        } => {

            let feature_score =
                crate::binary_analysis::score_binary_features(
                    &elif
                );

            score.elif += feature_score;

            let should_scan_yara =
                feature_score >= 35.0
                || score.elif >= 45.0
                || (
                    elif.suspicious_interpreter
                    && (
                        elif.suspicious_init_array
                        || elif.exec_stack
                    )
                )
                || (
                    elif.rwx_segments > 0
                    && elif.write_exec_staging
                );

            if should_scan_yara {

                let job = crate::ScanJob {
                    path: scan_job.path.clone(),
                    pid: scan_job.pid,
                    uid: scan_job.uid,
                    exec_key: scan_job.exec_key,
                };

                if yara_tx.try_send(job).is_err() {

                    METRICS.channel_blocked.fetch_add(
                        1,
                        std::sync::atomic::Ordering::Relaxed,
                    );

                } else {

                    METRICS.elif_scans.fetch_add(
                        1,
                        std::sync::atomic::Ordering::Relaxed,
                    );

                    METRICS.yara_events.fetch_add(
                        1,
                        std::sync::atomic::Ordering::Relaxed,
                    );
                }
            }

            // Não congelar somente por pequenos sinais.
            // Mantemos o comportamento atual para score ELIF forte.
            if current_total >= 55.0 {
                return Some(
                    crate::Decision::FreezeProcess(
                        scan_job.pid
                    )
                );
            }
        }

        // ======================================================
        // CERTIFICATE
        // ======================================================

        ThreatEvent::CertificateBlacklisted { pid, .. } => {
            return Some(
                crate::Decision::FreezeProcess(*pid)
            );
        }

        // ======================================================
        // KERNEL-ENFORCED (já tratados no decision_engine; aqui
        // são apenas reconhecidos para manter o match exaustivo)
        // ======================================================

        ThreatEvent::ExecDenied { .. } | ThreatEvent::DevWriteBlocked { .. } => {
            // O kernel já negou a ação (bprm_check_security / file_open).
            // Não há decisão adicional a tomar aqui.
        }

        // ======================================================
        // MALICIOUS DNS
        // ======================================================

        ThreatEvent::MaliciousDns { src_ip, .. } => {
            return Some(
                crate::Decision::BlockIP(*src_ip)
            );
        }
    }

    None
}


// ============================================================
// TESTES
// ============================================================

#[cfg(test)]
mod tests {

    use super::*;

    fn empty_state() -> HyperscanScoreState {
        HyperscanScoreState {
            total: 0.0,
            rule_hits: HashMap::new(),
            seen_classes: HashSet::new(),
            last_seen: Instant::now(),
        }
    }

    // ----------------------------------------------------------
    // CLASSIFICATION
    // ----------------------------------------------------------

    #[test]
    fn classify_memory_exploit_is_exploitation() {
        assert_eq!(
            classify_rule(HyperscanRule::MemoryExploit),
            TechniqueClass::Exploitation
        );
    }

    #[test]
    fn classify_exploit_cve_is_exploitation() {
        assert_eq!(
            classify_rule(HyperscanRule::ExploitCVE),
            TechniqueClass::Exploitation
        );
    }

    #[test]
    fn classify_reverse_shell_is_execution() {
        assert_eq!(
            classify_rule(HyperscanRule::ReverseShell),
            TechniqueClass::Execution
        );
    }

    #[test]
    fn classify_discovery_is_recon() {
        assert_eq!(
            classify_rule(HyperscanRule::Discovery),
            TechniqueClass::Recon
        );
    }

    #[test]
    fn classify_payload_download_is_c2() {
        assert_eq!(
            classify_rule(HyperscanRule::PayloadDownload),
            TechniqueClass::CommandAndControl
        );
    }

    #[test]
    fn classify_ssh_lateral_movement() {
        assert_eq!(
            classify_rule(HyperscanRule::LateralMovement),
            TechniqueClass::LateralMovement
        );
    }

    // ----------------------------------------------------------
    // SCORES
    // ----------------------------------------------------------

    #[test]
    fn base_score_is_positive_and_bounded() {
        for class in [
            TechniqueClass::Exploitation,
            TechniqueClass::Execution,
            TechniqueClass::CommandAndControl,
            TechniqueClass::LateralMovement,
            TechniqueClass::Persistence,
            TechniqueClass::ResourceAbuse,
            TechniqueClass::Recon,
        ] {
            let s = base_score(class);

            assert!(
                s > 0.0 && s <= 100.0,
                "score {s} out of bounds for {class:?}"
            );
        }
    }

    #[test]
    fn discovery_has_low_score() {
        assert!(
            base_score(TechniqueClass::Recon)
                < base_score(TechniqueClass::Execution)
        );
    }

    // ----------------------------------------------------------
    // CORRELATION
    // ----------------------------------------------------------

    #[test]
    fn correlation_bonus_spikes_on_exec_then_c2() {

        let mut seen = HashSet::new();

        seen.insert(
            TechniqueClass::Execution
        );

        assert!(
            correlation_bonus(
                &seen,
                TechniqueClass::CommandAndControl
            ) > 1.0
        );
    }

    #[test]
    fn correlation_bonus_spikes_on_exec_then_persistence() {

        let mut seen = HashSet::new();

        seen.insert(
            TechniqueClass::Execution
        );

        assert!(
            correlation_bonus(
                &seen,
                TechniqueClass::Persistence
            ) > 1.0
        );
    }

    #[test]
    fn dangerous_combo_detects_exec_plus_c2() {

        let mut classes = HashSet::new();

        classes.insert(
            TechniqueClass::Execution
        );

        classes.insert(
            TechniqueClass::CommandAndControl
        );

        assert!(
            dangerous_combo(&classes)
        );
    }

    #[test]
    fn dangerous_combo_detects_exec_plus_persistence() {

        let mut classes = HashSet::new();

        classes.insert(
            TechniqueClass::Execution
        );

        classes.insert(
            TechniqueClass::Persistence
        );

        assert!(
            dangerous_combo(&classes)
        );
    }

    // ----------------------------------------------------------
    // TERMINAL
    // ----------------------------------------------------------

    #[test]
    fn reverse_shell_is_terminal() {
        assert!(
            is_terminal(
                HyperscanRule::ReverseShell
            )
        );
    }

    #[test]
    fn memory_exploit_is_not_terminal() {
        assert!(
            !is_terminal(
                HyperscanRule::MemoryExploit
            )
        );
    }

    #[test]
    fn discovery_is_not_terminal() {
        assert!(
            !is_terminal(
                HyperscanRule::Discovery
            )
        );
    }

    // ----------------------------------------------------------
    // LOW CONFIDENCE
    // ----------------------------------------------------------

    #[test]
    fn discovery_is_low_confidence() {
        assert!(
            is_low_confidence(
                HyperscanRule::Discovery
            )
        );
    }

    #[test]
    fn payload_download_is_low_confidence() {
        assert!(
            is_low_confidence(
                HyperscanRule::PayloadDownload
            )
        );
    }

    // ----------------------------------------------------------
    // BLOCK
    // ----------------------------------------------------------

    #[test]
    fn should_block_for_terminal_rule() {

        let state =
            empty_state();

        assert!(
            should_block(
                &state,
                HyperscanRule::ReverseShell
            )
        );
    }

    #[test]
    fn should_not_block_for_discovery_only() {

        let mut state =
            empty_state();

        state.total = 100.0;

        state.seen_classes.insert(
            TechniqueClass::Recon
        );

        assert!(
            !should_block(
                &state,
                HyperscanRule::Discovery
            )
        );
    }

    #[test]
    fn should_block_high_score_exec_c2() {

        let mut state =
            empty_state();

        state.total = 80.0;

        state.seen_classes.insert(
            TechniqueClass::Execution
        );

        state.seen_classes.insert(
            TechniqueClass::CommandAndControl
        );

        assert!(
            should_block(
                &state,
                HyperscanRule::PayloadExecution
            )
        );
    }

    // ----------------------------------------------------------
    // WINDOW RESET
    // ----------------------------------------------------------

    #[test]
    fn expired_state_is_reset() {

        let mut state =
            empty_state();

        state.total = 80.0;

        state.seen_classes.insert(
            TechniqueClass::Execution
        );

        state.last_seen =
            Instant::now()
                - HYPERSCAN_CORRELATION_WINDOW
                - Duration::from_secs(1);

        reset_if_expired(&mut state);

        assert_eq!(
            state.total,
            0.0
        );

        assert!(
            state.seen_classes.is_empty()
        );

        assert!(
            state.rule_hits.is_empty()
        );
    }
}