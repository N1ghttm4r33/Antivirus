use std::collections::HashSet;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, Hash, Eq, PartialEq)]
pub enum TechniqueCategory {
    Execution,           // Execução de código malicioso
    CommandAndControl,   // C2, beacons, exfiltração
    Persistence,         // Backdoors, cron, systemd
    LateralMovement,     // SSH tunneling, pivoting
    Reconnaissance,      // Scanning, enumeration
    DataTheft,           // Crypto wallets, SSH keys
    Rootkit,             // Kernel modules, eBPF abuse
    Ransomware,          // File encryption, mass deletion
    AntiAnalysis,        // VM detection, debugging
}

#[derive(Debug, Clone, Copy)]
pub enum Confidence {
    Low = 1,
    Medium = 2,
    High = 3,
}

#[derive(Debug, Clone)]
pub struct TechniqueScore {
    pub category: TechniqueCategory,
    pub base_score: f64,
    pub confidence: Confidence,
    pub context_multiplier: f64,
    pub correlation_bonus: f64,
    pub decay_factor: f64,
}

impl TechniqueScore {
    pub fn calculate(&self) -> f64 {
        let base = self.base_score;
        let confidence_mult = self.confidence as u32 as f64;
        let context = self.context_multiplier;
        let correlation = self.correlation_bonus;
        let decay = self.decay_factor;

        // Fórmula: base * confidence * context * (1 + correlation) * decay
        let raw = base * confidence_mult * context * (1.0 + correlation) * decay;

        // Clamp entre 0 e 100
        raw.clamp(0.0, 100.0)
    }
}

#[derive(Debug, Clone)]
pub struct CorrelationContext {
    pub seen_categories: HashSet<TechniqueCategory>,
    pub seen_techniques: HashSet<String>,
    pub event_count: u32,
    pub time_window: Duration,
    pub first_seen: Instant,
    pub last_seen: Instant,
}

impl CorrelationContext {
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            seen_categories: HashSet::new(),
            seen_techniques: HashSet::new(),
            event_count: 0,
            time_window: Duration::ZERO,
            first_seen: now,
            last_seen: now,
        }
    }

    pub fn update(&mut self, category: TechniqueCategory, technique: &str) {
        self.seen_categories.insert(category);
        self.seen_techniques.insert(technique.to_string());
        self.event_count += 1;
        self.last_seen = Instant::now();
        self.time_window = self.last_seen.duration_since(self.first_seen);
    }

    pub fn correlation_bonus(&self) -> f64 {
        let mut bonus = 1.0;

        // Mais categorias = mais suspeito
        bonus += self.seen_categories.len() as f64 * 0.15;

        // Muitas técnicas em pouco tempo =alta correlação
        if self.time_window < Duration::from_secs(60) && self.event_count >= 3 {
            bonus += 0.5;
        }

        // Combinações perigosas
        if self.seen_categories.contains(&TechniqueCategory::Execution)
            && self.seen_categories.contains(&TechniqueCategory::Persistence)
        {
            bonus += 0.4;
        }

        if self.seen_categories.contains(&TechniqueCategory::Execution)
            && self.seen_categories.contains(&TechniqueCategory::CommandAndControl)
        {
            bonus += 0.6;
        }

        if self.seen_categories.contains(&TechniqueCategory::DataTheft)
            && self.seen_categories.contains(&TechniqueCategory::CommandAndControl)
        {
            bonus += 0.5;
        }

        bonus
    }

    pub fn decay(&self) -> f64 {
        // Decaimento baseado em tempo
        let elapsed = self.last_seen.elapsed().as_secs_f64();
        let half_life = 300.0; // 5 minutos

        let lambda = 0.5_f64.powf(elapsed / half_life);

        // Se tem muitas categorias, decai mais devagar
        if self.seen_categories.len() >= 3 {
            lambda * 1.2
        } else {
            lambda
        }
    }
}

#[derive(Debug, Clone)]
pub struct ThreatScoreCalculator {
    pub category: TechniqueCategory,
    pub confidence: Confidence,
    pub technique_name: String,
    pub context: CorrelationContext,
}

impl ThreatScoreCalculator {
    pub fn new(category: TechniqueCategory, confidence: Confidence, technique: &str) -> Self {
        Self {
            category,
            confidence,
            technique_name: technique.to_string(),
            context: CorrelationContext::new(),
        }
    }

    pub fn with_context(mut self, category: TechniqueCategory) -> Self {
        self.context.update(category, &self.technique_name);
        self
    }

    pub fn calculate(&self) -> f64 {
        // Base score por categoria
        let base_score = match self.category {
            TechniqueCategory::Execution => 35.0,
            TechniqueCategory::CommandAndControl => 45.0,
            TechniqueCategory::Persistence => 30.0,
            TechniqueCategory::LateralMovement => 40.0,
            TechniqueCategory::Reconnaissance => 15.0,
            TechniqueCategory::DataTheft => 50.0,
            TechniqueCategory::Rootkit => 60.0,
            TechniqueCategory::Ransomware => 80.0,
            TechniqueCategory::AntiAnalysis => 25.0,
        };

        // Context multiplier baseado no histórico
        let context_mult = match self.context.seen_categories.len() {
            0 => 1.0,
            1 => 1.2,
            2 => 1.5,
            3 => 2.0,
            _ => 2.5,
        };

        let score = TechniqueScore {
            category: self.category,
            base_score,
            confidence: self.confidence,
            context_multiplier: context_mult,
            correlation_bonus: self.context.correlation_bonus(),
            decay_factor: self.context.decay(),
        };

        score.calculate()
    }

    pub fn should_block(&self) -> bool {
        let score = self.calculate();
        score >= 70.0 // Threshold para bloqueio automático
    }

    pub fn should_investigate(&self) -> bool {
        let score = self.calculate();
        score >= 40.0 && score < 70.0
    }
}

// Ações de resposta baseadas em score
#[derive(Debug, Clone, Copy)]
pub enum ResponseAction {
    Monitor,         // Apenas log
    Investigate,     // Coletar mais dados
    BlockProcess,    // Matar processo
    BlockIP(u32),    // Bloquear IP
    FreezeProcess,   // Congelar via cgroups
    QuarantineFile,  // Mover para quarentena
    DenyExec,        // Bloquear execução futura
}

impl ResponseAction {
    pub fn from_score(score: f64, category: TechniqueCategory) -> Self {
        match category {
            TechniqueCategory::Ransomware => {
                if score >= 60.0 {
                    return Self::BlockProcess;
                }
            }
            TechniqueCategory::Rootkit => {
                if score >= 70.0 {
                    return Self::BlockProcess;
                }
            }
            _ => {}
        }

        if score >= 90.0 {
            Self::BlockProcess
        } else if score >= 70.0 {
            Self::FreezeProcess
        } else if score >= 50.0 {
            Self::Investigate
        } else {
            Self::Monitor
        }
    }
}