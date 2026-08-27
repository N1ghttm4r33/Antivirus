# 🛡️ Antivirus eBPF Security Framework

Sistema de defesa multicamadas para Linux que usa **eBPF** (via framework [aya](https://aya-rs.dev)) para inspecionar rede e eventos de segurança **no kernel**, e um pipeline de actors em **Rust (tokio)** no userspace para detecção, scoring e resposta. Escrito 100% em Rust — kernel e userspace.

## ✨ Arquitetura

```
┌─────────────────────────── KERNEL (eBPF) ───────────────────────────┐
│  xdp_firewall        → firewall no fast-path (BloomFilter BLOCKLIST)│
│  24 LSM hooks        → bprm_check_security, file_open, mmap_file,   │
│    (BTF)               socket_*, inode_*, task_kill, bpf, ...       │
│  2 tracepoints       → sys_enter_execve, sched_process_exit         │
│  Rings: NET_EVENTS (16MB) · LSM_EVENTS (16MB) · DROP_COUNTS (per-CPU)│
│  Maps:  AGENT_PID (self-defense) · SIGNAL_ENABLED · BLOCKLIST        │
│         FLOW_BLOCK · EXEC_DECISION_MAP                              │
└──────────────────────────────┬──────────────────────────────────────┘
                               │ ringbuf (mmap)
┌────────────────────────── USERSPACE (tokio) ────────────────────────┐
│ net_reader ──► net_scan_actor (engine de regex, 40+ regras) ─┐      │
│ lsm_reader ──► hash_actor (ClamAV .hdb/.mdb/.hsb)            ├─► decision_engine
│                  elif_actor (certificados CSCB)              │        │
│                  yara_actor (YARA-X, on-demand) ─────────────┘   blocklist_actor
│ threat_engine (scoring) · posture_scanner · binary_analysis      (Bloom no kernel)
└─────────────────────────────────────────────────────────────────────┘
```

## 🧩 Componentes (Cargo Workspace)

| Crate | Camada | Descrição |
|---|---|---|
| `antivirus-ebpf` | Kernel (eBPF) | `xdp_firewall`, 24 hooks LSM (BTF), tracepoints de exec/saída de processo, maps e rings. |
| `antivirus` | Userspace | Carrega o eBPF e roda os actors: leitores de ring, scan engine, hash/YARA/ELiF, decision engine, blocklist, postura. |
| `antivirus-common` | Compartilhado | Structs compartilhados (LsmEventBin, NetEvent, FlowKey, bindings). |

## 🔍 Detecção
- **Rede (XDP + ring NET):** bloqueio de IP via BloomFilter (AbuseIPDB), reputação de IP (variância de TTL, bursts, port scan), bloqueio fino por fluxo (`FLOW_BLOCK`), detecção de DNS malicioso (URLhaus → BloomFilter), fingerprint TLS **JA3** para C2.
- **Payload (net_scan_actor):** engine de regex (`regex::bytes::RegexSet`) com 40+ regras — reverse shell, command injection, web attack/SQLi, crypto mining, CVEs (Log4Shell, Shellshock, Spring4Shell), destruição de disco — com correlação de score por fluxo (janela de 300s) e deduplicação de offset.
- **Arquivos/LSM:** hashing de arquivos contra base **ClamAV** (.hdb/.mdb/.hsb), varredura **YARA-X** (carregada on-demand, com timeout configurável), análise binária com **LIEF** (ELF/PE: seções RWX, packing, imports suspeitos), scan de memória por entropia.
- **Integridade:** certificados roubados (**CSCB**) via thumbprint SHA-256; ELiF events.
- **Postura:** varredura periódica (5 min) de unidades systemd suspeitas, cron, lockdown de kernel, com severidades CRITICAL/WARNING/INFO.
- **Resposta:** `decision_engine` decide `BlockIP` / `KillProcess`, persiste decisões em disco e as restaura no boot; `bpf_send_signal` opcional para containment no kernel.
- **Self-defense:** o PID do agente é registrado em `AGENT_PID` e os hooks eBPF ignoram/protegem o próprio antivírus.

## ⚡ Resposta no kernel (síncrona, sem round-trip)

Ações aplicadas **dentro do hook eBPF**, antes do dano — o userspace só recebe o alerta/auditoria:

- **Anti-wipe (MEMZ-like):** com `features.block_dev_write = true` na config, o hook `file_open` nega com `-EACCES` qualquer open-para-escrita em **block device** (`dd of=/dev/sda`, `wipefs`, overwrite de MBR). *Fail-open:* default `false` (quebra ferramentas legítimas de disco quando armada) e sempre permite o próprio agente.
- **Quarentena de binário morto (anti-respawn):** quando o `decision_engine` mata um processo, o binário dele entra em `EXEC_DECISION_MAP` com `verdict=deny` (24h, persistido em disco). Qualquer respawn morre **no kernel** em `bprm_check_security` — sem corrida.
- **Watchdog:** se o binário morto tentar renascer ≥2× (eventos `ExecDenied`), o engine escala: mata o **pai** no `PROCESS_TREE`, coloca o binário do pai em deny persistente e emite `🚨 WATCHDOG DETECTADO` — cortando o loop de respawn na origem.
- Métricas correspondentes na linha de métricas: `kernel_dev_blocks`, `kernel_exec_denied`, `respawn_events`.

## 📊 Observabilidade

- Linha única de métricas a cada 10s: `Metrics: net_events=… file_events=… ring_drops_* kernel_dev_blocks=… respawn_events=…`
- Watchdog dos leitores de ring: snapshot mmap (`ring_diag`) detecta anel cheio com cabeça `BUSY` e alerta `STUCK` antes de perda de eventos.
- Diagnóstico detalhado de ring (`*_RING_DIAG`, `*_READER_DIAG`) e log de boot em nível `debug` — ative com `RUST_LOG=debug`.

## 🛠 Pré-requisitos

1. stable rust toolchain: `rustup toolchain install stable`
2. nightly com rust-src: `rustup toolchain install nightly --component rust-src`
3. bpf-linker: `cargo install bpf-linker`
4. (cross-compile) target musl + LLVM + toolchain C

## 🚀 Build & Run

```shell
cargo build --release -p antivirus
sudo ./target/release/antivirus --iface wlp3s0 [--config caminho/av.toml]
```

Ou via cargo com runner:

```shell
cargo run --release --config 'target."cfg(all())".runner="sudo -E"'
```

> O carregamento de eBPF/LSM exige root (`CAP_BPF`, `CAP_PERFMON`/`CAP_SYS_ADMIN`).

## 🧹 Desanexo

Os programas eBPF (XDP + LSM + tracepoints) ficam ativos enquanto o processo host vive. Ao finalizar (Ctrl+C), a aya desanexa e descarrega tudo automaticamente.

## 📁 Bases de dados (opcionais — modo degradado se ausentes)

`data/abuseipdb-s100-30d.ipv4`, `data/urls.txt` (URLhaus), `data/cscb.csv`, `data/main/*.hdb|mdb|hsb`, `data/daily/*`.
