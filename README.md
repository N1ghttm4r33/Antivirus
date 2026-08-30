# 🛡️ Antivirus eBPF Security Framework

Sistema de defesa multicamadas para Linux que usa **eBPF** (via framework [aya](https://aya-rs.dev)) para inspecionar rede e eventos de segurança **no kernel**, e um pipeline de actors em **Rust (tokio)** no userspace para detecção, scoring e resposta. Escrito 100% em Rust — kernel e userspace.

> ⚠️ **STATUS: EM DESENVOLVIMENTO / EXPERIMENTAL — NÃO CONFIÁVEL EM PRODUÇÃO.**
> Este projeto é uma prova de conceito ativa. Ele pode produzir **falsos positivos** (matar/negar processos legítimos) e **falsos negativos** (deixar passar malware). A API, a política default e o formato de estado **mudam sem aviso**. **Não** use em máquina de produção, não exponha a dados sensíveis e **não** confie nele como única camada de defesa. Os hashes de assinatura não substituem EDR/AV consolidado; o containment agressivo (`[policy] kill_*`) **quebra aplicações reais** (Firefox, JVMs, GPU/llvmpipe, debuggers) — já corrigimos alguns (ex.: GPU `/dev/dri` já não é escalation), mas outros casos podem surgir. Teste apenas em VM/lab/CTF.

## ✨ Arquitetura

```
┌─────────────────────────── KERNEL (eBPF) ───────────────────────────┐
│  xdp_firewall        → firewall no fast-path (BloomFilter BLOCKLIST)│
│  24 LSM hooks        → bprm_check_security, file_open, mmap_file,   │
│    (BTF)               socket_*, inode_*, task_kill, bpf, ...       │
│  2 tracepoints       → sys_enter_execve, sched_process_exit         │
│  Rings: NET_EVENTS (16MB) · LSM_EVENTS (16MB) · DROP_COUNTS (per-CPU)│
│  Maps:  AGENT_PID (self-defense) · SIGNAL_ENABLED (capacidade)       │
│         POLICY_FLAGS (heurísticas) · TRUSTED_EXEC (isenção JIT)      │
│         TRUST_CANARY (anti-tamper) · SUSPICIOUS_PORTS (C2 data-driven)│
│         BLOCKLIST · FLOW_BLOCK · EXEC_DECISION_MAP                   │
└──────────────────────────────┬──────────────────────────────────────┘
                               │ ringbuf (mmap)
┌────────────────────────── USERSPACE (tokio) ────────────────────────┐
│ net_reader ──► net_scan_actor (engine de regex, 40+ regras) ─┐      │
│ lsm_reader ──► hash_actor (ClamAV .hdb/.mdb/.hsb)            ├─► decision_engine
│                  elif_actor (certificados CSCB)              │        │
│                  yara_actor (YARA-X, on-demand) ─────────────┘   blocklist_actor
│ periodic_scan (re-análise periódica/aleatória de bins)            (Bloom no kernel)
│ identity_protector + reputation (confiança dinâmica,             │
│   TRUSTED_EXEC p/ isenção de JIT) · threat_engine (scoring)      │
│ secure_open (openat2 anti-TOCTOU/symlink-swap) · prefilter        │
│ posture_scanner · binary_analysis                                │
└─────────────────────────────────────────────────────────────────────┘
```

## 🧩 Componentes (Cargo Workspace)

| Crate | Camada | Descrição |
|---|---|---|
| `antivirus-ebpf` | Kernel (eBPF) | `xdp_firewall`, 24 hooks LSM (BTF), tracepoints de exec/saída de processo, maps e rings. |
| `antivirus` | Userspace | Carrega o eBPF e roda os actors: leitores de ring, scan engine, hash/YARA/ELiF, decision engine, blocklist, postura. |
| `antivirus-common` | Compartilhado | Structs compartilhados (LsmEventBin, NetEvent, FlowKey, bindings) e constantes de política (`POLICY_KILL_*`). |

## 🔍 Detecção
- **Rede (XDP + ring NET):** bloqueio de IP via BloomFilter (AbuseIPDB), reputação de IP (variância de TTL, bursts, port scan), bloqueio fino por fluxo (`FLOW_BLOCK`), detecção de DNS malicioso (URLhaus → BloomFilter), fingerprint TLS **JA3** para C2, e **cobertura não-IPv4**: análise de **IPv6** (port-scan TCP, ICMPv6 redirect `REASON_ICMPV6_REDIRECT`, payload grande/malformado), **ARP** com correlator de **spoofing de MAC/IP** no userspace (um mesmo IP anunciado por MACs divergentes → alerta `ArpSpoof`), além de UDP/ICMPv6 heurísticas. Limitação honesta: a **blocagem de endereço** (BLOCKLIST/TEMP_BLOCK/FLOW_BLOCK) é IPv4-`u32`; para IPv6 hoje entregamos **análise + visibilidade** (carrega `src_ip6` de 128-bit no evento), não bloco por endereço.
- **Payload (net_scan_actor):** engine de regex (`regex::bytes::RegexSet`) com 40+ regras — reverse shell, command injection, web attack/SQLi, crypto mining, CVEs (Log4Shell, Shellshock, Spring4Shell), destruição de disco — com correlação de score por fluxo (janela de 300s) e deduplicação de offset.
- **Arquivos/LSM:** hashing de arquivos contra base **ClamAV** (.hdb/.mdb/.hsb), varredura **YARA-X** (carregada on-demand, com timeout configurável), análise binária com **LIEF** (ELF/PE: seções RWX, packing, imports suspeitos), scan de memória por entropia.
- **Integridade:** certificados roubados (**CSCB**) via thumbprint SHA-256; ELiF events.
- **Postura:** varredura periódica (5 min) de unidades systemd suspeitas, cron, lockdown de kernel, com severidades CRITICAL/WARNING/INFO.
- **Confiança dinâmica de identidade (identity_protector + reputation):** o acesso a dados sensíveis (browser/crypto/sessão/hardware) não depende de listas fixas de nomes de processo. A decisão é derivada em runtime: **dono do dado** (UID do path == UID do processo; acesso cruzado entre usuários é bloqueado), **legitimidade do binário** (package-owned íntegro via dpkg/pacman/rpm, allowlist por hash SHA-256, path de sistema, build-id ELF como bônus), **baseline comportamental** (binário do próprio dono sobe de `Probation` para `Trusted` só após múltiplas sessões — grace mínimo configurável, default **7 dias** via `[trust].grace_hours` — sem taint; tocar 3+ categorias sensíveis em janela curta marca taint) e **confiança por ancestralidade** (filhos de processo confiável — como `Web Content`/`DOM Worker`/`Isolated Web Co` do Firefox — herdam a confiança via mapa `TRUSTED_PID`, resolvendo o caso de processos forkados que nunca geram evento de exec). O acesso via `/dev/dri` (GPU de renderização) **não** é mais escalado como hardware sensível — corrige um falso positivo em que o Firefox/GPU era marcado por uso legítimo. Um navegador/app novo instalado por qualquer método funciona sem recompilar e sem editar config; o `classify_sensitive_path` é apenas classificador de auditoria, não portão.
- **Persistência durável (redb):** decisões (`DenyExec`/`AllowExec`/`BlockIP`/`BlockFlow`), reputação de binários e sessões de usuário são persistidos em `/var/lib/antivirus/state.redb` (KV embutido, ACID, crash-safe). No boot, o agente hidrata o estado: a "grace" de 72h não mais zera a cada reinício, e binários confiáveis voltam a ser instantaneamente. O `decisions.log` em JSON-Lines foi removido (falhava silenciosamente com ENOENT). Configuração em `[store]`.
- **Self-defense (anti-tamper):** o PID do agente é registrado em `AGENT_PID` e os hooks eBPF ignoram/protegem o próprio antivírus. Complementarmente, `self_defense.rs` endurece o processo: `PR_SET_DUMPABLE=0` (impede leitura de `/proc/<pid>/mem` por core-dump/ptrace e vazamento de estado em memória), watchdog de `TracerPid` (alerta se algo conseguiu se anexar via ptrace), e **canário eBPF** (`TRUST_CANARY`): sentinelas `0xC0FFEE` plantadas num mapa dedicado são verificadas periodicamente — se um adversário com `CAP_BPF` alterar/zerar a política nos maps, o watchdog detecta, restaura e alerta. Filosofia: *se não foi removido pelo próprio usuário, nada deve conseguir remover/desarmar o agente* — mas nenhuma defesa userland é imune a um root legítimo; o objetivo é reduzir a superfície e avisar cedo.
- **Pré-filtragem sempre-ativa (`prefilter.rs`):** antes de análises caras (LIEF/ELiF, YARA) e do hashing de arquivos grandes, uma amostra barata (~64KB) é lida e produz sinais: formato (ELF/PE/Mach-O/script), **entropia de Shannon**, densidade de NULs, detecção de packer (UPX) e sanidade de arquitetura ELF. Isso roteia só arquivos ELF para o analisador estrutural (economiza CPU em binários que a LIEF não entende) e alimenta o gate de confiança com heurísticas de compactação/packing *antes* do YARA confirmar.
- **Re-análise periódica/aleatória (`periodic_scan.rs`):** o pipeline normal (hash → ELiF → YARA) roda na 1ª execução por sessão, e o YARA só dispara com score ELiF suspeito — deixando bins "em processo de verificação / não-verificados" sem cobertura completa e os trusteds sem re-checagem. Este actor cobre as duas lacunas **sem depender de score**:
  - **Periodicamente** (default 60s), varre `/proc/*/exe`, filtra bins **não-verificados / em processo** (via `is_owned`, lookup barato) e sorteia um subconjunto aleatório por ciclo, reencaminhando cada um ao hash de assinatura, ELiF e YARA.
  - **Uma vez por dia** (default 24h), faz varredura **completa incluindo os trusteds/pacote-verificado**, revalidando o checksum (`verify`) e re-rodando hash/ELiF/YARA para detectar **troca de binário (tampering) mesmo em binários já confiados**.
  - Config em `[scan]` (`periodic_enabled`, `periodic_secs`, `sample_per_cycle`, `daily_secs`).
- **Abertura segura anti-TOCTOU (`secure_open.rs`):** todas as leituras de arquivo sujeitas a manipulação (hash, YARA, ELiF, prefilter, `verify` de checksum e dono por `openat2`) passam por `openat2(2)` com `RESOLVE_NO_SYMLINKS` (+ `RESOLVE_BENEATH` para paths relativos), recusando **qualquer symlink/escape** — mitigando o **symlink swap / TOCTOU** em que o path é trocado entre a checagem e o uso. Path recusado gera evento `SymlinkEscape` (suspeito) em vez de seguir silenciosamente. Kernel < 5.6 cai para `open(O_NOFOLLOW)` degradado com aviso único.

## ⚡ Resposta no kernel (síncrona, sem round-trip)

O enforcement síncrono é organizado em **três camadas separadas**:

1. **CAPACIDADE — `features.bpf_signal`** (default `true`): habilita o helper `bpf_send_signal`/retornos de deny no kernel. **Sozinha não ativa heurística nenhuma** — é só o interruptor geral do containment (inclui o anti-respawn por `EXEC_DECISION_MAP`, que é decisão *informada* do userspace).
2. **POLÍTICA — seção `[policy]` da config → map `POLICY_FLAGS`**: cada heurística de enforcement tem um bit individual. **Todas default OFF** (= observar e **emitir evento** ao userspace). O `kill_all` liga todas de uma vez para lab/CTF e o agente loga um warning explícito ao armar.
3. **DECISÃO INFORMADA — `TRUSTED_EXEC` + threat_engine**: o `hash_actor` alimenta o map `TRUSTED_EXEC` (ExecKey → confiável) com binários de pacote verificado (dpkg/pacman/rpm íntegros). Os hooks de RWX consultam esse mapa: **JITs legítimos (V8/Electron, JVM, Mesa/llvmpipe) nunca são punidos**. Binários não-verificados geram `RwxAttempt`/`MemfdExec` e o threat_engine pontua com contexto — kill/deny só com evidência acumulada (o deny entra no `EXEC_DECISION_MAP` e o respawn morre no kernel: *analisa agora, executa a sentença na próxima execução*).

Heurísticas gated pela política (todas reportam antes de agir; o kill **nunca** é silencioso):

- **RWX (`mmap_file`/`file_mprotect`):** RWX de binário **não-verificado** é observado (evento `R` com exec_key e flag de negação). Só nega/kill com `policy.kill_rwx = true` — e **mesmo armado, binário em `TRUSTED_EXEC` passa sempre**. *Por isso o default importa:* RWX é o mecanismo de todo JIT legítimo; com a heurística cega armada, Firefox/Stremio/ZapZap/Bruno/terminais GPU/JVM eram mortos silenciosamente pelo llvmpipe/SwiftShader.
- **memfd exec (`bprm_check_security`):** execução via memfd+fexecve é sempre reportada (evento `F`, T1651); só nega com `policy.kill_memfd = true`. Tooling legítimo (containers, process-substitution, lançadores como o Firefox) é afetado quando armada.
- **ptrace (`ptrace_access_check`):** tentativas de não-root são reportadas (evento `Q`, T1055); só nega com `policy.kill_ptrace = true` (quebra debuggers/profilers quando armada).
- **Portas C2 (`socket_connect` + `socket_bind`):** connect/bind para portas suspeitas são reportados (evento `J` com IP+porta); só negam com `policy.kill_c2_ports = true` (portas têm usos legítimos — adb 5555, jupyter 8888). A lista é **data-driven** (`[policy].suspicious_ports` na config → map eBPF `SUSPICIOUS_PORTS`), não mais hardcoded no kernel: dá para cobrir qualquer porta adicionando-a na config, sem recompilar o eBPF.
- **Anti-wipe (MEMZ-like):** com `features.block_dev_write = true`, o hook `file_open` nega com `-EACCES` qualquer open-para-escrita em **block device** (`dd of=/dev/sda`, `wipefs`). Mantida sempre disponível por ser específica demais para gerar falso positivo em uso normal (ferramentas de disco legítimas são impactadas; avalie antes de armar).
- **Quarentena de binário morto (anti-respawn):** quando o `decision_engine` mata um processo, o binário dele entra em `EXEC_DECISION_MAP` com `verdict=deny` (24h, persistido em disco). Qualquer respawn morre **no kernel** em `bprm_check_security` — sem corrida. Essa é a "decisão informada" e **não** depende dos flags `[policy]` (depende apenas de `bpf_signal`).
- **Watchdog:** se o binário morto tentar renascer ≥2× (eventos `ExecDenied`), o engine escala: mata o **pai** no `PROCESS_TREE`, coloca o binário do pai em deny persistente e emite `🚨 WATCHDOG DETECTADO` — cortando o loop de respawn na origem.
- Métricas correspondentes na linha de métricas: `kernel_dev_blocks`, `kernel_exec_denied`, `respawn_events`, `kernel_rwx`, `kernel_memfd`, `kernel_ptrace`, `kernel_c2_ports`.

Exemplo de config — modo padrão recomendado (observar; containment por decisão ativo):

```toml
[features]
bpf_signal = true
block_dev_write = true

[policy]            # tudo OFF = apenas observar e reportar
kill_rwx = false
kill_memfd = false
kill_ptrace = false
kill_c2_ports = false
kill_all = false

[store]             # persistência durável (redb)
enabled = true
path = "/var/lib/antivirus/state.redb"
flush_secs = 30     # intervalo de flush da reputação

[trust]             # confiança de binários
grace_hours = 168   # grace da reputação antes de promover (7 dias)

[scan]              # re-análise periódica/aleatória de bins
periodic_enabled = true
periodic_secs = 60  # amostragem aleatória dos não-verificados
sample_per_cycle = 8
daily_secs = 86400  # varredura completa diária (inclui trusteds)
```

Modo agressivo (lab/CTF, quebra JIT desktop conscientemente):

```toml
[features]
bpf_signal = true
block_dev_write = true

[policy]
kill_all = true     # liga todas as heurísticas de uma vez
```

Veja `config.toml.example` para a referência completa de campos.

## 📊 Observabilidade

- Linha única de métricas a cada 10s: `Metrics: net_events=… file_events=… ring_drops_* kernel_dev_blocks=… respawn_events=… kernel_rwx=… kernel_memfd=… kernel_ptrace=… kernel_c2_ports=…`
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

## 🚦 Deploy via systemd

Há um unit de referência em `deploy/antivirus.service` (experimental). Ele roda o agente como serviço com `Restart=always` + `RestartSec=2` e `WatchdogSec=30` (resiliência a `kill -9`), prioridade `OOMScoreAdjust=-900`, `ProtectSystem=strict`, `ProtectHome=true`, `RestrictAddressFamilies=AF_UNIX AF_NETLINK` e `CapabilityBoundingSet` **sem `CAP_KILL`**. **Nota:** `MemoryDenyWriteExecute` e `SystemCallFilter=~@privileged` **foram deliberadamente deixados fora** — quebram o carregamento do eBPF (syscall `bpf`) e o JIT do hyperscan.

```shell
# Ajuste ExecStart/WorkingDirectory para o caminho absoluto do binário e copie:
sudo cp deploy/antivirus.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now antivirus
```

> ⚠️ Não há **pinning de links LSM** (a aya 0.14 — a mais recente publicada — não suporta re-adotar um `FdLink` de LSM após a morte do processo; `Lsm::from_pin` só existe no `main` não lançado). Ou seja: o unit sobrevive a `kill -9` do **processo**, mas se o **kernel** derrubar o hook (ex. driver/LSM carregado de novo), o link morre com o nosso processo. A resiliência atual é `Restart=always` + re-população de estado do redb no boot; pinning **de maps** não é usado neste ponto.

## 🧹 Desanexo

Os programas eBPF (XDP + LSM + tracepoints) ficam ativos enquanto o processo host vive. Ao finalizar (Ctrl+C), a aya desanexa e descarrega tudo automaticamente.

## 📁 Bases de dados (opcionais — modo degradado se ausentes)

`data/abuseipdb-s100-30d.ipv4`, `data/urls.txt` (URLhaus), `data/cscb.csv`, `data/main/*.hdb|mdb|hsb`, `data/daily/*`.

## 🔏 Integridade das fontes de dados (assinatura ed25519)

O agente carrega `config.toml`, as blocklists (`data/abuseipdb-*.ipv4`, `data/urls.txt`, `data/cscb.csv`) e as regras YARA apenas após validar uma **assinatura ed25519** contra uma **chave pública embutida no binário** (`antivirus/src/integrity_pubkey.hex`). Isso impede adulteração silenciosa dessas fontes por um atacante com escrita no disco.

### Pipeline de release (como assinar)

1. **Gerar o par de chaves** (uma única vez; a PRIVADA **nunca** entra no repo):
   ```shell
   cargo build --release -p antivirus-signer
   ./target/release/antivirus-signer keygen --output ~/.config/antivirus/sign.key
   ```
   O stdout imprime a **chave pública** (hex). Ela deve ir para `antivirus/src/integrity_pubkey.hex` (embutida no binário via `include_str!`). Guarde a privada fora do repositório e protegida (permissões `0600`).

2. **Assinar cada fonte** no momento do release, **junto** do arquivo distribuído:
   ```shell
   ./target/release/antivirus-signer sign data/abuseipdb-s100-30d.ipv4 ~/.config/antivirus/sign.key
   ./target/release/antivirus-signer sign data/urls.txt        ~/.config/antivirus/sign.key
   ./target/release/antivirus-signer sign data/cscb.csv        ~/.config/antivirus/sign.key
   ./target/release/antivirus-signer sign data/packers.yarc    ~/.config/antivirus/sign.key   # ou seu rules.compiled
   ```
   Cada comando gera `<arquivo>.sig` (64 bytes) ao lado do arquivo. **Distribua `.data + .sig` juntos** — o agente procura `<arquivo>.sig` no mesmo diretório.

   > A assinatura cobre os **bytes exatos** do arquivo. Se o arquivo for regenerado/alterado, re-assine — a antiga `.sig` invalida.

3. **Configurar a política** em `config.toml`:
   ```toml
   [integrity]
   mode = "degraded"   # "strict" | "degraded"
   ```
   - `strict`: fonte sem/assinatura inválida → **recusa carregar** e loga erro crítico.
   - `degraded`: carrega mas loga warning (sem garantia).

4. **Reconstruir o binário** após trocar a chave pública embutida (a chave nova só vale em builds novos).

### Notas

- O próprio `config.toml` é **sempre** verificado em modo `degraded` (bootstrap): o `[integrity].mode` mora dentro do próprio arquivo, então o agente não pode recusar lê-lo antes de conhecer o modo. O modo lido passa a governar blocklists/YARA.
- A chave privada é de titularidade única/offline (sem Sigstore/OIDC por enquanto). A verificação fica isolada em `antivirus/src/integrity.rs` (fachada única), então dá para trocar o signer/verificador (ex.: `cosign`/Sigstore) no futuro **sem** reescrever os pontos de carga.
- No commit default `data/` é ignorada pelo `.gitignore`; assine no pipeline de release (CI/CD) a partir das fontes verificadas, não no repositório.

