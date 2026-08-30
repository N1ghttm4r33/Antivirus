# Hardening adicional (defense-in-depth) — fora do código do agente

Complementa o que o agente faz em runtime (`self_defense.rs`, unit do systemd).
Estas medidas são de **boot/host**, não do processo — elevam o custo para um
adversário que queira desarmar/remover o antivírus, mas dependem de boot seguro
e de privilégio administrativo do próprio host.

Filosofia: *se não foi o usuário (legítimo, no host) que removeu, nada deve
conseguir remover* — logo, quanto mais do Mecanismo dentre abaixo estiver ativo,
mais difícil é desarmar. Nenhuma isoladamente é absoluta; use em camadas.

## 1. Linux Lockdown (kernel cmdline)

Lockdown restringe operações privilegiadas de kernel que um eBPF-ou-comprometido
poderia abusar (ex.: carregar módulo de kernel, escrita em /dev/mem, kexec).

- `lockdown=integrity` — impede carregar módulo de kernel e modificar o kernel
  (melhor relação proteção/uso para desktop; permite leitura de dados).
- `lockdown=confidentiality` — o mais forte; impede também leituras de dados.

Como aplicar (GRUB): edite `/etc/default/grub`, em `GRUB_CMDLINE_LINUX_DEFAULT`
adicione `lockdown=integrity`, depois `sudo update-grub`. Aplica no reboot.
(Com **Secure Boot** ativado no UEFI, o lockdown é sempre no nível efetivo.)

## 2. Controle de /sys/fs/bpf (pinning)

O pinning de maps e BPF é persistido em `/sys/fs/bpf` (default `mode=700`, root).

- NÃO torne o diretório world-writable.
- Considere montar com `nodev,noexec,nosuid`.
- Se der liberar, limite quem pode ler/escrever usando o grupo `bpffs`.

## 3. sysctls relacionados a conjuntos de ataque

```
# Limita o uso de ptrace por usuário (anti-tamper em separado do agente)
kernel.yama.ptrace_scope = 1
# Nenhum core dump de suid (e do nosso agente com PR_SET_DUMPABLE=0)
fs.suid_dumpable = 0
# Restringe kptr (endereços de kernel) a root-dumpable
kernel.kptr_restrict = 1
# Protege /proc/kcore
kernel.kcore_restrict = 1
```

Aplique com um drop-in em `/etc/sysctl.d/99-antivirus-hardening.conf`.

## 4. No systemd unit

O `deploy/antivirus.service` já endereça: `CapabilityBoundingSet` sem `CAP_KILL`,
`ProtectSystem=strict`, `ProtectHome=true`, `RestrictAddressFamilies`, `Restart=always`,
`OOMScoreAdjust=-900`, `WatchdogSec`. CUIDADO: **não** adicione `MemoryDenyWriteExecute`
nem `SystemCallFilter=~@privileged` — quebram o carregamento de eBPF (syscall `bpf`) e o
JIT do hyperscan.

## 5. Drop de capabilities do bounding set (opcional, no agente)

O agente suporta `features.cap_drop = true` na config: após carregar o eBPF
(que exige root), ele dropa de forma **permanente** do bounding set as
capabilities irrelevantes (CAP_SYS_BOOT/PTRACE/RAWIO/MODULE/MKNOD/...), mantendo
as necessárias ao eBPF. É irreversível — valide em VM/lab antes.

## 6. Limitações honestas

- O **pinning de link LSM** não é possível com a aya 0.14 (a mais recente
  publicada): `Lsm::from_pin` só existe no `main` não lançado. Um hook LSM
  portanto não é re-adotado após a morte do processo.
- Lockdown/secure boot protegem contra a **remoção**; não substituem a análise.
- Todas estas medidas dependem de o host não estar comprometido em nível de
  UEFI/TCB. Se o atacante tem acesso físico/root ao boot, nenhuma camada de
  usermode é suficiente.
