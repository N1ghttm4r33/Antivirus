# 🛡️ Antivirus eBPF Security Framework

O Antivirus eBPF Security Framework é um projeto de segurança avançado que utiliza o eBPF (extended Berkeley Packet Filter) para implementar um sistema de defesa multicamadas diretamente no kernel Linux. Ele combina um firewall de rede (XDP) de alto desempenho com um módulo de monitoramento de segurança do sistema (LSM), permitindo detecção e mitigação de ameaças com latência mínima.

## ✨ Características Principais

    XDP-Powered Firewall: Implanta lógica de firewall no fast-path de rede, antes que os pacotes cheguem à pilha TCP/IP do kernel.

        Bloqueio de IP: Utiliza Bloom Filters para bloquear instantaneamente IPs maliciosos carregados de fontes como o AbuseIPDB.

        Análise de Comportamento: Implementa um sistema de Reputação de IP para detectar spoofing (variância de TTL), ataques de DDoS (bursts de pacotes) e Port Scanning.

    LSM Security Monitor: Hooks (pontos de engate) de segurança no kernel para monitorar eventos críticos do sistema.

        Execução de Binários: Rastreia a execução de novos programas (bprm_check_security).

        Acesso a Arquivos: Monitora a abertura de arquivos (file_open).

    Detecção de Malware/Ameaças (Userspace): Envio de payloads e caminhos de arquivos para o userspace para análise aprofundada usando Yara-X (implementação de alta performance do Yara).

    Arquitetura Full-Stack Rust: eBPF e código userspace escritos em Rust, utilizando a framework aya para tooling e carregamento.

## 🚀 Estrutura do Projeto

O projeto é configurado como um Cargo Workspace para separar claramente os componentes de userspace e kernel:

Componente,Tipo,Descrição
antivirus-ebpf,Kernel (eBPF),"Contém os programas xdp_firewall, check_security, e file_open. Lida com o processamento de pacotes e eventos de segurança."
antivirus,Userspace (Host),"A aplicação Rust que carrega os programas eBPF, injeta a BLOCKLIST e roda o scanner Yara-X contra os eventos de segurança recebidos."
antivirus-common,Shared,"Contém structs e tipos de dados compartilhados (ex: LsmEventBin, PacketEvent, ReputationScore) usados pelo eBPF e pelo userspace."

## Prerequisites

1. stable rust toolchains: `rustup toolchain install stable`
1. nightly rust toolchains: `rustup toolchain install nightly --component rust-src`
1. (if cross-compiling) rustup target: `rustup target add ${ARCH}-unknown-linux-musl`
1. (if cross-compiling) LLVM: (e.g.) `brew install llvm` (on macOS)
1. (if cross-compiling) C toolchain: (e.g.) [`brew install filosottile/musl-cross/musl-cross`](https://github.com/FiloSottile/homebrew-musl-cross) (on macOS)
1. bpf-linker: `cargo install bpf-linker` (`--no-default-features` on macOS)

## Build & Run

Use `cargo build`, `cargo check`, etc. as normal. Run your program with:

```shell
cargo run --release --config 'target."cfg(all())".runner="sudo -E"'
```

Cargo build scripts are used to automatically build the eBPF correctly and include it in the
program.

## Cross-compiling on macOS

Cross compilation should work on both Intel and Apple Silicon Macs.

```shell
CC=${ARCH}-linux-musl-gcc cargo build --package antivirus --release \
  --target=${ARCH}-unknown-linux-musl \
  --config=target.${ARCH}-unknown-linux-musl.linker=\"${ARCH}-linux-musl-gcc\"
```
The cross-compiled program `target/${ARCH}-unknown-linux-musl/release/antivirus` can be
copied to a Linux server or VM and run there.

# 🛑 Como Desanexar e Finalizar

O programa eBPF (xdp_firewall e os hooks LSM) permanecerá ativo no kernel enquanto o processo host (antivirus) estiver em execução. Ao finalizar o processo host normalmente (ex: Ctrl+C ou término do programa), a library aya garante que os programas eBPF sejam automaticamente desanexados e descarregados do kernel, limpando o sistema.