use anyhow::{anyhow, Context as _};
use aya_build::{Package, Toolchain};
use cargo_metadata::MetadataCommand;

fn main() -> anyhow::Result<()> {
    let metadata = MetadataCommand::new()
        .no_deps()
        .exec()
        .context("MetadataCommand::exec")?;

    let ebpf_package = metadata
        .packages
        .iter()
        .find(|pkg| pkg.name == "antivirus-ebpf")
        .ok_or_else(|| anyhow!("antivirus-ebpf package not found"))?;

    let root_dir = ebpf_package
        .manifest_path
        .parent()
        .context("antivirus-ebpf manifest has no parent directory")?
        .to_string();

    let ebpf_package = Package {
        name: "antivirus-ebpf",
        root_dir: Box::leak(root_dir.into_boxed_str()),
        no_default_features: false,
        features: &[],
    };

    aya_build::build_ebpf([ebpf_package], Toolchain::Nightly)
}
