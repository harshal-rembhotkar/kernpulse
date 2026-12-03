use anyhow::{Context, Result};
use aya_build::{Package, Toolchain};

fn main() -> Result<()> {
    let ebpf_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernpulse-ebpf")
        .canonicalize()
        .context("failed to locate kernpulse-ebpf crate")?;

    let ebpf_dir_str = ebpf_dir
        .to_str()
        .context("kernpulse-ebpf path is not valid UTF-8")?;

    let ebpf_package = Package {
        name: "kernpulse-ebpf",
        root_dir: ebpf_dir_str,
        no_default_features: false,
        features: &[],
    };

    aya_build::build_ebpf([ebpf_package], Toolchain::Nightly)
        .context("failed to compile kernpulse-ebpf via aya-build")?;

    Ok(())
}
