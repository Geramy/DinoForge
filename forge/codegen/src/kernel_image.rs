use anyhow::{Context, Result};
use forge_manifest::{ArchKind, MachineManifest};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

/// Renders `target/forge/<id>/kernel_image/{Cargo.toml, src/main.rs}`.
pub(crate) fn write_kernel_image(
    manifest: &MachineManifest,
    repo_root: &Path,
    machine_cfg_dir: &Path,
    kernel_image_dir: &Path,
) -> Result<()> {
    let runtime_abi = repo_root.join("runtime/abi");
    let kernel_hal = repo_root.join("kernel/hal");
    let kernel_core = repo_root.join("kernel/core");

    let mut cargo_toml = String::new();
    writeln!(cargo_toml, "[package]")?;
    writeln!(cargo_toml, "name = \"dinoforge-kernel\"")?;
    writeln!(cargo_toml, "version = \"0.1.0\"")?;
    writeln!(cargo_toml, "edition = \"2024\"")?;
    writeln!(cargo_toml)?;
    writeln!(cargo_toml, "[workspace]")?;
    writeln!(cargo_toml)?;
    writeln!(cargo_toml, "[dependencies]")?;
    writeln!(
        cargo_toml,
        "runtime-abi = {{ path = {:?} }}",
        runtime_abi.display()
    )?;
    writeln!(
        cargo_toml,
        "kernel-hal = {{ path = {:?} }}",
        kernel_hal.display()
    )?;
    writeln!(
        cargo_toml,
        "kernel-core = {{ path = {:?} }}",
        kernel_core.display()
    )?;
    writeln!(
        cargo_toml,
        "machine-cfg = {{ path = {:?} }}",
        machine_cfg_dir.display()
    )?;
    writeln!(cargo_toml)?;
    writeln!(cargo_toml, "[profile.release]")?;
    writeln!(cargo_toml, "opt-level = 3")?;
    writeln!(cargo_toml, "lto = \"fat\"")?;
    writeln!(cargo_toml, "codegen-units = 1")?;
    writeln!(cargo_toml, "panic = \"abort\"")?;
    writeln!(cargo_toml)?;
    writeln!(cargo_toml, "[profile.dev]")?;
    writeln!(cargo_toml, "panic = \"abort\"")?;

    fs::write(kernel_image_dir.join("Cargo.toml"), cargo_toml)
        .context("failed to write generated kernel_image/Cargo.toml")?;

    let entry_abi = match manifest.machine.arch {
        ArchKind::X86_64 => "sysv64",
        ArchKind::Aarch64 | ArchKind::Riscv64 => "C",
    };

    let main_rs = format!(
        r#"#![no_std]
#![no_main]

use core::panic::PanicInfo;
use runtime_abi::BootInfo;

#[unsafe(no_mangle)]
pub extern "{entry_abi}" fn _start(boot_info: *const BootInfo) -> ! {{
    kernel_core::boot_main::<machine_cfg::TargetArch, machine_cfg::MachineDevices, _, _>(
        boot_info,
        |devs, ecam, pci_devs, hhdm, bridge, pt, alloc| {{
            devs.bind_fixed_pci(ecam, pci_devs, hhdm, bridge, pt, alloc)
        }},
        |devs| devs.net0_info_and_tx(),
    )
}}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {{
    kernel_core::panic_halt::<machine_cfg::TargetArch>(info)
}}
"#
    );

    fs::write(kernel_image_dir.join("src/main.rs"), main_rs)
        .context("failed to write generated kernel_image/src/main.rs")?;

    Ok(())
}
