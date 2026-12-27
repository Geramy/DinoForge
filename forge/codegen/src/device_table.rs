use crate::user_config::DefaultUserConfig;
use anyhow::Result;
use forge_manifest::MachineManifest;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

pub fn classify_driver(driver: &str) -> u32 {
    if contains_any(driver, &["blk", "nvme", "ans2", "ufs", "sdmmc"]) {
        1 // Storage
    } else if contains_any(
        driver,
        &[
            "net", "e1000", "eth", "wifi", "apple-n1", "wcn", "brcm", "bcm4356", "modem", "nearby",
        ],
    ) {
        2 // Network
    } else if contains_any(driver, &["gpu", "rocjitsu", "adreno", "gm20b"]) {
        3 // Gpu
    } else if contains_any(driver, &["npu", "xdna", "ane", "hexagon"]) {
        4 // Npu
    } else if contains_any(driver, &["gop", "dcn", "dcp", "mdss", "tegra-dc", "display"]) {
        5 // Display
    } else if driver.contains("uart") {
        6 // Serial
    } else if contains_any(driver, &["touch-hid", "spi-hid", "spen", "joycon", "input"]) {
        8 // Input
    } else if contains_any(
        driver,
        &["intel-hda", "amd-acp", "apple-mca", "lpass", "alc5639", "audio", "hda"],
    ) {
        9 // Audio
    } else if contains_any(driver, &["amd-smu", "acpi-ec", "apple-smc", "pmic", "power"]) {
        10 // Power
    } else if contains_any(driver, &["uvc", "apple-isp", "camss", "camera"]) {
        11 // Camera
    } else if driver.contains("xhci")
        || driver == "usb4"
        || (driver.contains("usb") && !driver.contains("uvc"))
    {
        7 // Usb
    } else {
        0
    }
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

pub(crate) fn fixed_bytes_literal<const N: usize>(s: &str) -> String {
    let mut arr = [0u8; N];
    let b = s.as_bytes();
    let len = b.len().min(N);
    arr[..len].copy_from_slice(&b[..len]);
    format!("{:?}", arr)
}

fn sanitize_cpp_ident(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .collect()
}

pub fn emit_devices_hpp(manifest: &MachineManifest) -> Result<String> {
    let mut hpp = format!(
        "#pragma once\n\
         // Auto-generated 1:1 from machine.toml ('{}') by forge/codegen.\n\
         // Every device entry here matches /etc/devices.toml and kernel DEVICE_TABLE 1:1.\n\
         #include <dinoforge/abi.h>\n\n\
         namespace dinoforge {{\n\
         struct DeviceId {{\n\
         \x20   uint32_t raw;\n\
         \x20   constexpr bool valid() const {{ return raw != 0; }}\n\
         \x20   static inline DeviceId by_name(const char* name) {{\n\
         \x20       size_t len = 0; while (name && name[len]) ++len;\n\
         \x20       intptr_t r = df_syscall6(DF_SYS_DEV_LOOKUP, reinterpret_cast<uint64_t>(name), len, 0, 0, 0, 0);\n\
         \x20       return DeviceId{{ r > 0 ? static_cast<uint32_t>(r) : 0u }};\n\
         \x20   }}\n\
         }};\n\n\
         namespace devices {{\n\
         inline constexpr const char* form_factor = {:?};\n",
        manifest.machine.id,
        manifest.machine.form_factor.as_str()
    );

    for (idx, d) in manifest.drivers.fixed.iter().enumerate() {
        let dev_id = (idx as u32) + 1;
        let ident = sanitize_cpp_ident(&d.name);
        let class = classify_driver(&d.driver);
        let mount_or_iface = d.mount.as_deref().or(d.iface.as_deref()).unwrap_or("");
        writeln!(
            hpp,
            "inline constexpr DeviceId {ident}{{{dev_id}u}}; // driver={}, class={}, target={}",
            d.driver, class, mount_or_iface
        )?;
        if !mount_or_iface.is_empty() {
            writeln!(hpp, "inline constexpr const char* {ident}_path = {:?};", mount_or_iface)?;
        }
    }

    writeln!(hpp, "}} // namespace devices\n}} // namespace dinoforge")?;
    Ok(hpp)
}

pub fn emit_devices_toml(manifest: &MachineManifest) -> Result<String> {
    let mut toml_out = format!(
        "# Auto-generated 1:1 DinoForgeOS Device Config (machine = {:?})\n\
         # Mirrors C++23 <dinoforge/devices.hpp> and kernel DEVICE_TABLE 1:1.\n\n\
         [machine]\n\
         id = {:?}\n\
         form_factor = {:?}\n",
        manifest.machine.id,
        manifest.machine.id,
        manifest.machine.form_factor.as_str()
    );

    for (idx, d) in manifest.drivers.fixed.iter().enumerate() {
        writeln!(
            toml_out,
            "\n[[device]]\nid = {}\nname = {:?}\ndriver = {:?}\nbus = {:?}",
            (idx as u32) + 1,
            d.name,
            d.driver,
            d.bus
        )?;
        if let Some(base) = d.base {
            writeln!(toml_out, "base = 0x{base:x}")?;
        }
        if let Some(irq) = d.irq {
            writeln!(toml_out, "irq = {irq}")?;
        }
        if let Some(bdf) = d.effective_bdf() {
            writeln!(toml_out, "bdf = {:?}", bdf)?;
        }
        if let Some(vid) = d.effective_pci_vendor() {
            writeln!(toml_out, "pci_vendor = 0x{vid:04x}")?;
        }
        if let Some(did) = d.effective_pci_device() {
            writeln!(toml_out, "pci_device = 0x{did:04x}")?;
        }
        if let Some(ref m) = d.mount {
            writeln!(toml_out, "mount = {:?}", m)?;
        }
        if let Some(ref i) = d.iface {
            writeln!(toml_out, "iface = {:?}", i)?;
        }
    }
    Ok(toml_out)
}

pub fn emit_users_toml(manifest: &MachineManifest, default_user: &DefaultUserConfig) -> String {
    let mut allow_devs: Vec<String> = manifest
        .drivers
        .fixed
        .iter()
        .filter(|d| matches!(classify_driver(&d.driver), 1 | 2 | 3))
        .map(|d| format!("{:?}", d.name))
        .collect();
    if allow_devs.is_empty() {
        allow_devs = vec!["\"gpu0\"".into(), "\"net0\"".into(), "\"nvme0\"".into()];
    }

    format!(
        "# 1:1 DinoForgeOS User & Service Capability Config (machine = {:?})\n\
         [[user]]\n\
         uid = {}\n\
         name = {:?}\n\
         home = {:?}\n\
         allow_devices = [{}]\n\
         fbe_classes = [\"ClassC-AFU\", \"ClassA-Vault\"]\n\n\
         [[service]]\n\
         sid = 1\n\
         name = \"userd\"\n\
         binary = \"/services/userd\"\n\
         data = \"/data/services/userd\"\n\n\
         [[service]]\n\
         sid = 2\n\
         name = \"sessiond\"\n\
         binary = \"/services/sessiond\"\n\
         data = \"/data/services/sessiond\"\n",
        manifest.machine.id,
        default_user.uid,
        default_user.name,
        default_user.home,
        allow_devs.join(", ")
    )
}

pub fn emit_security_toml(manifest: &MachineManifest) -> String {
    format!(
        "# 1:1 DinoForgeOS Hardware Security Policy (machine = {:?})\n\
         measured_boot = true\n\
         fbe_enabled = true\n\
         vault_zeroize_on_lock = true\n\
         supported_silicon = [\"tpm2-crb\", \"amd-psp-sev-snp\", \"apple-sep-pac\"]\n",
        manifest.machine.id
    )
}

pub(crate) fn write_cpp_and_config(
    manifest: &MachineManifest,
    include_dir: &Path,
    config_dir: &Path,
    default_user: &DefaultUserConfig,
) -> Result<()> {
    fs::write(include_dir.join("dinoforge/devices.hpp"), emit_devices_hpp(manifest)?)?;
    fs::write(config_dir.join("devices.toml"), emit_devices_toml(manifest)?)?;
    fs::write(config_dir.join("users.toml"), emit_users_toml(manifest, default_user))?;
    fs::write(config_dir.join("security.toml"), emit_security_toml(manifest))?;
    Ok(())
}
