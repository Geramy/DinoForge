use crate::emitters::{DriverEmitter, MachineEmitPlan};
use forge_manifest::MachineManifest;
use std::fmt::Write as _;
use std::path::Path;

#[derive(Clone, Copy)]
enum AudioLeaf {
    AmdAcpV6,
    IntelHda,
    AppleMca,
    QcomSm8750Lpass,
    QcomSm7635Lpass,
    TegraAlc5639,
}

#[derive(Clone, Copy)]
enum PowerLeaf {
    AmdSmuEc,
    AppleSmc,
    QcomSm8750Pmic,
    QcomSm7635Pmic,
    TegraSwitchPmic,
}

/// CRTP emitter for Audio (Intel HDA, AMD ACP v6, Apple MCA, Qcom LPASS, Tegra ALC5639)
/// and Power/Thermal management (AMD SMU/EC, Apple SMC, Qcom PMIC, Tegra Switch PMIC).
pub struct AudioPowerEmitter;

impl DriverEmitter for AudioPowerEmitter {
    fn emit(manifest: &MachineManifest, repo_root: &Path, plan: &mut MachineEmitPlan) {
        let audio_leaf = resolve_audio_leaf(manifest);
        let power_leaf = resolve_power_leaf(manifest);

        plan.add_inventory_const("HAS_AUDIO_UNIVERSAL", audio_leaf.is_some());
        plan.add_inventory_const("HAS_POWER_UNIVERSAL", power_leaf.is_some());
        plan.add_probed_base_const("AUDIO_PROBED_BASE", audio_leaf.and_then(|(_, b, _)| b));
        plan.add_probed_irq_const("AUDIO_PROBED_IRQ", audio_leaf.and_then(|(_, _, irq)| irq));
        plan.add_probed_base_const("POWER_PROBED_BASE", power_leaf.and_then(|(_, b)| b));

        if let Some((leaf, _, _)) = audio_leaf {
            plan.add_dep(
                "drv-audio-universal",
                repo_root.join("drivers/audio/audio-universal"),
            );
            let (ty, init_expr, bind_expr) = match leaf {
                AudioLeaf::AmdAcpV6 => (
                    "drv_audio_universal::devices::amd_acp_v6::AmdAcpV6Device",
                    "drv_audio_universal::devices::amd_acp_v6::open_amd_acp_v6(None, AUDIO_PROBED_IRQ.unwrap_or(0))",
                    "drv_audio_universal::devices::amd_acp_v6::open_amd_acp_v6(Some(virt_mmio_base), AUDIO_PROBED_IRQ.unwrap_or(0))",
                ),
                AudioLeaf::IntelHda => (
                    "drv_audio_universal::devices::intel_hda::IntelHdaDevice",
                    "drv_audio_universal::devices::intel_hda::open_intel_hda(None, AUDIO_PROBED_IRQ.unwrap_or(0))",
                    "drv_audio_universal::devices::intel_hda::open_intel_hda(Some(virt_mmio_base), AUDIO_PROBED_IRQ.unwrap_or(0))",
                ),
                AudioLeaf::AppleMca => (
                    "drv_audio_universal::devices::apple_mca::AppleMcaDevice",
                    "drv_audio_universal::devices::apple_mca::open_apple_mca(None, AUDIO_PROBED_IRQ.unwrap_or(0))",
                    "drv_audio_universal::devices::apple_mca::open_apple_mca(Some(virt_mmio_base), AUDIO_PROBED_IRQ.unwrap_or(0))",
                ),
                AudioLeaf::QcomSm8750Lpass => (
                    "drv_audio_universal::devices::qcom_lpass::QcomLpassAudioDevice",
                    "drv_audio_universal::devices::qcom_lpass::open_qcom_lpass(drv_audio_universal::devices::qcom_lpass::QcomLpassVariant::Sm8750, None, AUDIO_PROBED_IRQ.unwrap_or(0))",
                    "drv_audio_universal::devices::qcom_lpass::open_qcom_lpass(drv_audio_universal::devices::qcom_lpass::QcomLpassVariant::Sm8750, Some(virt_mmio_base), AUDIO_PROBED_IRQ.unwrap_or(0))",
                ),
                AudioLeaf::QcomSm7635Lpass => (
                    "drv_audio_universal::devices::qcom_lpass::QcomLpassAudioDevice",
                    "drv_audio_universal::devices::qcom_lpass::open_qcom_lpass(drv_audio_universal::devices::qcom_lpass::QcomLpassVariant::Sm7635, None, AUDIO_PROBED_IRQ.unwrap_or(0))",
                    "drv_audio_universal::devices::qcom_lpass::open_qcom_lpass(drv_audio_universal::devices::qcom_lpass::QcomLpassVariant::Sm7635, Some(virt_mmio_base), AUDIO_PROBED_IRQ.unwrap_or(0))",
                ),
                AudioLeaf::TegraAlc5639 => (
                    "drv_audio_universal::devices::tegra_alc5639::TegraAlc5639Device",
                    "drv_audio_universal::devices::tegra_alc5639::open_tegra_alc5639(None, AUDIO_PROBED_IRQ.unwrap_or(0))",
                    "drv_audio_universal::devices::tegra_alc5639::open_tegra_alc5639(Some(virt_mmio_base), AUDIO_PROBED_IRQ.unwrap_or(0))",
                ),
            };
            plan.add_field(format!("pub audio0: {ty},"), format!("audio0: {init_expr},"));
            plan.add_mmio_rebind_method(
                "Rebinds `audio0` to a `VirtualMmioBridge`-mapped virtual BAR0 address at runtime.",
                "bind_audio_mmio",
                "audio0",
                bind_expr,
            );
        }

        if let Some((leaf, _)) = power_leaf {
            plan.has_power_device = true;
            plan.add_dep(
                "drv-power-universal",
                repo_root.join("drivers/power/power-universal"),
            );
            let (ty, init_expr, bind_expr) = match leaf {
                PowerLeaf::AmdSmuEc => (
                    "drv_power_universal::devices::amd_smu_ec::AmdSmuEcDevice",
                    "drv_power_universal::devices::amd_smu_ec::open_amd_smu_ec(None)",
                    "drv_power_universal::devices::amd_smu_ec::open_amd_smu_ec(Some(virt_mmio_base))",
                ),
                PowerLeaf::AppleSmc => (
                    "drv_power_universal::devices::apple_smc::AppleSmcDevice",
                    "drv_power_universal::devices::apple_smc::open_apple_smc(None)",
                    "drv_power_universal::devices::apple_smc::open_apple_smc(Some(virt_mmio_base))",
                ),
                PowerLeaf::QcomSm8750Pmic => (
                    "drv_power_universal::devices::qcom_pmic::QcomPmicPowerDevice",
                    "drv_power_universal::devices::qcom_pmic::open_qcom_pmic(drv_power_universal::devices::qcom_pmic::QcomPmicVariant::Sm8750S25Ultra, None)",
                    "drv_power_universal::devices::qcom_pmic::open_qcom_pmic(drv_power_universal::devices::qcom_pmic::QcomPmicVariant::Sm8750S25Ultra, Some(virt_mmio_base))",
                ),
                PowerLeaf::QcomSm7635Pmic => (
                    "drv_power_universal::devices::qcom_pmic::QcomPmicPowerDevice",
                    "drv_power_universal::devices::qcom_pmic::open_qcom_pmic(drv_power_universal::devices::qcom_pmic::QcomPmicVariant::Sm7635Edge70Fusion, None)",
                    "drv_power_universal::devices::qcom_pmic::open_qcom_pmic(drv_power_universal::devices::qcom_pmic::QcomPmicVariant::Sm7635Edge70Fusion, Some(virt_mmio_base))",
                ),
                PowerLeaf::TegraSwitchPmic => (
                    "drv_power_universal::devices::tegra_switch_pmic::TegraSwitchPmicDevice",
                    "drv_power_universal::devices::tegra_switch_pmic::open_tegra_switch_pmic(None)",
                    "drv_power_universal::devices::tegra_switch_pmic::open_tegra_switch_pmic(Some(virt_mmio_base))",
                ),
            };
            plan.add_field(format!("pub power0: {ty},"), format!("power0: {init_expr},"));
            plan.add_mmio_rebind_method(
                "Rebinds `power0` to a `VirtualMmioBridge`-mapped virtual MMIO address at runtime.",
                "bind_power_mmio",
                "power0",
                bind_expr,
            );
        }
    }
}

fn resolve_audio_leaf(manifest: &MachineManifest) -> Option<(AudioLeaf, Option<u64>, Option<u32>)> {
    if let Some(d) = manifest
        .fixed_driver("amd-acp-v6")
        .or_else(|| manifest.fixed_driver("amd-acp-hda"))
    {
        Some((AudioLeaf::AmdAcpV6, d.base, d.irq))
    } else if let Some(d) = manifest.fixed_driver("intel-hda") {
        Some((AudioLeaf::IntelHda, d.base, d.irq))
    } else if let Some(d) = manifest.fixed_driver("apple-mca") {
        Some((AudioLeaf::AppleMca, d.base, d.irq))
    } else if let Some(d) = manifest.fixed_driver("qcom-sm8750-lpass") {
        Some((AudioLeaf::QcomSm8750Lpass, d.base, d.irq))
    } else if let Some(d) = manifest
        .fixed_driver("qcom-sm7635-lpass")
        .or_else(|| manifest.fixed_driver("qcom-lpass"))
    {
        Some((AudioLeaf::QcomSm7635Lpass, d.base, d.irq))
    } else if let Some(d) = manifest.fixed_driver("tegra-alc5639") {
        Some((AudioLeaf::TegraAlc5639, d.base, d.irq))
    } else {
        None
    }
}

fn resolve_power_leaf(manifest: &MachineManifest) -> Option<(PowerLeaf, Option<u64>)> {
    if let Some(d) = manifest
        .fixed_driver("amd-smu-ec")
        .or_else(|| manifest.fixed_driver("amd-acpi-ec"))
    {
        Some((PowerLeaf::AmdSmuEc, d.base))
    } else if let Some(d) = manifest.fixed_driver("apple-smc") {
        Some((PowerLeaf::AppleSmc, d.base))
    } else if let Some(d) = manifest.fixed_driver("qcom-sm8750-pmic") {
        Some((PowerLeaf::QcomSm8750Pmic, d.base))
    } else if let Some(d) = manifest
        .fixed_driver("qcom-sm7635-pmic")
        .or_else(|| manifest.fixed_driver("qcom-pmic"))
    {
        Some((PowerLeaf::QcomSm7635Pmic, d.base))
    } else if let Some(d) = manifest.fixed_driver("tegra-switch-pmic") {
        Some((PowerLeaf::TegraSwitchPmic, d.base))
    } else {
        None
    }
}

/// Emits static (zero-`dyn`) `PlatformDevices` multi-domain DVFS and storage clock-gating methods
/// on `MachineDevices` for `power0` and `boot_block_mut()`.
pub(crate) fn write_dvfs_platform_methods(
    out: &mut String,
    has_power: bool,
    has_boot_block: bool,
) -> std::fmt::Result {
    if has_power {
        writeln!(
            out,
            "\n    fn set_power_mode(&mut self, mode: u8) -> Result<(), kernel_hal::HalError> {{\n\
             \x20       self.power0.set_power_mode(kernel_driver_kit::power_crtp::SystemPowerMode::from_u8(mode))\n\
             \x20   }}"
        )?;
    }
    if has_power || has_boot_block {
        let storage_arm = if has_boot_block {
            "use kernel_hal::BlockDevice;\n\
             \x20               match self.boot_block_mut() {\n\
             \x20                   Some(blk) => blk.set_clock_khz(target_khz),\n\
             \x20                   None => Ok(target_khz),\n\
             \x20               }"
        } else {
            "Ok(target_khz)"
        };
        let other_arm = if has_power {
            "self.power0.set_domain_freq_khz(dom, target_khz)"
        } else {
            "let _ = dom;\n\
             \x20               Ok(target_khz)"
        };
        writeln!(
            out,
            "\n    fn set_domain_freq_khz(&mut self, domain: u8, target_khz: u32) -> Result<u32, kernel_hal::HalError> {{\n\
             \x20       match kernel_driver_kit::power_crtp::ClockDomain::from_u8(domain) {{\n\
             \x20           Some(kernel_driver_kit::power_crtp::ClockDomain::Storage) => {{\n\
             \x20               {storage_arm}\n\
             \x20           }}\n\
             \x20           Some(dom) => {{\n\
             \x20               {other_arm}\n\
             \x20           }}\n\
             \x20           None => Err(kernel_hal::HalError::Unsupported),\n\
             \x20       }}\n\
             \x20   }}"
        )?;
    }
    if has_boot_block {
        writeln!(
            out,
            "\n    fn set_storage_clock_gated(&mut self, gated: bool) {{\n\
             \x20       use kernel_hal::BlockDevice;\n\
             \x20       if let Some(blk) = self.boot_block_mut() {{\n\
             \x20           blk.set_clock_gated(gated);\n\
             \x20       }}\n\
             \x20   }}"
        )?;
    }
    if has_power {
        writeln!(
            out,
            "\n    fn load_dram_opp_table(&mut self, table: &runtime_abi::DramOppTable) {{\n\
             \x20       self.power0.load_dram_opp_table(table);\n\
             \x20   }}"
        )?;
    }
    Ok(())
}
