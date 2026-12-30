use crate::emitters::{DriverEmitter, MachineEmitPlan};
use forge_manifest::MachineManifest;
use std::path::Path;

/// CRTP emitter for boot & primary block storage: VirtIO-Blk, NVMe, Apple ANS2, UFS 4.0,
/// and Tegra SDMMC (falling back to `kernel_hal::NullBlockDevice` when none is declared).
pub struct StorageEmitter;

impl DriverEmitter for StorageEmitter {
    fn emit(manifest: &MachineManifest, repo_root: &Path, plan: &mut MachineEmitPlan) {
        let has_virtio_blk = manifest.has_fixed_driver("virtio-blk");
        let has_nvme = manifest.has_fixed_driver("nvme");
        let has_apple_ans2 = manifest.has_fixed_driver("apple-ans2");
        let has_ufs4 = manifest.has_fixed_driver("ufs4");
        let has_tegra_sdmmc = manifest.has_fixed_driver("tegra-sdmmc");

        // On QEMU manifests (`has_virtio_blk`), `kernel/core` step 8a probes secondary NVMe directly;
        // on bare-metal manifests without `virtio-blk`, `MachineDevices` binds `nvme0` as `BootBlock`.
        let bind_nvme_in_machine = has_nvme && !has_virtio_blk;
        let needs_drv_nvme =
            bind_nvme_in_machine || has_apple_ans2 || has_ufs4 || has_tegra_sdmmc;

        plan.add_inventory_const("HAS_NVME", has_nvme);
        plan.add_inventory_const("HAS_APPLE_ANS2", has_apple_ans2);
        plan.add_inventory_const("HAS_UFS4", has_ufs4);
        plan.add_inventory_const("HAS_TEGRA_SDMMC", has_tegra_sdmmc);

        if has_virtio_blk {
            plan.add_dep(
                "drv-virtio-blk",
                repo_root.join("drivers/storage/virtio-blk"),
            );
            plan.add_field(
                "pub blk0: Option<drv_virtio_blk::VirtioBlkDevice<TargetDma>>,",
                "blk0: None,",
            );
            plan.add_pci_bind(
                "            if self.blk0.is_none() && drv_virtio_blk::VirtioBlkHw::matches(d) {\n\
                 \x20               self.blk0 = Some(drv_virtio_blk::bind_engine::<TargetDma, _, _>(&mut ctx)?);\n\
                 \x20               bound_any = true;\n\
                 \x20           }",
                true,
            );
            plan.set_boot_block(
                "drv_virtio_blk::VirtioBlkDevice<TargetDma>",
                "self.blk0.as_mut()",
            );
        }

        if needs_drv_nvme {
            plan.add_dep("drv-nvme", repo_root.join("drivers/storage/nvme"));
        }

        if bind_nvme_in_machine {
            plan.add_field(
                "pub nvme0: Option<drv_nvme::NvmeDevice<TargetDma>>,",
                "nvme0: None,",
            );
            plan.add_pci_bind(
                "            if self.nvme0.is_none() && drv_nvme::NvmeHw::matches_pci(d) {\n\
                 \x20               self.nvme0 = Some(drv_nvme::bind_engine::<TargetDma, _, _>(&mut ctx)?);\n\
                 \x20               bound_any = true;\n\
                 \x20           }",
                false,
            );
            if !has_virtio_blk {
                plan.set_boot_block("drv_nvme::NvmeDevice<TargetDma>", "self.nvme0.as_mut()");
            }
        } else if has_apple_ans2 {
            plan.add_field(
                "pub storage0: drv_nvme::AppleAns2Device<TargetDma>,",
                "storage0: kernel_driver_kit::block_crtp::BlockEngine::new(drv_nvme::AppleAns2Hw::new_detached(drv_nvme::ANS2_DEFAULT_SECTOR_SIZE, 262_144)),",
            );
            if !has_virtio_blk {
                plan.set_boot_block(
                    "drv_nvme::AppleAns2Device<TargetDma>",
                    "Some(&mut self.storage0)",
                );
            }
        } else if has_ufs4 {
            let ufs_profile = if manifest.machine.id.contains("moto") {
                "UFS_PROFILE_SM7635_EDGE70"
            } else {
                "UFS_PROFILE_SM8750_S25_ULTRA"
            };
            plan.add_field(
                "pub storage0: drv_nvme::Ufs4Device<TargetDma>,",
                format!(
                    "storage0: kernel_driver_kit::block_crtp::BlockEngine::new(drv_nvme::Ufs4Hw::new_detached(&drv_nvme::{ufs_profile}, 262_144)),"
                ),
            );
            if !has_virtio_blk {
                plan.set_boot_block(
                    "drv_nvme::Ufs4Device<TargetDma>",
                    "Some(&mut self.storage0)",
                );
            }
        } else if has_tegra_sdmmc {
            let sdmmc_base = manifest
                .fixed_driver("tegra-sdmmc")
                .and_then(|d| d.base)
                .unwrap_or(0x700B_0000);
            plan.add_field(
                "pub storage0: kernel_hal::ReadOnlyBlockDevice<drv_nvme::TegraSdmmcDevice<TargetDma>>,",
                format!(
                    "storage0: kernel_hal::ReadOnlyBlockDevice::new(drv_nvme::open_tegra_sdmmc(drv_nvme::TegraSdmmcSlot::MicroSd1, Some(boot_info.hhdm_offset + 0x{sdmmc_base:x}), 62_914_560)),"
                ),
            );
            if !has_virtio_blk {
                plan.set_boot_block(
                    "kernel_hal::ReadOnlyBlockDevice<drv_nvme::TegraSdmmcDevice<TargetDma>>",
                    "Some(&mut self.storage0)",
                );
            }
        }
    }
}
