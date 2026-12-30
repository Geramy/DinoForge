use crate::emitters::{DriverEmitter, MachineEmitPlan};
use forge_manifest::MachineManifest;
use std::path::Path;

#[derive(Clone, Copy)]
enum NpuLeaf {
    AmdXdna2,
    AppleAne,
    QcomHexagonV79,
    QcomHexagonV73,
}

/// CRTP emitter for compute accelerators: GPUs (AMD GPU, Apple M5 GPU, Adreno 810/830,
/// Tegra GM20B) and NPUs (AMD XDNA2, Apple ANE, Qualcomm Hexagon v73/v79).
pub struct AccelEmitter;

impl DriverEmitter for AccelEmitter {
    fn emit(manifest: &MachineManifest, repo_root: &Path, plan: &mut MachineEmitPlan) {
        let has_apple_m5_gpu = manifest.has_fixed_driver("apple-m5-gpu");
        let has_adreno810 = manifest.has_fixed_driver("adreno810");
        let has_adreno830 = manifest.has_fixed_driver("adreno830");
        let has_tegra_gm20b = manifest.has_fixed_driver("tegra-gm20b");
        let has_amdgpu = manifest
            .drivers
            .fixed
            .iter()
            .any(|d| d.driver.starts_with("amdgpu"));

        let npu_leaf = resolve_npu_leaf(manifest);

        plan.add_inventory_const("HAS_AMDGPU", has_amdgpu);
        plan.add_inventory_const("HAS_APPLE_M5_GPU", has_apple_m5_gpu);
        plan.add_inventory_const("HAS_ADRENO810", has_adreno810);
        plan.add_inventory_const("HAS_ADRENO830", has_adreno830);
        plan.add_inventory_const("HAS_TEGRA_GM20B", has_tegra_gm20b);
        plan.add_inventory_const("HAS_NPU_UNIVERSAL", npu_leaf.is_some());
        plan.add_probed_base_const("NPU_PROBED_BASE", npu_leaf.and_then(|(_, b)| b));

        if has_apple_m5_gpu {
            plan.add_dep(
                "drv-apple-m5-gpu",
                repo_root.join("drivers/accel/apple-m5-gpu"),
            );
            plan.add_field(
                "pub gpu0: drv_apple_m5_gpu::AppleM5GpuDevice<TargetDma>,",
                "gpu0: drv_apple_m5_gpu::new_m5_max_engine(None),",
            );
            plan.gpu_telemetry_expr =
                Some("Some((\"Apple\", \"M5 AGX\", 40, 64u64 * 1024 * 1024 * 1024))".into());
        } else if has_adreno830 {
            plan.add_dep("drv-adreno810", repo_root.join("drivers/accel/adreno810"));
            plan.add_field(
                "pub gpu0: drv_adreno810::Adreno830Device<TargetDma>,",
                "gpu0: drv_adreno810::new_adreno830::<TargetDma>(0, 0, 0, 0, 12u64 * 1024 * 1024 * 1024),",
            );
            plan.gpu_telemetry_expr =
                Some("Some((\"Qualcomm\", \"Adreno 830\", 12, 12u64 * 1024 * 1024 * 1024))".into());
        } else if has_adreno810 {
            plan.add_dep("drv-adreno810", repo_root.join("drivers/accel/adreno810"));
            plan.add_field(
                "pub gpu0: drv_adreno810::Adreno810Device<TargetDma>,",
                "gpu0: drv_adreno810::new_adreno_810_engine::<TargetDma>(0, 0, 0, 0, 8u64 * 1024 * 1024 * 1024),",
            );
            plan.gpu_telemetry_expr =
                Some("Some((\"Qualcomm\", \"Adreno 810\", 6, 8u64 * 1024 * 1024 * 1024))".into());
        } else if has_tegra_gm20b {
            plan.add_dep(
                "drv-tegra-gm20b",
                repo_root.join("drivers/accel/tegra-gm20b"),
            );
            plan.add_field(
                "pub gpu0: drv_tegra_gm20b::TegraGm20bDevice<TargetDma>,",
                "gpu0: drv_tegra_gm20b::open_tegra_gm20b(None, 4 * 1024 * 1024 * 1024),",
            );
            plan.gpu_telemetry_expr =
                Some("Some((\"NVIDIA\", \"Maxwell GM20B\", 2, 4u64 * 1024 * 1024 * 1024))".into());
        } else if has_amdgpu {
            plan.gpu_telemetry_expr =
                Some("Some((\"AMD\", \"RDNA 3.5 gfx1151\", 40, 32u64 * 1024 * 1024 * 1024))".into());
        }

        if has_amdgpu {
            plan.add_dep("drv-amdgpu", repo_root.join("drivers/accel/amdgpu"));
            plan.add_field(
                "pub amdgpu0: Option<drv_amdgpu::AmdGpuDevice<TargetDma>>,",
                "amdgpu0: None,",
            );
            plan.add_pci_bind(
                "            if self.amdgpu0.is_none() && drv_amdgpu::AmdGpuHw::matches_pci(d) {\n\
                 \x20               self.amdgpu0 = Some(drv_amdgpu::bind_engine::<TargetDma, _, _>(&mut ctx)?);\n\
                 \x20               bound_any = true;\n\
                 \x20           }",
                false,
            );
        }

        if let Some((leaf, _)) = npu_leaf {
            plan.add_dep(
                "drv-npu-universal",
                repo_root.join("drivers/accel/npu-universal"),
            );
            let (ty, init_expr, bind_expr) = match leaf {
                NpuLeaf::AmdXdna2 => (
                    "drv_npu_universal::devices::amd_xdna2::AmdXdna2Device<TargetDma>",
                    "drv_npu_universal::devices::amd_xdna2::AmdXdna2Hw::new_device::<TargetDma>(None)",
                    "drv_npu_universal::devices::amd_xdna2::AmdXdna2Hw::new_device::<TargetDma>(Some(virt_mmio_base))",
                ),
                NpuLeaf::AppleAne => (
                    "drv_npu_universal::devices::apple_ane::AppleAneDevice<TargetDma>",
                    "drv_npu_universal::devices::apple_ane::AppleAneHw::new_device::<TargetDma>(None, None)",
                    "drv_npu_universal::devices::apple_ane::AppleAneHw::new_device::<TargetDma>(Some(virt_mmio_base), Some(virt_mmio_base))",
                ),
                NpuLeaf::QcomHexagonV79 => (
                    "drv_npu_universal::devices::qcom_hexagon::QcomHexagonDevice<TargetDma>",
                    "drv_npu_universal::devices::qcom_hexagon::QcomHexagonHw::new_device::<TargetDma>(drv_npu_universal::devices::qcom_hexagon::HexagonArch::V79Sm8750, None, None)",
                    "drv_npu_universal::devices::qcom_hexagon::QcomHexagonHw::new_device::<TargetDma>(drv_npu_universal::devices::qcom_hexagon::HexagonArch::V79Sm8750, Some(virt_mmio_base), None)",
                ),
                NpuLeaf::QcomHexagonV73 => (
                    "drv_npu_universal::devices::qcom_hexagon::QcomHexagonDevice<TargetDma>",
                    "drv_npu_universal::devices::qcom_hexagon::QcomHexagonHw::new_device::<TargetDma>(drv_npu_universal::devices::qcom_hexagon::HexagonArch::V73Sm7635, None, None)",
                    "drv_npu_universal::devices::qcom_hexagon::QcomHexagonHw::new_device::<TargetDma>(drv_npu_universal::devices::qcom_hexagon::HexagonArch::V73Sm7635, Some(virt_mmio_base), None)",
                ),
            };
            plan.add_field(format!("pub npu0: {ty},"), format!("npu0: {init_expr},"));
            plan.add_mmio_rebind_method(
                "Rebinds `npu0` to a `VirtualMmioBridge`-mapped virtual MMIO address at runtime.",
                "bind_npu_mmio",
                "npu0",
                bind_expr,
            );
        }
    }
}

fn resolve_npu_leaf(manifest: &MachineManifest) -> Option<(NpuLeaf, Option<u64>)> {
    if let Some(d) = manifest.fixed_driver("amd-xdna2") {
        Some((NpuLeaf::AmdXdna2, d.base))
    } else if let Some(d) = manifest.fixed_driver("apple-ane") {
        Some((NpuLeaf::AppleAne, d.base))
    } else if let Some(d) = manifest.fixed_driver("qcom-hexagon-v79") {
        Some((NpuLeaf::QcomHexagonV79, d.base))
    } else if let Some(d) = manifest.fixed_driver("qcom-hexagon-v73") {
        Some((NpuLeaf::QcomHexagonV73, d.base))
    } else {
        None
    }
}
