use crate::emitters::{DriverEmitter, MachineEmitPlan};
use forge_manifest::MachineManifest;
use std::path::Path;

#[derive(Clone, Copy)]
enum DisplayLeaf {
    AmdDcn35,
    AppleDcp,
    QcomS25UltraMdss,
    QcomEdge70FusionMdss,
    TegraDc,
}

#[derive(Clone, Copy)]
enum CameraLeaf {
    UsbUvc,
    AppleIsp,
    QcomS25UltraSpectra,
    QcomEdge70FusionSpectra,
}

/// CRTP emitter for Display engines (UEFI GOP, VirtIO-GPU, AMD DCN 3.5, Apple DCP,
/// Qcom MDSS, Tegra DC) and Camera ISPs (USB UVC, Apple ISP, Qcom Spectra).
pub struct DisplayCamEmitter;

impl DriverEmitter for DisplayCamEmitter {
    fn emit(manifest: &MachineManifest, repo_root: &Path, plan: &mut MachineEmitPlan) {
        let has_gop = manifest.has_fixed_driver("uefi-gop");
        let has_virtio_gpu = manifest.has_fixed_driver("virtio-gpu");
        let display_leaf = resolve_display_leaf(manifest);
        let camera_leaf = resolve_camera_leaf(manifest);

        let early_fb_log =
            manifest.boot.early_fb_log_enabled() && (has_gop || display_leaf.is_some());
        let fb_rot_deg = manifest.boot.display.rotation_deg % 360;
        plan.display_rotation_deg = fb_rot_deg;

        plan.add_inventory_const("HAS_VIRTIO_GPU", has_virtio_gpu);
        plan.add_inventory_const("HAS_EARLY_FB_LOG", early_fb_log);
        plan.add_inventory_const("HAS_DISPLAY_UNIVERSAL", display_leaf.is_some());
        plan.add_inventory_const("HAS_CAMERA_UNIVERSAL", camera_leaf.is_some());
        plan.add_probed_base_const("DISPLAY_PROBED_BASE", display_leaf.and_then(|(_, b)| b));
        plan.add_probed_base_const("CAMERA_PROBED_BASE", camera_leaf.and_then(|(_, b)| b));

        if early_fb_log {
            plan.add_dep("drv-uefi-gop", repo_root.join("drivers/display/uefi-gop"));
            plan.init_preludes.push(format!(
                "let gop0 = boot_info.framebuffer().map(|fb| drv_uefi_gop::new_console_with_config(\
                 *fb, drv_uefi_gop::GopConsoleConfig {{ bg_rgb: 0x000B_1020, \
                 rotation: drv_uefi_gop::FbRotation::from_degrees({fb_rot_deg}), \
                 preserve_existing: false, draw_header: true }}));"
            ));
            plan.add_field("pub gop0: Option<drv_uefi_gop::GopConsole>,", "gop0,");
            plan.console_write_stmts.push(
                "if kernel_hal::boot_log::is_early_fb_active() { if let Some(ref mut gop) = self.gop0 { gop.write_str(s); } }".into(),
            );
            plan.has_fb_console = true;
        }

        if has_virtio_gpu {
            plan.add_dep(
                "drv-virtio-gpu",
                repo_root.join("drivers/display/virtio-gpu"),
            );
            plan.add_field(
                "pub virtio_gpu0: Option<drv_virtio_gpu::VirtioGpuHw>,",
                "virtio_gpu0: None,",
            );
            plan.add_pci_bind(
                "            if self.virtio_gpu0.is_none() && drv_virtio_gpu::VirtioGpuHw::matches(d) {\n\
                 \x20               self.virtio_gpu0 = Some(drv_virtio_gpu::VirtioGpuHw::bind(&mut ctx)?);\n\
                 \x20               bound_any = true;\n\
                 \x20           }",
                true,
            );
        }

        if let Some((leaf, _)) = display_leaf {
            plan.add_dep(
                "drv-display-universal",
                repo_root.join("drivers/display/display-universal"),
            );
            let (ty, init_expr, bind_expr) = match leaf {
                DisplayLeaf::AmdDcn35 => (
                    "drv_display_universal::devices::amd_dcn35::AmdDcn35Device",
                    "drv_display_universal::devices::amd_dcn35::AmdDcn35Hw::new_device(None)",
                    "drv_display_universal::devices::amd_dcn35::AmdDcn35Hw::new_device(Some(virt_mmio_base))",
                ),
                DisplayLeaf::AppleDcp => (
                    "drv_display_universal::devices::apple_dcp::AppleDcpDevice",
                    "drv_display_universal::devices::apple_dcp::AppleDcpHw::new_device(None)",
                    "drv_display_universal::devices::apple_dcp::AppleDcpHw::new_device(Some(virt_mmio_base))",
                ),
                DisplayLeaf::QcomS25UltraMdss => (
                    "drv_display_universal::devices::qcom_mdss::QcomMdssDevice",
                    "drv_display_universal::devices::qcom_mdss::QcomMdssHw::new_device(drv_display_universal::devices::qcom_mdss::QcomPanelProfile::SamsungS25UltraLtpo, None, None)",
                    "drv_display_universal::devices::qcom_mdss::QcomMdssHw::new_device(drv_display_universal::devices::qcom_mdss::QcomPanelProfile::SamsungS25UltraLtpo, Some(virt_mmio_base), None)",
                ),
                DisplayLeaf::QcomEdge70FusionMdss => (
                    "drv_display_universal::devices::qcom_mdss::QcomMdssDevice",
                    "drv_display_universal::devices::qcom_mdss::QcomMdssHw::new_device(drv_display_universal::devices::qcom_mdss::QcomPanelProfile::MotoEdge70FusionPoled, None, None)",
                    "drv_display_universal::devices::qcom_mdss::QcomMdssHw::new_device(drv_display_universal::devices::qcom_mdss::QcomPanelProfile::MotoEdge70FusionPoled, Some(virt_mmio_base), None)",
                ),
                DisplayLeaf::TegraDc => (
                    "drv_display_universal::devices::tegra_dc::TegraDcDevice",
                    "drv_display_universal::devices::tegra_dc::open_tegra_dc(None)",
                    "drv_display_universal::devices::tegra_dc::open_tegra_dc(Some(virt_mmio_base))",
                ),
            };
            plan.add_field(
                format!("pub display0: {ty},"),
                format!("display0: {init_expr},"),
            );
            plan.add_mmio_rebind_method(
                "Rebinds `display0` to a `VirtualMmioBridge`-mapped virtual MMIO address at runtime.",
                "bind_display_mmio",
                "display0",
                bind_expr,
            );
        }

        if let Some((leaf, _)) = camera_leaf {
            plan.add_dep(
                "drv-camera-universal",
                repo_root.join("drivers/camera/camera-universal"),
            );
            let (ty, init_expr, bind_expr) = match leaf {
                CameraLeaf::UsbUvc => (
                    "drv_camera_universal::devices::usb_uvc::UsbUvcCameraDevice",
                    "drv_camera_universal::devices::usb_uvc::UsbUvcCameraHw::new_device(None)",
                    "drv_camera_universal::devices::usb_uvc::UsbUvcCameraHw::new_device(Some(virt_mmio_base))",
                ),
                CameraLeaf::AppleIsp => (
                    "drv_camera_universal::devices::apple_isp::AppleIspCameraDevice",
                    "drv_camera_universal::devices::apple_isp::AppleIspCameraHw::new_device(None)",
                    "drv_camera_universal::devices::apple_isp::AppleIspCameraHw::new_device(Some(virt_mmio_base))",
                ),
                CameraLeaf::QcomS25UltraSpectra => (
                    "drv_camera_universal::devices::qcom_spectra::QcomSpectraCameraDevice",
                    "drv_camera_universal::devices::qcom_spectra::QcomSpectraCameraHw::new_device(drv_camera_universal::devices::qcom_spectra::SpectraPlatformLayout::SamsungS25Ultra, None)",
                    "drv_camera_universal::devices::qcom_spectra::QcomSpectraCameraHw::new_device(drv_camera_universal::devices::qcom_spectra::SpectraPlatformLayout::SamsungS25Ultra, Some(virt_mmio_base))",
                ),
                CameraLeaf::QcomEdge70FusionSpectra => (
                    "drv_camera_universal::devices::qcom_spectra::QcomSpectraCameraDevice",
                    "drv_camera_universal::devices::qcom_spectra::QcomSpectraCameraHw::new_device(drv_camera_universal::devices::qcom_spectra::SpectraPlatformLayout::MotoEdge70Fusion, None)",
                    "drv_camera_universal::devices::qcom_spectra::QcomSpectraCameraHw::new_device(drv_camera_universal::devices::qcom_spectra::SpectraPlatformLayout::MotoEdge70Fusion, Some(virt_mmio_base))",
                ),
            };
            plan.add_field(format!("pub cam0: {ty},"), format!("cam0: {init_expr},"));
            plan.add_mmio_rebind_method(
                "Rebinds `cam0` to a `VirtualMmioBridge`-mapped virtual MMIO address at runtime.",
                "bind_camera_mmio",
                "cam0",
                bind_expr,
            );
        }
    }
}

fn resolve_display_leaf(manifest: &MachineManifest) -> Option<(DisplayLeaf, Option<u64>)> {
    if let Some(d) = manifest.fixed_driver("amd-dcn35") {
        Some((DisplayLeaf::AmdDcn35, d.base))
    } else if let Some(d) = manifest.fixed_driver("apple-dcp") {
        Some((DisplayLeaf::AppleDcp, d.base))
    } else if let Some(d) = manifest.fixed_driver("samsung-s25-ultra-mdss") {
        Some((DisplayLeaf::QcomS25UltraMdss, d.base))
    } else if let Some(d) = manifest.fixed_driver("moto-edge70-fusion-mdss") {
        Some((DisplayLeaf::QcomEdge70FusionMdss, d.base))
    } else if let Some(d) = manifest.fixed_driver("tegra-dc") {
        Some((DisplayLeaf::TegraDc, d.base))
    } else {
        None
    }
}

fn resolve_camera_leaf(manifest: &MachineManifest) -> Option<(CameraLeaf, Option<u64>)> {
    if let Some(d) = manifest.fixed_driver("usb-uvc") {
        Some((CameraLeaf::UsbUvc, d.base))
    } else if let Some(d) = manifest.fixed_driver("apple-isp") {
        Some((CameraLeaf::AppleIsp, d.base))
    } else if let Some(d) = manifest.fixed_driver("samsung-s25-ultra-camss") {
        Some((CameraLeaf::QcomS25UltraSpectra, d.base))
    } else if let Some(d) = manifest
        .fixed_driver("moto-edge70-fusion-camss")
        .or_else(|| manifest.fixed_driver("qcom-camss"))
    {
        Some((CameraLeaf::QcomEdge70FusionSpectra, d.base))
    } else {
        None
    }
}
