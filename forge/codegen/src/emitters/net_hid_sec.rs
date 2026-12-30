use crate::emitters::{DriverEmitter, MachineEmitPlan};
use forge_manifest::MachineManifest;
use std::path::Path;

/// CRTP emitter for Networking (VirtIO-Net, Intel e1000e, Universal Eth, Wi-Fi),
/// USB4/Thunderbolt, HID/Input (Apple SPI, Wacom S-Pen, Joy-Con Rail),
/// Fingerprint biometrics, and Hardware Security (AMD PSP, Apple SEP).
pub struct NetHidSecEmitter;

impl DriverEmitter for NetHidSecEmitter {
    fn emit(manifest: &MachineManifest, repo_root: &Path, plan: &mut MachineEmitPlan) {
        emit_network(manifest, repo_root, plan);
        emit_hid_and_biometrics(manifest, repo_root, plan);
        emit_security_and_usb4(manifest, repo_root, plan);
    }
}

fn emit_network(manifest: &MachineManifest, repo_root: &Path, plan: &mut MachineEmitPlan) {
    let has_virtio_net = manifest.has_fixed_driver("virtio-net");
    let has_e1000e =
        manifest.has_fixed_driver("e1000e") || manifest.has_fixed_driver("intel-e1000e");
    let has_eth_universal = manifest.has_fixed_driver("eth-universal");
    let has_wifi_pci = manifest.has_fixed_driver("wifi-universal");
    let has_apple_n1 = manifest.has_fixed_driver("apple-n1");
    let has_qcom_wcn7851 = manifest.has_fixed_driver("qcom-wcn7851");
    let has_brcm_bcm4356 = manifest.has_fixed_driver("brcm-bcm4356");
    let has_wifi_universal =
        has_wifi_pci || has_apple_n1 || has_qcom_wcn7851 || has_brcm_bcm4356;

    plan.add_inventory_const("HAS_E1000E", has_e1000e);
    plan.add_inventory_const("HAS_ETH_UNIVERSAL", has_eth_universal);
    plan.add_inventory_const("HAS_WIFI_UNIVERSAL", has_wifi_universal);

    if has_virtio_net || has_e1000e || has_eth_universal {
        plan.add_dep("kernel-net", repo_root.join("kernel/net"));
    }

    if has_virtio_net {
        plan.add_dep("drv-virtio-net", repo_root.join("drivers/net/virtio-net"));
        plan.add_field(
            "pub net0: Option<drv_virtio_net::VirtioNetDevice<TargetDma>>,",
            "net0: None,",
        );
        plan.add_pci_bind(
            "            if self.net0.is_none() && drv_virtio_net::VirtioNetHw::matches(d) {\n\
             \x20               let mut nic = drv_virtio_net::bind_engine::<TargetDma, _, _>(&mut ctx)?;\n\
             \x20               nic.enable_interrupts();\n\
             \x20               self.net0 = Some(nic);\n\
             \x20               bound_any = true;\n\
             \x20           }",
            true,
        );
        plan.extra_methods.push(
            "    /// Retains a bound `VirtioNetDevice` inside `MachineDevices::net0`.\n\
             \x20   pub fn retain_virtio_net(&mut self, nic: drv_virtio_net::VirtioNetDevice<TargetDma>) {\n\
             \x20       self.net0 = Some(nic);\n\
             \x20   }\n\n\
             \x20   /// Takes ownership of `MachineDevices::net0`.\n\
             \x20   pub fn take_virtio_net(&mut self) -> Option<drv_virtio_net::VirtioNetDevice<TargetDma>> {\n\
             \x20       self.net0.take()\n\
             \x20   }\n\n\
             \x20   /// Mutable access to the retained `VirtioNetDevice`.\n\
             \x20   pub fn virtio_net_mut(&mut self) -> Option<&mut drv_virtio_net::VirtioNetDevice<TargetDma>> {\n\
             \x20       self.net0.as_mut()\n\
             \x20   }\n\n\
             \x20   /// Enables RX/TX interrupts on `net0`.\n\
             \x20   pub fn net0_enable_interrupts(&mut self) {\n\
             \x20       if let Some(nic) = self.net0.as_mut() {\n\
             \x20           nic.enable_interrupts();\n\
             \x20       }\n\
             \x20   }\n\n\
             \x20   /// Acknowledges a `virtio-net` interrupt and wakes waiters via `IrqWakeSink`.\n\
             \x20   pub fn net0_on_irq<W: kernel_driver_kit::net_crtp::IrqWakeSink>(\n\
             \x20       &mut self,\n\
             \x20       wake: &W,\n\
             \x20       iface_idx: usize,\n\
             \x20   ) -> Option<kernel_driver_kit::net_crtp::IrqStatus> {\n\
             \x20       self.net0.as_mut().map(|nic| nic.on_irq(wake, iface_idx))\n\
             \x20   }"
                .to_string(),
        );
    }

    if has_e1000e {
        plan.add_dep(
            "drv-intel-e1000e",
            repo_root.join("drivers/net/intel-e1000e"),
        );
        plan.add_field(
            "pub e1000e0: Option<drv_intel_e1000e::IntelE1000eDevice<TargetDma>>,",
            "e1000e0: None,",
        );
        plan.add_pci_bind(
            "            if self.e1000e0.is_none() && drv_intel_e1000e::IntelE1000eHw::matches(d) {\n\
             \x20               let mut nic = drv_intel_e1000e::bind_engine::<TargetDma, _, _>(&mut ctx)?;\n\
             \x20               nic.enable_interrupts();\n\
             \x20               self.e1000e0 = Some(nic);\n\
             \x20               bound_any = true;\n\
             \x20           }",
            true,
        );
        plan.extra_methods.push(
            "    /// Retains a bound `IntelE1000eDevice` inside `MachineDevices::e1000e0`.\n\
             \x20   pub fn retain_e1000e(&mut self, nic: drv_intel_e1000e::IntelE1000eDevice<TargetDma>) {\n\
             \x20       self.e1000e0 = Some(nic);\n\
             \x20   }\n\n\
             \x20   /// Takes ownership of `MachineDevices::e1000e0`.\n\
             \x20   pub fn take_e1000e(&mut self) -> Option<drv_intel_e1000e::IntelE1000eDevice<TargetDma>> {\n\
             \x20       self.e1000e0.take()\n\
             \x20   }\n\n\
             \x20   /// Mutable access to the retained `IntelE1000eDevice`.\n\
             \x20   pub fn e1000e_mut(&mut self) -> Option<&mut drv_intel_e1000e::IntelE1000eDevice<TargetDma>> {\n\
             \x20       self.e1000e0.as_mut()\n\
             \x20   }\n\n\
             \x20   /// Enables RX/TX/Link interrupts on `e1000e0`.\n\
             \x20   pub fn e1000e0_enable_interrupts(&mut self) {\n\
             \x20       if let Some(nic) = self.e1000e0.as_mut() {\n\
             \x20           nic.enable_interrupts();\n\
             \x20       }\n\
             \x20   }\n\n\
             \x20   /// Acknowledges an `e1000e` interrupt and wakes waiters via `IrqWakeSink`.\n\
             \x20   pub fn e1000e0_on_irq<W: kernel_driver_kit::eth_ring_crtp::IrqWakeSink>(\n\
             \x20       &mut self,\n\
             \x20       wake: &W,\n\
             \x20       iface_idx: usize,\n\
             \x20   ) -> Option<kernel_driver_kit::eth_ring_crtp::IrqStatus> {\n\
             \x20       self.e1000e0.as_mut().map(|nic| nic.on_irq(wake, iface_idx))\n\
             \x20   }"
                .to_string(),
        );
    }

    if has_eth_universal {
        plan.add_dep(
            "drv-eth-universal",
            repo_root.join("drivers/net/eth-universal"),
        );
        plan.add_field("pub eth0: Option<drv_eth_universal::EthPciDevice>,", "eth0: None,");
        plan.add_pci_bind(
            "            if self.eth0.is_none() && drv_eth_universal::EthPciDevice::matches_pci(d) {\n\
             \x20               self.eth0 = Some(drv_eth_universal::EthPciDevice::bind(&mut ctx)?);\n\
             \x20               bound_any = true;\n\
             \x20           }",
            false,
        );
    }

    plan.primary_net_field = if has_virtio_net {
        Some("net0")
    } else if has_e1000e {
        Some("e1000e0")
    } else if has_eth_universal {
        Some("eth0")
    } else {
        None
    };

    if has_wifi_universal {
        plan.add_dep(
            "drv-wifi-universal",
            repo_root.join("drivers/net/wifi-universal"),
        );
        let init_expr = if has_wifi_pci {
            plan.add_pci_bind(
                "            if self.wifi0.is_none() && drv_wifi_universal::WifiPciDevice::matches_pci(d) {\n\
                 \x20               self.wifi0 = Some(drv_wifi_universal::WifiPciDevice::bind(&mut ctx)?);\n\
                 \x20               bound_any = true;\n\
                 \x20           }",
                false,
            );
            "wifi0: None,"
        } else if has_apple_n1 {
            "wifi0: Some(drv_wifi_universal::WifiPciDevice::new_detached(drv_wifi_universal::apple_n1_descriptor(), [0x02, 0xDF, 0x05, 0xA1, 0x00, 0x01])),"
        } else if has_qcom_wcn7851 {
            "wifi0: Some(drv_wifi_universal::WifiPciDevice::new_detached(drv_wifi_universal::qcom_wcn7851_descriptor(), [0x02, 0xDF, 0x87, 0x50, 0x00, 0x01])),"
        } else {
            "wifi0: Some(drv_wifi_universal::WifiPciDevice::new_detached(drv_wifi_universal::brcm_bcm4356_switch_descriptor(), [0x02, 0xDF, 0x43, 0x56, 0x00, 0x01])),"
        };
        plan.add_field(
            "pub wifi0: Option<drv_wifi_universal::WifiPciDevice>,",
            init_expr,
        );
    }
}

fn opt_hhdm_expr(base: Option<u64>) -> String {
    match base {
        Some(addr) => format!("Some(boot_info.hhdm_offset + 0x{addr:x})"),
        None => "None".to_string(),
    }
}

fn emit_hid_and_biometrics(
    manifest: &MachineManifest,
    repo_root: &Path,
    plan: &mut MachineEmitPlan,
) {
    let has_apple_spi_hid = manifest.has_fixed_driver("apple-spi-hid");
    let has_wacom_spen = manifest.has_fixed_driver("wacom-spen");
    let has_joycon_rail = manifest.has_fixed_driver("joycon-rail");
    let has_touch_hid = manifest.has_fixed_driver("touch-hid");

    plan.add_inventory_const("HAS_JOYCON_RAIL", has_joycon_rail);

    if has_apple_spi_hid || has_wacom_spen || has_joycon_rail || has_touch_hid {
        plan.add_dep("drv-touch-hid", repo_root.join("drivers/input/touch-hid"));
    }
    if has_apple_spi_hid {
        plan.add_field(
            "pub hid0: kernel_driver_kit::hid_crtp::HidEngine<drv_touch_hid::AppleSpiHidHw>,",
            "hid0: kernel_driver_kit::hid_crtp::HidEngine::new(drv_touch_hid::AppleSpiHidHw::new(None)),",
        );
    }
    if has_wacom_spen {
        plan.add_field(
            "pub spen0: kernel_driver_kit::hid_crtp::HidEngine<drv_touch_hid::WacomSpenHw>,",
            "spen0: kernel_driver_kit::hid_crtp::HidEngine::new(drv_touch_hid::WacomSpenHw::new(None)),",
        );
    }
    if has_touch_hid {
        let sw = if manifest.boot.display.width > 0 {
            manifest.boot.display.width
        } else {
            1280
        };
        let sh = if manifest.boot.display.height > 0 {
            manifest.boot.display.height
        } else {
            720
        };
        let touch_base = manifest.fixed_driver("touch-hid").and_then(|d| d.base);
        let is_switch_fts4 =
            manifest.machine.id == "nintendo-switch-1" || touch_base == Some(0x7000_C500);
        if is_switch_fts4 {
            let base = touch_base.unwrap_or(0x7000_C500);
            let car_expr = opt_hhdm_expr(manifest.boot.car_base);
            let pinmux_expr = opt_hhdm_expr(manifest.boot.pinmux_base);
            let gpio_expr = opt_hhdm_expr(manifest.boot.gpio_base);
            let pmic_i2c_expr = opt_hhdm_expr(manifest.boot.pmic.i2c_base);
            let timer_expr = opt_hhdm_expr(manifest.boot.timer_base);
            plan.add_field(
                "pub touch0: drv_touch_hid::TouchEngine<drv_touch_hid::StmFts4TouchHw>,",
                format!(
                    "touch0: drv_touch_hid::new_stm_fts4_engine(Some(boot_info.hhdm_offset + 0x{base:x}), drv_touch_hid::TegraTouchAuxMmio {{ car_base: {car_expr}, pinmux_base: {pinmux_expr}, gpio_base: {gpio_expr}, pmic_i2c5_base: {pmic_i2c_expr}, timer_base: {timer_expr} }}, {sw}, {sh}),"
                ),
            );
            plan.add_field(
                "pub buttons0: drv_touch_hid::SwitchConsoleButtonsHw,",
                format!(
                    "buttons0: drv_touch_hid::SwitchConsoleButtonsHw::new({gpio_expr}, {pmic_i2c_expr}),"
                ),
            );
            plan.has_stm_fts4_touch = true;
            plan.input_init_stmts
                .push("let _ = self.touch0.hw.init_hardware();".into());
            plan.input_poll_stmts.push(
                "if let Ok((Some(ev), _)) = self.touch0.poll_at(now_ns) { return Some(ev); }"
                    .into(),
            );
            plan.input_poll_stmts.push(
                "if let Some(ev) = self.buttons0.poll_event(now_ns) { return Some(ev); }".into(),
            );
        } else {
            let mmio_expr = match touch_base {
                Some(base) => format!("Some(boot_info.hhdm_offset + 0x{base:x})"),
                None => "None".to_string(),
            };
            plan.add_field(
                "pub touch0: drv_touch_hid::TouchEngine<drv_touch_hid::I2cHidTouchHw>,",
                format!("touch0: drv_touch_hid::new_i2c_hid_engine({mmio_expr}, {sw}, {sh}),"),
            );
            plan.input_poll_stmts.push(
                "if let Ok((Some(ev), _)) = self.touch0.poll_at(now_ns) { return Some(ev); }"
                    .into(),
            );
        }
    }
    if has_joycon_rail {
        let sw = if manifest.boot.display.width > 0 {
            manifest.boot.display.width
        } else {
            1280
        };
        let sh = if manifest.boot.display.height > 0 {
            manifest.boot.display.height
        } else {
            720
        };
        let (right_expr, left_expr) = match manifest.fixed_driver("joycon-rail").and_then(|d| d.base)
        {
            Some(right_base) => {
                let left_base = if right_base == 0x7000_6040 {
                    0x7000_6200
                } else {
                    right_base + 0x1C0
                };
                (
                    format!("Some(boot_info.hhdm_offset + 0x{right_base:x})"),
                    format!("Some(boot_info.hhdm_offset + 0x{left_base:x})"),
                )
            }
            None => ("None".to_string(), "None".to_string()),
        };
        let car_expr = opt_hhdm_expr(manifest.boot.car_base);
        let pinmux_expr = opt_hhdm_expr(manifest.boot.pinmux_base);
        let gpio_expr = opt_hhdm_expr(manifest.boot.gpio_base);
        let pmc_expr = opt_hhdm_expr(manifest.boot.pmc_base);
        let timer_expr = opt_hhdm_expr(manifest.boot.timer_base);
        plan.add_field(
            "pub joycon0: drv_touch_hid::SwitchJoyConRailHw,",
            format!(
                "joycon0: drv_touch_hid::SwitchJoyConRailHw::new({right_expr}, {left_expr}, drv_touch_hid::TegraRailAuxMmio {{ car_base: {car_expr}, pinmux_base: {pinmux_expr}, gpio_base: {gpio_expr}, pmc_base: {pmc_expr}, timer_base: {timer_expr} }}, {sw}, {sh}),"
            ),
        );
        plan.input_init_stmts
            .push("self.joycon0.init_hardware();".into());
        plan.input_poll_stmts.push(
            "if let Some(ev) = self.joycon0.poll_input_event(now_ns) { return Some(ev); }".into(),
        );
    }

    let fp_descriptor: Option<&'static str> = if manifest.has_fixed_driver("qcom-3d-sonic-gen2") {
        Some("QCOM_3D_SONIC_GEN2_SM8750")
    } else if manifest.has_fixed_driver("apple-touch-id") {
        Some("APPLE_TOUCH_ID_M5")
    } else if manifest.has_fixed_driver("goodix-fp") {
        Some("GOODIX_OPTICAL_SM7635")
    } else {
        None
    };

    if let Some(fp_desc) = fp_descriptor {
        plan.add_dep("drv-goodix-fp", repo_root.join("drivers/sec/goodix-fp"));
        plan.add_field(
            "pub fp0: drv_goodix_fp::GoodixFpEngine<drv_goodix_fp::UniversalFpHw>,",
            format!(
                "fp0: drv_goodix_fp::GoodixFpEngine::new(drv_goodix_fp::UniversalFpHw::new(&drv_goodix_fp::{fp_desc}, None), &[0xDF; 32]),"
            ),
        );
    }
}

fn emit_security_and_usb4(
    manifest: &MachineManifest,
    repo_root: &Path,
    plan: &mut MachineEmitPlan,
) {
    let has_amd_psp = manifest.has_fixed_driver("amd-psp");
    let has_apple_sep = manifest.has_fixed_driver("apple-sep");
    let has_usb4 = manifest.has_fixed_driver("usb4");
    let usb4_is_pci = manifest
        .fixed_driver("usb4")
        .map(|d| d.bus == "pci" || d.bus == "pcie")
        .unwrap_or(false);

    plan.add_inventory_const("HAS_USB4", has_usb4);

    if has_amd_psp {
        plan.add_dep("drv-sec-amd-psp", repo_root.join("drivers/sec/amd-psp"));
        plan.add_field(
            "pub sec0: drv_sec_amd_psp::AmdPspDevice,",
            "sec0: drv_sec_amd_psp::new_amd_psp_engine(None, 51),",
        );
    }
    if has_apple_sep {
        plan.add_dep("drv-sec-apple-sep", repo_root.join("drivers/sec/apple-sep"));
        if !has_amd_psp {
            plan.add_field(
                "pub sec0: drv_sec_apple_sep::AppleSepDevice,",
                "sec0: drv_sec_apple_sep::new_apple_sep_engine(None),",
            );
        }
    }

    if has_usb4 {
        plan.add_dep("drv-usb4", repo_root.join("drivers/bus/usb4"));
        let init_expr = if manifest.has_fixed_driver("apple-m5-gpu") {
            "usb4_0: drv_usb4::new_apple_m5_tb5_manager(),"
        } else {
            "usb4_0: drv_usb4::new_amd_strix_halo_manager(),"
        };
        plan.add_field("pub usb4_0: drv_usb4::Usb4Controller,", init_expr);
        if usb4_is_pci {
            plan.add_pci_bind(
                "            if !self.usb4_0.hw.is_hw_bound() && drv_usb4::Usb4NhiHw::matches_pci(d) {\n\
                 \x20               self.usb4_0 = kernel_driver_kit::usb4_crtp::Usb4ConnectionManager::new(drv_usb4::Usb4NhiHw::bind(&mut ctx)?);\n\
                 \x20               bound_any = true;\n\
                 \x20           }",
                false,
            );
        }
    }
}
