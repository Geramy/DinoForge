pub mod accel;
pub mod audio_power;
pub mod boot;
pub mod display_cam;
pub mod input_gpu_methods;
pub mod net_hid_sec;
pub mod storage;

use forge_manifest::{ArchKind, MachineManifest};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

/// CRTP static-dispatch emitter trait: each domain emitter contributes its Cargo dependencies,
/// imports, aliases, inventory/probed constants, `MachineDevices` fields, `init()` expressions,
/// PCI bind arms, and `bind_*_mmio()` methods into `MachineEmitPlan` with zero `dyn` vtables.
pub trait DriverEmitter {
    fn emit(manifest: &MachineManifest, repo_root: &Path, plan: &mut MachineEmitPlan);
}

/// Static recursive link combining two `DriverEmitter`s at compile time.
pub struct EmitterChain<Head: DriverEmitter, Tail: DriverEmitter>(PhantomData<(Head, Tail)>);

impl<Head: DriverEmitter, Tail: DriverEmitter> DriverEmitter for EmitterChain<Head, Tail> {
    #[inline]
    fn emit(manifest: &MachineManifest, repo_root: &Path, plan: &mut MachineEmitPlan) {
        Head::emit(manifest, repo_root, plan);
        Tail::emit(manifest, repo_root, plan);
    }
}

/// Terminator link for `EmitterChain`.
pub struct EndEmitter;

impl DriverEmitter for EndEmitter {
    #[inline]
    fn emit(_manifest: &MachineManifest, _repo_root: &Path, _plan: &mut MachineEmitPlan) {}
}

/// CRTP codegen pipeline parameterized by a static `DriverEmitter` chain `E`.
pub struct CodegenPipeline<E: DriverEmitter>(PhantomData<E>);

impl<E: DriverEmitter> CodegenPipeline<E> {
    pub fn build_plan(manifest: &MachineManifest, repo_root: &Path) -> MachineEmitPlan {
        let mut plan = MachineEmitPlan::new();
        E::emit(manifest, repo_root, &mut plan);
        plan
    }
}

/// Convenience alias for the full static-dispatch DinoForgeOS emitter pipeline.
pub type EmitterPipeline = CodegenPipeline<
    EmitterChain<
        IrqChipEmitter,
        EmitterChain<
            SerialConsoleEmitter,
            EmitterChain<
                display_cam::DisplayCamEmitter,
                EmitterChain<
                    storage::StorageEmitter,
                    EmitterChain<
                        net_hid_sec::NetHidSecEmitter,
                        EmitterChain<
                            accel::AccelEmitter,
                            EmitterChain<audio_power::AudioPowerEmitter, EndEmitter>,
                        >,
                    >,
                >,
            >,
        >,
    >,
>;

/// Shared accumulator populated by the CRTP `DriverEmitter` chain and rendered by `machine_cfg`.
#[derive(Debug, Default)]
pub struct MachineEmitPlan {
    pub cargo_deps: Vec<(String, PathBuf)>,
    pub extra_imports: Vec<String>,
    pub type_aliases: Vec<String>,
    pub inventory_consts: Vec<String>,
    pub probed_consts: Vec<String>,
    pub struct_fields: Vec<String>,
    pub pci_bind_arms: Vec<String>,
    pub uses_pci_driver_hw: bool,
    pub primary_net_field: Option<&'static str>,
    pub extra_methods: Vec<String>,
    pub boot_block_type: String,
    pub boot_block_mut_expr: Option<String>,
    pub init_preludes: Vec<String>,
    pub init_fields: Vec<String>,
    pub console_write_stmts: Vec<String>,
    pub has_console_read: bool,
    pub has_fb_console: bool,
    pub display_rotation_deg: u16,
    pub has_power_device: bool,
    pub input_init_stmts: Vec<String>,
    pub input_poll_stmts: Vec<String>,
    pub has_stm_fts4_touch: bool,
    pub gpu_telemetry_expr: Option<String>,
}

impl MachineEmitPlan {
    pub fn new() -> Self {
        Self {
            boot_block_type: "kernel_hal::NullBlockDevice".to_string(),
            ..Default::default()
        }
    }

    pub fn add_dep(&mut self, crate_name: &str, path: PathBuf) {
        if !self.cargo_deps.iter().any(|(name, _)| name == crate_name) {
            self.cargo_deps.push((crate_name.to_string(), path));
        }
    }

    pub fn add_inventory_const(&mut self, name: &str, present: bool) {
        self.inventory_consts
            .push(format!("pub const {name}: bool = {present};"));
    }

    pub fn add_probed_base_const(&mut self, name: &str, value: Option<u64>) {
        self.probed_consts.push(format!(
            "pub const {name}: Option<u64> = {};",
            format_opt_hex_u64(value)
        ));
    }

    pub fn add_probed_irq_const(&mut self, name: &str, value: Option<u32>) {
        self.probed_consts.push(format!(
            "pub const {name}: Option<u32> = {};",
            format_opt_u32(value)
        ));
    }

    pub fn add_field(&mut self, field_decl: impl Into<String>, init_expr: impl Into<String>) {
        self.struct_fields.push(field_decl.into());
        self.init_fields.push(init_expr.into());
    }

    pub fn add_pci_bind(&mut self, arm: impl Into<String>, needs_pci_driver_hw: bool) {
        if needs_pci_driver_hw {
            self.uses_pci_driver_hw = true;
        }
        self.pci_bind_arms.push(arm.into());
    }

    pub fn add_mmio_rebind_method(
        &mut self,
        doc: &str,
        fn_name: &str,
        field: &str,
        bind_expr: &str,
    ) {
        self.extra_methods.push(format!(
            "    /// {doc}\n    pub fn {fn_name}(&mut self, virt_mmio_base: u64) {{\n        self.{field} = {bind_expr};\n    }}"
        ));
    }

    pub fn set_boot_block(&mut self, ty: impl Into<String>, mut_expr: impl Into<String>) {
        self.boot_block_type = ty.into();
        self.boot_block_mut_expr = Some(mut_expr.into());
    }
}

pub(crate) fn format_opt_hex_u64(v: Option<u64>) -> String {
    match v {
        Some(addr) => format!("Some(0x{addr:x})"),
        None => "None".to_string(),
    }
}

pub(crate) fn format_opt_u32(v: Option<u32>) -> String {
    match v {
        Some(n) => format!("Some({n})"),
        None => "None".to_string(),
    }
}

/// Emits platform interrupt controller and PSCI conduit configuration preludes
/// (e.g., ARM64 GICv2 MMIO bases + PSCI `smc #0` for Tegra X1 / Nintendo Switch 1).
pub struct IrqChipEmitter;

impl DriverEmitter for IrqChipEmitter {
    fn emit(manifest: &MachineManifest, _repo_root: &Path, plan: &mut MachineEmitPlan) {
        if manifest.machine.arch == ArchKind::Aarch64 && manifest.cpu.irq_chip == "gicv2" {
            plan.init_preludes.push(
                "kernel_arch_aarch64::gic::configure_gicv2(0x5004_1000, 0x5004_2000);".into(),
            );
            plan.init_preludes
                .push("kernel_arch_aarch64::smp::set_psci_use_smc(true);".into());
        }
    }
}

/// Emits early UART console drivers (`serial-uart` NS16550 MMIO/MMIO32/PortIO and ARM `pl011-uart`).
pub struct SerialConsoleEmitter;

impl DriverEmitter for SerialConsoleEmitter {
    fn emit(manifest: &MachineManifest, repo_root: &Path, plan: &mut MachineEmitPlan) {
        if let Some(serial_drv) = manifest.fixed_driver("serial-uart") {
            plan.add_dep("drv-serial-uart", repo_root.join("drivers/input/serial-uart"));
            let serial_base = serial_drv.base.unwrap_or(0x3f8);
            if serial_drv.bus == "mmio32" {
                plan.struct_fields.push(
                    "pub serial0: drv_serial_uart::Ns16550Uart<drv_serial_uart::MmioBus32Stride4>,"
                        .into(),
                );
                plan.init_preludes.push(format!(
                    "let serial0 = drv_serial_uart::new_mmio32_preinit(boot_info.hhdm_offset + 0x{serial_base:x});"
                ));
            } else if serial_drv.bus == "mmio" {
                plan.struct_fields
                    .push("pub serial0: drv_serial_uart::Ns16550Uart<kernel_hal::MmioBus8>,".into());
                plan.init_preludes.push(format!(
                    "let serial0 = drv_serial_uart::new_mmio(boot_info.hhdm_offset + 0x{serial_base:x});"
                ));
            } else {
                plan.struct_fields.push(
                    "pub serial0: drv_serial_uart::Ns16550Uart<kernel_arch_x86_64::X86PortIoBus>,"
                        .into(),
                );
                plan.init_preludes.push(format!(
                    "let serial0 = drv_serial_uart::new_with_bus(kernel_arch_x86_64::X86PortIoBus::new(0x{:x}));",
                    serial_base as u16
                ));
            }
            plan.init_fields.push("serial0,".into());
            plan.console_write_stmts.push("self.serial0.write_str(s);".into());
            plan.has_console_read = true;
        }

        if let Some(pl011_drv) = manifest.fixed_driver("pl011-uart") {
            plan.add_dep("drv-pl011-uart", repo_root.join("drivers/input/pl011-uart"));
            let pl011_base = pl011_drv.base.unwrap_or(0x0900_0000);
            plan.struct_fields
                .push("pub serial0: drv_pl011_uart::Pl011Uart,".into());
            plan.init_preludes.push(format!(
                "let serial0 = drv_pl011_uart::new_mmio(boot_info.hhdm_offset + 0x{pl011_base:x});"
            ));
            plan.init_fields.push("serial0,".into());
            plan.console_write_stmts.push("self.serial0.write_str(s);".into());
            plan.has_console_read = true;
        }
    }
}
