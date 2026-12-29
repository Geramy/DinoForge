use drv_pci::PciBdf;
use kernel_hal::MsiConfig;

use crate::sync::SpinLock;

/// Hardware interrupt source classification for [`IrqWakeRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrqSourceKind {
    EthernetNic,
    WifiNic,
    Usb4Nhi,
    TunneledPcie,
    NvmeBlock,
    GpuAccel,
    InputTouch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrqRegistration {
    pub vector: u32,
    pub source: IrqSourceKind,
    pub bdf: Option<PciBdf>,
    pub msi: Option<MsiConfig>,
    pub irq_count: u64,
}

pub const MAX_IRQ_REGISTRATIONS: usize = 32;

/// Architecture-neutral registry mapping allocated MSI / MSI-X / SPI hardware IRQ vectors to
/// their owning driver subsystem for interrupt-driven scheduler wakeups.
pub struct IrqWakeRegistry {
    entries: [Option<IrqRegistration>; MAX_IRQ_REGISTRATIONS],
}

impl IrqWakeRegistry {
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_IRQ_REGISTRATIONS],
        }
    }

    pub fn register(
        &mut self,
        vector: u32,
        source: IrqSourceKind,
        bdf: Option<PciBdf>,
        msi: Option<MsiConfig>,
    ) -> bool {
        for slot in self.entries.iter_mut() {
            if let Some(reg) = slot
                && reg.vector == vector
            {
                reg.source = source;
                reg.bdf = bdf;
                reg.msi = msi;
                return true;
            }
        }
        for slot in self.entries.iter_mut() {
            if slot.is_none() {
                *slot = Some(IrqRegistration {
                    vector,
                    source,
                    bdf,
                    msi,
                    irq_count: 0,
                });
                return true;
            }
        }
        false
    }

    pub fn unregister(&mut self, vector: u32) -> bool {
        for slot in self.entries.iter_mut() {
            if let Some(reg) = slot
                && reg.vector == vector
            {
                *slot = None;
                return true;
            }
        }
        false
    }

    pub fn lookup(&self, vector: u32) -> Option<&IrqRegistration> {
        self.entries
            .iter()
            .flatten()
            .find(|reg| reg.vector == vector)
    }

    pub fn record_fire(&mut self, vector: u32) -> Option<IrqSourceKind> {
        for reg in self.entries.iter_mut().flatten() {
            if reg.vector == vector {
                reg.irq_count = reg.irq_count.saturating_add(1);
                return Some(reg.source);
            }
        }
        None
    }

    pub fn count(&self) -> usize {
        self.entries.iter().flatten().count()
    }
}

pub static IRQ_WAKE_REGISTRY: SpinLock<IrqWakeRegistry> = SpinLock::new(IrqWakeRegistry::new());
