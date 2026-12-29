use crate::addr::{CpuId, HalError, PhysAddr};

#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IrqToken(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsiConfig {
    pub address: u64,
    pub data: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimerInfo {
    pub irq_chip_name: &'static str,
    pub timer_name: &'static str,
    pub tick_hz: u32,
    pub ticks_per_ms: u64,
}

pub trait IrqController {
    fn enable_irq(&mut self, irq: u32);
    fn disable_irq(&mut self, irq: u32);
    fn acknowledge(&mut self) -> Option<IrqToken>;
    fn end_of_interrupt(&mut self, token: IrqToken);
    fn allocate_msi(&mut self, target: CpuId) -> Result<MsiConfig, HalError>;
    fn send_ipi(&mut self, target: CpuId, vector: u8);
}

/// Hardware IOMMU abstraction (Intel VT-d, AMD-Vi, ARM SMMU, Apple DART).
pub trait Iommu {
    fn map_dma(
        &mut self,
        domain_id: u32,
        iova: u64,
        pa: PhysAddr,
        len: usize,
        writable: bool,
    ) -> Result<(), HalError>;
    fn unmap_dma(&mut self, domain_id: u32, iova: u64, len: usize) -> Result<(), HalError>;
    fn flush_iotlb(&mut self, domain_id: u32);
}

pub trait MonotonicClock {
    fn now_ticks(&self) -> u64;
    fn ticks_per_sec(&self) -> u64;
    fn now_ns(&self) -> u64 {
        let freq = self.ticks_per_sec();
        if freq == 0 {
            return 0;
        }
        ((self.now_ticks() as u128 * 1_000_000_000u128) / freq as u128) as u64
    }
}

pub trait CpuTimer {
    fn arm_oneshot_ns(&mut self, delta_ns: u64);
    fn disarm(&mut self);
}

pub trait ConsoleWriter {
    fn write_str(&mut self, s: &str);
}
