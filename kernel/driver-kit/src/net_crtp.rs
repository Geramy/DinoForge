use crate::DriverMeta;
use crate::power_crtp::{ClockDomain, record_driver_activity};
use core::marker::PhantomData;
use kernel_hal::{DmaCoherency, HalError, VirtAddr};
use kernel_net::nic::{NetDevice, NicOffloads};

/// Zero-`dyn` interrupt wakeup callback sink implemented by the kernel scheduler / epoll layer.
pub trait IrqWakeSink {
    fn wake_rx_waiters(&self, iface_idx: usize);
    fn wake_tx_waiters(&self, iface_idx: usize);
}

/// Outcome of acknowledging and servicing a NIC hardware interrupt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IrqStatus {
    pub rx_ready: bool,
    pub tx_done: bool,
    pub link_change: bool,
    pub rx_overrun: bool,
    pub raw_cause: u32,
}

/// CRTP leaf trait for NIC hardware (`virtio-net`, `intel-igc`, `intel-ice`, `mlx5`).
pub trait NetHw: DriverMeta {
    const MAX_MTU: usize = 9000;

    fn hw_mac_addr(&self) -> [u8; 6];
    fn hw_offloads(&self) -> NicOffloads;
    fn hw_tx_frame(&mut self, frame: &[u8]) -> Result<(), HalError>;
    fn hw_rx_poll(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError>;

    /// Enables RX/TX/link interrupts on the underlying NIC hardware.
    fn hw_enable_interrupts(&mut self) {}
    /// Masks/disables interrupts on the underlying NIC hardware.
    fn hw_disable_interrupts(&mut self) {}
    /// Acknowledges the hardware interrupt status and reports pending RX/TX/link events.
    fn hw_ack_irq(&mut self) -> IrqStatus {
        IrqStatus::default()
    }
}

/// CRTP base engine providing frame validation, compile-time `DmaCoherency`, and packet stats
/// feeding directly into DinoForgeOS's VPP + Protocol Studio pipeline.
pub struct NetEngine<H: NetHw, D: DmaCoherency> {
    pub hw: H,
    tx_packets: u64,
    rx_packets: u64,
    _dma: PhantomData<D>,
}

impl<H: NetHw, D: DmaCoherency> NetEngine<H, D> {
    pub const fn new(hw: H) -> Self {
        Self {
            hw,
            tx_packets: 0,
            rx_packets: 0,
            _dma: PhantomData,
        }
    }

    pub fn stats(&self) -> (u64, u64) {
        (self.tx_packets, self.rx_packets)
    }

    /// Unmasks hardware RX/TX interrupts on the NIC leaf.
    pub fn enable_interrupts(&mut self) {
        self.hw.hw_enable_interrupts();
    }

    /// Masks hardware interrupts on the NIC leaf.
    pub fn disable_interrupts(&mut self) {
        self.hw.hw_disable_interrupts();
    }

    /// Acknowledges a NIC hardware interrupt and wakes RX/TX waiters through `wake` (zero `dyn`).
    pub fn on_irq<W: IrqWakeSink>(&mut self, wake: &W, iface_idx: usize) -> IrqStatus {
        let status = self.hw.hw_ack_irq();
        if status.rx_ready {
            wake.wake_rx_waiters(iface_idx);
        }
        if status.tx_done {
            wake.wake_tx_waiters(iface_idx);
        }
        status
    }
}

impl<H: NetHw, D: DmaCoherency> NetDevice for NetEngine<H, D> {
    fn mac_addr(&self) -> [u8; 6] {
        self.hw.hw_mac_addr()
    }

    fn offloads(&self) -> NicOffloads {
        self.hw.hw_offloads()
    }

    fn tx_frame(&mut self, frame: &[u8]) -> Result<(), HalError> {
        if frame.is_empty() || frame.len() > H::MAX_MTU + 18 {
            return Err(HalError::InvalidAlignment);
        }
        record_driver_activity(ClockDomain::Bus, frame.len() as u32, 1);
        D::clean_for_device(VirtAddr::new(frame.as_ptr() as u64), frame.len());
        self.hw.hw_tx_frame(frame)?;
        self.tx_packets = self.tx_packets.saturating_add(1);
        Ok(())
    }

    fn rx_poll(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError> {
        let res = self.hw.hw_rx_poll(out)?;
        if let Some(n) = res {
            record_driver_activity(ClockDomain::Bus, n as u32, 1);
            D::invalidate_from_device(VirtAddr::new(out.as_ptr() as u64), n);
            self.rx_packets = self.rx_packets.saturating_add(1);
        }
        Ok(res)
    }
}
