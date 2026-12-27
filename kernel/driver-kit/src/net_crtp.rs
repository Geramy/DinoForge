use crate::DriverMeta;
use core::marker::PhantomData;
use kernel_hal::{DmaCoherency, HalError, VirtAddr};
use kernel_net::nic::{NetDevice, NicOffloads};

/// CRTP leaf trait for NIC hardware (`virtio-net`, `intel-igc`, `intel-ice`, `mlx5`).
pub trait NetHw: DriverMeta {
    const MAX_MTU: usize = 9000;

    fn hw_mac_addr(&self) -> [u8; 6];
    fn hw_offloads(&self) -> NicOffloads;
    fn hw_tx_frame(&mut self, frame: &[u8]) -> Result<(), HalError>;
    fn hw_rx_poll(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError>;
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
        D::clean_for_device(VirtAddr::new(frame.as_ptr() as u64), frame.len());
        self.hw.hw_tx_frame(frame)?;
        self.tx_packets = self.tx_packets.saturating_add(1);
        Ok(())
    }

    fn rx_poll(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError> {
        let res = self.hw.hw_rx_poll(out)?;
        if let Some(n) = res {
            D::invalidate_from_device(VirtAddr::new(out.as_ptr() as u64), n);
            self.rx_packets = self.rx_packets.saturating_add(1);
        }
        Ok(res)
    }
}
