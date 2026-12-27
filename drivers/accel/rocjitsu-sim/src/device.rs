//! `RocjitsuSimHw` CRTP `AccelHw` leaf device implementation and GPUVM VMO table.

use crate::amdgcn::{AmdgcnExecStats, GpuMemBus};
use crate::aql_exec::{HsaAqlPacket, execute_aql_packet};
use crate::regs::{ROCJITSU_MAX_VMOS, RocjitsuPciBridge};
use core::mem::size_of;
use kernel_driver_kit::accel_crtp::{AccelEngine, AccelHw, AccelInfo, AccelKind};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{DmaCoherency, HalError, PhysAddr};

/// Reference CRTP `AccelHw` leaf modeling an AMD RDNA 3.5 / RDNA 4 (`gfx1151` / `gfx1201`)
/// AQL command processor (executes real 64-byte HSA AQL compute packets in mapped DMA memory,
/// interprets real AMDGCN `.hsaco` ELF64 GFX11/GFX9 bytecode, and optionally bridges to an
/// external host `rocjitsu` QEMU ivshmem PCIe device).
pub struct RocjitsuSimHw {
    info: AccelInfo,
    completed_fence: u64,
    last_iova: u64,
    hhdm_offset: u64,
    vmo_table: [(u64, u64, usize); ROCJITSU_MAX_VMOS],
    executed_packets: u64,
    last_amdgcn_stats: AmdgcnExecStats,
    pci_bridge: Option<RocjitsuPciBridge>,
}

pub type RocjitsuSimDevice<D> = AccelEngine<RocjitsuSimHw, D>;

impl GpuMemBus for RocjitsuSimHw {
    fn read_u32(&self, iova: u64) -> Option<u32> {
        let va = self.translate_iova_range(iova, 4)?;
        Some(unsafe { core::ptr::read_unaligned(va as *const u32) })
    }

    fn write_u32(&self, iova: u64, val: u32) -> bool {
        let Some(va) = self.translate_iova_range(iova, 4) else {
            return false;
        };
        unsafe { core::ptr::write_unaligned(va as *mut u32, val) };
        true
    }
}

impl RocjitsuSimHw {
    pub const fn new_strix_halo_gfx1151() -> Self {
        Self {
            info: AccelInfo {
                vendor: "AMD/rocjitsu",
                isa_name: "gfx1151",
                kind: AccelKind::Simulator,
                vram_bytes: 64 * 1024 * 1024 * 1024, // 64 GiB unified LPDDR5X pool
                unified_memory: true,
                compute_units: 40,
                max_queues: 8,
                rebar_supported: true,
            },
            completed_fence: 0,
            last_iova: 0,
            hhdm_offset: 0,
            vmo_table: [(0, 0, 0); ROCJITSU_MAX_VMOS],
            executed_packets: 0,
            last_amdgcn_stats: AmdgcnExecStats {
                workitems_executed: 0,
                instructions_executed: 0,
                stores_executed: 0,
                hit_endpgm: false,
            },
            pci_bridge: None,
        }
    }

    pub const fn new_cdna3_mi300x() -> Self {
        Self {
            info: AccelInfo {
                vendor: "AMD/rocjitsu",
                isa_name: "gfx942",
                kind: AccelKind::Simulator,
                vram_bytes: 192 * 1024 * 1024 * 1024, // 192 GiB HBM3 (8-XCD CDNA 3)
                unified_memory: false,
                compute_units: 304,
                max_queues: 64,
                rebar_supported: true,
            },
            completed_fence: 0,
            last_iova: 0,
            hhdm_offset: 0,
            vmo_table: [(0, 0, 0); ROCJITSU_MAX_VMOS],
            executed_packets: 0,
            last_amdgcn_stats: AmdgcnExecStats {
                workitems_executed: 0,
                instructions_executed: 0,
                stores_executed: 0,
                hit_endpgm: false,
            },
            pci_bridge: None,
        }
    }

    pub const fn new_cdna4_mi350x() -> Self {
        Self {
            info: AccelInfo {
                vendor: "AMD/rocjitsu",
                isa_name: "gfx950",
                kind: AccelKind::Simulator,
                vram_bytes: 288 * 1024 * 1024 * 1024, // 288 GiB HBM3e (8-XCD CDNA 4)
                unified_memory: false,
                compute_units: 256,
                max_queues: 64,
                rebar_supported: true,
            },
            completed_fence: 0,
            last_iova: 0,
            hhdm_offset: 0,
            vmo_table: [(0, 0, 0); ROCJITSU_MAX_VMOS],
            executed_packets: 0,
            last_amdgcn_stats: AmdgcnExecStats {
                workitems_executed: 0,
                instructions_executed: 0,
                stores_executed: 0,
                hit_endpgm: false,
            },
            pci_bridge: None,
        }
    }

    pub const fn new_rdna4_gfx1201() -> Self {
        Self {
            info: AccelInfo {
                vendor: "AMD/rocjitsu",
                isa_name: "gfx1201",
                kind: AccelKind::Simulator,
                vram_bytes: 16 * 1024 * 1024 * 1024,
                unified_memory: false,
                compute_units: 64,
                max_queues: 16,
                rebar_supported: true,
            },
            completed_fence: 0,
            last_iova: 0,
            hhdm_offset: 0,
            vmo_table: [(0, 0, 0); ROCJITSU_MAX_VMOS],
            executed_packets: 0,
            last_amdgcn_stats: AmdgcnExecStats {
                workitems_executed: 0,
                instructions_executed: 0,
                stores_executed: 0,
                hit_endpgm: false,
            },
            pci_bridge: None,
        }
    }

    /// Configures the Higher-Half Direct Map (HHDM) offset so the simulator can dereference
    /// mapped physical VMO buffers and HSA AQL packets via `hhdm_offset + phys`.
    pub fn set_hhdm_offset(&mut self, hhdm: u64) {
        self.hhdm_offset = hhdm;
    }

    pub const fn hhdm_offset(&self) -> u64 {
        self.hhdm_offset
    }

    /// Attaches an optional QEMU `ivshmem-plain` PCI bridge (`0x1AF4:0x1110`) for host
    /// `rocjitsu` co-simulation doorbell notifications & shared BAR2 AQL ring submission.
    pub fn attach_pci_bridge(&mut self, bridge: RocjitsuPciBridge) {
        self.pci_bridge = Some(bridge);
    }

    pub const fn pci_bridge(&self) -> Option<&RocjitsuPciBridge> {
        self.pci_bridge.as_ref()
    }

    pub const fn executed_packets(&self) -> u64 {
        self.executed_packets
    }

    pub const fn last_amdgcn_stats(&self) -> AmdgcnExecStats {
        self.last_amdgcn_stats
    }

    pub(crate) fn set_last_amdgcn_stats(&mut self, stats: AmdgcnExecStats) {
        self.last_amdgcn_stats = stats;
    }

    pub(crate) fn record_executed_packet(&mut self) {
        self.executed_packets = self.executed_packets.wrapping_add(1);
    }

    /// Translates a GPU virtual address (`gpu_va`) through `vmo_table` into a host/kernel
    /// virtual address (`hhdm_offset + phys`).
    pub fn translate_iova(&self, gpu_va: u64) -> Option<u64> {
        self.translate_iova_range(gpu_va, 1)
    }

    /// Translates `gpu_va` and verifies that `byte_len` contiguous bytes fall within the same
    /// mapped VMO entry before returning `hhdm_offset + phys`.
    pub(crate) fn translate_iova_range(&self, gpu_va: u64, byte_len: usize) -> Option<u64> {
        if byte_len == 0 {
            return None;
        }
        let req_len = byte_len as u64;
        for &(iova_base, phys_base, len) in &self.vmo_table {
            if len == 0 {
                continue;
            }
            let end = iova_base.checked_add(len as u64)?;
            if gpu_va >= iova_base {
                let offset = gpu_va - iova_base;
                if let Some(req_end) = gpu_va.checked_add(req_len) {
                    if req_end <= end {
                        let phys = phys_base.checked_add(offset)?;
                        return self.hhdm_offset.checked_add(phys);
                    }
                }
            }
        }
        None
    }

    /// Resolves `(host_va, remaining_bytes)` for a mapped VMO containing `gpu_va`.
    pub(crate) fn resolve_vmo_slice(&self, gpu_va: u64) -> Option<(u64, usize)> {
        for &(iova_base, phys_base, len) in &self.vmo_table {
            if len == 0 {
                continue;
            }
            let end = iova_base.checked_add(len as u64)?;
            if gpu_va >= iova_base && gpu_va < end {
                let offset = gpu_va - iova_base;
                let phys = phys_base.checked_add(offset)?;
                let va = self.hhdm_offset.checked_add(phys)?;
                return Some((va, (end - gpu_va) as usize));
            }
        }
        None
    }
}

impl DriverMeta for RocjitsuSimHw {
    const NAME: &'static str = "accel-rocjitsu-sim";
    const KIND: DriverKind = DriverKind::Accelerator;
}

impl AccelHw for RocjitsuSimHw {
    fn hw_info(&self) -> AccelInfo {
        self.info
    }

    fn hw_map_vmo(
        &mut self,
        dev_iova: u64,
        phys_base: PhysAddr,
        len_bytes: usize,
        _writable: bool,
    ) -> Result<(), HalError> {
        if len_bytes == 0 {
            return Err(HalError::InvalidAlignment);
        }
        // Update existing mapping for the same IOVA if present, otherwise claim first free slot.
        for entry in &mut self.vmo_table {
            if entry.2 == 0 || entry.0 == dev_iova {
                *entry = (dev_iova, phys_base.as_u64(), len_bytes);
                self.last_iova = dev_iova;
                return Ok(());
            }
        }
        Err(HalError::Exhausted)
    }

    fn hw_submit_packet(
        &mut self,
        queue_id: u16,
        cmd_iova: u64,
        cmd_len: u32,
        signal_fence: u64,
    ) -> Result<(), HalError> {
        self.last_iova = cmd_iova;

        let mapped_pkt = if self.hhdm_offset != 0 && (cmd_len as usize) >= size_of::<HsaAqlPacket>()
        {
            self.translate_iova_range(cmd_iova, size_of::<HsaAqlPacket>())
        } else {
            None
        };

        // When an external QEMU ivshmem-plain PCI bridge is attached, forward the real 64B AQL
        // packet into the BAR2 shared ring, advance `prod_idx` (Release), ring BAR0 doorbell
        // `0x0C`, and poll `cons_idx` (Acquire)!
        if let Some(mut bridge) = self.pci_bridge {
            let pkt = if let Some(pkt_va) = mapped_pkt {
                unsafe { core::ptr::read_unaligned(pkt_va as *const HsaAqlPacket) }
            } else {
                HsaAqlPacket::kernel_dispatch_1d(64, 64, 0, cmd_iova, 0)
            };
            let res = bridge.submit_aql_packet(queue_id, &pkt, cmd_iova);
            self.pci_bridge = Some(bridge);
            res?;
            self.executed_packets = self.executed_packets.wrapping_add(1);
            self.completed_fence = signal_fence;
            return Ok(());
        }

        if let Some(pkt_va) = mapped_pkt {
            execute_aql_packet(self, pkt_va);
        }

        self.completed_fence = signal_fence;
        Ok(())
    }

    fn hw_poll_fence(&mut self, _queue_id: u16, fence_val: u64) -> bool {
        self.completed_fence >= fence_val
    }
}

pub fn new_strix_halo_engine<D: DmaCoherency>() -> RocjitsuSimDevice<D> {
    AccelEngine::new(RocjitsuSimHw::new_strix_halo_gfx1151())
}
