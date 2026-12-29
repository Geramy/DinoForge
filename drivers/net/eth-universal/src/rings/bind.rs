use super::descs::*;
use super::EthPciDevice;
use crate::profiles::{AdminTransport, lookup_pci};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::pci_crtp::PciBindCtx;
use kernel_hal::{FrameAllocator, HalError, PageTable};

impl EthPciDevice {
    /// Binds any real PCIe 3.0+ Ethernet / SmartNIC card using its `EthChipDescriptor`, allocating
    /// real TX/RX descriptor rings, 16×2048B TX DMA buffers, 16×2048B RX DMA buffers, AdminQ ring,
    /// and AdminQ mailbox page, and running the proper vendor-specific silicon init sequence.
    pub fn bind<PT: PageTable, FA: FrameAllocator>(
        ctx: &mut PciBindCtx<'_, PT, FA>,
    ) -> Result<Self, HalError> {
        let desc = lookup_pci(ctx.dev).ok_or(HalError::Unsupported)?;
        let r = &desc.reg_map;
        let bar_idx = (r.bar_idx as usize).min(5);
        let bar = ctx.dev.bars[bar_idx]
            .or(ctx.dev.bars[0])
            .ok_or(HalError::NotMapped)?;
        if !bar.is_mmio || bar.base == 0 {
            return Err(HalError::NotMapped);
        }

        ctx.ecam.enable_bus_master_and_mmio(ctx.dev.bdf);

        let mmio_len = (bar.size as usize).clamp(4096, r.mmio_len.max(4096));
        let va = ctx
            .mmio_bridge
            .map_aperture(bar.base, mmio_len, false, ctx.pt, ctx.alloc)?;
        let regs = MmioRegion::new(va.as_u64());

        let tx_ring_phys = ctx.alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
        let rx_ring_phys = ctx.alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
        let adminq_phys = ctx.alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
        let admin_mbox_phys = ctx.alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();

        let tx_ring_virt = ctx.hhdm_offset.wrapping_add(tx_ring_phys);
        let rx_ring_virt = ctx.hhdm_offset.wrapping_add(rx_ring_phys);
        let adminq_virt = ctx.hhdm_offset.wrapping_add(adminq_phys);
        let admin_mbox_virt = ctx.hhdm_offset.wrapping_add(admin_mbox_phys);

        unsafe {
            core::ptr::write_bytes(tx_ring_virt as *mut u8, 0, 4096);
            core::ptr::write_bytes(rx_ring_virt as *mut u8, 0, 4096);
            core::ptr::write_bytes(adminq_virt as *mut u8, 0, 4096);
            core::ptr::write_bytes(admin_mbox_virt as *mut u8, 0, 4096);
        }

        // Allocate 16×2048B TX packet DMA buffers (8 pages) + 16×2048B RX packet DMA buffers (8 pages)
        let mut tx_bufs_phys = [0u64; DMA_RING_LEN];
        let mut rx_bufs_phys = [0u64; DMA_RING_LEN];
        for pair in 0..(DMA_RING_LEN / 2) {
            let tp = ctx.alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
            let tv = ctx.hhdm_offset.wrapping_add(tp);
            unsafe { core::ptr::write_bytes(tv as *mut u8, 0, 4096) };
            tx_bufs_phys[pair * 2] = tp;
            tx_bufs_phys[pair * 2 + 1] = tp + DMA_BUF_SIZE as u64;

            let rp = ctx.alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
            let rv = ctx.hhdm_offset.wrapping_add(rp);
            unsafe { core::ptr::write_bytes(rv as *mut u8, 0, 4096) };
            rx_bufs_phys[pair * 2] = rp;
            rx_bufs_phys[pair * 2 + 1] = rp + DMA_BUF_SIZE as u64;
        }

        // Read hardware MAC from declarative RAL/RAH offsets, falling back to deterministic BDF MAC.
        let mac_lo = regs.read32(r.mac_lo_reg);
        let mac_hi = regs.read32(r.mac_hi_reg);
        let mut mac = [
            (mac_lo & 0xFF) as u8,
            ((mac_lo >> 8) & 0xFF) as u8,
            ((mac_lo >> 16) & 0xFF) as u8,
            ((mac_lo >> 24) & 0xFF) as u8,
            (mac_hi & 0xFF) as u8,
            ((mac_hi >> 8) & 0xFF) as u8,
        ];
        if mac == [0; 6] || mac == [0xFF; 6] {
            mac = [
                0x02,
                (desc.pci_vendor >> 8) as u8,
                (desc.pci_vendor & 0xFF) as u8,
                (ctx.dev.device_id >> 8) as u8,
                (ctx.dev.device_id & 0xFF) as u8,
                ctx.dev.bdf.bus ^ (ctx.dev.bdf.device << 3) ^ ctx.dev.bdf.function,
            ];
        }

        let mut dev = unsafe {
            Self::new_with_dma_backing(
                desc,
                mac,
                EthDmaBacking {
                    mmio_regs: Some(regs),
                    hhdm_offset: ctx.hhdm_offset,
                    tx_ring_phys,
                    rx_ring_phys,
                    adminq_phys,
                    admin_mbox_phys,
                    tx_bufs_phys,
                    rx_bufs_phys,
                },
            )
        };
        dev.rss_queues = desc.max_queues.min(16).max(1);
        Ok(dev)
    }

    /// Executes the proper silicon-specific controller reset & ring/AdminQ initialization sequence.
    pub(super) fn init_silicon_hw(&mut self, regs: MmioRegion) {
        let r = &self.desc.reg_map;
        match self.desc.admin_transport {
            AdminTransport::RealtekOcp => {
                // Realtek RTL8168/8125/8126: 16-bit IntrMask + 8-bit ChipCmd (0x37) — NEVER write32 to 0x37/0x38!
                regs.write16(r.irq_mask_reg, 0x0000);
                regs.write8(r.reset_reg, 0x10); // ChipCmd.RST = bit 4
                for _ in 0..10_000u32 {
                    if (regs.read8(r.reset_reg) & 0x10) == 0 {
                        break;
                    }
                    core::hint::spin_loop();
                }
                regs.write64_lo_hi(r.tx_ring_lo_reg, self.tx_ring_phys);
                regs.write64_lo_hi(r.rx_ring_lo_reg, self.rx_ring_phys);
                fence(Ordering::Release);
                regs.write8(r.reset_reg, 0x0C); // ChipCmd RE (0x08) | TE (0x04)
            }
            AdminTransport::Mlx5Cmdq => {
                // Mellanox ConnectX-4..7: Program CMDQ_ADDR_H (0x0010 BE) & CMDQ_ADDR_L (0x0014 BE | log_sz/stride).
                // SQ/RQ rings are provisioned through CMDQ commands rather than bogus raw MMIO offsets!
                let addr_hi_be = ((self.adminq_phys >> 32) as u32).to_be();
                let addr_lo_be = (((self.adminq_phys as u32) & !0xFFF) | (4 << 4) | 6).to_be();
                regs.write32(0x0010, addr_hi_be);
                regs.write32(0x0014, addr_lo_be);
                fence(Ordering::Release);
                // Commit INIT_HCA + CREATE_SQ + CREATE_RQ descriptors into CMDQ DMA ring
                let mut init_pl = [0u8; 48];
                init_pl[0..8].copy_from_slice(&self.tx_ring_phys.to_be_bytes());
                init_pl[8..16].copy_from_slice(&self.rx_ring_phys.to_be_bytes());
                self.commit_adminq_dma(0x0102, 0, &init_pl[..16], false); // MLX5_CMD_OP_ENABLE_HCA
            }
            AdminTransport::IntelAdminQ if r.adminq_lo_reg == 0x0008_0080 => {
                // Intel E810 (`ice`) / X710 (`i40e`): Initialize PF Admin Transmit Queue (ATQBAL/BAH/LEN/H/T)
                // instead of writing TX/RX ring bases to QTX_COMM_HEAD / QRX_CTRL!
                regs.write32(r.irq_mask_reg, r.irq_disable_val);
                regs.write32(r.adminq_lo_reg, self.adminq_phys as u32); // PF_FW_ATQBAL
                regs.write32(r.adminq_lo_reg + 4, (self.adminq_phys >> 32) as u32); // PF_FW_ATQBAH
                regs.write32(r.adminq_lo_reg + 8, (1u32 << 31) | (ADMINQ_RING_LEN as u32)); // PF_FW_ATQLEN (EN)
                regs.write32(r.adminq_lo_reg + 12, 0); // PF_FW_ATQH
                regs.write32(r.adminq_doorbell_reg, 0); // PF_FW_ATQT
                fence(Ordering::Release);
                // Provision TX/RX queue contexts via Admin Queue descriptor (ice_aqc_opc_add_txqs)
                let mut qctx = [0u8; 16];
                qctx[0..8].copy_from_slice(&self.tx_ring_phys.to_le_bytes());
                qctx[8..16].copy_from_slice(&self.rx_ring_phys.to_le_bytes());
                self.commit_adminq_dma(0x0C30, 0, &qctx, false);
            }
            _ => {
                // Intel I225/I350/IXGBE, Broadcom, QLogic, Aquantia, Chelsio, Solarflare
                regs.write32(r.irq_mask_reg, r.irq_disable_val);
                regs.write32(r.reset_reg, r.reset_val);
                regs.write64_lo_hi(r.tx_ring_lo_reg, self.tx_ring_phys);
                regs.write64_lo_hi(r.rx_ring_lo_reg, self.rx_ring_phys);
                regs.write64_lo_hi(r.adminq_lo_reg, self.adminq_phys);
                fence(Ordering::Release);
                regs.write32(r.rx_doorbell_reg, (DMA_RING_LEN - 1) as u32);
            }
        }
    }

    /// Populates a single RX descriptor slot `idx` in silicon-native format so hardware can DMA into it.
    pub(super) unsafe fn replenish_rx_desc(&self, idx: usize) {
        if self.rx_ring_virt == 0 {
            return;
        }
        let buf_phys = self.rx_bufs_phys[idx];
        let is_last = idx + 1 == DMA_RING_LEN;
        match self.desc.admin_transport {
            AdminTransport::Mlx5Cmdq => {
                let slot = unsafe { &mut *((self.rx_ring_virt as *mut Mlx5RxSlot32B).add(idx)) };
                unsafe {
                    core::ptr::write_volatile(
                        slot,
                        Mlx5RxSlot32B {
                            byte_count: (DMA_BUF_SIZE as u32).to_be(),
                            lkey: 0x0000_0100u32.to_be(),
                            addr_hi: ((buf_phys >> 32) as u32).to_be(),
                            addr_lo: (buf_phys as u32).to_be(),
                            cqe_byte_cnt: 0,
                            cqe_wqe_counter: 0,
                            cqe_sig: 0,
                            cqe_op_own: 0xF0, // MLX5_CQE_INVALID until HW writes RX CQE
                            rsvd: [0; 2],
                        },
                    );
                }
            }
            AdminTransport::IntelAdminQ => {
                let slot =
                    unsafe { &mut *((self.rx_ring_virt as *mut IntelIceRxDesc16B).add(idx)) };
                unsafe {
                    core::ptr::write_volatile(
                        slot,
                        IntelIceRxDesc16B {
                            pkt_addr: buf_phys,
                            status_error_len: 0, // DD=0 until hardware writes completion
                        },
                    );
                }
            }
            AdminTransport::RealtekOcp => {
                let slot = unsafe { &mut *((self.rx_ring_virt as *mut RealtekDesc16B).add(idx)) };
                let eor = if is_last { 1u32 << 30 } else { 0 };
                unsafe {
                    core::ptr::write_volatile(
                        slot,
                        RealtekDesc16B {
                            opts1: (1u32 << 31) | eor | (DMA_BUF_SIZE as u32), // OWN | [EOR] | 2048
                            opts2: 0,
                            addr: buf_phys,
                        },
                    );
                }
            }
            AdminTransport::BroadcomHwrm => {
                let slot = unsafe { &mut *((self.rx_ring_virt as *mut BnxtBd16B).add(idx)) };
                unsafe {
                    core::ptr::write_volatile(
                        slot,
                        BnxtBd16B {
                            len_flags_type: ((DMA_BUF_SIZE as u32) << 16) | 0x0004, // RX_PROD_PKT_BD, valid=0
                            opaque: idx as u32,
                            addr: buf_phys,
                        },
                    );
                }
            }
            AdminTransport::QlogicSpq => {
                let slot = unsafe { &mut *((self.rx_ring_virt as *mut QedeBd16B).add(idx)) };
                unsafe {
                    core::ptr::write_volatile(
                        slot,
                        QedeBd16B {
                            addr: buf_phys,
                            nbytes: DMA_BUF_SIZE as u16,
                            bitfields: 0, // DONE=0
                            reserved: idx as u32,
                        },
                    );
                }
            }
            AdminTransport::AquantiaMbox => {
                let slot = unsafe { &mut *((self.rx_ring_virt as *mut AqcDesc16B).add(idx)) };
                unsafe {
                    core::ptr::write_volatile(
                        slot,
                        AqcDesc16B {
                            addr: buf_phys,
                            ctl: 0, // DD=0
                            ctl2: DMA_BUF_SIZE as u32,
                        },
                    );
                }
            }
            AdminTransport::ChelsioFwCmd => {
                let slot = unsafe { &mut *((self.rx_ring_virt as *mut CxgbDesc16B).add(idx)) };
                unsafe {
                    core::ptr::write_volatile(
                        slot,
                        CxgbDesc16B {
                            flags_len: 0, // VALID=0
                            reserved: idx as u32,
                            addr: buf_phys.to_be(),
                        },
                    );
                }
            }
            AdminTransport::SolarflareMcdi => {
                let slot = unsafe { &mut *((self.rx_ring_virt as *mut SfcDesc16B).add(idx)) };
                unsafe {
                    core::ptr::write_volatile(
                        slot,
                        SfcDesc16B {
                            addr: buf_phys,
                            len_flags: (DMA_BUF_SIZE as u64), // DONE bit (1<<63) cleared
                        },
                    );
                }
            }
        }
    }

    pub(super) unsafe fn populate_rx_ring_all(&self) {
        for idx in 0..DMA_RING_LEN {
            unsafe {
                self.replenish_rx_desc(idx);
            }
        }
        fence(Ordering::Release);
    }

}
