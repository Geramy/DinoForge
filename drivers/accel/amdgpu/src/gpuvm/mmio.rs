use super::pte::*;
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::{HalError, PhysAddr};

impl GpuVmSpace {
    /// Exports a single 4 KiB page-table node into a hardware 512-entry `u64` DMA page.
    pub fn export_table_page(&self, node_idx: usize, out: &mut [u64; 512]) -> Result<PhysAddr, HalError> {
        if node_idx >= self.node_count || node_idx >= MAX_PT_NODES || !self.nodes[node_idx].in_use {
            return Err(HalError::NotMapped);
        }
        let pa = self.nodes[node_idx].phys_addr;
        if self.phys_backed {
            let ptr = self.hhdm_offset.wrapping_add(pa) as *const u64;
            for (slot, dst) in out.iter_mut().enumerate() {
                *dst = unsafe { core::ptr::read_volatile(ptr.add(slot)) };
            }
            return Ok(PhysAddr::new(pa));
        }

        out.fill(0);
        let target = node_idx as u16;
        for i in 0..self.entry_count {
            if self.entry_node[i] == target {
                let slot = self.entry_slot[i] as usize;
                if slot < 512 {
                    out[slot] = self.entry_val[i];
                }
            }
        }
        Ok(PhysAddr::new(pa))
    }

    /// Builds hardware `GCVM_CONTEXTx` base address and `GCVM_INVALIDATE_ENG` flush registers
    /// for the given `vmid` (`0..16`).
    pub const fn build_vm_context_regs(&self, vmid: u8) -> VmContextRegs {
        let vmid_clamped = vmid & 0x0F;
        // Hardware stores the root PDB2 address shifted right by 12 bits (4 KiB page frame number).
        let pt_base_pfn = self.root_phys >> GPUVM_PAGE_SHIFT;
        // 48-bit GPUVA end address in 4 KiB pages: (1 << 36) - 1.
        let end_pfn: u64 = (1u64 << 36) - 1;
        let vmid_mask: u32 = 1u32 << (vmid_clamped as u32);

        VmContextRegs {
            vmid: vmid_clamped,
            page_table_base_addr_lo: pt_base_pfn as u32,
            page_table_base_addr_hi: (pt_base_pfn >> 32) as u32,
            page_table_start_addr_lo: 0,
            page_table_start_addr_hi: 0,
            page_table_end_addr_lo: end_pfn as u32,
            page_table_end_addr_hi: (end_pfn >> 32) as u32,
            context_cntl: VM_CONTEXT_CNTL_ENABLE
                | VM_CONTEXT_CNTL_DEPTH_4LEVEL
                | VM_CONTEXT_CNTL_RETRY_FAULT,
            vm_invalidate_eng_req: vmid_mask
                | VM_INV_FLUSH_TYPE_HEAVYWEIGHT
                | VM_INV_L2_PTES
                | VM_INV_L2_PDE0
                | VM_INV_L2_PDE1
                | VM_INV_L2_PDE2
                | VM_INV_L1_PTES,
            vm_invalidate_eng_ack_mask: vmid_mask,
        }
    }

    /// Programs `MM_GCVM_CONTEXTx_PAGE_TABLE_BASE_ADDR_LO32/HI32` + `CNTL` into BAR5 MMIO,
    /// triggers `MM_GCVM_INVALIDATE_ENG17_REQ`, and polls `MM_GCVM_INVALIDATE_ENG17_ACK`
    /// until hardware acknowledges the TLB flush (or returns `HalError::Exhausted` on timeout).
    pub fn program_and_invalidate_mmio(
        &self,
        mmio: MmioRegion,
        mmio_size: usize,
        vmid: u8,
        poll_limit: u32,
    ) -> Result<VmContextRegs, HalError> {
        let regs = self.build_vm_context_regs(vmid);
        let needed_mmio = (MM_GCVM_INVALIDATE_ENG17_ACK_OFF + 4) as usize;
        if mmio.base() == 0 || mmio_size < needed_mmio {
            return Ok(regs);
        }

        let vmid_stride = (regs.vmid as u64) * 8;
        let base_lo_off = MM_GCVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_LO32_OFF + vmid_stride;
        let base_hi_off = MM_GCVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_HI32_OFF + vmid_stride;
        let cntl_off = MM_GCVM_CONTEXT0_CNTL_OFF + (regs.vmid as u64) * 4;

        mmio.write32(base_lo_off, regs.page_table_base_addr_lo);
        mmio.write32(base_hi_off, regs.page_table_base_addr_hi);
        mmio.write32(cntl_off, regs.context_cntl);
        fence(Ordering::Release);
        mmio.write32(MM_GCVM_INVALIDATE_ENG17_REQ_OFF, regs.vm_invalidate_eng_req);

        for _ in 0..poll_limit.max(1) {
            let ack = mmio.read32(MM_GCVM_INVALIDATE_ENG17_ACK_OFF);
            if (ack & regs.vm_invalidate_eng_ack_mask) == regs.vm_invalidate_eng_ack_mask {
                fence(Ordering::Acquire);
                return Ok(regs);
            }
            core::hint::spin_loop();
        }
        Err(HalError::Exhausted)
    }
}
