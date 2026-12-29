use core::fmt::Write;
use kernel_hal::{Arch, PageTable, PlatformDevices, VirtAddr};

use super::super::{SYSCALL_STATE, USER_VA_LIMIT, VMA_OP_RING_LEN, VmaOpRecord};
use crate::demand_elf::{DemandVma, PageBacking};
use crate::mm::frame::{
    BitmapFrameAllocator, madvise_stats, query_pfn_trace, take_fault_probe_va,
};
use crate::sync::SpinLock;

static FAULT_DIAG_CONSOLE_LOCK: SpinLock<()> = SpinLock::new(());

pub type VaProbeTuple = (
    u64,
    bool,
    (&'static str, u32, u64),
    (&'static str, u32, u64),
    Option<(u32, u64)>,
);

fn find_pa_alias<A: Arch>(own_pid: u32, phys_page: u64, ps: u64) -> Option<(u32, u64)> {
    let st = SYSCALL_STATE.try_lock()?;
    for (&pid, pcb) in &st.processes {
        if pid == own_pid {
            continue;
        }
        let Some(mm_g) = pcb.mm.try_lock() else {
            continue;
        };
        let Some(ref opaque_pt) = mm_g.pt else {
            continue;
        };
        let pt_ptr = opaque_pt.ptr();
        if pt_ptr == 0 {
            continue;
        }
        let other_pt = unsafe { &*(pt_ptr as *const A::PageTable) };
        for (other_va, backing) in mm_g.demand_aspace.iter_page_backings() {
            if !matches!(backing, PageBacking::Resident)
                || mm_g.shared_ro_vas.contains_key(&other_va)
            {
                continue;
            }
            if let Some(opa) = other_pt.translate(VirtAddr::new(other_va))
                && (opa.as_u64() & !(ps - 1)) == phys_page
            {
                return Some((pid, other_va));
            }
        }
    }
    None
}

fn probe_va_owner_for_pid<A: Arch>(va: u64, own_pid: u32) -> Option<VaProbeTuple> {
    if va < 4096 || va >= USER_VA_LIMIT {
        return None;
    }
    let ps = (A::PAGE_SIZE as u64).max(4096);
    let page_va = va & !(ps - 1);
    let pa = A::active_page_table().translate(VirtAddr::new(page_va))?;
    let phys_page = pa.as_u64() & !(ps - 1);
    let is_zero = if cfg!(target_os = "none") {
        let page_ptr = A::HHDM_OFFSET.wrapping_add(phys_page) as *const u64;
        let words = unsafe { core::slice::from_raw_parts(page_ptr, (ps as usize) / 8) };
        words.iter().all(|&w| w == 0)
    } else {
        false
    };
    let (alloc_tr, free_tr) = query_pfn_trace(phys_page);
    let alias = find_pa_alias::<A>(own_pid, phys_page, ps);
    Some((phys_page, is_zero, alloc_tr, free_tr, alias))
}

#[allow(dead_code)]
pub fn debug_probe_va_owner<A: Arch>(va: u64) -> Option<VaProbeTuple> {
    probe_va_owner_for_pid::<A>(va, 0)
}

#[inline]
fn short_file(path: &'static str) -> &'static str {
    match path.rsplit_once('/') {
        Some((_, tail)) => tail,
        None => path,
    }
}

fn write_probe_line<W: Write>(
    con: &mut W,
    label: &str,
    va: u64,
    alloc_ptr: usize,
    probe: &VaProbeTuple,
) {
    let (phys_page, is_zero, (af, al, aseq), (ff, fl, fseq), alias) = *probe;
    let used_str = if alloc_ptr != 0 {
        let alloc = unsafe { &*(alloc_ptr as *const BitmapFrameAllocator) };
        if alloc.is_frame_allocated(kernel_hal::PhysAddr::new(phys_page)) {
            "used"
        } else {
            "FREE!"
        }
    } else {
        "n/a"
    };
    let _ = write!(
        con,
        " {}={:#x}(pa={:#x},z={},bm={},a={}:{}#{},f={}:{}#{}",
        label,
        va,
        phys_page,
        is_zero as u8,
        used_str,
        short_file(af),
        al,
        aseq,
        short_file(ff),
        fl,
        fseq,
    );
    match alias {
        Some((apid, ava)) => {
            let _ = write!(con, ",alias={}:{:#x})", apid, ava);
        }
        None => {
            let _ = write!(con, ")");
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct FaultDiagInfo {
    pub dev_ptr: usize,
    pub alloc_ptr: usize,
    pub pid: u32,
    pub tid: u32,
    pub cpu: u16,
    pub ttbr0: u64,
    pub vma: Option<DemandVma>,
    pub pc_vma: Option<DemandVma>,
    pub vma_ops: [VmaOpRecord; VMA_OP_RING_LEN],
    pub vma_ops_len: usize,
}

impl Default for FaultDiagInfo {
    fn default() -> Self {
        Self {
            dev_ptr: 0,
            alloc_ptr: 0,
            pid: 0,
            tid: 0,
            cpu: 0,
            ttbr0: 0,
            vma: None,
            pc_vma: None,
            vma_ops: [(0, 0, 0, 0, 0); VMA_OP_RING_LEN],
            vma_ops_len: 0,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn log_fatal_user_fault<A: Arch, P: PlatformDevices>(
    diag: &FaultDiagInfo,
    fault_va: u64,
    fault_rip: u64,
    is_write: bool,
    is_exec: bool,
    is_present: bool,
    is_illegal: bool,
) {
    if diag.dev_ptr == 0 {
        return;
    }
    let ps = (A::PAGE_SIZE as u64).max(4096);
    let mut pc_pa_opt: Option<u64> = None;
    let mut pc_page_zero = false;
    let insn_opt: Option<u32> = if cfg!(target_os = "none")
        && fault_rip >= 4096
        && fault_rip < crate::state::USER_VA_LIMIT
        && (fault_rip & 3) == 0
    {
        let page_va = fault_rip & !(ps - 1);
        A::active_page_table()
            .translate(VirtAddr::new(page_va))
            .map(|pa| {
                let phys_page = pa.as_u64() & !(ps - 1);
                pc_pa_opt = Some(phys_page);
                let page_ptr = A::HHDM_OFFSET.wrapping_add(phys_page) as *const u64;
                let words = unsafe { core::slice::from_raw_parts(page_ptr, (ps as usize) / 8) };
                pc_page_zero = words.iter().all(|&w| w == 0);
                let page_off = fault_rip & (ps - 1) & !3;
                let ptr = (A::HHDM_OFFSET.wrapping_add(phys_page) + page_off) as *const u32;
                unsafe { core::ptr::read_unaligned(ptr) }
            })
    } else {
        None
    };

    let pc_alloc_str = if let Some(pc_pa) = pc_pa_opt
        && diag.alloc_ptr != 0
    {
        let alloc = unsafe { &*(diag.alloc_ptr as *const BitmapFrameAllocator) };
        if alloc.is_frame_allocated(kernel_hal::PhysAddr::new(pc_pa)) {
            "used"
        } else {
            "FREE!"
        }
    } else {
        "n/a"
    };

    let probe_va = take_fault_probe_va(diag.cpu as usize);
    let pc_probe = probe_va_owner_for_pid::<A>(fault_rip, diag.pid);
    let va_probe = if fault_va >= 4096 && fault_va < USER_VA_LIMIT {
        probe_va_owner_for_pid::<A>(fault_va, diag.pid)
    } else {
        None
    };
    let x0_probe = if probe_va >= 4096 && probe_va < USER_VA_LIMIT {
        probe_va_owner_for_pid::<A>(probe_va, diag.pid)
    } else {
        None
    };

    let _con_guard = FAULT_DIAG_CONSOLE_LOCK.lock();
    let devs = unsafe { &mut *(diag.dev_ptr as *mut P) };
    let mut con = kernel_hal::PlatformConsole(devs);
    let _ = write!(
        con,
        "[df-kern-fault] pid={} tid={} cpu={} va={:#x} pc={:#x} wr={} ex={} pres={} ill={} ttbr0={:#x}",
        diag.pid,
        diag.tid,
        diag.cpu,
        fault_va,
        fault_rip,
        is_write as u8,
        is_exec as u8,
        is_present as u8,
        is_illegal as u8,
        diag.ttbr0,
    );
    match insn_opt {
        Some(w) => {
            let _ = write!(
                con,
                " insn={:#010x} pc_pa={:#x} pg_zero={} pc_alloc={}",
                w,
                pc_pa_opt.unwrap_or(0),
                pc_page_zero as u8,
                pc_alloc_str
            );
        }
        None => {
            let _ = write!(con, " insn=none");
        }
    }
    if let Some(pv) = diag.pc_vma {
        let _ = write!(con, " pc_vma=[{:#x}..{:#x} fl={:#x}]", pv.start_va, pv.end_va, pv.flags);
    }
    match diag.vma {
        Some(v) => {
            let _ = writeln!(con, " vma=[{:#x}..{:#x} fl={:#x}]", v.start_va, v.end_va, v.flags);
        }
        None => {
            let _ = writeln!(con, " vma=none");
        }
    }
    if pc_probe.is_some() || va_probe.is_some() || x0_probe.is_some() {
        let _ = write!(con, "[df-kern-probe] pid={}", diag.pid);
        if let Some(ref p) = pc_probe {
            write_probe_line(&mut con, "pc", fault_rip, diag.alloc_ptr, p);
        }
        if let Some(ref p) = va_probe {
            write_probe_line(&mut con, "va", fault_va, diag.alloc_ptr, p);
        }
        if let Some(ref p) = x0_probe {
            write_probe_line(&mut con, "x0", probe_va, diag.alloc_ptr, p);
        }
        let _ = writeln!(con);
    }
    let (madv_calls, madv_pages) = madvise_stats();
    let _ = writeln!(
        con,
        "[df-madvise-stat] calls={} pages_freed={}",
        madv_calls, madv_pages
    );
    if diag.vma_ops_len > 0 {
        let page_va = fault_va & !(ps - 1);
        let page_end = page_va.saturating_add(ps);
        let pc_page_va = fault_rip & !(ps - 1);
        let pc_page_end = pc_page_va.saturating_add(ps);
        let slice = &diag.vma_ops[..diag.vma_ops_len.min(VMA_OP_RING_LEN)];
        let has_hit = slice.iter().any(|&(_, _, va, len, _)| {
            (va < page_end && va.saturating_add(len) > page_va)
                || (va < pc_page_end && va.saturating_add(len) > pc_page_va)
        });
        let _ = write!(con, "[df-kern-vmaops] pid={} hit={}:", diag.pid, has_hit as u8);
        let mut shown = 0usize;
        for &(op, tid, va, len, prot) in slice.iter().rev() {
            let overlaps = (va < page_end && va.saturating_add(len) > page_va)
                || (va < pc_page_end && va.saturating_add(len) > pc_page_va);
            if has_hit && !overlaps {
                continue;
            }
            let _ = write!(con, " ({},t={},va={:#x},l={:#x},p={:#x})", op, tid, va, len, prot);
            shown += 1;
            if shown >= 8 {
                break;
            }
        }
        let _ = writeln!(con);
    }
    let (madv_calls, madv_pages) = madvise_stats();
    let _ = writeln!(
        con,
        "[df-madvise-stat] calls={} pages_freed={}",
        madv_calls, madv_pages
    );
}

pub(super) fn log_heap_anomaly_if_any<P: PlatformDevices>(dev_ptr: usize) {
    if dev_ptr == 0 {
        return;
    }
    if let Some(anom) = crate::mm::heap::take_heap_anomaly() {
        let _con_guard = FAULT_DIAG_CONSOLE_LOCK.lock();
        let devs = unsafe { &mut *(dev_ptr as *mut P) };
        let mut con = kernel_hal::PlatformConsole(devs);
        let _ = writeln!(
            con,
            "[HEAP-ANOMALY] kind={:?} ptr={:#x} magic={:#x} size={} total={}",
            anom.kind, anom.bad_ptr, anom.magic, anom.size, anom.total_anomalies
        );
    }
    while let Some(d) = crate::mm::frame::take_frame_anomaly_detail() {
        let _con_guard = FAULT_DIAG_CONSOLE_LOCK.lock();
        let devs = unsafe { &mut *(dev_ptr as *mut P) };
        let mut con = kernel_hal::PlatformConsole(devs);
        let _ = writeln!(
            con,
            "[FRAME-ANOMALY] kind={} dbl={} bad={} pa={:#x} alloc={}:{} 1st={}:{} 2nd={}:{}",
            d.kind,
            d.double_frees,
            d.bad_frees,
            d.pa,
            d.alloc_file,
            d.alloc_line,
            d.first_free_file,
            d.first_free_line,
            d.second_free_file,
            d.second_free_line,
        );
    }
}
