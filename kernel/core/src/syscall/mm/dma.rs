//! IOMMU DMA map, remap, and unmap syscalls (`DmaMap`, `DmaRemap`, `DmaUnmap`).

use crate::cap::CapObject;
use crate::state::{SYSCALL_STATE, valid_user_range};
use crate::syscall::sec_perm::try_auto_consent_device;
use kernel_hal::{Iommu, PhysAddr, PlatformDevices};
use runtime_abi::syscall::{CapId, CapRights, DeviceId, DmaMappingInfo, Errno};

pub(crate) fn handle_dma_map<P: PlatformDevices>(a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    // a0 = vmo_cap, a1 = device_id, a2 = access, a3 = &mut DmaMappingInfo
    if !valid_user_range(a3, core::mem::size_of::<DmaMappingInfo>() as u64, 64) {
        return Errno::Inval as isize;
    }
    let target_id = DeviceId(a1 as u32);
    let access = a2 as u32;
    let caller_pid = crate::state::current_caller_pid_registered();
    let mut st = SYSCALL_STATE.lock();
    if st.is_revoked_for(caller_pid)
        || (!st.sandbox_for(caller_pid).allows_device(target_id)
            && !try_auto_consent_device::<P>(&mut st, target_id))
    {
        return Errno::Perm as isize;
    }
    if st.devices_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let dev_class = {
        let devs = unsafe { &*(st.devices_ptr as *const P) };
        match devs.device_table().iter().find(|r| r.id == target_id) {
            Some(r) => r.class,
            None => return Errno::NoEnt as isize,
        }
    };
    let (vmo_phys, size_bytes) = match st.caps.get(CapId(a0 as u32), CapRights::DMA) {
        Some(e) => match e.object {
            CapObject::Vmo {
                phys_base,
                size_bytes,
            } => (phys_base, size_bytes),
            _ => return Errno::BadCap as isize,
        },
        None => return Errno::BadCap as isize,
    };
    let Some(backing) = st.vmo_store.get(&vmo_phys).cloned() else {
        return Errno::NoEnt as isize;
    };
    let Some(base_pa) = backing
        .contiguous_phys
        .or_else(|| backing.pages.first().copied().flatten())
    else {
        return Errno::NoEnt as isize;
    };
    let (dev_iova, path_kind) = if dev_class == 3 {
        let Some(ref mut accel) = st.accel else {
            return Errno::NoEnt as isize;
        };
        let Ok(iova) = accel.map_vmo(base_pa, size_bytes as usize, (access & 2) != 0) else {
            return Errno::NoMem as isize;
        };
        let pk = if accel.info().unified_memory {
            0
        } else if accel.info().rebar_supported {
            1
        } else {
            2
        };
        (iova, pk)
    } else {
        let iova = ((target_id.0 as u64) << 36) | (st.next_dma_iova & 0xF_FFFF_FFFF);
        st.next_dma_iova += (size_bytes + 4095) & !4095;
        (iova, 0)
    };
    let ps = backing.page_size;
    for (idx, slot) in backing.pages.iter().enumerate() {
        if let Some(pa) = slot {
            let _ = st.iommu.map_dma(
                target_id.0,
                dev_iova + (idx * ps) as u64,
                *pa,
                ps,
                (access & 2) != 0,
            );
        }
    }
    st.iommu.flush_iotlb(target_id.0);
    let Some(dma_cap) = st.caps.insert(
        CapObject::DmaMapping {
            vmo_phys,
            size_bytes,
            device_id: target_id,
            dev_iova,
            access,
            path_kind,
        },
        CapRights(CapRights::DMA.0 | CapRights::MAP.0),
    ) else {
        return Errno::NoMem as isize;
    };
    let info = DmaMappingInfo {
        dma_cap,
        device_id: target_id,
        path_kind,
        access,
        dev_iova,
        size_bytes,
    };
    unsafe { core::ptr::write_unaligned(a3 as *mut DmaMappingInfo, info) };
    0
}

pub(crate) fn handle_dma_remap<P: PlatformDevices>(a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    // a0 = dma_cap, a1 = new_device_id, a2 = new_access, a3 = &mut DmaMappingInfo
    if !valid_user_range(a3, core::mem::size_of::<DmaMappingInfo>() as u64, 64) {
        return Errno::Inval as isize;
    }
    let new_id = DeviceId(a1 as u32);
    let new_access = a2 as u32;
    let caller_pid = crate::state::current_caller_pid_registered();
    let mut st = SYSCALL_STATE.lock();
    if st.is_revoked_for(caller_pid)
        || (!st.sandbox_for(caller_pid).allows_device(new_id)
            && !try_auto_consent_device::<P>(&mut st, new_id))
    {
        return Errno::Perm as isize;
    }
    if st.devices_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let dev_class = {
        let devs = unsafe { &*(st.devices_ptr as *const P) };
        match devs.device_table().iter().find(|r| r.id == new_id) {
            Some(r) => r.class,
            None => return Errno::NoEnt as isize,
        }
    };
    let (vmo_phys, size_bytes) = match st.caps.get(CapId(a0 as u32), CapRights::DMA) {
        Some(e) => match e.object {
            CapObject::DmaMapping {
                vmo_phys,
                size_bytes,
                ..
            } => (vmo_phys, size_bytes),
            _ => return Errno::BadCap as isize,
        },
        None => return Errno::BadCap as isize,
    };
    let (new_iova, path_kind) = if dev_class == 3 {
        let Some(ref mut accel) = st.accel else {
            return Errno::NoEnt as isize;
        };
        let Ok(iova) = accel.map_vmo(
            PhysAddr::new(vmo_phys),
            size_bytes as usize,
            (new_access & 2) != 0,
        ) else {
            return Errno::NoMem as isize;
        };
        (iova, if accel.info().unified_memory { 0 } else { 1 })
    } else {
        let iova = ((new_id.0 as u64) << 36) | (st.next_dma_iova & 0xF_FFFF_FFFF);
        st.next_dma_iova += (size_bytes + 4095) & !4095;
        (iova, 0)
    };
    let _ = st.iommu.map_dma(
        new_id.0,
        new_iova,
        PhysAddr::new(vmo_phys),
        size_bytes as usize,
        (new_access & 2) != 0,
    );
    st.iommu.flush_iotlb(new_id.0);
    if let Some(entry) = st.caps.get_mut(CapId(a0 as u32), CapRights::DMA) {
        entry.object = CapObject::DmaMapping {
            vmo_phys,
            size_bytes,
            device_id: new_id,
            dev_iova: new_iova,
            access: new_access,
            path_kind,
        };
    }
    let info = DmaMappingInfo {
        dma_cap: CapId(a0 as u32),
        device_id: new_id,
        path_kind,
        access: new_access,
        dev_iova: new_iova,
        size_bytes,
    };
    unsafe { core::ptr::write_unaligned(a3 as *mut DmaMappingInfo, info) };
    0
}

pub(crate) fn handle_dma_unmap(a0: u64) -> isize {
    let mut st = SYSCALL_STATE.lock();
    if let Some(removed) = st.caps.remove(CapId(a0 as u32)) {
        if let CapObject::DmaMapping {
            device_id,
            dev_iova,
            size_bytes,
            ..
        } = removed.object
        {
            let _ = st
                .iommu
                .unmap_dma(device_id.0, dev_iova, size_bytes as usize);
            st.iommu.flush_iotlb(device_id.0);
        }
        0
    } else {
        Errno::BadCap as isize
    }
}
