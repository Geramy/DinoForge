use core::ffi::c_void;
use r_efi::efi::{self, Handle, Status};
use r_efi::protocols::device_path::{
    self as efi_dp, PROTOCOL_GUID as DEVICE_PATH_GUID, Protocol as DevicePathProtocol,
};
use r_efi::protocols::file::{self as efi_file, Protocol as FileProtocol};
use r_efi::protocols::loaded_image::{
    PROTOCOL_GUID as LOADED_IMAGE_GUID, Protocol as LoadedImageProtocol,
};
use r_efi::protocols::simple_file_system::{
    PROTOCOL_GUID as SFS_GUID, Protocol as SimpleFileSystemProtocol,
};

use crate::efi_console::serial_str;

static REFORGE_LOAD_OPTION: [u16; 8] = [
    b'R' as u16,
    b'E' as u16,
    b'F' as u16,
    b'O' as u16,
    b'R' as u16,
    b'G' as u16,
    b'E' as u16,
    0,
];

pub(crate) fn alloc_pages(bs: &efi::BootServices, num_pages: usize) -> Result<u64, &'static str> {
    let mut addr: efi::PhysicalAddress = 0;
    let status = (bs.allocate_pages)(
        efi::ALLOCATE_ANY_PAGES,
        efi::LOADER_DATA,
        num_pages,
        &mut addr,
    );
    if status != Status::SUCCESS {
        return Err("UEFI AllocatePages failed");
    }
    unsafe {
        core::ptr::write_bytes(addr as *mut u8, 0, num_pages * 4096);
    }
    Ok(addr)
}

pub(crate) fn read_esp_file(
    image_handle: Handle,
    bs: &efi::BootServices,
    path_ascii: &[u8],
) -> Result<(u64, usize), &'static str> {
    let mut li_ptr: *mut c_void = core::ptr::null_mut();
    let mut li_guid = LOADED_IMAGE_GUID;
    let st = (bs.handle_protocol)(image_handle, &mut li_guid, &mut li_ptr);
    if st != Status::SUCCESS || li_ptr.is_null() {
        return Err("failed to open LoadedImageProtocol");
    }
    let loaded_image = unsafe { &*(li_ptr as *const LoadedImageProtocol) };

    let mut sfs_ptr: *mut c_void = core::ptr::null_mut();
    let mut sfs_guid = SFS_GUID;
    let st = (bs.handle_protocol)(loaded_image.device_handle, &mut sfs_guid, &mut sfs_ptr);
    if st != Status::SUCCESS || sfs_ptr.is_null() {
        return Err("failed to open SimpleFileSystemProtocol");
    }
    let sfs = unsafe { &mut *(sfs_ptr as *mut SimpleFileSystemProtocol) };

    let mut root: *mut FileProtocol = core::ptr::null_mut();
    let st = (sfs.open_volume)(sfs, &mut root);
    if st != Status::SUCCESS || root.is_null() {
        return Err("failed to open ESP root volume");
    }

    let mut path_utf16: [u16; 64] = [0; 64];
    if path_ascii.len() >= path_utf16.len() {
        return Err("ESP file path too long");
    }
    for (i, &b) in path_ascii.iter().enumerate() {
        path_utf16[i] = b as u16;
    }

    let mut file: *mut FileProtocol = core::ptr::null_mut();
    let st = unsafe {
        ((*root).open)(root, &mut file, path_utf16.as_mut_ptr(), efi_file::MODE_READ, 0)
    };
    if st != Status::SUCCESS || file.is_null() {
        let _ = unsafe { ((*root).close)(root) };
        return Err("failed to open ESP file");
    }

    #[repr(align(8))]
    struct AlignedBuf([u8; 512]);
    let mut info_buf = AlignedBuf([0u8; 512]);
    let mut info_size = info_buf.0.len();
    let mut info_guid = efi_file::INFO_ID;
    let st = unsafe {
        ((*file).get_info)(
            file,
            &mut info_guid,
            &mut info_size,
            info_buf.0.as_mut_ptr() as *mut c_void,
        )
    };
    if st != Status::SUCCESS {
        let _ = unsafe { ((*file).close)(file) };
        let _ = unsafe { ((*root).close)(root) };
        return Err("failed to query ESP FileInfo");
    }
    let file_info = unsafe { &*(info_buf.0.as_ptr() as *const efi_file::Info<0>) };
    let file_size = file_info.file_size as usize;
    if file_size == 0 {
        let _ = unsafe { ((*file).close)(file) };
        let _ = unsafe { ((*root).close)(root) };
        return Err("ESP file is empty");
    }

    let buf_phys = alloc_pages(bs, file_size.div_ceil(4096))?;
    let mut read_len = file_size;
    let st = unsafe { ((*file).read)(file, &mut read_len, buf_phys as *mut c_void) };
    let _ = unsafe { ((*file).close)(file) };
    let _ = unsafe { ((*root).close)(root) };
    if st != Status::SUCCESS || read_len != file_size {
        return Err("failed to read ESP file");
    }

    Ok((buf_phys, file_size))
}

pub(crate) fn write_esp_file_best_effort(
    image_handle: Handle,
    bs: &efi::BootServices,
    path_ascii: &[u8],
    data: &[u8],
) -> bool {
    let mut li_ptr: *mut c_void = core::ptr::null_mut();
    let mut li_guid = LOADED_IMAGE_GUID;
    if (bs.handle_protocol)(image_handle, &mut li_guid, &mut li_ptr) != Status::SUCCESS
        || li_ptr.is_null()
    {
        return false;
    }
    let loaded_image = unsafe { &*(li_ptr as *const LoadedImageProtocol) };

    let mut sfs_ptr: *mut c_void = core::ptr::null_mut();
    let mut sfs_guid = SFS_GUID;
    if (bs.handle_protocol)(loaded_image.device_handle, &mut sfs_guid, &mut sfs_ptr)
        != Status::SUCCESS
        || sfs_ptr.is_null()
    {
        return false;
    }
    let sfs = unsafe { &mut *(sfs_ptr as *mut SimpleFileSystemProtocol) };

    let mut root: *mut FileProtocol = core::ptr::null_mut();
    if (sfs.open_volume)(sfs, &mut root) != Status::SUCCESS || root.is_null() {
        return false;
    }

    let mut path_utf16: [u16; 64] = [0; 64];
    if path_ascii.len() >= path_utf16.len() {
        let _ = unsafe { ((*root).close)(root) };
        return false;
    }
    for (i, &b) in path_ascii.iter().enumerate() {
        path_utf16[i] = b as u16;
    }

    let mut file: *mut FileProtocol = core::ptr::null_mut();
    let st = unsafe {
        ((*root).open)(
            root,
            &mut file,
            path_utf16.as_mut_ptr(),
            efi_file::MODE_READ | efi_file::MODE_WRITE | efi_file::MODE_CREATE,
            0,
        )
    };
    if st != Status::SUCCESS || file.is_null() {
        let _ = unsafe { ((*root).close)(root) };
        return false;
    }

    let mut write_len = data.len();
    let st_w = unsafe { ((*file).write)(file, &mut write_len, data.as_ptr() as *mut c_void) };
    let _ = unsafe { ((*file).flush)(file) };
    let _ = unsafe { ((*file).close)(file) };
    let _ = unsafe { ((*root).close)(root) };
    st_w == Status::SUCCESS && write_len == data.len()
}

fn is_already_reforge_chainloaded(image_handle: Handle, bs: &efi::BootServices) -> bool {
    let mut li_ptr: *mut c_void = core::ptr::null_mut();
    let mut li_guid = LOADED_IMAGE_GUID;
    let st = (bs.handle_protocol)(image_handle, &mut li_guid, &mut li_ptr);
    if st != Status::SUCCESS || li_ptr.is_null() {
        return false;
    }
    let li = unsafe { &*(li_ptr as *const LoadedImageProtocol) };
    let expected_bytes = core::mem::size_of_val(&REFORGE_LOAD_OPTION) as u32;
    if li.load_options.is_null() || li.load_options_size < expected_bytes {
        return false;
    }
    let opts = unsafe {
        core::slice::from_raw_parts(li.load_options as *const u16, REFORGE_LOAD_OPTION.len())
    };
    opts == REFORGE_LOAD_OPTION
}

pub(crate) fn try_chainload_reforge(image_handle: Handle, bs: &efi::BootServices) -> bool {
    if is_already_reforge_chainloaded(image_handle, bs) {
        serial_str("[boot] Already running under REFORGE fallback; proceeding to kernel boot.\n");
        return false;
    }

    let candidates: [&[u8]; 3] = [
        b"\\EFI\\BOOT\\REFORGE.EFI",
        b"\\EFI\\DINOFORGE\\REFORGE.EFI",
        b"\\EFI\\REFORGE.EFI",
    ];

    for path in candidates {
        let Ok((img_phys, img_len)) = read_esp_file(image_handle, bs, path) else {
            continue;
        };

        let mut child_handle: Handle = core::ptr::null_mut();
        let st_load = (bs.load_image)(
            efi::Boolean::FALSE,
            image_handle,
            core::ptr::null_mut(),
            img_phys as *mut c_void,
            img_len,
            &mut child_handle,
        );
        if st_load != Status::SUCCESS || child_handle.is_null() {
            serial_str("[boot] WARN: UEFI LoadImage failed for REFORGE.EFI candidate\n");
            continue;
        }

        let mut child_li_ptr: *mut c_void = core::ptr::null_mut();
        let mut li_guid = LOADED_IMAGE_GUID;
        if (bs.handle_protocol)(child_handle, &mut li_guid, &mut child_li_ptr) == Status::SUCCESS
            && !child_li_ptr.is_null()
        {
            let child_li = unsafe { &mut *(child_li_ptr as *mut LoadedImageProtocol) };
            child_li.load_options = REFORGE_LOAD_OPTION.as_ptr() as *mut c_void;
            child_li.load_options_size = core::mem::size_of_val(&REFORGE_LOAD_OPTION) as u32;
        }

        serial_str("[boot] Hardware mismatch: launching REFORGE.EFI via UEFI StartImage...\n");
        let mut exit_data_size: usize = 0;
        let mut exit_data: *mut efi::Char16 = core::ptr::null_mut();
        if (bs.start_image)(child_handle, &mut exit_data_size, &mut exit_data) == Status::SUCCESS {
            return true;
        }
        serial_str("[boot] WARN: REFORGE.EFI StartImage returned error; falling back to kernel\n");
    }

    false
}

pub(crate) fn compute_boot_volume_guid(image_handle: Handle, bs: &efi::BootServices) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"dinoforge-boot-volume-guid-v1:");
    let mut fed_identity = false;

    let mut li_ptr: *mut c_void = core::ptr::null_mut();
    let mut li_guid = LOADED_IMAGE_GUID;
    if (bs.handle_protocol)(image_handle, &mut li_guid, &mut li_ptr) == Status::SUCCESS
        && !li_ptr.is_null()
    {
        let li = unsafe { &*(li_ptr as *const LoadedImageProtocol) };
        let dev_handle = li.device_handle;

        let mut dp_ptr: *mut c_void = core::ptr::null_mut();
        let mut dp_guid = DEVICE_PATH_GUID;
        if (bs.handle_protocol)(dev_handle, &mut dp_guid, &mut dp_ptr) == Status::SUCCESS
            && !dp_ptr.is_null()
        {
            let mut cur = dp_ptr as *const u8;
            for _ in 0..64 {
                let hdr = unsafe { &*(cur as *const DevicePathProtocol) };
                let len = u16::from_le_bytes(hdr.length) as usize;
                if !(4..=1024).contains(&len) {
                    break;
                }
                let node_bytes = unsafe { core::slice::from_raw_parts(cur, len) };
                hasher.update(node_bytes);
                fed_identity = true;

                if hdr.r#type == efi_dp::TYPE_MEDIA
                    && hdr.sub_type == efi_dp::Media::SUBTYPE_HARDDRIVE
                    && len >= 42
                    && node_bytes[41] == 0x02
                {
                    let mut guid = [0u8; 16];
                    guid.copy_from_slice(&node_bytes[24..40]);
                    if guid != [0u8; 16] {
                        return guid;
                    }
                }

                if hdr.r#type == efi_dp::TYPE_END && hdr.sub_type == efi_dp::End::SUBTYPE_ENTIRE {
                    break;
                }
                cur = unsafe { cur.add(len) };
            }
        }

        let mut sfs_ptr: *mut c_void = core::ptr::null_mut();
        let mut sfs_guid = SFS_GUID;
        if (bs.handle_protocol)(dev_handle, &mut sfs_guid, &mut sfs_ptr) == Status::SUCCESS
            && !sfs_ptr.is_null()
        {
            let sfs = unsafe { &mut *(sfs_ptr as *mut SimpleFileSystemProtocol) };
            let mut root: *mut FileProtocol = core::ptr::null_mut();
            if (sfs.open_volume)(sfs, &mut root) == Status::SUCCESS && !root.is_null() {
                #[repr(align(8))]
                struct FsInfoBuf([u8; 256]);
                let mut buf = FsInfoBuf([0u8; 256]);
                let mut sz = buf.0.len();
                let mut fs_info_guid = efi_file::SYSTEM_INFO_ID;
                let st = unsafe {
                    ((*root).get_info)(
                        root,
                        &mut fs_info_guid,
                        &mut sz,
                        buf.0.as_mut_ptr() as *mut c_void,
                    )
                };
                let _ = unsafe { ((*root).close)(root) };
                if st == Status::SUCCESS && sz > 0 && sz <= buf.0.len() {
                    hasher.update(&buf.0[..sz]);
                    fed_identity = true;
                }
            }
        }

        if !fed_identity {
            hasher.update(&(dev_handle as usize as u64).to_le_bytes());
        }
    } else {
        hasher.update(&(image_handle as usize as u64).to_le_bytes());
    }

    let digest = hasher.finalize();
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&digest.as_bytes()[..16]);
    guid[6] = (guid[6] & 0x0F) | 0x50;
    guid[8] = (guid[8] & 0x3F) | 0x80;
    guid
}
