use core::marker::PhantomData;

/// Pure `#[repr(C)]` slice descriptor safe across UEFI (MS ABI) and kernel (SysV/C ABI).
#[repr(C)]
#[derive(Debug)]
pub struct AbiSlice<T> {
    pub ptr: u64,
    pub len: u64,
    pub _marker: PhantomData<T>,
}

impl<T> Clone for AbiSlice<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for AbiSlice<T> {}

impl<T> AbiSlice<T> {
    pub const fn empty() -> Self {
        Self {
            ptr: 0,
            len: 0,
            _marker: PhantomData,
        }
    }

    pub const fn from_raw(ptr: u64, len: u64) -> Self {
        Self {
            ptr,
            len,
            _marker: PhantomData,
        }
    }

    /// # Safety
    /// Caller must guarantee `ptr` points to `len` valid, initialized `T` entries mapped in the
    /// active address space for lifetime `'a`.
    pub unsafe fn as_slice<'a>(&self) -> &'a [T] {
        if self.ptr == 0 || self.len == 0 {
            return &[];
        }
        unsafe { core::slice::from_raw_parts(self.ptr as *const T, self.len as usize) }
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareTableKind {
    None = 0,
    AcpiRsdpV1 = 1,
    AcpiRsdpV2 = 2,
    DeviceTree = 3,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryKind {
    Usable = 1,
    BootloaderReclaimable = 2,
    AcpiReclaimable = 3,
    AcpiNvs = 4,
    Reserved = 5,
    KernelAndModules = 6,
    Framebuffer = 7,
    Mmio = 8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryRegion {
    pub base: u64,
    pub len: u64,
    pub kind: MemoryKind,
    pub _pad: u32,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    Rgb888 = 0,
    Bgr888 = 1,
    Bitmask = 2,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramebufferInfo {
    pub phys_base: u64,
    pub virt_base: u64,
    pub size_bytes: u64,
    pub width: u32,
    pub height: u32,
    pub stride_pixels: u32,
    pub pixel_format: PixelFormat,
}

impl FramebufferInfo {
    pub const fn empty() -> Self {
        Self {
            phys_base: 0,
            virt_base: 0,
            size_bytes: 0,
            width: 0,
            height: 0,
            stride_pixels: 0,
            pixel_format: PixelFormat::Bgr888,
        }
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EarlyUartKind {
    None = 0,
    Ns16550Pio = 1,
    Ns16550Mmio = 2,
    Pl011Mmio = 3,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FingerprintMode {
    Off = 0,
    Relaxed = 1,
    Strict = 2,
}
