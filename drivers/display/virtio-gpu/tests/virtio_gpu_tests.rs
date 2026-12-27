use core::mem::size_of;
use drv_virtio_gpu::*;
use kernel_driver_kit::pci_crtp::PciDriverHw;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::PhysAddr;

#[test]
fn virtio_gpu_wire_struct_sizes_match_oasis_spec() {
    assert_eq!(size_of::<VirtioGpuCtrlHdr>(), 24);
    assert_eq!(size_of::<VirtioGpuRect>(), 16);
    assert_eq!(size_of::<VirtioGpuDisplayOne>(), 24);
    assert_eq!(size_of::<VirtioGpuRespDisplayInfo>(), 408);
    assert_eq!(size_of::<VirtioGpuResourceCreate2d>(), 40);
    assert_eq!(size_of::<VirtioGpuResourceAttachBacking>(), 32);
    assert_eq!(size_of::<VirtioGpuMemEntry>(), 16);
    assert_eq!(size_of::<AttachBackingSingle>(), 48);
    assert_eq!(size_of::<VirtioGpuSetScanout>(), 48);
    assert_eq!(size_of::<VirtioGpuTransferToHost2d>(), 56);
    assert_eq!(size_of::<VirtioGpuResourceFlush>(), 48);

    assert_eq!(VirtioGpuHw::NAME, "virtio-gpu");
    assert_eq!(VirtioGpuHw::KIND, DriverKind::Display);
    assert_eq!(VirtioGpuHw::VENDOR_ID, 0x1AF4);
    assert_eq!(VirtioGpuHw::DEVICE_IDS, &[0x1050]);
}

#[test]
fn virtio_gpu_command_encoding_fields_are_exact() {
    let create = VirtioGpuResourceCreate2d::new(1, VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM, 1920, 1080);
    assert_eq!(create.hdr.hdr_type, VIRTIO_GPU_CMD_RESOURCE_CREATE_2D);
    assert_eq!(create.resource_id, 1);
    assert_eq!(create.format, VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM);
    assert_eq!(create.width, 1920);
    assert_eq!(create.height, 1080);

    let attach = VirtioGpuResourceAttachBacking::new(1, 1);
    assert_eq!(attach.hdr.hdr_type, VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING);
    assert_eq!(attach.resource_id, 1);
    assert_eq!(attach.nr_entries, 1);

    let mem = VirtioGpuMemEntry::new(PhysAddr::new(0x0400_0000), 1920 * 1080 * 4);
    assert_eq!(mem.addr, 0x0400_0000);
    assert_eq!(mem.length, 1920 * 1080 * 4);
    assert_eq!(mem.padding, 0);

    let rect = VirtioGpuRect::new(16, 32, 640, 480);
    let scanout = VirtioGpuSetScanout::new(0, 1, rect);
    assert_eq!(scanout.hdr.hdr_type, VIRTIO_GPU_CMD_SET_SCANOUT);
    assert_eq!(scanout.scanout_id, 0);
    assert_eq!(scanout.resource_id, 1);
    assert_eq!(scanout.r, rect);

    let xfer = VirtioGpuTransferToHost2d::new(1, rect, (32 * 1920 + 16) * 4);
    assert_eq!(xfer.hdr.hdr_type, VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D);
    assert_eq!(xfer.offset, (32 * 1920 + 16) * 4);
    assert_eq!(xfer.resource_id, 1);

    let flush = VirtioGpuResourceFlush::new(1, rect);
    assert_eq!(flush.hdr.hdr_type, VIRTIO_GPU_CMD_RESOURCE_FLUSH);
    assert_eq!(flush.resource_id, 1);
    assert_eq!(flush.r, rect);
}

#[test]
fn display_info_selects_enabled_pmode_or_falls_back_to_1280x800() {
    let mut resp = VirtioGpuRespDisplayInfo {
        hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_RESP_OK_DISPLAY_INFO),
        pmodes: [VirtioGpuDisplayOne::default(); VIRTIO_GPU_MAX_SCANOUTS],
    };
    // All pmodes disabled -> clean (1280, 800) fallback
    assert_eq!(select_display_dimensions(&resp), (1280, 800));

    // Enabled pmode on scanout 0 -> returns exact dimensions
    resp.pmodes[0] = VirtioGpuDisplayOne {
        r: VirtioGpuRect::new(0, 0, 1920, 1080),
        enabled: 1,
        flags: 0,
    };
    assert_eq!(select_display_dimensions(&resp), (1920, 1080));
}
