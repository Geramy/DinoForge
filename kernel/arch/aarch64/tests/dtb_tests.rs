use kernel_arch_aarch64::dtb::{
    ARM64_BRANCH_OVER_HEADER, ARM64_DEFAULT_TEXT_OFFSET, ARM64_IMAGE_MAGIC, Arm64LinuxImageHeader,
    DtbMemoryRegion, FDT_BEGIN_NODE, FDT_END, FDT_END_NODE, FDT_MAGIC, FDT_PROP, FDT_VERSION,
    MmioRegion, parse_fdt, parse_fdt_from_ptr,
};
use kernel_hal::HalError;
use runtime_abi::PixelFormat;

/// Zero-alloc fixed-buffer FDT v17 builder used to construct realistic synthetic DTBs in tests.
struct SyntheticFdtBuilder {
    struct_buf: [u8; 4096],
    struct_len: usize,
    strings_buf: [u8; 1024],
    strings_len: usize,
}

impl SyntheticFdtBuilder {
    const fn new() -> Self {
        Self {
            struct_buf: [0u8; 4096],
            struct_len: 0,
            strings_buf: [0u8; 1024],
            strings_len: 0,
        }
    }

    fn push_u32(&mut self, v: u32) {
        self.struct_buf[self.struct_len..self.struct_len + 4].copy_from_slice(&v.to_be_bytes());
        self.struct_len += 4;
    }

    fn push_bytes_padded(&mut self, bytes: &[u8]) {
        self.struct_buf[self.struct_len..self.struct_len + bytes.len()].copy_from_slice(bytes);
        self.struct_len += bytes.len();
        while (self.struct_len & 3) != 0 {
            self.struct_buf[self.struct_len] = 0;
            self.struct_len += 1;
        }
    }

    fn intern_string(&mut self, name: &str) -> u32 {
        let off = self.strings_len as u32;
        let bytes = name.as_bytes();
        self.strings_buf[self.strings_len..self.strings_len + bytes.len()].copy_from_slice(bytes);
        self.strings_len += bytes.len();
        self.strings_buf[self.strings_len] = 0;
        self.strings_len += 1;
        off
    }

    fn begin_node(&mut self, name: &str) {
        self.push_u32(FDT_BEGIN_NODE);
        let mut tmp = [0u8; 128];
        let b = name.as_bytes();
        tmp[..b.len()].copy_from_slice(b);
        tmp[b.len()] = 0;
        self.push_bytes_padded(&tmp[..b.len() + 1]);
    }

    fn end_node(&mut self) {
        self.push_u32(FDT_END_NODE);
    }

    fn prop(&mut self, name: &str, value: &[u8]) {
        let nameoff = self.intern_string(name);
        self.push_u32(FDT_PROP);
        self.push_u32(value.len() as u32);
        self.push_u32(nameoff);
        self.push_bytes_padded(value);
    }

    fn prop_u32(&mut self, name: &str, val: u32) {
        self.prop(name, &val.to_be_bytes());
    }

    fn prop_u64(&mut self, name: &str, val: u64) {
        self.prop(name, &val.to_be_bytes());
    }

    fn prop_str(&mut self, name: &str, val: &str) {
        let mut tmp = [0u8; 256];
        let b = val.as_bytes();
        tmp[..b.len()].copy_from_slice(b);
        tmp[b.len()] = 0;
        self.prop(name, &tmp[..b.len() + 1]);
    }

    fn prop_reg64(&mut self, base: u64, size: u64) {
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&base.to_be_bytes());
        buf[8..16].copy_from_slice(&size.to_be_bytes());
        self.prop("reg", &buf);
    }

    fn finish(&mut self, out: &mut [u8; 8192]) -> usize {
        self.push_u32(FDT_END);
        let off_mem_rsvmap = 48u32; // 8-byte aligned after 40-byte header
        let rsvmap_size = 16u32; // terminating (0, 0) entry
        let off_dt_struct = off_mem_rsvmap + rsvmap_size;
        let size_dt_struct = self.struct_len as u32;
        let off_dt_strings = off_dt_struct + size_dt_struct;
        let size_dt_strings = self.strings_len as u32;
        let totalsize = off_dt_strings + size_dt_strings;

        out[0..4].copy_from_slice(&FDT_MAGIC.to_be_bytes());
        out[4..8].copy_from_slice(&totalsize.to_be_bytes());
        out[8..12].copy_from_slice(&off_dt_struct.to_be_bytes());
        out[12..16].copy_from_slice(&off_dt_strings.to_be_bytes());
        out[16..20].copy_from_slice(&off_mem_rsvmap.to_be_bytes());
        out[20..24].copy_from_slice(&FDT_VERSION.to_be_bytes());
        out[24..28].copy_from_slice(&16u32.to_be_bytes());
        out[28..32].copy_from_slice(&0u32.to_be_bytes());
        out[32..36].copy_from_slice(&size_dt_strings.to_be_bytes());
        out[36..40].copy_from_slice(&size_dt_struct.to_be_bytes());

        let s_start = off_dt_struct as usize;
        out[s_start..s_start + self.struct_len]
            .copy_from_slice(&self.struct_buf[..self.struct_len]);
        let str_start = off_dt_strings as usize;
        out[str_start..str_start + self.strings_len]
            .copy_from_slice(&self.strings_buf[..self.strings_len]);

        totalsize as usize
    }
}

fn build_moto_edge70_fusion_dtb(out: &mut [u8; 8192]) -> usize {
    let mut b = SyntheticFdtBuilder::new();
    b.begin_node("");
    b.prop_u32("#address-cells", 2);
    b.prop_u32("#size-cells", 2);
    b.prop_str("model", "Motorola Edge 70 Fusion (SM7635)");

    // /chosen
    b.begin_node("chosen");
    b.prop_str(
        "bootargs",
        "console=tty0 earlycon dinoforge.profile=moto-edge70-fusion",
    );
    b.prop_u64("linux,initrd-start", 0x9000_0000);
    b.prop_u64("linux,initrd-end", 0x9028_0000);
    b.end_node();

    // /memory@80000000 (8 GiB LPDDR5X)
    b.begin_node("memory@80000000");
    b.prop_str("device_type", "memory");
    b.prop_reg64(0x8000_0000, 8 * 1024 * 1024 * 1024);
    b.end_node();

    // /chosen-like simple-framebuffer (1272x2772 pOLED)
    b.begin_node("framebuffer@e1000000");
    b.prop_reg64(0xE100_0000, 1272 * 2772 * 4);
    b.prop_u32("width", 1272);
    b.prop_u32("height", 2772);
    b.prop_u32("stride", 1272 * 4);
    b.prop_str("format", "a8r8g8b8");
    // Intentionally place `compatible` AFTER `reg`/`width`/`height` to test ordering independence
    b.prop_str("compatible", "simple-framebuffer");
    b.end_node();

    // /soc with Qualcomm SM7635 peripherals
    b.begin_node("soc@0");
    b.prop_u32("#address-cells", 2);
    b.prop_u32("#size-cells", 2);

    b.begin_node("qcom,kgsl-3d0@3d00000");
    b.prop("compatible", b"qcom,sm7635-kgsl-3d0\0qcom,kgsl-3d0\0");
    b.prop_reg64(0x03D0_0000, 0x0004_0000);
    b.end_node();

    b.begin_node("qcom,ipa@3e00000");
    b.prop_str("compatible", "qcom,ipa");
    b.prop_reg64(0x03E0_0000, 0x0010_0000);
    b.end_node();

    b.begin_node("qcom,wcn6450@17110040");
    b.prop_str("compatible", "qcom,wcn6450");
    b.prop_reg64(0x1711_0040, 0x0001_0000);
    b.end_node();

    b.begin_node("qcom,qupv3@a80000");
    b.prop_str("compatible", "qcom,qupv3");
    b.prop_reg64(0x00A8_0000, 0x0000_4000);
    // Nested Goodix touchscreen controller under QUPv3
    b.prop_u32("#address-cells", 1);
    b.prop_u32("#size-cells", 0);
    b.begin_node("goodix-ts@5d");
    b.prop_str("compatible", "goodix,gt9916");
    b.prop_u32("reg", 0x5D);
    b.end_node();
    b.end_node();

    b.begin_node("ufshc@1d84000");
    b.prop_str("compatible", "qcom,ufshc");
    b.prop_reg64(0x01D8_4000, 0x0000_3000);
    b.end_node();

    b.begin_node("mdss-mdp@ae00000");
    b.prop_str("compatible", "qcom,mdss_mdp");
    b.prop_reg64(0x0AE0_0000, 0x0009_0000);
    b.end_node();

    b.end_node(); // /soc@0
    b.end_node(); // /
    b.finish(out)
}

#[test]
fn parses_synthetic_moto_edge70_fusion_fdt_end_to_end() {
    let mut buf = [0u8; 8192];
    let len = build_moto_edge70_fusion_dtb(&mut buf);
    let parsed = parse_fdt(&buf[..len]).expect("synthetic FDT must parse cleanly");

    assert_eq!(parsed.header.magic, FDT_MAGIC);
    assert_eq!(parsed.header.version, FDT_VERSION);

    // /memory@80000000: 8 GiB RAM
    assert_eq!(parsed.memory_regions().len(), 1);
    assert_eq!(
        parsed.primary_memory(),
        Some(DtbMemoryRegion {
            base: 0x8000_0000,
            size: 8 * 1024 * 1024 * 1024,
        })
    );
    assert_eq!(parsed.total_memory_bytes(), 8 * 1024 * 1024 * 1024);

    // /chosen
    assert_eq!(
        parsed.chosen.bootargs(),
        "console=tty0 earlycon dinoforge.profile=moto-edge70-fusion"
    );
    assert_eq!(parsed.chosen.initrd_start, Some(0x9000_0000));
    assert_eq!(parsed.chosen.initrd_end, Some(0x9028_0000));
    assert_eq!(parsed.chosen.initrd_size(), Some(0x0028_0000));

    // simple-framebuffer: 1272x2772
    let fb = parsed
        .framebuffer
        .expect("simple-framebuffer must be extracted");
    assert_eq!(fb.phys_base, 0xE100_0000);
    assert_eq!(fb.size_bytes, 1272 * 2772 * 4);
    assert_eq!(fb.width, 1272);
    assert_eq!(fb.height, 2772);
    assert_eq!(fb.stride_bytes, 1272 * 4);
    assert_eq!(fb.stride_pixels, 1272);
    assert_eq!(fb.format, PixelFormat::Bgr888);

    let fb_info = fb.to_framebuffer_info(0xFFFF_8000_E100_0000);
    assert_eq!(fb_info.width, 1272);
    assert_eq!(fb_info.height, 2772);
    assert_eq!(fb_info.pixel_format, PixelFormat::Bgr888);

    // Qualcomm SM7635 peripherals
    assert_eq!(
        parsed.peripherals.kgsl_3d0,
        Some(MmioRegion {
            base: 0x03D0_0000,
            size: 0x0004_0000
        })
    );
    assert_eq!(
        parsed.peripherals.ipa,
        Some(MmioRegion {
            base: 0x03E0_0000,
            size: 0x0010_0000
        })
    );
    assert_eq!(
        parsed.peripherals.wcn6450,
        Some(MmioRegion {
            base: 0x1711_0040,
            size: 0x0001_0000
        })
    );
    assert_eq!(
        parsed.peripherals.qupv3,
        Some(MmioRegion {
            base: 0x00A8_0000,
            size: 0x0000_4000
        })
    );
    assert_eq!(
        parsed.peripherals.goodix,
        Some(MmioRegion { base: 0x5D, size: 0 })
    );
    assert_eq!(
        parsed.peripherals.ufshc,
        Some(MmioRegion {
            base: 0x01D8_4000,
            size: 0x0000_3000
        })
    );
    assert_eq!(
        parsed.peripherals.mdss_mdp,
        Some(MmioRegion {
            base: 0x0AE0_0000,
            size: 0x0009_0000
        })
    );
    assert_eq!(parsed.peripherals.count(), 7);

    // Also validate raw pointer handoff path (`x0 = dtb_phys`)
    let via_ptr = unsafe { parse_fdt_from_ptr(buf.as_ptr()) }
        .expect("raw pointer FDT handoff must succeed");
    assert_eq!(via_ptr, parsed);
}

#[test]
fn rejects_invalid_fdt_magic_and_truncated_blobs() {
    let mut bad = [0u8; 64];
    bad[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
    assert_eq!(parse_fdt(&bad), Err(HalError::Unsupported));

    let mut buf = [0u8; 8192];
    let len = build_moto_edge70_fusion_dtb(&mut buf);
    assert_eq!(parse_fdt(&buf[..len - 8]), Err(HalError::InvalidAlignment));
    assert_eq!(parse_fdt(&buf[..16]), Err(HalError::InvalidAlignment));
}

#[test]
fn arm64_linux_image_header_roundtrip_and_validation() {
    let hdr = Arm64LinuxImageHeader::new(ARM64_DEFAULT_TEXT_OFFSET, 0x0012_3000);
    assert_eq!(hdr.magic, ARM64_IMAGE_MAGIC);
    assert_eq!(hdr.flags, 0x0A);
    assert!(hdr.is_little_endian());
    assert!(hdr.is_4k_pages());
    assert!(hdr.allows_any_ram_placement());
    assert_eq!(hdr.code0, ARM64_BRANCH_OVER_HEADER);

    let bytes = hdr.to_bytes();
    assert_eq!(&bytes[56..60], b"ARM\x64");
    let decoded = Arm64LinuxImageHeader::parse(&bytes).expect("header must decode");
    assert_eq!(decoded, hdr);

    // Corrupt magic and verify rejection
    let mut corrupt = bytes;
    corrupt[56] = b'X';
    assert_eq!(
        Arm64LinuxImageHeader::parse(&corrupt),
        Err(HalError::Unsupported)
    );
}
