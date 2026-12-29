use boot_stage_core::{FDT_MAGIC, FdtView};
use runtime_abi::EarlyUartKind;

struct FdtBuilder {
    struct_buf: Vec<u8>,
    strings_buf: Vec<u8>,
    rsv_buf: Vec<u8>,
}

impl FdtBuilder {
    fn new() -> Self {
        Self {
            struct_buf: Vec::new(),
            strings_buf: Vec::new(),
            rsv_buf: Vec::new(),
        }
    }

    fn add_rsv(&mut self, addr: u64, size: u64) {
        self.rsv_buf.extend_from_slice(&addr.to_be_bytes());
        self.rsv_buf.extend_from_slice(&size.to_be_bytes());
    }

    fn intern_string(&mut self, s: &str) -> u32 {
        let off = self.strings_buf.len() as u32;
        self.strings_buf.extend_from_slice(s.as_bytes());
        self.strings_buf.push(0);
        off
    }

    fn begin_node(&mut self, name: &str) {
        self.struct_buf.extend_from_slice(&1u32.to_be_bytes());
        self.struct_buf.extend_from_slice(name.as_bytes());
        self.struct_buf.push(0);
        while self.struct_buf.len() % 4 != 0 {
            self.struct_buf.push(0);
        }
    }

    fn end_node(&mut self) {
        self.struct_buf.extend_from_slice(&2u32.to_be_bytes());
    }

    fn prop(&mut self, name: &str, val: &[u8]) {
        let nameoff = self.intern_string(name);
        self.struct_buf.extend_from_slice(&3u32.to_be_bytes());
        self.struct_buf
            .extend_from_slice(&(val.len() as u32).to_be_bytes());
        self.struct_buf.extend_from_slice(&nameoff.to_be_bytes());
        self.struct_buf.extend_from_slice(val);
        while self.struct_buf.len() % 4 != 0 {
            self.struct_buf.push(0);
        }
    }

    fn build(mut self) -> Vec<u8> {
        self.struct_buf.extend_from_slice(&9u32.to_be_bytes()); // FDT_END
        self.add_rsv(0, 0);

        let off_mem_rsvmap = 40u32;
        let off_dt_struct = off_mem_rsvmap + self.rsv_buf.len() as u32;
        let off_dt_strings = off_dt_struct + self.struct_buf.len() as u32;
        let totalsize = off_dt_strings + self.strings_buf.len() as u32;

        let mut out = Vec::with_capacity(totalsize as usize);
        out.extend_from_slice(&FDT_MAGIC.to_be_bytes());
        out.extend_from_slice(&totalsize.to_be_bytes());
        out.extend_from_slice(&off_dt_struct.to_be_bytes());
        out.extend_from_slice(&off_dt_strings.to_be_bytes());
        out.extend_from_slice(&off_mem_rsvmap.to_be_bytes());
        out.extend_from_slice(&17u32.to_be_bytes()); // version
        out.extend_from_slice(&16u32.to_be_bytes()); // last_comp_version
        out.extend_from_slice(&0u32.to_be_bytes()); // boot_cpuid_phys
        out.extend_from_slice(&(self.strings_buf.len() as u32).to_be_bytes());
        out.extend_from_slice(&(self.struct_buf.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.rsv_buf);
        out.extend_from_slice(&self.struct_buf);
        out.extend_from_slice(&self.strings_buf);
        out
    }
}

#[test]
fn fdt_parses_memory_chosen_and_pl011_uart() {
    let mut b = FdtBuilder::new();
    b.add_rsv(0x8000_0000, 0x10000);
    b.begin_node("");
    b.prop("#address-cells", &2u32.to_be_bytes());
    b.prop("#size-cells", &2u32.to_be_bytes());
    b.prop("model", b"DinoForge Reference Board\0");

    b.begin_node("chosen");
    b.prop("bootargs", b"console=ttyAMA0 earlycon\0");
    b.prop("stdout-path", b"/soc/serial@09000000\0");
    b.prop("linux,initrd-start", &0x9000_0000u64.to_be_bytes());
    b.prop("linux,initrd-end", &0x9020_0000u64.to_be_bytes());
    b.end_node();

    b.begin_node("memory@80000000");
    b.prop("device_type", b"memory\0");
    let mut mem_reg = Vec::new();
    mem_reg.extend_from_slice(&0x8000_0000u64.to_be_bytes());
    mem_reg.extend_from_slice(&0x4000_0000u64.to_be_bytes());
    b.prop("reg", &mem_reg);
    b.end_node();

    b.begin_node("soc");
    b.prop("#address-cells", &2u32.to_be_bytes());
    b.prop("#size-cells", &2u32.to_be_bytes());
    b.begin_node("serial@09000000");
    b.prop("compatible", b"arm,pl011\0arm,primecell\0");
    let mut uart_reg = Vec::new();
    uart_reg.extend_from_slice(&0x0900_0000u64.to_be_bytes());
    uart_reg.extend_from_slice(&0x1000u64.to_be_bytes());
    b.prop("reg", &uart_reg);
    b.end_node();
    b.end_node();

    b.end_node();

    let dtb = b.build();
    let fdt = FdtView::parse(&dtb).expect("valid FDT");
    assert_eq!(fdt.root_model(), Some("DinoForge Reference Board"));
    assert_eq!(fdt.chosen_bootargs(), Some("console=ttyAMA0 earlycon"));
    assert_eq!(fdt.chosen_stdout_path(), Some("/soc/serial@09000000"));
    let initrd = fdt.chosen_initrd().expect("initrd range");
    assert_eq!(initrd.base, 0x9000_0000);
    assert_eq!(initrd.size, 0x0020_0000);

    let rsv = fdt.memory_reservations();
    assert_eq!(rsv.len(), 1);
    assert_eq!(rsv[0].base, 0x8000_0000);

    let mems = fdt.memory_regions();
    assert_eq!(mems.len(), 1);
    assert_eq!(mems[0].base, 0x8000_0000);
    assert_eq!(mems[0].size, 0x4000_0000);

    let uart = fdt.find_uart().expect("PL011 UART");
    assert_eq!(uart.base, 0x0900_0000);
    assert_eq!(uart.kind, EarlyUartKind::Pl011Mmio);

    // Truncated / bad magic must be rejected.
    assert!(FdtView::parse(&dtb[..20]).is_err());
    let mut bad = dtb.clone();
    bad[0] = 0;
    assert!(FdtView::parse(&bad).is_err());
}
