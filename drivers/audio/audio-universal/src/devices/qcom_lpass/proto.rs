
/// Qualcomm IPCC (Inter-Processor Communication Controller) doorbell register & client ID.
pub const IPCC_REG_SEND_DATA: u64 = 0x000C;
pub const IPCC_CLIENT_LPASS: u32 = 0x03;
pub const IPCC_SIGNAL_GLINK: u32 = 0x00;

/// Qualcomm GPR v2 protocol constants and ADSP opcodes.
pub const GPR_VERSION_V2: u32 = 2;
pub const GPR_HEADER_SIZE_WORDS: u32 = 6;
pub const GPR_DOMAIN_APPS: u8 = 0x02;
pub const GPR_DOMAIN_ADSP: u8 = 0x04;
pub const GPR_PORT_APM: u32 = 0x0000_0001;
pub const GPR_PORT_STREAM: u32 = 0x0000_2001;
pub const GPR_PORT_AUDPROC: u32 = 0x0000_2002;
pub const GPR_PORT_VOICE: u32 = 0x0000_2003;

pub const APM_CMD_GRAPH_OPEN: u32 = 0x0100_1000;
pub const STREAM_CMD_START: u32 = 0x0100_1001;
pub const AUDPROC_CMD_SET_VOLUME: u32 = 0x0100_1002;
pub const STREAM_CMD_STOP: u32 = 0x0100_1003;
pub const APM_CMD_SET_ROUTE: u32 = 0x0100_1004;
pub const AUDPROC_CMD_SET_DMIC_NC: u32 = 0x0100_1005;
pub const VOICE_CMD_SET_BRIDGE: u32 = 0x0100_1006;

/// Qualcomm LPASS LPAIF RDMA (Playback) and WRDMA (Capture) MMIO register offsets.
pub const LPAIF_RDMA_CTL: u64 = 0x1000;
pub const LPAIF_RDMA_BASE: u64 = 0x1004;
pub const LPAIF_RDMA_BUFF_LEN: u64 = 0x1008;
pub const LPAIF_RDMA_PER_LEN: u64 = 0x1010;

pub const LPAIF_WRDMA_CTL: u64 = 0x1800;
pub const LPAIF_WRDMA_BASE: u64 = 0x1804;
pub const LPAIF_WRDMA_BUFF_LEN: u64 = 0x1808;
pub const LPAIF_WRDMA_PER_LEN: u64 = 0x1810;

/// LPAIF DMA control bits.
pub const LPAIF_DMA_ENABLE: u32 = 1 << 0;
pub const LPAIF_DMA_BURST_EN: u32 = 1 << 11;

pub const LPASS_DMA_BUF_BYTES: usize = 4096;
pub const GPR_TX_LOG_CAP: usize = 32;

/// Encodes a Qualcomm IPCC `SEND_DATA` word `(client_id << 16) | signal_id`.
#[inline]
pub const fn encode_ipcc_send(client: u32, signal: u32) -> u32 {
    (client << 16) | (signal & 0xFFFF)
}

/// Real 24-byte Qualcomm ADSP GPR v2 packet header (`#[repr(C)]`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GprPktHeader {
    /// Bits `[3:0]` = version (2), `[7:4]` = header size in 32-bit words (6), `[31:8]` = packet size in bytes.
    pub version_hdr_pkt_size: u32,
    /// Bits `[7:0]` = source domain, `[15:8]` = destination domain.
    pub src_dst_domain: u32,
    pub src_port: u32,
    pub dst_port: u32,
    pub token: u32,
    pub opcode: u32,
}

const _: () = assert!(core::mem::size_of::<GprPktHeader>() == 24);

impl GprPktHeader {
    /// Constructs a GPR v2 header for a packet carrying `payload_bytes` after the 24-byte header.
    #[inline]
    pub const fn new_v2(
        src_port: u32,
        dst_port: u32,
        token: u32,
        opcode: u32,
        payload_bytes: u32,
    ) -> Self {
        let pkt_size = 24 + payload_bytes;
        let version_hdr_pkt_size =
            (GPR_VERSION_V2 & 0x0F) | ((GPR_HEADER_SIZE_WORDS & 0x0F) << 4) | (pkt_size << 8);
        let src_dst_domain = (GPR_DOMAIN_APPS as u32) | ((GPR_DOMAIN_ADSP as u32) << 8);
        Self {
            version_hdr_pkt_size,
            src_dst_domain,
            src_port,
            dst_port,
            token,
            opcode,
        }
    }

    #[inline]
    pub const fn version(&self) -> u32 {
        self.version_hdr_pkt_size & 0x0F
    }

    #[inline]
    pub const fn header_size_bytes(&self) -> u32 {
        ((self.version_hdr_pkt_size >> 4) & 0x0F) * 4
    }

    #[inline]
    pub const fn packet_size_bytes(&self) -> u32 {
        self.version_hdr_pkt_size >> 8
    }
}

/// Supported Qualcomm LPASS SoC variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QcomLpassVariant {
    /// Samsung Galaxy S25 Ultra (`SM-S938W`) Qualcomm SM8750 (192 kHz, 3 DMICs).
    Sm8750,
    /// Motorola Edge 70 Fusion Qualcomm SM7635 (96 kHz, 2 DMICs).
    Sm7635,
}

