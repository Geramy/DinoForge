use kernel_driver_kit::audio_crtp::{
    
    PcmFormat,
};

/// Intel HD Audio Spec Rev 1.0a BAR0 global register offsets.
pub const HDA_REG_GCAP: u64 = 0x00;
pub const HDA_REG_GCTL: u64 = 0x08;
pub const HDA_REG_WAKEEN: u64 = 0x0C;
pub const HDA_REG_STATESTS: u64 = 0x0E;
pub const HDA_REG_INTCTL: u64 = 0x20;

/// Global Control (`GCTL`) bit definitions.
pub const GCTL_CRST: u32 = 1 << 0;
pub const GCTL_FCNTRL: u32 = 1 << 1;
pub const GCTL_UNSOL: u32 = 1 << 8;

/// Interrupt Control (`INTCTL`) bit definitions.
pub const INTCTL_CIE: u32 = 1 << 30;
pub const INTCTL_GIE: u32 = 1 << 31;

/// CORB (Command Outbound Ring Buffer) register offsets.
pub const HDA_REG_CORBLBASE: u64 = 0x40;
pub const HDA_REG_CORBUBASE: u64 = 0x44;
pub const HDA_REG_CORBWP: u64 = 0x48;
pub const HDA_REG_CORBRP: u64 = 0x4A;
pub const HDA_REG_CORBCTL: u64 = 0x4C;
pub const HDA_REG_CORBSIZE: u64 = 0x4E;

/// CORB Control / Read-Pointer bits.
pub const CORB_MEIE: u8 = 1 << 0;
pub const CORB_RUN: u8 = 1 << 1;
pub const CORBRP_RST: u16 = 1 << 15;
pub const CORBSIZE_256: u8 = 0x02;

/// RIRB (Response Inbound Ring Buffer) register offsets.
pub const HDA_REG_RIRBLBASE: u64 = 0x50;
pub const HDA_REG_RIRBUBASE: u64 = 0x54;
pub const HDA_REG_RIRBWP: u64 = 0x58;
pub const HDA_REG_RINTCNT: u64 = 0x5A;
pub const HDA_REG_RIRBCTL: u64 = 0x5C;
pub const HDA_REG_RIRBSIZE: u64 = 0x5E;

/// RIRB Control / Write-Pointer bits.
pub const RIRB_INT_CTL: u8 = 1 << 0;
pub const RIRB_DMA_EN: u8 = 1 << 1;
pub const RIRBWP_RST: u16 = 1 << 15;
pub const RIRBSIZE_256: u8 = 0x02;

/// Stream Descriptor (`SDn`) base offset and stride.
pub const HDA_SD_BASE: u64 = 0x80;
pub const HDA_SD_STRIDE: u64 = 0x20;

/// Stream Descriptor relative register offsets.
pub const SD_CTL: u64 = 0x00;
pub const SD_STS: u64 = 0x03;
pub const SD_LPIB: u64 = 0x04;
pub const SD_CBL: u64 = 0x08;
pub const SD_LVI: u64 = 0x0C;
pub const SD_FMT: u64 = 0x12;
pub const SD_BDPL: u64 = 0x18;
pub const SD_BDPU: u64 = 0x1C;

/// Stream Descriptor Control (`SD_CTL`) bits.
pub const SD_CTL_SRST: u32 = 1 << 0;
pub const SD_CTL_RUN: u32 = 1 << 1;
pub const SD_CTL_IOCE: u32 = 1 << 2;
pub const SD_STS_CLEAR_ALL: u8 = 0x1C;

/// Intel HD Audio 1.0a standard codec verbs.
pub const HDA_VERB_SET_STREAM_FORMAT: u16 = 0x002;
pub const HDA_VERB_SET_AMP_GAIN_MUTE: u16 = 0x003;
pub const HDA_VERB_SET_PIN_WIDGET_CTRL: u16 = 0x707;

/// Pin widget control flags (`SET_PIN_WIDGET_CTRL` payload).
pub const HDA_PIN_IN_EN: u16 = 1 << 5;
pub const HDA_PIN_OUT_EN: u16 = 1 << 6;
pub const HDA_PIN_HP_EN: u16 = 1 << 7;

/// CORB / RIRB ring capacities (256 entries per HDA Spec Rev 1.0a).
pub const HDA_CORB_ENTRIES: usize = 256;
pub const HDA_RIRB_ENTRIES: usize = 256;
pub const HDA_BDL_ENTRIES: usize = 4;
pub const HDA_DMA_BUF_BYTES: usize = 4096;

/// Computes the BAR0 offset of register `reg` for stream descriptor `stream_idx` (`SDn`).
#[inline]
pub const fn hda_sd_offset(stream_idx: u8, reg: u64) -> u64 {
    HDA_SD_BASE + (stream_idx as u64) * HDA_SD_STRIDE + reg
}

/// Real Intel HD Audio 1.0a 16-byte Buffer Descriptor List (BDL) entry.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HdaBdlEntry {
    pub addr: u64,
    pub len: u32,
    pub ioc: u32,
}

const _: () = assert!(core::mem::size_of::<HdaBdlEntry>() == 16);

/// Encodes an Intel HD Audio 1.0a 32-bit CORB codec verb command.
///
/// Supports both 4-bit verbs with 16-bit payloads (`SET_STREAM_FORMAT = 0x2`,
/// `SET_AMP_GAIN_MUTE = 0x3`) and 12-bit verbs with 8-bit payloads (`SET_PIN_WIDGET_CTRL = 0x707`).
#[inline]
pub const fn encode_hda_verb(cad: u8, nid: u8, verb: u16, payload: u16) -> u32 {
    let header = (((cad as u32) & 0x0F) << 28) | (((nid as u32) & 0xFF) << 20);
    if verb <= 0x0F {
        header | (((verb as u32) & 0x0F) << 16) | ((payload as u32) & 0xFFFF)
    } else {
        header | (((verb as u32) & 0x0FFF) << 8) | ((payload as u32) & 0xFF)
    }
}

/// Encodes a 16-bit Intel HD Audio 1.0a Stream Format (`SD_FMT` / `SET_STREAM_FORMAT`) word.
///
/// Bit layout (HDA Spec 1.0a Section 3.7.1):
/// - `[14]` Base rate: `0` = 48 kHz, `1` = 44.1 kHz
/// - `[13:11]` Multiplier: `0`=x1, `1`=x2, `2`=x3, `3`=x4
/// - `[10:8]` Divisor: `0`=/1, `1`=/2, `2`=/3, `3`=/4, `5`=/6
/// - `[6:4]` Bits per sample: `1`=16b, `3`=24b, `4`=32b
/// - `[3:0]` Channels minus 1 (`0..=15`)
#[inline]
pub const fn encode_hda_stream_fmt(sample_rate: u32, channels: u8, format: PcmFormat) -> u16 {
    let (base, mult, div): (u16, u16, u16) = match sample_rate {
        8_000 => (0, 0, 5),
        11_025 => (1, 0, 3),
        16_000 => (0, 0, 2),
        22_050 => (1, 0, 1),
        24_000 => (0, 0, 1),
        32_000 => (0, 1, 2),
        44_100 => (1, 0, 0),
        48_000 => (0, 0, 0),
        88_200 => (1, 1, 0),
        96_000 => (0, 1, 0),
        176_400 => (1, 3, 0),
        192_000 => (0, 3, 0),
        _ => (0, 0, 0),
    };

    let bits: u16 = match format {
        PcmFormat::S16Le => 0x1,
        PcmFormat::S24Le => 0x3,
        PcmFormat::S32Le | PcmFormat::F32Le => 0x4,
    };

    let chan_field = if channels == 0 {
        0u16
    } else {
        ((channels - 1) & 0x0F) as u16
    };

    (base << 14) | ((mult & 0x07) << 11) | ((div & 0x07) << 8) | ((bits & 0x07) << 4) | chan_field
}

