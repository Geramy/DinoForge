//! Arch-agnostic Linux evdev constants, wire `VirtioInputEvent`, decoded UI events,
//! PS/2 Set-1 / `EV_KEY` ASCII translation, and `EV_ABS` tablet coordinate scaling.

// Linux evdev event types
pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;
pub const EV_ABS: u16 = 0x03;

// Linux evdev key & button codes
pub const KEY_ESC: u16 = 1;
pub const KEY_BACKSPACE: u16 = 14;
pub const KEY_TAB: u16 = 15;
pub const KEY_ENTER: u16 = 28;
pub const KEY_LEFTSHIFT: u16 = 42;
pub const KEY_RIGHTSHIFT: u16 = 54;
pub const KEY_SPACE: u16 = 57;
pub const BTN_LEFT: u16 = 0x110;
pub const BTN_RIGHT: u16 = 0x111;

// Linux evdev absolute & relative axis codes (QEMU virtio-tablet-pci reports 0..=32767)
pub const ABS_X: u16 = 0x00;
pub const ABS_Y: u16 = 0x01;
pub const REL_X: u16 = 0x00;
pub const REL_Y: u16 = 0x01;
pub const ABS_MAX: i32 = 32767;

/// Wire-format 8-byte VirtIO Input event (`struct virtio_input_event`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioInputEvent {
    pub ev_type: u16,
    pub code: u16,
    pub value: i32,
}

/// High-level decoded keyboard and pointer input event ready for `loom-ui`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodedInputEvent {
    KeyChar(u8),
    KeyEnter,
    KeyBackspace,
    MouseMoveAbs { x: u32, y: u32 },
    MouseButton { left: bool, pressed: bool },
}

/// Returns true if the Linux `EV_KEY` code is Left Shift or Right Shift.
#[inline]
pub const fn is_shift_key(code: u16) -> bool {
    code == KEY_LEFTSHIFT || code == KEY_RIGHTSHIFT
}

/// Scales a VirtIO tablet `EV_ABS` coordinate (`0..=32767`) into screen pixels (`0..extent`).
#[inline]
pub const fn scale_abs_coord(value: i32, extent: u32) -> u32 {
    if extent == 0 {
        return 0;
    }
    let clamped = if value < 0 {
        0u64
    } else if value > ABS_MAX {
        ABS_MAX as u64
    } else {
        value as u64
    };
    let scaled = (clamped * (extent as u64)) / 32768;
    let max_px = (extent - 1) as u64;
    if scaled > max_px {
        max_px as u32
    } else {
        scaled as u32
    }
}

/// Arch-agnostic Linux `EV_KEY` scancode to ASCII translator.
///
/// Supports `A-Z`, `0-9`, space, enter (`\n`), backspace (`0x08`), tab (`\t`),
/// and standard US punctuation (`/`, `.`, `,`, `-`, `_`, `:`, `;`, `=`, `+`, etc.).
pub const fn evdev_key_to_ascii(code: u16, shift: bool) -> Option<u8> {
    let ch = match (code, shift) {
        // Number row (2..=13)
        (2, false) => b'1',
        (2, true) => b'!',
        (3, false) => b'2',
        (3, true) => b'@',
        (4, false) => b'3',
        (4, true) => b'#',
        (5, false) => b'4',
        (5, true) => b'$',
        (6, false) => b'5',
        (6, true) => b'%',
        (7, false) => b'6',
        (7, true) => b'^',
        (8, false) => b'7',
        (8, true) => b'&',
        (9, false) => b'8',
        (9, true) => b'*',
        (10, false) => b'9',
        (10, true) => b'(',
        (11, false) => b'0',
        (11, true) => b')',
        (12, false) => b'-',
        (12, true) => b'_',
        (13, false) => b'=',
        (13, true) => b'+',
        (KEY_BACKSPACE, _) => 0x08,
        (KEY_TAB, _) => b'\t',

        // QWERTY row (16..=28)
        (16, false) => b'q',
        (16, true) => b'Q',
        (17, false) => b'w',
        (17, true) => b'W',
        (18, false) => b'e',
        (18, true) => b'E',
        (19, false) => b'r',
        (19, true) => b'R',
        (20, false) => b't',
        (20, true) => b'T',
        (21, false) => b'y',
        (21, true) => b'Y',
        (22, false) => b'u',
        (22, true) => b'U',
        (23, false) => b'i',
        (23, true) => b'I',
        (24, false) => b'o',
        (24, true) => b'O',
        (25, false) => b'p',
        (25, true) => b'P',
        (26, false) => b'[',
        (26, true) => b'{',
        (27, false) => b']',
        (27, true) => b'}',
        (KEY_ENTER, _) => b'\n',

        // ASDF row (30..=43)
        (30, false) => b'a',
        (30, true) => b'A',
        (31, false) => b's',
        (31, true) => b'S',
        (32, false) => b'd',
        (32, true) => b'D',
        (33, false) => b'f',
        (33, true) => b'F',
        (34, false) => b'g',
        (34, true) => b'G',
        (35, false) => b'h',
        (35, true) => b'H',
        (36, false) => b'j',
        (36, true) => b'J',
        (37, false) => b'k',
        (37, true) => b'K',
        (38, false) => b'l',
        (38, true) => b'L',
        (39, false) => b';',
        (39, true) => b':',
        (40, false) => b'\'',
        (40, true) => b'"',
        (41, false) => b'`',
        (41, true) => b'~',
        (43, false) => b'\\',
        (43, true) => b'|',

        // ZXCV row (44..=53) & space (57)
        (44, false) => b'z',
        (44, true) => b'Z',
        (45, false) => b'x',
        (45, true) => b'X',
        (46, false) => b'c',
        (46, true) => b'C',
        (47, false) => b'v',
        (47, true) => b'V',
        (48, false) => b'b',
        (48, true) => b'B',
        (49, false) => b'n',
        (49, true) => b'N',
        (50, false) => b'm',
        (50, true) => b'M',
        (51, false) => b',',
        (51, true) => b'<',
        (52, false) => b'.',
        (52, true) => b'>',
        (53, false) => b'/',
        (53, true) => b'?',
        (KEY_SPACE, _) => b' ',

        _ => return None,
    };
    Some(ch)
}

/// Translates a PS/2 Scan Code Set-1 make code (`0x01..=0x39`) to ASCII.
/// Break codes (`scancode & 0x80 != 0`) return `None`.
#[inline]
pub const fn ps2_set1_to_ascii(scancode: u8, shift: bool) -> Option<u8> {
    if (scancode & 0x80) != 0 {
        return None;
    }
    evdev_key_to_ascii(scancode as u16, shift)
}
