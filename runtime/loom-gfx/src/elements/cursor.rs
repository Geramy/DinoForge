//! Sleek 12x18 macOS-proportion anti-aliased arrow cursor (`Cursor`).

use crate::element::{DirtyRect, GfxElement};
use crate::surface::HardwareSurface;
use runtime_abi::syscall::{GFX_OP_CURSOR, LoomGfxCmd};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    pub x: u32,
    pub y: u32,
}

impl Cursor {
    pub const WIDTH: u32 = 12;
    pub const HEIGHT: u32 = 18;

    #[inline]
    pub const fn new(x: u32, y: u32) -> Self {
        Self { x, y }
    }
}

impl GfxElement for Cursor {
    #[inline]
    fn bounds(&self) -> DirtyRect {
        // Includes (+1, +2) drop shadow offset
        DirtyRect::new(self.x, self.y, Self::WIDTH + 1, Self::HEIGHT + 2)
    }

    fn rasterize(&self, surface: &mut HardwareSurface) {
        if surface.fb_ptr.is_null() {
            return;
        }
        const BITMAP: [&[u8; 12]; 18] = [
            b"1...........",
            b"11..........",
            b"121.........",
            b"1221........",
            b"12221.......",
            b"122221......",
            b"1222221.....",
            b"12222221....",
            b"122222221...",
            b"1222222221..",
            b"12222222221.",
            b"122222111111",
            b"1221221.....",
            b"121.1221....",
            b"11..1221....",
            b"1....1221...",
            b".....1221...",
            b"......11....",
        ];
        for (ry, row) in BITMAP.iter().enumerate() {
            for (rx, &c) in row.iter().enumerate() {
                if c != b'.' {
                    surface.blend_pixel_fast(
                        self.x.saturating_add(rx as u32 + 1),
                        self.y.saturating_add(ry as u32 + 2),
                        0x0000_0048,
                    );
                }
            }
        }
        for (ry, row) in BITMAP.iter().enumerate() {
            for (rx, &c) in row.iter().enumerate() {
                let col = match c {
                    b'1' => 0xFFFF_FFFF,
                    b'2' => 0x090D_16FF,
                    _ => continue,
                };
                surface.blend_pixel_fast(
                    self.x.saturating_add(rx as u32),
                    self.y.saturating_add(ry as u32),
                    col,
                );
            }
        }
    }

    #[inline]
    fn emit_cmd(&self) -> Option<LoomGfxCmd> {
        Some(LoomGfxCmd {
            op: GFX_OP_CURSOR,
            x: self.x,
            y: self.y,
            w: Self::WIDTH,
            h: Self::HEIGHT,
            radius: 0,
            color0: 0,
            color1: 0,
        })
    }
}
