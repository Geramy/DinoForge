//! `#![no_std]`, zero-`alloc` early boot framebuffer console for Nintendo Switch 1.
//!
//! Renders landscape `1280×720` text onto the physical `720×1280` portrait `DC0` Window A
//! linear pitch framebuffer (`0xC000_0000`, BGRA32 `0xAARRGGBB`) using standard Switch 1
//! rotation: `(lx, ly) -> (px = 719 - ly, py = lx)`.

use crate::devices::fb_font::{FONT_H, FONT_W, glyph_8x8};
use core::ptr::{read_volatile, write_volatile};

pub const SWITCH_PHYS_WIDTH: usize = 720;
pub const SWITCH_PHYS_HEIGHT: usize = 1280;
pub const SWITCH_LOGICAL_WIDTH: usize = 1280;
pub const SWITCH_LOGICAL_HEIGHT: usize = 720;

pub const COLOR_BG_NAVY: u32 = 0xFF0B_1020;
pub const COLOR_HEADER_BG: u32 = 0xFF10_2340;
pub const COLOR_FATAL_BG: u32 = 0xFFD9_2626;
pub const COLOR_TEXT_WHITE: u32 = 0xFFF1_F5F9;
pub const COLOR_TEXT_CYAN: u32 = 0xFF38_BDF8;
pub const COLOR_TEXT_YELLOW: u32 = 0xFFFA_CC15;
pub const COLOR_TEXT_RED: u32 = 0xFFFF_7B7B;

const HEADER_HEIGHT_PX: usize = 44;
const MARGIN_X_PX: usize = 16;
const TEXT_TOP_Y_PX: usize = HEADER_HEIGHT_PX + 12;

/// Maps landscape `(lx, ly)` in `0..1280 × 0..720` to physical portrait `(px, py)` in `0..720 × 0..1280`.
#[inline]
pub const fn landscape_to_portrait(lx: usize, ly: usize) -> (usize, usize) {
    (SWITCH_PHYS_WIDTH - 1 - ly, lx)
}

/// Maps landscape `(lx, ly)` to the flat `u32` pixel index inside the `720×1280` framebuffer.
#[inline]
pub const fn landscape_pixel_index(lx: usize, ly: usize) -> usize {
    let (px, py) = landscape_to_portrait(lx, ly);
    py * SWITCH_PHYS_WIDTH + px
}

/// Landscape-rotated early boot console over a `720×1280` BGRA32 linear framebuffer.
pub struct FbConsole {
    fb_base: *mut u32,
    scale: usize,
    cols: usize,
    rows: usize,
    col: usize,
    row: usize,
    fg: u32,
    bg: u32,
    dirty_min_py: usize,
    dirty_max_py: usize,
}

impl FbConsole {
    /// Creates a new `FbConsole` with default `2×` crisp 16×16 glyph scaling (`78 cols × 41 rows`).
    pub const fn new(fb_base: *mut u32) -> Self {
        Self::with_scale(fb_base, 2)
    }

    /// Creates a new `FbConsole` with an explicit integer glyph scale (`1` or `2`).
    pub const fn with_scale(fb_base: *mut u32, scale: usize) -> Self {
        let s = if scale == 0 { 1 } else { scale };
        let cell_w = FONT_W * s;
        let cell_h = FONT_H * s;
        let cols = (SWITCH_LOGICAL_WIDTH - MARGIN_X_PX * 2) / cell_w;
        let rows = (SWITCH_LOGICAL_HEIGHT - TEXT_TOP_Y_PX - 8) / cell_h;
        Self {
            fb_base,
            scale: s,
            cols,
            rows,
            col: 0,
            row: 0,
            fg: COLOR_TEXT_WHITE,
            bg: COLOR_BG_NAVY,
            dirty_min_py: SWITCH_PHYS_HEIGHT,
            dirty_max_py: 0,
        }
    }

    pub const fn cursor(&self) -> (usize, usize) { (self.col, self.row) }
    pub const fn dimensions_cells(&self) -> (usize, usize) { (self.cols, self.rows) }

    pub fn set_cursor(&mut self, col: usize, row: usize) {
        self.col = col.min(self.cols.saturating_sub(1));
        self.row = row.min(self.rows.saturating_sub(1));
    }

    pub fn set_colors(&mut self, fg: u32, bg: u32) {
        self.fg = fg;
        self.bg = bg;
    }

    #[inline]
    fn mark_dirty_py(&mut self, py: usize) {
        if py < self.dirty_min_py { self.dirty_min_py = py; }
        if py + 1 > self.dirty_max_py { self.dirty_max_py = py + 1; }
    }

    #[inline]
    pub fn put_pixel(&mut self, lx: usize, ly: usize, color: u32) {
        if self.fb_base.is_null() || lx >= SWITCH_LOGICAL_WIDTH || ly >= SWITCH_LOGICAL_HEIGHT {
            return;
        }
        let idx = landscape_pixel_index(lx, ly);
        unsafe { write_volatile(self.fb_base.add(idx), color) };
        self.mark_dirty_py(lx);
    }

    pub fn fill_rect(&mut self, lx: usize, ly: usize, w: usize, h: usize, color: u32) {
        if self.fb_base.is_null() || w == 0 || h == 0 { return; }
        let x1 = lx.saturating_add(w).min(SWITCH_LOGICAL_WIDTH);
        let y1 = ly.saturating_add(h).min(SWITCH_LOGICAL_HEIGHT);
        for x in lx..x1 {
            let row_base = x * SWITCH_PHYS_WIDTH;
            for y in ly..y1 {
                let px = SWITCH_PHYS_WIDTH - 1 - y;
                unsafe { write_volatile(self.fb_base.add(row_base + px), color) };
            }
            self.mark_dirty_py(x);
        }
    }

    /// Clears the entire `720×1280` framebuffer to `bg` and resets the cursor to `(0, 0)`.
    pub fn clear(&mut self) {
        if self.fb_base.is_null() { return; }
        let total = SWITCH_PHYS_WIDTH * SWITCH_PHYS_HEIGHT;
        for i in 0..total {
            unsafe { write_volatile(self.fb_base.add(i), self.bg) };
        }
        self.col = 0;
        self.row = 0;
        self.dirty_min_py = 0;
        self.dirty_max_py = SWITCH_PHYS_HEIGHT;
        self.flush_dcache();
    }

    /// Draws the top landscape status/fatal header banner (`ly = 0..HEADER_HEIGHT_PX`).
    pub fn draw_header_banner(&mut self, title: &str, bg: u32, fg: u32) {
        self.fill_rect(0, 0, SWITCH_LOGICAL_WIDTH, HEADER_HEIGHT_PX, bg);
        self.fill_rect(0, HEADER_HEIGHT_PX - 2, SWITCH_LOGICAL_WIDTH, 2, fg);
        let y = (HEADER_HEIGHT_PX.saturating_sub(FONT_H * 2)) / 2;
        let mut x = MARGIN_X_PX;
        for &b in title.as_bytes() {
            if x + FONT_W * 2 > SWITCH_LOGICAL_WIDTH - MARGIN_X_PX { break; }
            self.draw_glyph_at(x, y, b, fg, bg, 2);
            x += FONT_W * 2;
        }
        self.flush_dcache();
    }

    /// Draws a crisp horizontal divider line at the current cursor row and advances one row.
    pub fn draw_divider(&mut self, label: &str) {
        let cell_h = FONT_H * self.scale;
        let y = TEXT_TOP_Y_PX + self.row * cell_h + cell_h / 2;
        self.fill_rect(MARGIN_X_PX, y, SWITCH_LOGICAL_WIDTH - MARGIN_X_PX * 2, 2, COLOR_TEXT_CYAN);
        if !label.is_empty() {
            let saved_fg = self.fg;
            self.fg = COLOR_TEXT_CYAN;
            self.col = 0;
            self.write_raw_str(label);
            self.newline();
            self.fg = saved_fg;
        } else {
            self.newline();
        }
        self.flush_dcache();
    }

    /// Renders an 8×8 glyph at landscape `(lx, ly)` with explicit integer `scale`.
    pub fn draw_glyph_at(&mut self, lx: usize, ly: usize, ch: u8, fg: u32, bg: u32, scale: usize) {
        let bitmap = glyph_8x8(ch);
        let s = if scale == 0 { 1 } else { scale };
        for (gy, &bits) in bitmap.iter().enumerate() {
            for gx in 0..FONT_W {
                let color = if (bits & (0x80 >> gx)) != 0 { fg } else { bg };
                let bx = lx + gx * s;
                let by = ly + gy * s;
                for dy in 0..s {
                    for dx in 0..s {
                        self.put_pixel(bx + dx, by + dy, color);
                    }
                }
            }
        }
    }

    fn scroll_up_one_row(&mut self) {
        if self.fb_base.is_null() { return; }
        let cell_h = FONT_H * self.scale;
        let bottom_y = TEXT_TOP_Y_PX + self.rows * cell_h;
        // Shift each landscape column (physical row py = lx) upward by `cell_h` pixels.
        for lx in MARGIN_X_PX..(SWITCH_LOGICAL_WIDTH - MARGIN_X_PX) {
            let row_base = lx * SWITCH_PHYS_WIDTH;
            for ly in TEXT_TOP_Y_PX..(bottom_y - cell_h) {
                let src_px = SWITCH_PHYS_WIDTH - 1 - (ly + cell_h);
                let dst_px = SWITCH_PHYS_WIDTH - 1 - ly;
                unsafe {
                    let px = read_volatile(self.fb_base.add(row_base + src_px));
                    write_volatile(self.fb_base.add(row_base + dst_px), px);
                }
            }
            for ly in (bottom_y - cell_h)..bottom_y {
                let dst_px = SWITCH_PHYS_WIDTH - 1 - ly;
                unsafe { write_volatile(self.fb_base.add(row_base + dst_px), self.bg) };
            }
        }
        self.dirty_min_py = MARGIN_X_PX;
        self.dirty_max_py = SWITCH_LOGICAL_WIDTH - MARGIN_X_PX;
    }

    fn newline(&mut self) {
        self.col = 0;
        if self.row + 1 < self.rows {
            self.row += 1;
        } else {
            self.scroll_up_one_row();
        }
    }

    fn write_raw_str(&mut self, s: &str) {
        let cell_w = FONT_W * self.scale;
        let cell_h = FONT_H * self.scale;
        for &b in s.as_bytes() {
            match b {
                b'\r' => self.col = 0,
                b'\n' => self.newline(),
                b'\t' => {
                    let next = (self.col + 4) & !3;
                    if next >= self.cols { self.newline(); } else { self.col = next; }
                }
                _ => {
                    if self.col >= self.cols { self.newline(); }
                    let lx = MARGIN_X_PX + self.col * cell_w;
                    let ly = TEXT_TOP_Y_PX + self.row * cell_h;
                    let (fg, bg, sc) = (self.fg, self.bg, self.scale);
                    self.draw_glyph_at(lx, ly, b, fg, bg, sc);
                    self.col += 1;
                }
            }
        }
    }

    /// Writes a log string to the console with automatic `FATAL`/`PANIC`/`[boot/pki]` accenting
    /// and flushes D-cache lines so Tegra `DC0` DMA sees pixels immediately.
    pub fn write_str(&mut self, s: &str) {
        let is_fatal = s.contains("FATAL") || s.contains("PANIC");
        if is_fatal {
            self.draw_header_banner("DINOFORGEOS BOOT FATAL / PANIC", COLOR_FATAL_BG, COLOR_TEXT_WHITE);
        }
        let saved_fg = self.fg;
        if is_fatal {
            self.fg = COLOR_TEXT_RED;
        } else if s.contains("[boot/pki]") || s.contains("UnlockedDev") {
            self.fg = COLOR_TEXT_YELLOW;
        } else if s.contains("[DINOBOOT-") {
            self.fg = COLOR_TEXT_CYAN;
        }
        self.write_raw_str(s);
        self.fg = saved_fg;
        self.flush_dcache();
    }

    /// Cleans modified framebuffer cache lines to Point of Coherency on bare-metal AArch64.
    pub fn flush_dcache(&mut self) {
        if self.fb_base.is_null() || self.dirty_min_py >= self.dirty_max_py {
            return;
        }
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            let start = (self.fb_base as usize) + self.dirty_min_py * SWITCH_PHYS_WIDTH * 4;
            let end = (self.fb_base as usize) + self.dirty_max_py * SWITCH_PHYS_WIDTH * 4;
            let mut addr = start & !63usize;
            while addr < end {
                unsafe { core::arch::asm!("dc cvac, {0}", in(reg) addr, options(nostack, preserves_flags)) };
                addr += 64;
            }
            unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) };
        }
        self.dirty_min_py = SWITCH_PHYS_HEIGHT;
        self.dirty_max_py = 0;
    }
}
