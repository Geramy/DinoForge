//! System status bar, connectivity, biometric, and window-chrome SDF vector icons.

use crate::surface::HardwareSurface;
use runtime_abi::syscall::{
    ICON_BACK, ICON_BATTERY, ICON_BOLT, ICON_CHECK, ICON_CLOSE, ICON_FINGERPRINT, ICON_KEYBOARD,
    ICON_LOCK, ICON_MAXIMIZE, ICON_MINIMIZE, ICON_NEARBY, ICON_NFC, ICON_SEARCH, ICON_SEND,
    ICON_SIGNAL, ICON_WIFI,
};

#[allow(clippy::too_many_arguments)]
pub(super) fn draw_system_icon(
    s: &mut HardwareSurface,
    icon_id: u32,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    cx: u32,
    cy: u32,
    stroke: u32,
    primary: u32,
    sec: u32,
) {
    match icon_id {
        ICON_WIFI => {
            let dot = (w / 5).max(3);
            let by = y + h * 76 / 100;
            s.draw_aa_circle(cx - dot / 2, by - dot / 2, dot, 0, primary, 0);
            s.draw_aa_line(
                cx - w * 22 / 100,
                by - h * 22 / 100,
                cx,
                by - h * 34 / 100,
                stroke.max(2),
                primary,
                0,
            );
            s.draw_aa_line(
                cx,
                by - h * 34 / 100,
                cx + w * 22 / 100,
                by - h * 22 / 100,
                stroke.max(2),
                primary,
                0,
            );
            s.draw_aa_line(
                cx - w * 38 / 100,
                by - h * 40 / 100,
                cx,
                by - h * 58 / 100,
                stroke.max(2),
                primary,
                0,
            );
            s.draw_aa_line(
                cx,
                by - h * 58 / 100,
                cx + w * 38 / 100,
                by - h * 40 / 100,
                stroke.max(2),
                primary,
                0,
            );
        }
        ICON_SIGNAL => {
            let bar_w = (w / 6).max(2);
            let gap = (w / 10).max(1);
            let base_y = y + h * 85 / 100;
            for i in 0..4u32 {
                let bh = (h * (25 + i * 18) / 100).max(3);
                let bx = x + w * 10 / 100 + i * (bar_w + gap);
                let col = if i < 3 { primary } else { sec };
                s.draw_aa_rounded_rect(bx, base_y.saturating_sub(bh), bar_w, bh, 1, col, 0);
            }
        }
        ICON_BATTERY => {
            let bw = (w * 82 / 100).max(12);
            let bh = (h * 56 / 100).max(8);
            let bx = x + 1;
            let by = y + (h.saturating_sub(bh)) / 2;
            s.draw_aa_rounded_rect(bx, by, bw, bh, 3, primary & 0xFFFF_FF66, 0);
            s.draw_aa_rounded_rect(bx + 1, by + 1, bw.saturating_sub(2), bh.saturating_sub(2), 2, 0x0A101EFF, 0);
            let fill_w = ((bw.saturating_sub(4)) * 84) / 100;
            s.draw_aa_rounded_rect(bx + 2, by + 2, fill_w, bh.saturating_sub(4), 1, sec, 0);
            s.draw_aa_rounded_rect(bx + bw + 1, by + bh / 4, 2, bh / 2, 1, primary, 0);
        }
        ICON_LOCK => {
            let bw = w * 56 / 100;
            let bh = h * 44 / 100;
            let bx = cx - bw / 2;
            let by = y + h * 42 / 100;
            let shackle_d = bw * 64 / 100;
            s.draw_aa_circle(
                cx - shackle_d / 2,
                by - shackle_d / 2,
                shackle_d,
                stroke.max(2),
                primary,
                0,
            );
            s.draw_aa_rounded_rect(bx, by, bw, bh, (w / 10).max(2), primary, 0);
            let kh = (w / 8).max(3);
            s.draw_aa_circle(cx - kh / 2, by + bh / 2 - kh / 2, kh, 0, sec, 0);
        }
        ICON_KEYBOARD => {
            let kx = x + w * 10 / 100;
            let ky = y + h * 24 / 100;
            let kw = w * 80 / 100;
            let kh = h * 52 / 100;
            s.draw_aa_rounded_rect(kx, ky, kw, kh, 4, primary & 0xFFFF_FF44, 0);
            let kw_key = (kw / 6).max(2);
            let kh_key = (kh / 5).max(2);
            for r in 0..2u32 {
                for c in 0..4u32 {
                    s.draw_aa_rounded_rect(
                        kx + kw * 10 / 100 + c * (kw_key + 2),
                        ky + kh * 18 / 100 + r * (kh_key + 3),
                        kw_key,
                        kh_key,
                        1,
                        primary,
                        0,
                    );
                }
            }
            s.draw_aa_rounded_rect(
                kx + kw * 22 / 100,
                ky + kh * 72 / 100,
                kw * 56 / 100,
                kh_key,
                1,
                sec,
                0,
            );
        }
        ICON_FINGERPRINT => {
            for i in 0..3u32 {
                let d = (w.min(h) * (82 - i * 24) / 100).max(6);
                let col = if i == 1 { sec } else { primary };
                s.draw_aa_circle(cx - d / 2, cy - d / 2, d, stroke.max(2), col, 0);
            }
            let core = (w / 7).max(4);
            s.draw_aa_circle(cx - core / 2, cy - core / 2, core, 0, sec, 0);
        }
        ICON_BOLT => {
            s.draw_aa_line(
                cx + w * 10 / 100,
                y + h * 12 / 100,
                cx - w * 16 / 100,
                cy + 1,
                stroke + 1,
                primary,
                0,
            );
            s.draw_aa_line(
                cx - w * 16 / 100,
                cy + 1,
                cx + w * 16 / 100,
                cy - 1,
                stroke + 1,
                primary,
                0,
            );
            s.draw_aa_line(
                cx + w * 16 / 100,
                cy - 1,
                cx - w * 10 / 100,
                y + h * 88 / 100,
                stroke + 1,
                sec,
                0,
            );
        }
        ICON_SEARCH => {
            let d = (w.min(h) * 56 / 100).max(8);
            s.draw_aa_circle(x + w * 14 / 100, y + h * 14 / 100, d, stroke.max(2), primary, 0);
            s.draw_aa_line(
                x + w * 58 / 100,
                y + h * 58 / 100,
                x + w * 84 / 100,
                y + h * 84 / 100,
                stroke + 1,
                primary,
                0,
            );
        }
        ICON_SEND => {
            let lx = x + w * 18 / 100;
            let rx = x + w * 84 / 100;
            let ty = y + h * 22 / 100;
            let by = y + h * 78 / 100;
            s.draw_aa_line(lx, ty, rx, cy, stroke + 1, primary, 0);
            s.draw_aa_line(rx, cy, lx, by, stroke + 1, primary, 0);
            s.draw_aa_line(lx + w * 14 / 100, cy, rx, cy, stroke, sec, 0);
        }
        ICON_CLOSE => {
            let pad = w * 26 / 100;
            s.draw_aa_line(x + pad, y + pad, x + w - pad, y + h - pad, stroke.max(2), primary, 0);
            s.draw_aa_line(x + w - pad, y + pad, x + pad, y + h - pad, stroke.max(2), primary, 0);
        }
        ICON_BACK => {
            let lx = x + w * 30 / 100;
            let rx = x + w * 66 / 100;
            let ty = y + h * 22 / 100;
            let by = y + h * 78 / 100;
            s.draw_aa_line(rx, ty, lx, cy, stroke + 1, primary, 0);
            s.draw_aa_line(lx, cy, rx, by, stroke + 1, primary, 0);
        }
        ICON_MINIMIZE => {
            let lx = x + w * 22 / 100;
            let rx = x + w * 78 / 100;
            s.draw_aa_line(lx, cy, rx, cy, stroke.max(2), primary, 0);
        }
        ICON_MAXIMIZE => {
            let lx = x + w * 22 / 100;
            let rx = x + w * 78 / 100;
            let ty = y + h * 22 / 100;
            let by = y + h * 78 / 100;
            s.draw_aa_line(lx, cy, rx, cy, stroke.max(2), primary, 0);
            s.draw_aa_line(cx, ty, cx, by, stroke.max(2), primary, 0);
        }
        ICON_NFC => {
            let bx = x + w * 22 / 100;
            let dot = (w / 6).max(3);
            s.draw_aa_circle(bx, cy - dot / 2, dot, 0, primary, 0);
            for i in 1..=3u32 {
                let dx = w * (14 + i * 16) / 100;
                let dy = h * (12 + i * 13) / 100;
                let col = if i == 3 { sec } else { primary };
                s.draw_aa_line(bx + dx - w * 8 / 100, cy - dy, bx + dx, cy, stroke.max(2), col, 0);
                s.draw_aa_line(bx + dx, cy, bx + dx - w * 8 / 100, cy + dy, stroke.max(2), col, 0);
            }
        }
        ICON_NEARBY => {
            let d1 = (w.min(h) * 82 / 100).max(10);
            let d2 = (w.min(h) * 52 / 100).max(6);
            let core = (w.min(h) * 24 / 100).max(4);
            s.draw_aa_circle(cx - d1 / 2, cy - d1 / 2, d1, stroke.max(2), sec, 0);
            s.draw_aa_circle(cx - d2 / 2, cy - d2 / 2, d2, stroke.max(2), primary, 0);
            s.draw_aa_circle(cx - core / 2, cy - core / 2, core, 0, primary, 0);
        }
        ICON_CHECK => {
            s.draw_aa_line(
                x + w * 20 / 100,
                cy,
                x + w * 42 / 100,
                y + h * 72 / 100,
                stroke + 1,
                primary,
                0,
            );
            s.draw_aa_line(
                x + w * 42 / 100,
                y + h * 72 / 100,
                x + w * 82 / 100,
                y + h * 26 / 100,
                stroke + 1,
                primary,
                0,
            );
        }
        _ => {}
    }
}
