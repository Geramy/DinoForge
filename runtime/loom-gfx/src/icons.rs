//! Crisp Anti-Aliased SDF Vector Icon Library for `runtime-loom-gfx`.
//!
//! Every icon scales cleanly from 14px status bar indicators up to 64px+ dock & home squircles
//! using pure SDF anti-aliased primitives (`#no_std`, zero assets, zero heap).

use crate::surface::HardwareSurface;
use runtime_abi::syscall::{
    ICON_BACK, ICON_BATTERY, ICON_BOLT, ICON_BROWSER, ICON_CAMERA, ICON_CARD, ICON_CHECK,
    ICON_CLOSE, ICON_DINO, ICON_FILES, ICON_FINGERPRINT, ICON_KEYBOARD, ICON_LOCK, ICON_MAXIMIZE,
    ICON_MESSAGES, ICON_MINIMIZE, ICON_MONITOR, ICON_NEARBY, ICON_NFC, ICON_PHONE, ICON_SEARCH,
    ICON_SECURITY, ICON_SEND, ICON_SETTINGS, ICON_SETUP, ICON_SIGNAL, ICON_TERMINAL, ICON_WIFI,
};

/// Draws an anti-aliased vector icon (`icon_id`) cleanly inside `(x, y, w, h)` using `primary`
/// and optional `accent` RGBA colors.
pub fn draw_vector_icon(
    s: &mut HardwareSurface,
    icon_id: u32,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    primary: u32,
    accent: u32,
) {
    if w < 6 || h < 6 {
        return;
    }
    let sec = if accent != 0 { accent } else { primary };
    let cx = x + w / 2;
    let cy = y + h / 2;
    let stroke = (w.min(h) / 11).clamp(1, 4);

    match icon_id {
        ICON_TERMINAL => {
            // Crisp `>_` command prompt
            let lx = x + w * 22 / 100;
            let mx = x + w * 46 / 100;
            let ty = y + h * 30 / 100;
            let by = y + h * 70 / 100;
            s.draw_aa_line(lx, ty, mx, cy, stroke + 1, primary, 0);
            s.draw_aa_line(mx, cy, lx, by, stroke + 1, primary, 0);
            let ux0 = x + w * 54 / 100;
            let ux1 = x + w * 78 / 100;
            s.draw_aa_line(ux0, by, ux1, by, stroke + 1, sec, 0);
        }
        ICON_FILES => {
            // Modern rounded folder with upper tab
            let fx = x + w * 14 / 100;
            let fy = y + h * 26 / 100;
            let fw = w * 72 / 100;
            let fh = h * 54 / 100;
            let r = (w / 10).max(2);
            // Folder tab
            s.draw_aa_rounded_rect(fx, fy - h * 8 / 100, fw * 44 / 100, fh * 35 / 100, r, sec, 0);
            // Folder body
            s.draw_aa_rounded_rect(fx, fy, fw, fh, r, primary, 0);
            // Subtle inner highlight stripe
            s.draw_aa_rounded_rect(
                fx + fw * 12 / 100,
                fy + fh * 18 / 100,
                fw * 76 / 100,
                (fh / 10).max(2),
                1,
                0xFFFFFF44,
                0,
            );
        }
        ICON_CAMERA => {
            // Camera body + multi-ring sapphire lens + viewfinder dot
            let bx = x + w * 14 / 100;
            let by = y + h * 26 / 100;
            let bw = w * 72 / 100;
            let bh = h * 52 / 100;
            let r = (w / 9).max(3);
            // Top prism bump
            s.draw_aa_rounded_rect(
                cx - bw * 22 / 100,
                by - h * 9 / 100,
                bw * 44 / 100,
                h * 16 / 100,
                r / 2,
                primary,
                0,
            );
            s.draw_aa_rounded_rect(bx, by, bw, bh, r, primary, 0);
            let lens_d = (bh * 64 / 100).max(6);
            s.draw_aa_circle(cx - lens_d / 2, cy + h * 2 / 100 - lens_d / 2, lens_d, 0, 0x0A1224FF, 0);
            s.draw_aa_circle(
                cx - lens_d / 2,
                cy + h * 2 / 100 - lens_d / 2,
                lens_d,
                stroke.max(2),
                sec,
                0,
            );
            let inner_d = (lens_d * 42 / 100).max(3);
            s.draw_aa_circle(
                cx - inner_d / 2,
                cy + h * 2 / 100 - inner_d / 2,
                inner_d,
                0,
                0x38BDF8CC,
                0,
            );
            let dot_d = (w / 10).max(3);
            s.draw_aa_circle(bx + bw - dot_d - w * 10 / 100, by + h * 8 / 100, dot_d, 0, 0xFBBF24FF, 0);
        }
        ICON_PHONE => {
            // Curved handset silhouette
            let x0 = x + w * 28 / 100;
            let y0 = y + h * 26 / 100;
            let x1 = x + w * 72 / 100;
            let y1 = y + h * 72 / 100;
            let ear = (w * 24 / 100).max(5);
            s.draw_aa_line(x0 + 2, y0 + 2, cx - w / 12, cy + h / 12, stroke + 2, primary, 0);
            s.draw_aa_line(cx - w / 12, cy + h / 12, x1 - 2, y1 - 2, stroke + 2, primary, 0);
            s.draw_aa_rounded_rect(x0 - ear / 3, y0 - ear / 3, ear, ear, ear / 3, primary, 0);
            s.draw_aa_rounded_rect(x1 - ear * 2 / 3, y1 - ear * 2 / 3, ear, ear, ear / 3, primary, 0);
        }
        ICON_MESSAGES => {
            // Rounded speech bubble + 3 dots
            let bx = x + w * 16 / 100;
            let by = y + h * 20 / 100;
            let bw = w * 68 / 100;
            let bh = h * 48 / 100;
            s.draw_aa_rounded_rect(bx, by, bw, bh, (bh / 3).max(4), primary, 0);
            // Tail
            s.draw_aa_line(
                bx + bw * 24 / 100,
                by + bh - 2,
                bx + bw * 14 / 100,
                by + bh + h * 14 / 100,
                stroke + 2,
                primary,
                0,
            );
            // Typing dots
            let dot = (w / 10).max(3);
            let dy = by + bh / 2 - dot / 2;
            s.draw_aa_circle(cx - dot * 2, dy, dot, 0, sec, 0);
            s.draw_aa_circle(cx - dot / 2, dy, dot, 0, sec, 0);
            s.draw_aa_circle(cx + dot, dy, dot, 0, sec, 0);
        }
        ICON_SECURITY => {
            // Shield outline + check mark
            let sx = x + w * 20 / 100;
            let sy = y + h * 16 / 100;
            let sw = w * 60 / 100;
            let sh = h * 44 / 100;
            s.draw_aa_rounded_rect(sx, sy, sw, sh, (w / 10).max(3), primary, 0);
            // Tapered shield base
            s.draw_aa_line(sx + 2, sy + sh - 2, cx, y + h * 84 / 100, stroke + 2, primary, 0);
            s.draw_aa_line(sx + sw - 2, sy + sh - 2, cx, y + h * 84 / 100, stroke + 2, primary, 0);
            s.draw_aa_circle(cx - sw / 4, sy + sh / 2, sw / 2, 0, primary, 0);
            // Inner checkmark
            s.draw_aa_line(
                cx - w * 14 / 100,
                cy,
                cx - w * 3 / 100,
                cy + h * 12 / 100,
                stroke + 1,
                sec,
                0,
            );
            s.draw_aa_line(
                cx - w * 3 / 100,
                cy + h * 12 / 100,
                cx + w * 18 / 100,
                cy - h * 12 / 100,
                stroke + 1,
                sec,
                0,
            );
        }
        ICON_SETTINGS => {
            // Precision gear: 4 crossed spokes + outer ring + inner hub
            let r_outer = w.min(h) * 36 / 100;
            let d_mid = (w.min(h) * 58 / 100).max(8);
            let tooth = (stroke + 2).max(3);
            s.draw_aa_line(cx, cy - r_outer, cx, cy + r_outer, tooth, primary, 0);
            s.draw_aa_line(cx - r_outer, cy, cx + r_outer, cy, tooth, primary, 0);
            let diag = (r_outer * 72) / 100;
            s.draw_aa_line(cx - diag, cy - diag, cx + diag, cy + diag, tooth, primary, 0);
            s.draw_aa_line(cx + diag, cy - diag, cx - diag, cy + diag, tooth, primary, 0);
            s.draw_aa_circle(cx - d_mid / 2, cy - d_mid / 2, d_mid, 0, primary, 0);
            let hole = (d_mid * 46 / 100).max(4);
            s.draw_aa_circle(cx - hole / 2, cy - hole / 2, hole, 0, sec, 0);
        }
        ICON_MONITOR => {
            // GPU / Performance pulse waveform inside crisp frame
            let mx = x + w * 14 / 100;
            let my = y + h * 20 / 100;
            let mw = w * 72 / 100;
            let mh = h * 60 / 100;
            s.draw_aa_rounded_rect(mx, my, mw, mh, (w / 10).max(3), 0x0B1324AA, 0);
            let ymid = my + mh * 56 / 100;
            let p0 = mx + mw * 10 / 100;
            let p1 = mx + mw * 30 / 100;
            let p2 = mx + mw * 44 / 100;
            let p3 = mx + mw * 58 / 100;
            let p4 = mx + mw * 72 / 100;
            let p5 = mx + mw * 90 / 100;
            s.draw_aa_line(p0, ymid, p1, ymid, stroke + 1, primary, 0);
            s.draw_aa_line(p1, ymid, p2, my + mh * 22 / 100, stroke + 1, primary, 0);
            s.draw_aa_line(p2, my + mh * 22 / 100, p3, my + mh * 80 / 100, stroke + 1, sec, 0);
            s.draw_aa_line(p3, my + mh * 80 / 100, p4, ymid, stroke + 1, sec, 0);
            s.draw_aa_line(p4, ymid, p5, ymid, stroke + 1, primary, 0);
        }
        ICON_WIFI => {
            // 3 crisp concentric Wi-Fi waves + base dot
            let dot = (w / 5).max(3);
            let by = y + h * 76 / 100;
            s.draw_aa_circle(cx - dot / 2, by - dot / 2, dot, 0, primary, 0);
            // Mid wave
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
            // Outer wave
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
            // 4 ascending 5G signal bars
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
            // Rounded battery outline + terminal nub + charge fill
            let bw = (w * 82 / 100).max(12);
            let bh = (h * 56 / 100).max(8);
            let bx = x + 1;
            let by = y + (h.saturating_sub(bh)) / 2;
            // Outer casing
            s.draw_aa_rounded_rect(bx, by, bw, bh, 3, primary & 0xFFFF_FF66, 0);
            s.draw_aa_rounded_rect(bx + 1, by + 1, bw.saturating_sub(2), bh.saturating_sub(2), 2, 0x0A101EFF, 0);
            // Charge level (88% fill in vibrant emerald/amber)
            let fill_w = ((bw.saturating_sub(4)) * 84) / 100;
            s.draw_aa_rounded_rect(bx + 2, by + 2, fill_w, bh.saturating_sub(4), 1, sec, 0);
            // Positive terminal cap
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
        ICON_DINO => {
            // Geometric DinoForge emblem: glowing diamond + inner prism core
            let r = w.min(h) * 40 / 100;
            s.draw_aa_line(cx, cy - r, cx + r, cy, stroke + 1, primary, 0);
            s.draw_aa_line(cx + r, cy, cx, cy + r, stroke + 1, sec, 0);
            s.draw_aa_line(cx, cy + r, cx - r, cy, stroke + 1, sec, 0);
            s.draw_aa_line(cx - r, cy, cx, cy - r, stroke + 1, primary, 0);
            let core = (w.min(h) * 32 / 100).max(4);
            s.draw_aa_circle(cx - core / 2, cy - core / 2, core, 0, primary, sec);
        }
        ICON_FINGERPRINT => {
            // Concentric biometric rings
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
            // Crisp '+' expand glyph inside the 11x11 green traffic-light dot
            let lx = x + w * 22 / 100;
            let rx = x + w * 78 / 100;
            let ty = y + h * 22 / 100;
            let by = y + h * 78 / 100;
            s.draw_aa_line(lx, cy, rx, cy, stroke.max(2), primary, 0);
            s.draw_aa_line(cx, ty, cx, by, stroke.max(2), primary, 0);
        }
        ICON_NFC => {
            // Contactless NFC tap waves (3 concentric arcs facing right)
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
            // Concentric radar / AirDrop-style peer discovery rings + center node
            let d1 = (w.min(h) * 82 / 100).max(10);
            let d2 = (w.min(h) * 52 / 100).max(6);
            let core = (w.min(h) * 24 / 100).max(4);
            s.draw_aa_circle(cx - d1 / 2, cy - d1 / 2, d1, stroke.max(2), sec, 0);
            s.draw_aa_circle(cx - d2 / 2, cy - d2 / 2, d2, stroke.max(2), primary, 0);
            s.draw_aa_circle(cx - core / 2, cy - core / 2, core, 0, primary, 0);
        }
        ICON_CARD => {
            // Contactless payment card + EMV chip + stripe
            let rx = x + w * 12 / 100;
            let ry = y + h * 22 / 100;
            let rw = w * 76 / 100;
            let rh = h * 56 / 100;
            s.draw_aa_rounded_rect(rx, ry, rw, rh, (w / 10).max(3), primary, 0);
            s.draw_aa_rounded_rect(rx + rw * 12 / 100, ry + rh * 46 / 100, rw * 24 / 100, rh * 26 / 100, 2, sec, 0);
            s.draw_aa_rounded_rect(rx, ry + rh * 18 / 100, rw, (rh / 7).max(2), 0, 0x0A101E88, 0);
        }
        ICON_SETUP => {
            // Crisp sparkle / setup wizard wand star
            let r = w.min(h) * 38 / 100;
            s.draw_aa_line(cx, cy - r, cx, cy + r, stroke + 1, primary, 0);
            s.draw_aa_line(cx - r, cy, cx + r, cy, stroke + 1, primary, 0);
            let d = (r * 62) / 100;
            s.draw_aa_line(cx - d, cy - d, cx + d, cy + d, stroke.max(2), sec, 0);
            s.draw_aa_line(cx + d, cy - d, cx - d, cy + d, stroke.max(2), sec, 0);
            let core = (w.min(h) * 26 / 100).max(4);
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
        ICON_BROWSER => {
            // Firefox-inspired glowing sapphire globe wrapped in warm orange-amber flame arc
            let d = w.min(h) * 76 / 100;
            let gx = cx - d / 2;
            let gy = cy - d / 2;
            s.draw_aa_circle(gx, gy, d, 0, sec, 0x4F46E5FF);
            // Outer orbital flame ring
            s.draw_aa_circle(gx - 1, gy - 1, d + 2, (stroke + 1).max(2), primary, 0xF97316FF);
            // Diagonal flare tail across globe
            s.draw_aa_line(
                cx - d * 36 / 100,
                cy + d * 24 / 100,
                cx + d * 34 / 100,
                cy - d * 26 / 100,
                (stroke + 1).max(2),
                0xFDE047FF,
                0xF9731688,
            );
            // Inner bright specular highlight dot
            let h_d = (d / 4).max(3);
            s.draw_aa_circle(cx - d / 5, cy - d / 4, h_d, 0, 0xE0F2FECC, 0);
        }
        _ => {}
    }
}
