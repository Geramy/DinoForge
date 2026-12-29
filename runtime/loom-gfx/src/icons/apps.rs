//! Application, media, security, and branded SDF vector icons.

use crate::surface::HardwareSurface;
use runtime_abi::syscall::{
    ICON_BROWSER, ICON_CAMERA, ICON_CARD, ICON_DINO, ICON_FILES, ICON_MESSAGES, ICON_MONITOR,
    ICON_PHONE, ICON_SECURITY, ICON_SETTINGS, ICON_SETUP, ICON_TERMINAL,
};

#[allow(clippy::too_many_arguments)]
pub(super) fn draw_app_icon(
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
) -> bool {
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
            true
        }
        ICON_FILES => {
            // Modern rounded folder with upper tab
            let fx = x + w * 14 / 100;
            let fy = y + h * 26 / 100;
            let fw = w * 72 / 100;
            let fh = h * 54 / 100;
            let r = (w / 10).max(2);
            s.draw_aa_rounded_rect(fx, fy - h * 8 / 100, fw * 44 / 100, fh * 35 / 100, r, sec, 0);
            s.draw_aa_rounded_rect(fx, fy, fw, fh, r, primary, 0);
            s.draw_aa_rounded_rect(
                fx + fw * 12 / 100,
                fy + fh * 18 / 100,
                fw * 76 / 100,
                (fh / 10).max(2),
                1,
                0xFFFFFF44,
                0,
            );
            true
        }
        ICON_CAMERA => {
            // Camera body + multi-ring sapphire lens + viewfinder dot
            let bx = x + w * 14 / 100;
            let by = y + h * 26 / 100;
            let bw = w * 72 / 100;
            let bh = h * 52 / 100;
            let r = (w / 9).max(3);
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
            true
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
            true
        }
        ICON_MESSAGES => {
            // Rounded speech bubble + 3 dots
            let bx = x + w * 16 / 100;
            let by = y + h * 20 / 100;
            let bw = w * 68 / 100;
            let bh = h * 48 / 100;
            s.draw_aa_rounded_rect(bx, by, bw, bh, (bh / 3).max(4), primary, 0);
            s.draw_aa_line(
                bx + bw * 24 / 100,
                by + bh - 2,
                bx + bw * 14 / 100,
                by + bh + h * 14 / 100,
                stroke + 2,
                primary,
                0,
            );
            let dot = (w / 10).max(3);
            let dy = by + bh / 2 - dot / 2;
            s.draw_aa_circle(cx - dot * 2, dy, dot, 0, sec, 0);
            s.draw_aa_circle(cx - dot / 2, dy, dot, 0, sec, 0);
            s.draw_aa_circle(cx + dot, dy, dot, 0, sec, 0);
            true
        }
        ICON_SECURITY => {
            // Shield outline + check mark
            let sx = x + w * 20 / 100;
            let sy = y + h * 16 / 100;
            let sw = w * 60 / 100;
            let sh = h * 44 / 100;
            s.draw_aa_rounded_rect(sx, sy, sw, sh, (w / 10).max(3), primary, 0);
            s.draw_aa_line(sx + 2, sy + sh - 2, cx, y + h * 84 / 100, stroke + 2, primary, 0);
            s.draw_aa_line(sx + sw - 2, sy + sh - 2, cx, y + h * 84 / 100, stroke + 2, primary, 0);
            s.draw_aa_circle(cx - sw / 4, sy + sh / 2, sw / 2, 0, primary, 0);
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
            true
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
            true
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
            true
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
            true
        }
        ICON_CARD => {
            // Contactless payment card + EMV chip + stripe
            let rx = x + w * 12 / 100;
            let ry = y + h * 22 / 100;
            let rw = w * 76 / 100;
            let rh = h * 56 / 100;
            s.draw_aa_rounded_rect(rx, ry, rw, rh, (w / 10).max(3), primary, 0);
            s.draw_aa_rounded_rect(
                rx + rw * 12 / 100,
                ry + rh * 46 / 100,
                rw * 24 / 100,
                rh * 26 / 100,
                2,
                sec,
                0,
            );
            s.draw_aa_rounded_rect(rx, ry + rh * 18 / 100, rw, (rh / 7).max(2), 0, 0x0A101E88, 0);
            true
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
            true
        }
        ICON_BROWSER => {
            // Glowing sapphire globe wrapped in warm orange-amber flame arc
            let d = w.min(h) * 76 / 100;
            let gx = cx - d / 2;
            let gy = cy - d / 2;
            s.draw_aa_circle(gx, gy, d, 0, sec, 0x4F46E5FF);
            s.draw_aa_circle(gx - 1, gy - 1, d + 2, (stroke + 1).max(2), primary, 0xF97316FF);
            s.draw_aa_line(
                cx - d * 36 / 100,
                cy + d * 24 / 100,
                cx + d * 34 / 100,
                cy - d * 26 / 100,
                (stroke + 1).max(2),
                0xFDE047FF,
                0xF9731688,
            );
            let h_d = (d / 4).max(3);
            s.draw_aa_circle(cx - d / 5, cy - d / 4, h_d, 0, 0xE0F2FECC, 0);
            true
        }
        _ => false,
    }
}
