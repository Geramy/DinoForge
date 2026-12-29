//! Clean Liquid Glass backdrop blur, translucent tinting, and crisp inner hairline (`FrostedGlass`).

mod blur;
mod render;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrostedGlass {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
    pub radius: u32,
    pub tint_rgba: u32,
    pub border_rgba: u32,
}

impl FrostedGlass {
    #[inline]
    pub const fn new(
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        radius: u32,
        tint_rgba: u32,
        border_rgba: u32,
    ) -> Self {
        Self {
            x,
            y,
            w,
            h,
            radius,
            tint_rgba,
            border_rgba,
        }
    }
}
