//! Zero-cost CRTP `GfxElement` base trait and `DirtyRect` tracking for `runtime-loom-gfx`.

use crate::surface::HardwareSurface;
use runtime_abi::syscall::LoomGfxCmd;

/// Axis-aligned pixel rectangle used for element bounds and surface dirty-region tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DirtyRect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl DirtyRect {
    pub const EMPTY: Self = Self {
        x: 0,
        y: 0,
        w: 0,
        h: 0,
    };

    #[inline]
    pub const fn new(x: u32, y: u32, w: u32, h: u32) -> Self {
        Self { x, y, w, h }
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.w == 0 || self.h == 0
    }

    /// Clamps this rectangle strictly inside `(surface_w, surface_h)`.
    #[inline]
    pub fn clamp_to(self, surface_w: u32, surface_h: u32) -> Self {
        if self.is_empty() || surface_w == 0 || surface_h == 0 {
            return Self::EMPTY;
        }
        let x0 = self.x.min(surface_w);
        let y0 = self.y.min(surface_h);
        let x1 = self.x.saturating_add(self.w).min(surface_w);
        let y1 = self.y.saturating_add(self.h).min(surface_h);
        if x0 >= x1 || y0 >= y1 {
            Self::EMPTY
        } else {
            Self {
                x: x0,
                y: y0,
                w: x1 - x0,
                h: y1 - y0,
            }
        }
    }

    /// Returns the tightest bounding rectangle enclosing both `self` and `other`.
    #[inline]
    pub fn union(self, other: Self) -> Self {
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return self;
        }
        let x0 = self.x.min(other.x);
        let y0 = self.y.min(other.y);
        let x1 = self
            .x
            .saturating_add(self.w)
            .max(other.x.saturating_add(other.w));
        let y1 = self
            .y
            .saturating_add(self.h)
            .max(other.y.saturating_add(other.h));
        Self {
            x: x0,
            y: y0,
            w: x1.saturating_sub(x0),
            h: y1.saturating_sub(y0),
        }
    }
}

/// Static-dispatch CRTP base trait for all 2D graphics primitives (`#![no_std]`, zero `dyn`).
pub trait GfxElement: Sized {
    /// Unclipped pixel bounds of this primitive.
    fn bounds(&self) -> DirtyRect;

    /// Clipped dirty region that rendering this element dirties on a `(surface_w, surface_h)` buffer.
    #[inline]
    fn dirty_rect(&self, surface_w: u32, surface_h: u32) -> DirtyRect {
        self.bounds().clamp_to(surface_w, surface_h)
    }

    /// Rasterizes this primitive directly onto `surface` without heap allocation.
    fn rasterize(&self, surface: &mut HardwareSurface);

    /// Optional GPU/syscall command encoding for hardware command-stream emitters.
    #[inline]
    fn emit_cmd(&self) -> Option<LoomGfxCmd> {
        None
    }

    /// Rasterizes this primitive onto `surface`, records its dirty rectangle, and returns it.
    #[inline]
    fn emit(&self, surface: &mut HardwareSurface) -> DirtyRect {
        self.rasterize(surface);
        let dirty = self.dirty_rect(surface.width, surface.height);
        surface.mark_dirty(dirty);
        dirty
    }
}
