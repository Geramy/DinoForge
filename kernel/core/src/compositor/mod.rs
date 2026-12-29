//! Retained-layer kernel display compositor, Aurora wallpaper cache, and Loom graphics syscalls.

mod blit;
mod layers;
mod retained;
mod scanout;
mod submit;

pub(crate) use blit::handle_gfx_blit_layer;
pub use blit::{BlitLayerResult, blit_user_rect_into_layer, swizzle_rb};
pub use layers::{
    CompositorLayerSnapshot, clear_compositor_damage_for_test, compositor_damage_snapshot,
    compositor_layer_snapshot, composite_scatter_gather_layer,
};
pub(crate) use scanout::{handle_gfx_info, init_display_surfaces};
pub(crate) use submit::{handle_gfx_draw_text, handle_gfx_submit};
pub use submit::test_vmo_backing_linear_ok;
