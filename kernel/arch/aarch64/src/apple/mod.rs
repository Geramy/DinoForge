//! Apple Silicon (M1–M5 Max) platform drivers: [`AppleAic`] and [`AppleDart`].

mod aic;
mod dart;

pub use aic::{
    AppleAic, aic_timer_ticks, handle_aic_irq, init_aic_and_timer, is_aic_active, set_aic_base,
};
pub use dart::{
    AppleDart, DART_ADDR_MASK, DART_ENTRIES_PER_TABLE, DART_MAX_STREAMS, DART_PAGE_MASK,
    DART_PAGE_SIZE, DART_PTE_NO_READ, DART_PTE_NO_WRITE, DART_PTE_VALID, DART_TLB_OP_BUSY,
    DART_TLB_OP_OFF, DART_TTBR_BASE_OFF, DART_TTBR_VALID,
};
