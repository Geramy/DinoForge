//! Hardware silicon leaf drivers for platform-specific touchscreens and physical buttons.

pub mod stm_fts4;
pub mod stm_fts4_regs;
pub mod switch_buttons;

pub use stm_fts4::*;
pub use stm_fts4_regs::*;
pub use switch_buttons::*;
