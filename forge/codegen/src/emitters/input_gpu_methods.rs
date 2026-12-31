//! Emits `PlatformDevices` input polling, diagnostics, and real GPU telemetry methods.

use crate::emitters::MachineEmitPlan;
use anyhow::Result;
use std::fmt::Write as _;

pub(crate) fn write_input_and_gpu_platform_methods(
    out: &mut String,
    plan: &MachineEmitPlan,
) -> Result<()> {
    if !plan.input_init_stmts.is_empty() {
        writeln!(out, "\n    fn init_platform_input(&mut self) {{")?;
        for stmt in &plan.input_init_stmts {
            writeln!(out, "        {stmt}")?;
        }
        writeln!(out, "    }}")?;
    }
    if !plan.input_poll_stmts.is_empty() {
        writeln!(
            out,
            "\n    fn poll_input_event(&mut self, now_ns: u64) -> Option<runtime_abi::syscall::InputEventAbi> {{"
        )?;
        for stmt in &plan.input_poll_stmts {
            writeln!(out, "        {stmt}")?;
        }
        writeln!(out, "        let _ = now_ns;\n        None\n    }}")?;
    }
    if plan.has_stm_fts4_touch {
        writeln!(
            out,
            "\n    fn format_input_diag(&self, out: &mut [u8]) -> usize {{\n\
             \x20       use core::fmt::Write;\n\
             \x20       struct SliceW<'a> {{ b: &'a mut [u8], n: usize }}\n\
             \x20       impl Write for SliceW<'_> {{\n\
             \x20           fn write_str(&mut self, s: &str) -> core::fmt::Result {{\n\
             \x20               let k = s.len().min(self.b.len().saturating_sub(self.n));\n\
             \x20               self.b[self.n..self.n + k].copy_from_slice(&s.as_bytes()[..k]);\n\
             \x20               self.n += k;\n\
             \x20               Ok(())\n\
             \x20           }}\n\
             \x20       }}\n\
             \x20       let mut w = SliceW {{ b: out, n: 0 }};\n\
             \x20       let (st, i2c_st, fps, ldo6, gx) = self.touch0.hw.diag_summary();\n\
             \x20       let _ = write!(\n\
             \x20           w,\n\
             \x20           \"touch=stm-fts4 online={{}} id=0x{{:04x}} fw=0x{{:04x}} clone={{}} st={{}} i2c=0x{{:x}} fps=0x{{:02x}} ldo6=0x{{:02x}} gx=0x{{:02x}}\",\n\
             \x20           self.touch0.hw.is_online(),\n\
             \x20           self.touch0.hw.chip_id(),\n\
             \x20           self.touch0.hw.fw_ver(),\n\
             \x20           self.touch0.hw.is_clone(),\n\
             \x20           st,\n\
             \x20           i2c_st,\n\
             \x20           fps,\n\
             \x20           ldo6,\n\
             \x20           gx,\n\
             \x20       );\n\
             \x20       w.n\n\
             \x20   }}"
        )?;
    }
    if let Some(ref gpu_expr) = plan.gpu_telemetry_expr {
        writeln!(
            out,
            "\n    fn gpu_telemetry_info(&self) -> Option<(&'static str, &'static str, u16, u64)> {{\n        {gpu_expr}\n    }}"
        )?;
    }
    Ok(())
}
