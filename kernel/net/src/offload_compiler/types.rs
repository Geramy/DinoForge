//! Types, IR classification, hardware offload sink trait, and compiled plan definitions.

use crate::nic::{HwFlowRule, NicControlKnob, NicOffloads};
use kernel_hal::HalError;

pub const MAX_COMPILED_RULES: usize = 64;

/// Standard `iptables` / `nftables` hook chains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IptablesChain {
    Prerouting,
    Input,
    Forward,
    Output,
    Postrouting,
}

/// Standard `iptables` L2/L3/L4 match criteria (`0` / `prefix_len == 0` means wildcard).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IptablesMatch {
    pub src_ip: [u8; 4],
    pub src_prefix_len: u8,
    pub dst_ip: [u8; 4],
    pub dst_prefix_len: u8,
    pub proto: u8,     // 0 = any, 1 = ICMP, 6 = TCP, 17 = UDP
    pub src_port: u16, // 0 = any
    pub dst_port: u16, // 0 = any
}

impl IptablesMatch {
    pub const fn any() -> Self {
        Self {
            src_ip: [0; 4],
            src_prefix_len: 0,
            dst_ip: [0; 4],
            dst_prefix_len: 0,
            proto: 0,
            src_port: 0,
            dst_port: 0,
        }
    }
}

/// Standard `iptables` / `nftables` rule target action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IptablesTarget {
    Accept,
    Drop,
    Snat {
        ip: [u8; 4],
        port: u16,
    },
    Dnat {
        ip: [u8; 4],
        port: u16,
    },
    Route {
        next_hop_mac: [u8; 6],
        vlan_id: u16,
        dec_ttl: bool,
    },
    SteerQueue(u16),
    ForwardPort(u16),
    /// Hybrid offload: NIC hardware matches L3/L4 and steers straight to the Protocol Studio L7 queue.
    ProtocolStudioL7 {
        program_id: u16,
        steer_queue: u16,
    },
}

/// A single standard `iptables`-style firewall / NAT / routing rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IptablesRule {
    pub id: u32,
    pub chain: IptablesChain,
    pub matcher: IptablesMatch,
    pub target: IptablesTarget,
}

/// Classification of a Protocol Studio IR program for hardware offloading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrOffloadClass {
    /// Program only inspects L2/L3/L4 header fields -> 100% offloadable to NIC TCAM/eSwitch!
    FullHardwareL3L4,
    /// Program inspects both L3/L4 header fields AND L7 payload (>= offset 42).
    HybridHwPreFilterSwL7,
    /// Program inspects only dynamic L7 payload bytes -> runs purely in VPP software.
    SoftwareOnlyL7,
}

/// Result of static symbolic extraction on a Protocol Studio `Program`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractedIrFilter {
    pub class: IrOffloadClass,
    pub matcher: IptablesMatch,
    pub touches_l7_payload: bool,
    pub inspected_loads: u16,
}

/// Where a compiled rule was placed by the capability-aware compiler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    HardwareNic,
    SoftwareVppFallback,
}

/// Origin category for telemetry and rule auditing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleOrigin {
    VppL3Route,
    IptablesAcl,
    IptablesNat,
    ProtocolStudioIr,
}

/// One compiled policy entry ready to install on NIC silicon or VPP software.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompiledEntry {
    pub origin: RuleOrigin,
    pub placement: Placement,
    pub hw_rule: HwFlowRule,
    pub needs_sw_l7: bool,
}

/// Summary report produced by `OffloadCompiler::compile`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OffloadCompileReport {
    pub hw_l3_routes: u32,
    pub hw_iptables_acls: u32,
    pub hw_nat_rules: u32,
    pub hw_studio_rules: u32,
    pub sw_vpp_fallbacks: u32,
    pub total_hw_rules: u32,
}

/// Hardware sink trait implemented by real NIC drivers (`drv-eth-universal::EthPciDevice`)
/// so the compiler can commit rules straight into NIC silicon without depending on driver crates.
pub trait NicOffloadSink {
    fn nic_offloads(&self) -> NicOffloads;
    fn nic_max_flow_rules(&self) -> u32;
    fn nic_apply_knob(&mut self, knob: NicControlKnob) -> Result<usize, HalError>;

    /// Returns `true` when the hardware NIC link/AdminQ is healthy and accepting offloads.
    fn nic_is_available(&self) -> bool {
        true
    }
}

/// Target hardware profile used by the compiler (can be queried from any `NicOffloadSink`).
#[derive(Debug, Clone, Copy)]
pub struct OffloadTargetCaps {
    pub offloads: NicOffloads,
    pub max_flow_rules: u32,
}

/// Compiled hardware/software offload plan (fixed-capacity, zero heap allocation).
pub struct CompiledOffloadPlan {
    entries: [Option<CompiledEntry>; MAX_COMPILED_RULES],
    count: usize,
    pub report: OffloadCompileReport,
}

impl CompiledOffloadPlan {
    pub const fn empty() -> Self {
        Self {
            entries: [None; MAX_COMPILED_RULES],
            count: 0,
            report: OffloadCompileReport {
                hw_l3_routes: 0,
                hw_iptables_acls: 0,
                hw_nat_rules: 0,
                hw_studio_rules: 0,
                sw_vpp_fallbacks: 0,
                total_hw_rules: 0,
            },
        }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn entries(&self) -> impl Iterator<Item = &CompiledEntry> {
        self.entries[..self.count].iter().flatten()
    }

    /// Commits every `Placement::HardwareNic` rule in this plan directly into the NIC's AdminQ /
    /// CMDQ / HWRM / MCDI hardware offload table. Returns `(committed_hw_rules, total_wire_bytes)`.
    pub fn commit_to_nic<S: NicOffloadSink>(&self, nic: &mut S) -> Result<(u32, usize), HalError> {
        let mut committed = 0u32;
        let mut wire_bytes = 0usize;
        for entry in self.entries() {
            if entry.placement == Placement::HardwareNic {
                let n = nic.nic_apply_knob(NicControlKnob::InstallFlowRule(entry.hw_rule))?;
                committed += 1;
                wire_bytes += n;
            }
        }
        Ok((committed, wire_bytes))
    }

    pub(super) fn push(&mut self, entry: CompiledEntry) {
        if self.count >= MAX_COMPILED_RULES {
            return;
        }
        match entry.placement {
            Placement::HardwareNic => {
                self.report.total_hw_rules += 1;
                match entry.origin {
                    RuleOrigin::VppL3Route => self.report.hw_l3_routes += 1,
                    RuleOrigin::IptablesAcl => self.report.hw_iptables_acls += 1,
                    RuleOrigin::IptablesNat => self.report.hw_nat_rules += 1,
                    RuleOrigin::ProtocolStudioIr => self.report.hw_studio_rules += 1,
                }
            }
            Placement::SoftwareVppFallback => {
                self.report.sw_vpp_fallbacks += 1;
            }
        }
        self.entries[self.count] = Some(entry);
        self.count += 1;
    }
}
