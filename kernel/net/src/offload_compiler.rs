//! Protocol Studio + iptables + VPP L3 -> NIC Hardware Offload Compiler (`#![no_std]`).
//!
//! Compiles three standard networking policy sources into ONE unified set of NIC silicon
//! flow/routing rules (`NicControlKnob::InstallFlowRule`), automatically splitting what the
//! attached NIC's hardware TCAM/eSwitch/ASAP²/DDP/TruFlow can execute at line rate from what
//! falls back to the VPP + Protocol Studio software graph:
//!
//! 1. **VPP L3 Route Tables** (`VppRouteTable`) -> `HwFlowAction::RouteNextHop` (MAC rewrite + TTL dec + VLAN)
//! 2. **Standard `iptables` / `nftables` Rules** (`IptablesRule`: Filter DROP/ACCEPT, SNAT/DNAT/MASQUERADE,
//!    L3 Route, Queue Steering, SR-IOV Port Forward, Hybrid L7 Protocol Studio)
//! 3. **Protocol Studio IR (`Program`)** -> Static symbolic analysis extracts L3/L4 match predicates
//!    directly from `Op::Load` + `Op::Eq`/`Op::And` instructions:
//!    - Pure L3/L4 IR -> 100% offloaded to NIC silicon (0 host CPU cycles!)
//!    - Hybrid L3/L4 + L7 IR -> NIC silicon hardware-filters the 5-tuple & steers matching packets
//!      to the dedicated Protocol Studio VPP queue!
//!    - Basic consumer NICs (e.g. Realtek RTL8125) or full TCAM -> clean automatic SW VPP fallback!

use crate::ipv4_icmp::{rfc1624_adjust_ip4, rfc1624_adjust_u16};
use crate::nic::{HwFlowAction, HwFlowRule, NicControlKnob, NicOffloads};
use crate::protocol_studio::{Insn, Op, Program};
use crate::vpp::VppRouteTable;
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
    /// Program inspects both L3/L4 header fields AND L7 payload (>= offset 42) -> NIC pre-filters
    /// L3/L4 and steers only matching flows to the Protocol Studio VPP queue.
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

    fn push(&mut self, entry: CompiledEntry) {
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

/// Symbolic value tracked per register during static Protocol Studio IR analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SymVal {
    Unknown,
    Const(u64),
    /// Loaded directly from Ethernet+IPv4+L4 frame byte offset `off` with size `sz` bytes.
    PacketField { off: u16, sz: u8, mask: u64 },
}

/// Statically analyzes a Protocol Studio `Program` to extract hardware-offloadable L3/L4
/// packet match predicates (IPv4 protocol, src/dst IP & CIDR masks, TCP/UDP src/dst ports)
/// and determine whether the program also inspects L7 payload bytes (offset >= 42).
pub fn extract_hw_prefix_from_ir(prog: &Program<'_>) -> ExtractedIrFilter {
    let mut sym = [SymVal::Unknown; 32];
    sym[0] = SymVal::Const(0);

    let mut matcher = IptablesMatch::any();
    let mut touches_l3_l4 = false;
    let mut touches_l7 = false;
    let mut inspected_loads = 0u16;

    for blk in prog.blocks {
        for insn in blk.insns {
            analyze_insn(
                insn,
                &mut sym,
                &mut matcher,
                &mut touches_l3_l4,
                &mut touches_l7,
                &mut inspected_loads,
            );
        }
    }

    let class = match (touches_l3_l4, touches_l7) {
        (true, false) => IrOffloadClass::FullHardwareL3L4,
        (true, true) => IrOffloadClass::HybridHwPreFilterSwL7,
        (false, _) => IrOffloadClass::SoftwareOnlyL7,
    };

    ExtractedIrFilter {
        class,
        matcher,
        touches_l7_payload: touches_l7,
        inspected_loads,
    }
}

fn analyze_insn(
    insn: &Insn,
    sym: &mut [SymVal; 32],
    matcher: &mut IptablesMatch,
    touches_l3_l4: &mut bool,
    touches_l7: &mut bool,
    inspected_loads: &mut u16,
) {
    let dst = (insn.dst as usize) & 31;
    let a = (insn.a as usize) & 31;
    let b = (insn.b as usize) & 31;

    match insn.op {
        Op::Const => {
            sym[dst] = SymVal::Const(insn.imm as u64);
        }
        Op::Mov => {
            sym[dst] = sym[a];
        }
        Op::Load => {
            *inspected_loads = inspected_loads.saturating_add(1);
            let base = match sym[a] {
                SymVal::Const(c) => c as i64,
                _ => {
                    // Dynamic offset load -> L7 / variable-length protocol parsing
                    *touches_l7 = true;
                    sym[dst] = SymVal::Unknown;
                    return;
                }
            };
            let off_signed = base.wrapping_add(insn.imm);
            if off_signed < 0 {
                *touches_l7 = true;
                sym[dst] = SymVal::Unknown;
                return;
            }
            let off = off_signed as u16;
            let sz = insn.size;
            if off >= 42 {
                *touches_l7 = true;
            } else if matches!((off, sz), (12, 2) | (23, 1) | (26, 4) | (30, 4) | (34, 2) | (36, 2)) {
                *touches_l3_l4 = true;
            } else if off < 14 {
                // Pure payload-relative programs (like game_binary_program reading offset 0..10)
                // without an EtherType check at 12 are L7 payload programs.
                *touches_l7 = true;
            }
            let full_mask = if sz >= 8 {
                u64::MAX
            } else {
                (1u64 << ((sz as u32) * 8)) - 1
            };
            sym[dst] = SymVal::PacketField {
                off,
                sz,
                mask: full_mask,
            };
        }
        Op::And => {
            // Track CIDR subnet masking on IPv4 src/dst loads (e.g. `dst_ip & 0xFFFF_FF00`)
            match (sym[a], sym[b]) {
                (SymVal::PacketField { off, sz, mask }, SymVal::Const(c))
                | (SymVal::Const(c), SymVal::PacketField { off, sz, mask }) => {
                    sym[dst] = SymVal::PacketField {
                        off,
                        sz,
                        mask: mask & c,
                    };
                }
                _ => sym[dst] = SymVal::Unknown,
            }
        }
        Op::Eq => {
            match (sym[a], sym[b]) {
                (SymVal::PacketField { off, sz, mask }, SymVal::Const(val))
                | (SymVal::Const(val), SymVal::PacketField { off, sz, mask }) => {
                    apply_field_eq(off, sz, mask, val, matcher, touches_l3_l4);
                }
                _ => {}
            }
            sym[dst] = SymVal::Unknown;
        }
        _ => {
            sym[dst] = SymVal::Unknown;
        }
    }
}

fn apply_field_eq(
    off: u16,
    sz: u8,
    mask: u64,
    val: u64,
    matcher: &mut IptablesMatch,
    touches_l3_l4: &mut bool,
) {
    match (off, sz) {
        (12, 2) if val == 0x0800 => {
            *touches_l3_l4 = true;
        }
        (23, 1) => {
            matcher.proto = val as u8;
            *touches_l3_l4 = true;
        }
        (26, 4) => {
            matcher.src_ip = (val as u32).to_be_bytes();
            matcher.src_prefix_len = (mask as u32).leading_ones() as u8;
            *touches_l3_l4 = true;
        }
        (30, 4) => {
            matcher.dst_ip = (val as u32).to_be_bytes();
            matcher.dst_prefix_len = (mask as u32).leading_ones() as u8;
            *touches_l3_l4 = true;
        }
        (34, 2) => {
            matcher.src_port = val as u16;
            *touches_l3_l4 = true;
        }
        (36, 2) => {
            matcher.dst_port = val as u16;
            *touches_l3_l4 = true;
        }
        _ => {}
    }
}

/// Stateful compiler lowering VPP L3 routes, `iptables` rules, and Protocol Studio IR programs
/// into a capability-checked `CompiledOffloadPlan`.
pub struct OffloadCompiler {
    caps: OffloadTargetCaps,
    next_rule_id: u32,
    plan: CompiledOffloadPlan,
}

impl OffloadCompiler {
    pub const fn new(caps: OffloadTargetCaps) -> Self {
        Self {
            caps,
            next_rule_id: 1,
            plan: CompiledOffloadPlan::empty(),
        }
    }

    pub fn for_nic<S: NicOffloadSink>(nic: &S) -> Self {
        Self::new(OffloadTargetCaps {
            offloads: nic.nic_offloads(),
            max_flow_rules: nic.nic_max_flow_rules(),
        })
    }

    fn can_place_in_hw(&self, needs_eswitch: bool) -> bool {
        if self.plan.report.total_hw_rules >= self.caps.max_flow_rules {
            return false;
        }
        if needs_eswitch {
            self.caps.offloads.contains(NicOffloads::SR_IOV_ESWITCH)
        } else {
            self.caps.offloads.supports_hw_routing()
        }
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_rule_id;
        self.next_rule_id = self.next_rule_id.wrapping_add(1);
        id
    }

    /// Compiles every L3 route entry from `VppRouteTable` into NIC silicon `RouteNextHop` rules
    /// (with MAC rewrite, TTL decrement, and optional VLAN tag).
    pub fn compile_vpp_routes(
        &mut self,
        routes: &VppRouteTable,
        default_next_hop_mac: [u8; 6],
        vlan_id: u16,
    ) {
        for entry in routes.entries() {
            let prefix_len = entry.mask.leading_ones() as u8;
            let rule_id = self.alloc_id();
            let hw_rule = HwFlowRule {
                rule_id,
                src_ip: [0; 4],
                dst_ip: entry.prefix.to_be_bytes(),
                dst_prefix_len: prefix_len,
                proto: 0,
                src_port: 0,
                dst_port: 0,
                action: HwFlowAction::RouteNextHop {
                    next_hop_mac: default_next_hop_mac,
                    vlan_id,
                    dec_ttl: true,
                },
            };
            let placement = if self.can_place_in_hw(false) {
                Placement::HardwareNic
            } else {
                Placement::SoftwareVppFallback
            };
            self.plan.push(CompiledEntry {
                origin: RuleOrigin::VppL3Route,
                placement,
                hw_rule,
                needs_sw_l7: false,
            });
        }
    }

    /// Compiles standard `iptables` / `nftables` rules (DROP/ACCEPT ACLs, SNAT/DNAT, L3 routes,
    /// queue steering, SR-IOV port forwarding, and hybrid Protocol Studio L7 triggers).
    pub fn compile_iptables_rules(&mut self, rules: &[IptablesRule]) {
        for r in rules {
            let (origin, action, needs_eswitch, needs_sw_l7) = match r.target {
                IptablesTarget::Accept => (
                    RuleOrigin::IptablesAcl,
                    HwFlowAction::SteerQueue(0),
                    false,
                    false,
                ),
                IptablesTarget::Drop => (RuleOrigin::IptablesAcl, HwFlowAction::Drop, false, false),
                IptablesTarget::Snat { ip, port } => (
                    RuleOrigin::IptablesNat,
                    HwFlowAction::NatTranslate {
                        new_ip: ip,
                        new_port: port,
                        is_snat: true,
                    },
                    true,
                    false,
                ),
                IptablesTarget::Dnat { ip, port } => (
                    RuleOrigin::IptablesNat,
                    HwFlowAction::NatTranslate {
                        new_ip: ip,
                        new_port: port,
                        is_snat: false,
                    },
                    true,
                    false,
                ),
                IptablesTarget::Route {
                    next_hop_mac,
                    vlan_id,
                    dec_ttl,
                } => (
                    RuleOrigin::VppL3Route,
                    HwFlowAction::RouteNextHop {
                        next_hop_mac,
                        vlan_id,
                        dec_ttl,
                    },
                    false,
                    false,
                ),
                IptablesTarget::SteerQueue(q) => (
                    RuleOrigin::IptablesAcl,
                    HwFlowAction::SteerQueue(q),
                    false,
                    false,
                ),
                IptablesTarget::ForwardPort(port) => (
                    RuleOrigin::IptablesAcl,
                    HwFlowAction::ForwardPort(port),
                    true,
                    false,
                ),
                IptablesTarget::ProtocolStudioL7 { steer_queue, .. } => (
                    RuleOrigin::ProtocolStudioIr,
                    HwFlowAction::SteerQueue(steer_queue),
                    false,
                    true,
                ),
            };

            let hw_rule = HwFlowRule {
                rule_id: if r.id != 0 { r.id } else { self.alloc_id() },
                src_ip: r.matcher.src_ip,
                dst_ip: r.matcher.dst_ip,
                dst_prefix_len: r.matcher.dst_prefix_len,
                proto: r.matcher.proto,
                src_port: r.matcher.src_port,
                dst_port: r.matcher.dst_port,
                action,
            };
            let placement = if self.can_place_in_hw(needs_eswitch) {
                Placement::HardwareNic
            } else {
                Placement::SoftwareVppFallback
            };
            self.plan.push(CompiledEntry {
                origin,
                placement,
                hw_rule,
                needs_sw_l7,
            });
        }
    }

    /// Compiles a Protocol Studio IR `Program` directly to NIC hardware offload!
    ///
    /// - `FullHardwareL3L4` -> emits `on_match_action` (e.g. `Drop`, `RouteNextHop`, `NatTranslate`,
    ///   `ForwardPort`) straight into NIC silicon — ZERO CPU cycles!
    /// - `HybridHwPreFilterSwL7` -> emits `SteerQueue(sw_l7_queue)` into NIC silicon so the card
    ///   hardware-filters the L3/L4 5-tuple and delivers only matching flows to the pinned Protocol
    ///   Studio L7 VPP worker queue!
    /// - `SoftwareOnlyL7` -> placed in `SoftwareVppFallback` for VPP L7 evaluation.
    pub fn compile_protocol_studio_program(
        &mut self,
        prog: &Program<'_>,
        on_match_action: HwFlowAction,
        sw_l7_queue: u16,
    ) -> ExtractedIrFilter {
        let extracted = extract_hw_prefix_from_ir(prog);
        let rule_id = self.alloc_id();
        match extracted.class {
            IrOffloadClass::FullHardwareL3L4 => {
                let hw_rule = HwFlowRule {
                    rule_id,
                    src_ip: extracted.matcher.src_ip,
                    dst_ip: extracted.matcher.dst_ip,
                    dst_prefix_len: extracted.matcher.dst_prefix_len,
                    proto: extracted.matcher.proto,
                    src_port: extracted.matcher.src_port,
                    dst_port: extracted.matcher.dst_port,
                    action: on_match_action,
                };
                let needs_eswitch = matches!(
                    on_match_action,
                    HwFlowAction::NatTranslate { .. } | HwFlowAction::ForwardPort(_)
                );
                let placement = if self.can_place_in_hw(needs_eswitch) {
                    Placement::HardwareNic
                } else {
                    Placement::SoftwareVppFallback
                };
                self.plan.push(CompiledEntry {
                    origin: RuleOrigin::ProtocolStudioIr,
                    placement,
                    hw_rule,
                    needs_sw_l7: false,
                });
            }
            IrOffloadClass::HybridHwPreFilterSwL7 => {
                let hw_rule = HwFlowRule {
                    rule_id,
                    src_ip: extracted.matcher.src_ip,
                    dst_ip: extracted.matcher.dst_ip,
                    dst_prefix_len: extracted.matcher.dst_prefix_len,
                    proto: extracted.matcher.proto,
                    src_port: extracted.matcher.src_port,
                    dst_port: extracted.matcher.dst_port,
                    action: HwFlowAction::SteerQueue(sw_l7_queue),
                };
                let placement = if self.can_place_in_hw(false) {
                    Placement::HardwareNic
                } else {
                    Placement::SoftwareVppFallback
                };
                self.plan.push(CompiledEntry {
                    origin: RuleOrigin::ProtocolStudioIr,
                    placement,
                    hw_rule,
                    needs_sw_l7: true,
                });
            }
            IrOffloadClass::SoftwareOnlyL7 => {
                let hw_rule = HwFlowRule {
                    rule_id,
                    src_ip: [0; 4],
                    dst_ip: [0; 4],
                    dst_prefix_len: 0,
                    proto: 0,
                    src_port: 0,
                    dst_port: 0,
                    action: HwFlowAction::SteerQueue(sw_l7_queue),
                };
                self.plan.push(CompiledEntry {
                    origin: RuleOrigin::ProtocolStudioIr,
                    placement: Placement::SoftwareVppFallback,
                    hw_rule,
                    needs_sw_l7: true,
                });
            }
        }
        extracted
    }

    pub fn finish(self) -> CompiledOffloadPlan {
        self.plan
    }
}

/// Built-in Protocol Studio L3/L4 wire-filter IR program:
/// Matches IPv4 (`ethertype == 0x0800`), UDP (`proto == 17`), `dst_ip in 10.20.30.0/24`,
/// `dst_port == 7777` -> 100% offloadable to NIC hardware TCAM/eSwitch!
pub fn sample_l3_l4_offload_program() -> Program<'static> {
    static INSNS: &[Insn] = &[
        Insn::load(1, 0, 12, 2, true, 1),          // r1 = ethertype
        Insn::const_u64(2, 0x0800),                // IPv4
        Insn::bin(Op::Eq, 3, 1, 2),
        Insn::load(4, 0, 23, 1, true, 1),          // r4 = IPv4 proto
        Insn::const_u64(5, 17),                    // UDP
        Insn::bin(Op::Eq, 6, 4, 5),
        Insn::load(7, 0, 30, 4, true, 1),          // r7 = IPv4 dst_ip
        Insn::const_u64(8, 0xFFFF_FF00u32 as i64), // /24 CIDR mask
        Insn::bin(Op::And, 9, 7, 8),
        Insn::const_u64(10, 0x0A14_1E00u32 as i64), // 10.20.30.0
        Insn::bin(Op::Eq, 11, 9, 10),
        Insn::load(12, 0, 36, 2, true, 1),         // r12 = UDP dst_port
        Insn::const_u64(13, 7777),
        Insn::bin(Op::Eq, 14, 12, 13),
        Insn::bin(Op::And, 15, 3, 6),
        Insn::bin(Op::And, 15, 15, 11),
        Insn::bin(Op::And, 15, 15, 14),
    ];
    static BLOCKS: &[crate::protocol_studio::Block<'static>] = &[
        crate::protocol_studio::Block {
            insns: INSNS,
            term: crate::protocol_studio::Term::Exit(crate::protocol_studio::Outcome::Complete),
        },
        crate::protocol_studio::Block {
            insns: &[],
            term: crate::protocol_studio::Term::Exit(crate::protocol_studio::Outcome::Short),
        },
    ];
    Program {
        blocks: BLOCKS,
        condition_reg: 15,
        route_key_reg: 12,
        need_reg: 16,
    }
}

/// Built-in Hybrid Protocol Studio IR program:
/// Matches IPv4 TCP (`proto == 6`) `dst_port == 443` AND inspects L7 TLS record byte @ offset 42
/// -> NIC silicon hardware-filters TCP/443 and steers straight to pinned Protocol Studio queue!
pub fn sample_hybrid_l4_l7_program() -> Program<'static> {
    static INSNS: &[Insn] = &[
        Insn::load(1, 0, 12, 2, true, 1), // ethertype
        Insn::const_u64(2, 0x0800),
        Insn::bin(Op::Eq, 3, 1, 2),
        Insn::load(4, 0, 23, 1, true, 1), // proto = TCP (6)
        Insn::const_u64(5, 6),
        Insn::bin(Op::Eq, 6, 4, 5),
        Insn::load(7, 0, 36, 2, true, 1), // dst_port = 443
        Insn::const_u64(8, 443),
        Insn::bin(Op::Eq, 9, 7, 8),
        Insn::load(10, 0, 42, 1, true, 1), // L7 payload byte @ 42 (TLS Handshake 0x16)
        Insn::const_u64(11, 0x16),
        Insn::bin(Op::Eq, 12, 10, 11),
        Insn::bin(Op::And, 13, 3, 6),
        Insn::bin(Op::And, 13, 13, 9),
        Insn::bin(Op::And, 13, 13, 12),
    ];
    static BLOCKS: &[crate::protocol_studio::Block<'static>] = &[
        crate::protocol_studio::Block {
            insns: INSNS,
            term: crate::protocol_studio::Term::Exit(crate::protocol_studio::Outcome::Complete),
        },
        crate::protocol_studio::Block {
            insns: &[],
            term: crate::protocol_studio::Term::Exit(crate::protocol_studio::Outcome::Short),
        },
    ];
    Program {
        blocks: BLOCKS,
        condition_reg: 13,
        route_key_reg: 7,
        need_reg: 14,
    }
}

// ============================================================================
// Elastic / Flexible Hardware <-> VPP Spillover, Failover & Failback Fabric
// ============================================================================

/// Current execution locus for a managed flexible networking rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveLocus {
    /// Installed and executing in primary NIC silicon (line rate, 0 host CPU).
    PrimaryHardware,
    /// Installed and executing in secondary/backup NIC silicon (HA failover).
    BackupHardware,
    /// Executing in the VPP software dataplane (TCAM spillover or HW unavailable).
    VppSoftware,
}

/// Reason a rule was placed in (or migrated to) VPP software.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpilloverReason {
    None,
    TcamExhausted,
    NicLacksCapability,
    NicUnavailableFailover,
    RequiresL7Inspection,
}

/// One managed rule inside `FlexibleOffloadFabric`, tagged with priority for TCAM eviction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlexibleRule {
    pub origin: RuleOrigin,
    pub priority: u16, // higher = more important to keep in NIC silicon
    pub hw_rule: HwFlowRule,
    pub needs_eswitch: bool,
    pub needs_sw_l7: bool,
    pub locus: ActiveLocus,
    pub reason: SpilloverReason,
}

/// Live health & capacity snapshot of the flexible HW <-> VPP networking fabric.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FlexibleFabricStats {
    pub primary_hw_rules: u32,
    pub backup_hw_rules: u32,
    pub vpp_sw_rules: u32,
    pub spillovers_tcam: u32,
    pub failovers_to_vpp: u32,
    pub failovers_to_backup: u32,
    pub failbacks_to_hw: u32,
    pub sw_packets_routed: u32,
    pub sw_packets_natted: u32,
    pub sw_packets_dropped: u32,
    pub sw_packets_steered: u32,
}

/// Elastic Networking Manager that seamlessly balances rules between NIC hardware silicon
/// (Primary + optional Backup SmartNIC) and the VPP software dataplane:
///
/// - **TCAM Spillover:** When a NIC's hardware table fills up, overflow rules spill into VPP
///   software automatically (with priority-based eviction so critical rules always get silicon).
/// - **Live Failover:** When a NIC link drops, resets, or returns an error, all active hardware
///   rules atomically migrate to the Backup NIC (if available) or directly into VPP software.
/// - **Live Failback:** When the Primary NIC recovers, `rebalance()` automatically promotes
///   top-priority eligible rules back into hardware silicon to reclaim CPU cycles.
/// - **Real VPP Execution:** `process_vpp_fallback_vector()` actually executes spilled/failed-over
///   L3 routing (MAC rewrite + TTL dec + IPv4 csum), SNAT/DNAT, ACL drops, and queue steering!
pub struct FlexibleOffloadFabric {
    rules: [Option<FlexibleRule>; MAX_COMPILED_RULES],
    count: usize,
    pub stats: FlexibleFabricStats,
}

impl FlexibleOffloadFabric {
    pub const fn new() -> Self {
        Self {
            rules: [None; MAX_COMPILED_RULES],
            count: 0,
            stats: FlexibleFabricStats {
                primary_hw_rules: 0,
                backup_hw_rules: 0,
                vpp_sw_rules: 0,
                spillovers_tcam: 0,
                failovers_to_vpp: 0,
                failovers_to_backup: 0,
                failbacks_to_hw: 0,
                sw_packets_routed: 0,
                sw_packets_natted: 0,
                sw_packets_dropped: 0,
                sw_packets_steered: 0,
            },
        }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn rules(&self) -> impl Iterator<Item = &FlexibleRule> {
        self.rules[..self.count].iter().flatten()
    }

    /// Imports an entire `CompiledOffloadPlan` into the elastic fabric with a base priority.
    pub fn import_plan(&mut self, plan: &CompiledOffloadPlan, base_priority: u16) {
        for entry in plan.entries() {
            let needs_eswitch = matches!(
                entry.hw_rule.action,
                HwFlowAction::NatTranslate { .. } | HwFlowAction::ForwardPort(_)
            );
            let prio = match entry.origin {
                RuleOrigin::IptablesAcl => base_priority.saturating_add(30),
                RuleOrigin::IptablesNat => base_priority.saturating_add(20),
                RuleOrigin::VppL3Route => base_priority.saturating_add(10),
                RuleOrigin::ProtocolStudioIr => base_priority.saturating_add(15),
            };
            self.add_rule(
                entry.origin,
                prio,
                entry.hw_rule,
                needs_eswitch,
                entry.needs_sw_l7,
            );
        }
    }

    /// Registers a single rule (starts in VPP software until `rebalance` promotes it to silicon).
    pub fn add_rule(
        &mut self,
        origin: RuleOrigin,
        priority: u16,
        hw_rule: HwFlowRule,
        needs_eswitch: bool,
        needs_sw_l7: bool,
    ) -> bool {
        if self.count >= MAX_COMPILED_RULES {
            return false;
        }
        let reason = if needs_sw_l7 && hw_rule.proto == 0 && hw_rule.dst_prefix_len == 0 {
            SpilloverReason::RequiresL7Inspection
        } else {
            SpilloverReason::None
        };
        self.rules[self.count] = Some(FlexibleRule {
            origin,
            priority,
            hw_rule,
            needs_eswitch,
            needs_sw_l7,
            locus: ActiveLocus::VppSoftware,
            reason,
        });
        self.count += 1;
        true
    }

    /// Rebalances ALL managed rules across `primary` NIC, optional `backup` NIC, and VPP software:
    /// - Highest-priority rules get placed in `primary` hardware up to its TCAM limit.
    /// - If `primary` is unavailable, full, or returns an error on commit, rules spill to `backup`
    ///   hardware (if available & capable) or straight into `VppSoftware` with zero dropped policy!
    /// - If a previously-spilled rule is promoted back to `PrimaryHardware`, `failbacks_to_hw` increments.
    pub fn rebalance<P: NicOffloadSink, B: NicOffloadSink>(
        &mut self,
        mut primary: Option<&mut P>,
        mut backup: Option<&mut B>,
    ) {
        // Build index order sorted by descending priority (insertion sort, no alloc, <= 64 items)
        let mut order = [0usize; MAX_COMPILED_RULES];
        let n = self.count;
        for (i, slot) in order[..n].iter_mut().enumerate() {
            *slot = i;
        }
        for i in 1..n {
            let key_idx = order[i];
            let key_prio = self.rules[key_idx].map_or(0, |r| r.priority);
            let mut j = i;
            while j > 0 {
                let prev_prio = self.rules[order[j - 1]].map_or(0, |r| r.priority);
                if prev_prio >= key_prio {
                    break;
                }
                order[j] = order[j - 1];
                j -= 1;
            }
            order[j] = key_idx;
        }

        let mut primary_used = 0u32;
        let mut backup_used = 0u32;
        let mut vpp_used = 0u32;

        let primary_avail = primary.as_deref().is_some_and(|p| p.nic_is_available());
        let primary_offloads = primary
            .as_deref()
            .map_or(NicOffloads::NONE, |p| p.nic_offloads());
        let primary_cap = primary.as_deref().map_or(0, |p| p.nic_max_flow_rules());

        let backup_avail = backup.as_deref().is_some_and(|b| b.nic_is_available());
        let backup_offloads = backup
            .as_deref()
            .map_or(NicOffloads::NONE, |b| b.nic_offloads());
        let backup_cap = backup.as_deref().map_or(0, |b| b.nic_max_flow_rules());

        for &idx in &order[..n] {
            let Some(mut rule) = self.rules[idx] else {
                continue;
            };
            let prev_locus = rule.locus;

            // Pure dynamic L7 rules with no L3/L4 filter stay in VPP software
            let pure_l7 = rule.needs_sw_l7
                && rule.hw_rule.proto == 0
                && rule.hw_rule.dst_prefix_len == 0
                && rule.hw_rule.dst_port == 0;

            if pure_l7 {
                rule.locus = ActiveLocus::VppSoftware;
                rule.reason = SpilloverReason::RequiresL7Inspection;
                vpp_used += 1;
                self.rules[idx] = Some(rule);
                continue;
            }

            let primary_can_run = primary_avail
                && if rule.needs_eswitch {
                    primary_offloads.contains(NicOffloads::SR_IOV_ESWITCH)
                } else {
                    primary_offloads.supports_hw_routing()
                };
            let backup_can_run = backup_avail
                && if rule.needs_eswitch {
                    backup_offloads.contains(NicOffloads::SR_IOV_ESWITCH)
                } else {
                    backup_offloads.supports_hw_routing()
                };

            // 1. Try Primary Hardware Silicon
            let mut placed = false;
            if primary_can_run && primary_used < primary_cap {
                if let Some(ref mut p_nic) = primary
                    && p_nic
                        .nic_apply_knob(NicControlKnob::InstallFlowRule(rule.hw_rule))
                        .is_ok()
                {
                    if prev_locus != ActiveLocus::PrimaryHardware && prev_locus == ActiveLocus::VppSoftware && rule.reason != SpilloverReason::None {
                        self.stats.failbacks_to_hw += 1;
                    }
                    rule.locus = ActiveLocus::PrimaryHardware;
                    rule.reason = SpilloverReason::None;
                    primary_used += 1;
                    placed = true;
                }
            }

            // 2. Spill/Failover to Backup Hardware Silicon (HA secondary SmartNIC)
            if !placed && backup_can_run && backup_used < backup_cap {
                if let Some(ref mut b_nic) = backup
                    && b_nic
                        .nic_apply_knob(NicControlKnob::InstallFlowRule(rule.hw_rule))
                        .is_ok()
                {
                    if prev_locus == ActiveLocus::PrimaryHardware {
                        self.stats.failovers_to_backup += 1;
                    }
                    rule.locus = ActiveLocus::BackupHardware;
                    rule.reason = if !primary_avail {
                        SpilloverReason::NicUnavailableFailover
                    } else {
                        SpilloverReason::TcamExhausted
                    };
                    backup_used += 1;
                    placed = true;
                }
            }

            // 3. Elastic Spillover / Failover into VPP Software Dataplane
            if !placed {
                // Evict old hardware entry cleanly if primary is still online (priority eviction)
                if prev_locus == ActiveLocus::PrimaryHardware && primary_avail {
                    if let Some(ref mut p_nic) = primary {
                        let _ = p_nic.nic_apply_knob(NicControlKnob::DeleteFlowRule {
                            rule_id: rule.hw_rule.rule_id,
                        });
                    }
                }
                let reason = if !primary_avail {
                    SpilloverReason::NicUnavailableFailover
                } else if !primary_can_run {
                    SpilloverReason::NicLacksCapability
                } else {
                    SpilloverReason::TcamExhausted
                };
                if prev_locus == ActiveLocus::PrimaryHardware
                    || prev_locus == ActiveLocus::BackupHardware
                {
                    self.stats.failovers_to_vpp += 1;
                } else if reason == SpilloverReason::TcamExhausted {
                    self.stats.spillovers_tcam += 1;
                }
                rule.locus = ActiveLocus::VppSoftware;
                rule.reason = reason;
                vpp_used += 1;
            }

            self.rules[idx] = Some(rule);
        }

        self.stats.primary_hw_rules = primary_used;
        self.stats.backup_hw_rules = backup_used;
        self.stats.vpp_sw_rules = vpp_used;
    }

    /// Executes every `ActiveLocus::VppSoftware` rule directly over a live VPP `PacketSlot`
    /// vector! Any L3 route, NAT rewrite, ACL drop, or queue-steer rule that spilled out of
    /// hardware TCAM or failed over from a dead NIC executes transparently in software here.
    pub fn process_vpp_fallback_vector(&mut self, pkts: &mut [crate::vpp::PacketSlot]) -> u32 {
        let mut matched_total = 0u32;

        for pkt in pkts.iter_mut() {
            let len = pkt.len as usize;
            if len < 34 || pkt.data[12] != 0x08 || pkt.data[13] != 0x00 {
                continue;
            }
            let ihl = ((pkt.data[14] & 0x0F) as usize) * 4;
            if ihl < 20 || len < 14 + ihl {
                continue;
            }
            let l4_off = 14 + ihl;
            let proto = pkt.data[14 + 9];
            let src_ip = [pkt.data[26], pkt.data[27], pkt.data[28], pkt.data[29]];
            let dst_ip = [pkt.data[30], pkt.data[31], pkt.data[32], pkt.data[33]];
            let (src_port, dst_port) = if (proto == 6 || proto == 17) && len >= l4_off + 4 {
                (
                    u16::from_be_bytes([pkt.data[l4_off], pkt.data[l4_off + 1]]),
                    u16::from_be_bytes([pkt.data[l4_off + 2], pkt.data[l4_off + 3]]),
                )
            } else {
                (0, 0)
            };

            // Pick highest-priority matching L3/L4 VPP spillover rule (pure L7 rules run in
            // Protocol Studio's L7 node and must not shadow specific L3 routes/NAT/ACLs).
            let mut best: Option<FlexibleRule> = None;
            for rule in self.rules[..self.count].iter().flatten() {
                if rule.locus != ActiveLocus::VppSoftware
                    || rule.reason == SpilloverReason::RequiresL7Inspection
                {
                    continue;
                }
                if !flow_matches(&rule.hw_rule, src_ip, dst_ip, proto, src_port, dst_port) {
                    continue;
                }
                if best.is_none_or(|b| rule.priority > b.priority) {
                    best = Some(*rule);
                }
            }

            let Some(chosen) = best else {
                continue;
            };
            matched_total += 1;

            match chosen.hw_rule.action {
                HwFlowAction::Drop => {
                    pkt.verdict = crate::vpp::Verdict::Drop;
                    self.stats.sw_packets_dropped += 1;
                }
                HwFlowAction::SteerQueue(q) => {
                    pkt.verdict = crate::vpp::Verdict::RoutePool(q);
                    self.stats.sw_packets_steered += 1;
                }
                HwFlowAction::ForwardPort(port) => {
                    pkt.next_hop_if = port;
                    pkt.verdict = crate::vpp::Verdict::RoutePool(port);
                    self.stats.sw_packets_routed += 1;
                }
                HwFlowAction::RouteNextHop {
                    next_hop_mac,
                    vlan_id,
                    dec_ttl,
                } => {
                    pkt.data[0..6].copy_from_slice(&next_hop_mac);
                    if dec_ttl && pkt.data[22] > 1 {
                        pkt.data[22] -= 1;
                        recompute_ipv4_hdr_csum(&mut pkt.data[14..14 + ihl]);
                    }
                    pkt.next_hop_if = vlan_id;
                    pkt.verdict = crate::vpp::Verdict::RoutePool(vlan_id);
                    self.stats.sw_packets_routed += 1;
                }
                HwFlowAction::NatTranslate {
                    new_ip,
                    new_port,
                    is_snat,
                } => {
                    let old_ip = if is_snat { src_ip } else { dst_ip };
                    let old_port = if is_snat { src_port } else { dst_port };

                    if is_snat {
                        pkt.data[26..30].copy_from_slice(&new_ip);
                        if new_port != 0 && (proto == 6 || proto == 17) && len >= l4_off + 2 {
                            pkt.data[l4_off..l4_off + 2].copy_from_slice(&new_port.to_be_bytes());
                        }
                    } else {
                        pkt.data[30..34].copy_from_slice(&new_ip);
                        if new_port != 0 && (proto == 6 || proto == 17) && len >= l4_off + 4 {
                            pkt.data[l4_off + 2..l4_off + 4]
                                .copy_from_slice(&new_port.to_be_bytes());
                        }
                    }
                    recompute_ipv4_hdr_csum(&mut pkt.data[14..14 + ihl]);

                    // RFC 1624 incremental L4 (TCP/UDP) checksum update for translated IP & port!
                    if proto == 6 && len >= l4_off + 18 {
                        let csum = u16::from_be_bytes([pkt.data[l4_off + 16], pkt.data[l4_off + 17]]);
                        let mut updated = rfc1624_adjust_ip4(csum, old_ip, new_ip, false);
                        if new_port != 0 {
                            updated = rfc1624_adjust_u16(updated, old_port, new_port, false);
                        }
                        pkt.data[l4_off + 16..l4_off + 18].copy_from_slice(&updated.to_be_bytes());
                    } else if proto == 17 && len >= l4_off + 8 {
                        let csum = u16::from_be_bytes([pkt.data[l4_off + 6], pkt.data[l4_off + 7]]);
                        let mut updated = rfc1624_adjust_ip4(csum, old_ip, new_ip, true);
                        if new_port != 0 {
                            updated = rfc1624_adjust_u16(updated, old_port, new_port, true);
                        }
                        pkt.data[l4_off + 6..l4_off + 8].copy_from_slice(&updated.to_be_bytes());
                    }

                    pkt.verdict = crate::vpp::Verdict::RoutePool(1);
                    self.stats.sw_packets_natted += 1;
                }
            }
        }

        matched_total
    }
}

fn flow_matches(
    r: &HwFlowRule,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    proto: u8,
    src_port: u16,
    dst_port: u16,
) -> bool {
    if r.proto != 0 && r.proto != proto {
        return false;
    }
    if r.src_port != 0 && r.src_port != src_port {
        return false;
    }
    if r.dst_port != 0 && r.dst_port != dst_port {
        return false;
    }
    if r.src_ip != [0; 4] && r.src_ip != src_ip {
        // Prefix-friendly check: if trailing octets of r.src_ip are 0, match prefix octets
        let mut ok = true;
        for i in 0..4 {
            if r.src_ip[i] != 0 && r.src_ip[i] != src_ip[i] {
                ok = false;
                break;
            }
        }
        if !ok {
            return false;
        }
    }
    if r.dst_prefix_len > 0 {
        let mask = !0u32 << (32 - r.dst_prefix_len.min(32));
        let want = u32::from_be_bytes(r.dst_ip) & mask;
        let got = u32::from_be_bytes(dst_ip) & mask;
        if want != got {
            return false;
        }
    } else if r.dst_ip != [0; 4] && r.dst_ip != dst_ip {
        return false;
    }
    true
}

fn recompute_ipv4_hdr_csum(hdr: &mut [u8]) {
    if hdr.len() < 20 {
        return;
    }
    hdr[10] = 0;
    hdr[11] = 0;
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < hdr.len() {
        sum += u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let csum = !(sum as u16);
    hdr[10..12].copy_from_slice(&csum.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol_studio::game_binary_program;

    struct FakeSmartNic {
        offloads: NicOffloads,
        max_rules: u32,
        installed: u32,
    }

    impl NicOffloadSink for FakeSmartNic {
        fn nic_offloads(&self) -> NicOffloads {
            self.offloads
        }
        fn nic_max_flow_rules(&self) -> u32 {
            self.max_rules
        }
        fn nic_apply_knob(&mut self, knob: NicControlKnob) -> Result<usize, HalError> {
            match knob {
                NicControlKnob::InstallFlowRule(_) => {
                    self.installed += 1;
                    Ok(40)
                }
                _ => Ok(16),
            }
        }
    }

    #[test]
    fn protocol_studio_ir_extracts_l3_l4_hybrid_and_l7_classes() {
        // 1. Pure L3/L4 IR -> 100% hardware offloadable
        let l3_l4 = extract_hw_prefix_from_ir(&sample_l3_l4_offload_program());
        assert_eq!(l3_l4.class, IrOffloadClass::FullHardwareL3L4);
        assert_eq!(l3_l4.matcher.proto, 17);
        assert_eq!(l3_l4.matcher.dst_ip, [10, 20, 30, 0]);
        assert_eq!(l3_l4.matcher.dst_prefix_len, 24);
        assert_eq!(l3_l4.matcher.dst_port, 7777);
        assert!(!l3_l4.touches_l7_payload);

        // 2. Hybrid L4 + L7 IR -> hardware pre-filter + SW L7 queue
        let hybrid = extract_hw_prefix_from_ir(&sample_hybrid_l4_l7_program());
        assert_eq!(hybrid.class, IrOffloadClass::HybridHwPreFilterSwL7);
        assert_eq!(hybrid.matcher.proto, 6);
        assert_eq!(hybrid.matcher.dst_port, 443);
        assert!(hybrid.touches_l7_payload);

        // 3. Pure L7 payload-only IR (`game_binary_program`) -> SW VPP only
        let l7 = extract_hw_prefix_from_ir(&game_binary_program());
        assert_eq!(l7.class, IrOffloadClass::SoftwareOnlyL7);
        assert!(l7.touches_l7_payload);
    }

    #[test]
    fn compiler_lowers_vpp_routes_iptables_and_protocol_studio_to_smartnic_vs_basic_nic() {
        let mut routes = VppRouteTable::new();
        routes.add_route(0x0A00_0000, 8, 1);   // 10.0.0.0/8
        routes.add_route(0xC0A8_0100, 24, 2);  // 192.168.1.0/24

        let ipt_rules = [
            // iptables -A INPUT -p tcp --dport 22 -j DROP
            IptablesRule {
                id: 100,
                chain: IptablesChain::Input,
                matcher: IptablesMatch {
                    proto: 6,
                    dst_port: 22,
                    ..IptablesMatch::any()
                },
                target: IptablesTarget::Drop,
            },
            // iptables -t nat -A POSTROUTING -s 10.0.2.0/24 -j SNAT --to 203.0.113.10
            IptablesRule {
                id: 101,
                chain: IptablesChain::Postrouting,
                matcher: IptablesMatch {
                    src_ip: [10, 0, 2, 0],
                    src_prefix_len: 24,
                    ..IptablesMatch::any()
                },
                target: IptablesTarget::Snat {
                    ip: [203, 0, 113, 10],
                    port: 0,
                },
            },
        ];

        // A. Compile for SmartNIC (Mellanox ConnectX-7 / Intel E810 / Broadcom Thor 2)
        let mut smartnic = FakeSmartNic {
            offloads: NicOffloads::HW_FLOW_OFFLOAD.union(NicOffloads::SR_IOV_ESWITCH),
            max_rules: 65_536,
            installed: 0,
        };
        let mut cc = OffloadCompiler::for_nic(&smartnic);
        cc.compile_vpp_routes(&routes, [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01], 100);
        cc.compile_iptables_rules(&ipt_rules);
        cc.compile_protocol_studio_program(
            &sample_l3_l4_offload_program(),
            HwFlowAction::ForwardPort(3),
            0,
        );
        cc.compile_protocol_studio_program(
            &sample_hybrid_l4_l7_program(),
            HwFlowAction::SteerQueue(4),
            4,
        );
        cc.compile_protocol_studio_program(
            &game_binary_program(),
            HwFlowAction::SteerQueue(5),
            5,
        );
        let plan = cc.finish();
        assert_eq!(plan.report.hw_l3_routes, 2);
        assert_eq!(plan.report.hw_iptables_acls, 1);
        assert_eq!(plan.report.hw_nat_rules, 1);
        assert_eq!(plan.report.hw_studio_rules, 2); // FullHardwareL3L4 + HybridHwPreFilterSwL7
        assert_eq!(plan.report.sw_vpp_fallbacks, 1); // Pure L7 game_binary_program
        assert_eq!(plan.report.total_hw_rules, 6);

        let (committed, wire_bytes) = plan.commit_to_nic(&mut smartnic).unwrap();
        assert_eq!(committed, 6);
        assert_eq!(smartnic.installed, 6);
        assert_eq!(wire_bytes, 240);

        // B. Compile identical policy for basic Realtek 2.5G NIC -> 0 HW rules, 7 clean SW VPP fallbacks!
        let mut basic_nic = FakeSmartNic {
            offloads: NicOffloads::CSUM_RX.union(NicOffloads::CSUM_TX).union(NicOffloads::RSS),
            max_rules: 0,
            installed: 0,
        };
        let mut cc_sw = OffloadCompiler::for_nic(&basic_nic);
        cc_sw.compile_vpp_routes(&routes, [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01], 100);
        cc_sw.compile_iptables_rules(&ipt_rules);
        cc_sw.compile_protocol_studio_program(
            &sample_l3_l4_offload_program(),
            HwFlowAction::ForwardPort(3),
            0,
        );
        cc_sw.compile_protocol_studio_program(
            &sample_hybrid_l4_l7_program(),
            HwFlowAction::SteerQueue(4),
            4,
        );
        cc_sw.compile_protocol_studio_program(
            &game_binary_program(),
            HwFlowAction::SteerQueue(5),
            5,
        );
        let sw_plan = cc_sw.finish();
        assert_eq!(sw_plan.report.total_hw_rules, 0);
        assert_eq!(sw_plan.report.sw_vpp_fallbacks, 7);
        let (c2, _) = sw_plan.commit_to_nic(&mut basic_nic).unwrap();
        assert_eq!(c2, 0);
    }

    struct ElasticTestNic {
        offloads: NicOffloads,
        max_rules: u32,
        available: bool,
        installed: u32,
        deleted: u32,
    }

    impl NicOffloadSink for ElasticTestNic {
        fn nic_offloads(&self) -> NicOffloads {
            self.offloads
        }
        fn nic_max_flow_rules(&self) -> u32 {
            self.max_rules
        }
        fn nic_is_available(&self) -> bool {
            self.available
        }
        fn nic_apply_knob(&mut self, knob: NicControlKnob) -> Result<usize, HalError> {
            if !self.available {
                return Err(HalError::Exhausted);
            }
            match knob {
                NicControlKnob::InstallFlowRule(_) => {
                    self.installed += 1;
                    Ok(40)
                }
                NicControlKnob::DeleteFlowRule { .. } => {
                    self.deleted += 1;
                    Ok(12)
                }
                _ => Ok(16),
            }
        }
    }

    #[test]
    fn flexible_tcam_spillover_priority_eviction_and_live_vpp_execution() {
        use crate::vpp::{Verdict, build_test_udp_packet};

        // Simulate a NIC that only has room for 2 hardware routing rules left!
        let mut primary = ElasticTestNic {
            offloads: NicOffloads::HW_FLOW_OFFLOAD.union(NicOffloads::SR_IOV_ESWITCH),
            max_rules: 2,
            available: true,
            installed: 0,
            deleted: 0,
        };
        let mut no_backup: Option<&mut ElasticTestNic> = None;

        let mut fabric = FlexibleOffloadFabric::new();
        // 1. High-priority ACL DROP (prio 200) -> gets HW slot 1
        fabric.add_rule(
            RuleOrigin::IptablesAcl,
            200,
            HwFlowRule {
                rule_id: 1,
                src_ip: [0; 4],
                dst_ip: [10, 99, 0, 1],
                dst_prefix_len: 32,
                proto: 17,
                src_port: 0,
                dst_port: 9999,
                action: HwFlowAction::Drop,
            },
            false,
            false,
        );
        // 2. Medium-priority L3 route (prio 150) -> gets HW slot 2
        fabric.add_rule(
            RuleOrigin::VppL3Route,
            150,
            HwFlowRule {
                rule_id: 2,
                src_ip: [0; 4],
                dst_ip: [10, 10, 0, 0],
                dst_prefix_len: 16,
                proto: 0,
                src_port: 0,
                dst_port: 0,
                action: HwFlowAction::RouteNextHop {
                    next_hop_mac: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01],
                    vlan_id: 10,
                    dec_ttl: true,
                },
            },
            false,
            false,
        );
        // 3. Overflow L3 route (prio 100) -> HW full! Automatically spills to kernel VPP!
        fabric.add_rule(
            RuleOrigin::VppL3Route,
            100,
            HwFlowRule {
                rule_id: 3,
                src_ip: [0; 4],
                dst_ip: [192, 168, 50, 0],
                dst_prefix_len: 24,
                proto: 0,
                src_port: 0,
                dst_port: 0,
                action: HwFlowAction::RouteNextHop {
                    next_hop_mac: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
                    vlan_id: 50,
                    dec_ttl: true,
                },
            },
            false,
            false,
        );
        // 4. Overflow SNAT rule (prio 90) -> HW full! Automatically spills to kernel VPP!
        fabric.add_rule(
            RuleOrigin::IptablesNat,
            90,
            HwFlowRule {
                rule_id: 4,
                src_ip: [10, 0, 0, 10],
                dst_ip: [172, 16, 0, 0],
                dst_prefix_len: 16,
                proto: 17,
                src_port: 0,
                dst_port: 51820,
                action: HwFlowAction::NatTranslate {
                    new_ip: [203, 0, 113, 77],
                    new_port: 60000,
                    is_snat: true,
                },
            },
            true,
            false,
        );

        fabric.rebalance(Some(&mut primary), no_backup.as_deref_mut());
        assert_eq!(fabric.stats.primary_hw_rules, 2);
        assert_eq!(fabric.stats.vpp_sw_rules, 2);
        assert_eq!(fabric.stats.spillovers_tcam, 2);

        // Now execute live packets against the overflow rules in kernel VPP!
        let mut pkts = [
            build_test_udp_packet([192, 168, 50, 42], 8080, b"HELLO_ROUTE"),
            build_test_udp_packet([172, 16, 1, 9], 51820, b"HELLO_SNAT"),
        ];
        let matched = fabric.process_vpp_fallback_vector(&mut pkts);
        assert_eq!(matched, 2);
        // Packet 0: L3 routed by VPP software -> dst MAC rewritten, TTL 64 -> 63, VLAN 50
        assert_eq!(&pkts[0].data[0..6], &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        assert_eq!(pkts[0].data[22], 63);
        assert_eq!(pkts[0].verdict, Verdict::RoutePool(50));
        // Packet 1: SNAT rewritten by VPP software -> src IP 203.0.113.77, src port 60000
        assert_eq!(&pkts[1].data[26..30], &[203, 0, 113, 77]);
        assert_eq!(u16::from_be_bytes([pkts[1].data[34], pkts[1].data[35]]), 60000);
        assert_eq!(fabric.stats.sw_packets_routed, 1);
        assert_eq!(fabric.stats.sw_packets_natted, 1);

        // Priority eviction: add a CRITICAL prio=500 rule -> evicts prio=150 HW rule into VPP!
        fabric.add_rule(
            RuleOrigin::IptablesAcl,
            500,
            HwFlowRule {
                rule_id: 5,
                src_ip: [0; 4],
                dst_ip: [198, 51, 100, 1],
                dst_prefix_len: 32,
                proto: 6,
                src_port: 0,
                dst_port: 443,
                action: HwFlowAction::SteerQueue(7),
            },
            false,
            false,
        );
        fabric.rebalance(Some(&mut primary), no_backup.as_deref_mut());
        assert_eq!(fabric.stats.primary_hw_rules, 2);
        assert_eq!(fabric.stats.vpp_sw_rules, 3);
        assert!(primary.deleted >= 1); // evicted lower-priority HW rule cleanly

        // Hardware NIC goes offline -> ALL rules fail over seamlessly into kernel VPP!
        primary.available = false;
        fabric.rebalance(Some(&mut primary), no_backup.as_deref_mut());
        assert_eq!(fabric.stats.primary_hw_rules, 0);
        assert_eq!(fabric.stats.vpp_sw_rules, 5);
        assert!(fabric.stats.failovers_to_vpp >= 2);

        // Verify the previously-hardware ACL DROP rule now drops packets in kernel VPP!
        let mut drop_pkt = [build_test_udp_packet([10, 99, 0, 1], 9999, b"BAD")];
        assert_eq!(fabric.process_vpp_fallback_vector(&mut drop_pkt), 1);
        assert_eq!(drop_pkt[0].verdict, Verdict::Drop);
        assert_eq!(fabric.stats.sw_packets_dropped, 1);

        // Primary NIC recovers -> automatic failback promotes top 2 rules back into silicon!
        primary.available = true;
        fabric.rebalance(Some(&mut primary), no_backup.as_deref_mut());
        assert_eq!(fabric.stats.primary_hw_rules, 2);
        assert_eq!(fabric.stats.vpp_sw_rules, 3);
        assert!(fabric.stats.failbacks_to_hw >= 2);
    }

    #[test]
    fn vpp_fallback_nat_updates_tcp_and_udp_l4_checksums_per_rfc1624() {
        use crate::ipv4_icmp::{IP_PROTO_TCP, IP_PROTO_UDP, transport_checksum, verify_ipv4_checksum};
        use crate::vpp::{build_test_tcp_packet, build_test_udp_packet};

        let mut fabric = FlexibleOffloadFabric::new();
        // SNAT UDP rule
        fabric.add_rule(
            RuleOrigin::IptablesNat,
            100,
            HwFlowRule {
                rule_id: 10,
                src_ip: [10, 0, 0, 10],
                dst_ip: [172, 16, 1, 9],
                dst_prefix_len: 32,
                proto: IP_PROTO_UDP,
                src_port: 0,
                dst_port: 51820,
                action: HwFlowAction::NatTranslate {
                    new_ip: [203, 0, 113, 77],
                    new_port: 60000,
                    is_snat: true,
                },
            },
            true,
            false,
        );
        // DNAT TCP rule
        fabric.add_rule(
            RuleOrigin::IptablesNat,
            100,
            HwFlowRule {
                rule_id: 11,
                src_ip: [10, 0, 0, 10],
                dst_ip: [198, 51, 100, 1],
                dst_prefix_len: 32,
                proto: IP_PROTO_TCP,
                src_port: 0,
                dst_port: 443,
                action: HwFlowAction::NatTranslate {
                    new_ip: [10, 99, 0, 5],
                    new_port: 8443,
                    is_snat: false,
                },
            },
            true,
            false,
        );

        let mut pkts = [
            build_test_udp_packet([172, 16, 1, 9], 51820, b"SNAT_UDP_CSUM_TEST"),
            build_test_tcp_packet([198, 51, 100, 1], 443, b"DNAT_TCP_CSUM_TEST"),
        ];
        assert_eq!(fabric.process_vpp_fallback_vector(&mut pkts), 2);

        // Verify UDP SNAT IPv4 + L4 checksums are valid
        let ulen = pkts[0].len as usize;
        assert!(verify_ipv4_checksum(&pkts[0].data[14..34]));
        assert_eq!(
            transport_checksum(
                [203, 0, 113, 77],
                [172, 16, 1, 9],
                IP_PROTO_UDP,
                &pkts[0].data[34..ulen]
            ),
            0
        );

        // Verify TCP DNAT IPv4 + L4 checksums are valid
        let tlen = pkts[1].len as usize;
        assert!(verify_ipv4_checksum(&pkts[1].data[14..34]));
        assert_eq!(
            transport_checksum(
                [10, 0, 0, 10],
                [10, 99, 0, 5],
                IP_PROTO_TCP,
                &pkts[1].data[34..tlen]
            ),
            0
        );
    }
}
