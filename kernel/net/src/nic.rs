use kernel_hal::HalError;

/// Hardware offload capabilities negotiated at driver bind time across 1G–400G PCIe 3.0+ NICs.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NicOffloads(pub u32);

impl NicOffloads {
    pub const NONE: Self = Self(0);
    pub const CSUM_RX: Self = Self(1 << 0);
    pub const CSUM_TX: Self = Self(1 << 1);
    pub const TSO_V4: Self = Self(1 << 2);
    pub const TSO_V6: Self = Self(1 << 3);
    pub const RSS: Self = Self(1 << 4);
    pub const MRG_RXBUF: Self = Self(1 << 5);
    pub const INLINE_TLS: Self = Self(1 << 6);
    pub const HW_FLOW_OFFLOAD: Self = Self(1 << 7);
    /// Hardware Large Receive Offload / Generic Receive Offload (LRO/GRO)
    pub const LRO_GRO: Self = Self(1 << 8);
    /// Hardware VXLAN / Geneve / GRE tunnel encap/decap + inner checksum offload
    pub const VXLAN_GENEVE: Self = Self(1 << 9);
    /// Hardware inline AES-GCM-256 IPsec crypto offload
    pub const INLINE_IPSEC: Self = Self(1 << 10);
    /// IEEE 1588 PTP hardware timestamping
    pub const PTP_HW_TIMESTAMP: Self = Self(1 << 11);
    /// Hardware SR-IOV + Switchdev eSwitch / L3 routing table offload (ASAP², TruFlow, DDP)
    pub const SR_IOV_ESWITCH: Self = Self(1 << 12);
    /// Hardware RDMA over Converged Ethernet v2 (RoCEv2)
    pub const RDMA_ROCEV2: Self = Self(1 << 13);
    /// Hardware iWARP (RDMA over TCP)
    pub const RDMA_IWARP: Self = Self(1 << 14);
    /// PCIe Peer-to-Peer DMA directly to/from GPU VRAM (GPUDirect / ReBAR P2P)
    pub const GPUDIRECT_P2P: Self = Self(1 << 15);
    /// Zero-copy AF_XDP / VPP user-ring bypass
    pub const XDP_ZERO_COPY: Self = Self(1 << 16);

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn supports_rdma(self) -> bool {
        self.contains(Self::RDMA_ROCEV2) || self.contains(Self::RDMA_IWARP)
    }

    pub const fn supports_hw_routing(self) -> bool {
        self.contains(Self::HW_FLOW_OFFLOAD) || self.contains(Self::SR_IOV_ESWITCH)
    }
}

/// Hardware action installed into NIC TCAM / eSwitch / Flow Director / ASAP² tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HwFlowAction {
    /// Drop matched packet in NIC silicon at line rate (hardware firewall/ACL).
    Drop,
    /// Steer matched flow directly to a specific RX queue / pinned CPU core.
    SteerQueue(u16),
    /// Hardware L3 routing: rewrite MACs, decrement IPv4/IPv6 TTL, optional VLAN push, forward.
    RouteNextHop {
        next_hop_mac: [u8; 6],
        vlan_id: u16,
        dec_ttl: bool,
    },
    /// Hardware NAT44 / NAPT rewrite in silicon (line-rate router/gateway offload).
    NatTranslate {
        new_ip: [u8; 4],
        new_port: u16,
        is_snat: bool,
    },
    /// Forward out another switchdev/SR-IOV VF port without touching host CPU.
    ForwardPort(u16),
}

/// Vendor-agnostic hardware routing / flow-steering / NAT rule offloaded to NIC silicon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HwFlowRule {
    pub rule_id: u32,
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub dst_prefix_len: u8,
    pub proto: u8,
    pub src_port: u16,
    pub dst_port: u16,
    pub action: HwFlowAction,
}

/// RDMA transport protocol negotiated with SmartNIC hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdmaTransport {
    RoceV2,
    IWarp,
}

/// RDMA hardware verb operation posted directly to a NIC Queue Pair (QP).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdmaOp {
    RdmaWrite,
    RdmaRead,
    Send,
    AtomicCas,
}

/// Zero-copy RDMA Work Request (supports both host RAM and GPUDirect PCIe P2P VRAM IOVAs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdmaWorkReq {
    pub qp_num: u32,
    pub op: RdmaOp,
    pub local_iova: u64,
    pub remote_iova: u64,
    pub rkey: u32,
    pub len: u32,
    pub gpu_p2p: bool,
}

/// Universal NIC control-plane & offload knobs translated by `drv-eth-universal` into each
/// vendor's AdminQ / HWRM / CMDQ / MCDI command format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NicControlKnob {
    InstallFlowRule(HwFlowRule),
    DeleteFlowRule {
        rule_id: u32,
    },
    ConfigureRss {
        queues: u16,
        toeplitz_key: [u8; 40],
    },
    EnableInlineIpsec {
        spi: u32,
        key: [u8; 32],
    },
    EnableInlineTls {
        tx: bool,
        rx: bool,
    },
    CreateRdmaQp {
        qp_num: u32,
        transport: RdmaTransport,
        gpu_p2p: bool,
    },
    PostRdmaWr(RdmaWorkReq),
    SetMtu(u16),
}

/// Zero-copy NIC abstraction used by VPP RX/TX graph nodes.
pub trait NetDevice {
    fn mac_addr(&self) -> [u8; 6];
    fn offloads(&self) -> NicOffloads;
    fn tx_frame(&mut self, frame: &[u8]) -> Result<(), HalError>;
    fn rx_poll(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError>;
}

/// Null NIC used when a machine manifest defines no fixed network controller.
pub struct NullNetDevice;

impl NetDevice for NullNetDevice {
    fn mac_addr(&self) -> [u8; 6] {
        [0; 6]
    }
    fn offloads(&self) -> NicOffloads {
        NicOffloads::NONE
    }
    fn tx_frame(&mut self, _frame: &[u8]) -> Result<(), HalError> {
        Err(HalError::Unsupported)
    }
    fn rx_poll(&mut self, _out: &mut [u8]) -> Result<Option<usize>, HalError> {
        Ok(None)
    }
}
