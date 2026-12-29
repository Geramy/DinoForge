//! Extracted IRQ wake registry & NIC RX test (`Test 1` from former `src/tests.rs`).

extern crate alloc;

use alloc::vec::Vec;
use kernel_core::sched::{CoreTopology, KernelSchedCtx, TaskState};
use kernel_core::state::{test_alloc_udp_socket, test_pop_socket_rx, test_reset_net_for_irq};
use kernel_core::{IRQ_WAKE_REGISTRY, IrqSourceKind, SCHEDULER, on_hardware_irq_with_nic};
use kernel_hal::HalError;
use kernel_net::eth_arp::{ETH_TYPE_IPV4, EthHeader};
use kernel_net::ipv4_icmp::{IP_PROTO_UDP, Ipv4Header};
use kernel_net::nic::{NetDevice, NicOffloads};
use kernel_net::tcp_udp::build_udp;

struct LoopbackTestNic {
    mac: [u8; 6],
    rx_queue: Vec<Vec<u8>>,
    tx_queue: Vec<Vec<u8>>,
}

impl LoopbackTestNic {
    fn new(mac: [u8; 6]) -> Self {
        Self {
            mac,
            rx_queue: Vec::new(),
            tx_queue: Vec::new(),
        }
    }
}

impl NetDevice for LoopbackTestNic {
    fn mac_addr(&self) -> [u8; 6] {
        self.mac
    }
    fn offloads(&self) -> NicOffloads {
        NicOffloads::NONE
    }
    fn tx_frame(&mut self, frame: &[u8]) -> Result<(), HalError> {
        self.tx_queue.push(frame.to_vec());
        Ok(())
    }
    fn rx_poll(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError> {
        if self.rx_queue.is_empty() {
            return Ok(None);
        }
        let pkt = self.rx_queue.remove(0);
        let n = pkt.len().min(out.len());
        out[..n].copy_from_slice(&pkt[..n]);
        Ok(Some(n))
    }
}

#[test]
fn irq_wake_registry_nic_rx_wakes_listening_port_and_device_vectors() {
    // Reset global scheduler, IRQ registry, and sockets cleanly.
    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(4, 0b0001, 0b1110, true));
    }
    test_reset_net_for_irq([10, 0, 2, 15]);

    const ETH_VEC: u32 = 0x51;
    const WIFI_VEC: u32 = 0x52;
    const USB4_VEC: u32 = 0x53;
    const TUNNEL_VEC: u32 = 0x54;
    {
        let mut reg = IRQ_WAKE_REGISTRY.lock();
        assert!(reg.register(ETH_VEC, IrqSourceKind::EthernetNic, None, None));
        assert!(reg.register(WIFI_VEC, IrqSourceKind::WifiNic, None, None));
        assert!(reg.register(USB4_VEC, IrqSourceKind::Usb4Nhi, None, None));
        assert!(reg.register(TUNNEL_VEC, IrqSourceKind::TunneledPcie, None, None));
    }

    let local_ip = [10, 0, 2, 15];
    let remote_ip = [10, 0, 2, 99];
    let sock_idx = test_alloc_udp_socket(local_ip, 443, remote_ip, 50000).unwrap();

    // Spawn 4 tasks blocked on: (a) UDP port 443, (b) Wi-Fi RX vector, (c) USB4 NHI, (d) tunneled PCIe MSI-X
    let (t_port, t_wifi, t_usb4, t_tunnel) = {
        let mut sched = SCHEDULER.lock();
        let p1 = sched
            .spawn_task(100, 4, 0b0010, KernelSchedCtx::empty_const())
            .unwrap();
        let p2 = sched
            .spawn_task(100, 4, 0b0100, KernelSchedCtx::empty_const())
            .unwrap();
        let p3 = sched
            .spawn_task(100, 4, 0b0001, KernelSchedCtx::empty_const())
            .unwrap();
        let p4 = sched
            .spawn_task(100, 4, 0b1000, KernelSchedCtx::empty_const())
            .unwrap();
        let t1 = sched.task(sched.find_by_pid(p1).unwrap()).unwrap().tid;
        let t2 = sched.task(sched.find_by_pid(p2).unwrap()).unwrap().tid;
        let t3 = sched.task(sched.find_by_pid(p3).unwrap()).unwrap().tid;
        let t4 = sched.task(sched.find_by_pid(p4).unwrap()).unwrap().tid;
        sched.block_on_net_port(t1, 443).unwrap();
        sched.block_on_irq(t2, WIFI_VEC).unwrap();
        sched.block_on_irq(t3, USB4_VEC).unwrap();
        sched.block_on_irq(t4, TUNNEL_VEC).unwrap();
        (t1, t2, t3, t4)
    };

    // Build a real Ethernet + IPv4 + UDP frame destined for local_ip:443
    let mut frame = [0u8; 128];
    let eth_len = EthHeader::write(
        [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
        [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01],
        ETH_TYPE_IPV4,
        &mut frame,
    )
    .unwrap();
    let udp_len = build_udp(
        remote_ip,
        local_ip,
        50000,
        443,
        b"HELLO_PORT_443",
        &mut frame[eth_len + 20..],
    )
    .unwrap();
    let ip_len = Ipv4Header::write(
        remote_ip,
        local_ip,
        IP_PROTO_UDP,
        udp_len,
        &mut frame[eth_len..],
    )
    .unwrap();
    let mut nic = LoopbackTestNic::new([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    nic.rx_queue
        .push(frame[..eth_len + ip_len + udp_len].to_vec());

    // 1. Fire Ethernet NIC RX IRQ -> drains SocketTable::drive_nic AND wakes port 443 waiter!
    let rep_eth = on_hardware_irq_with_nic(ETH_VEC, Some(&mut nic), local_ip, 1_000_000);
    assert_eq!(rep_eth.source, Some(IrqSourceKind::EthernetNic));
    assert_eq!(rep_eth.rx_frames_drained, 1);
    assert_eq!(rep_eth.net_port_tasks_woken, 1);

    let mut rx_payload = [0u8; 32];
    let rx_n = test_pop_socket_rx(sock_idx, &mut rx_payload);
    assert_eq!(&rx_payload[..rx_n], b"HELLO_PORT_443");

    // 2. Fire Wi-Fi, USB4 NHI, and Tunneled PCIe MSI-X interrupts
    let rep_wifi = on_hardware_irq_with_nic::<LoopbackTestNic>(WIFI_VEC, None, local_ip, 2_000_000);
    let rep_usb4 = on_hardware_irq_with_nic::<LoopbackTestNic>(USB4_VEC, None, local_ip, 3_000_000);
    let rep_tun =
        on_hardware_irq_with_nic::<LoopbackTestNic>(TUNNEL_VEC, None, local_ip, 4_000_000);
    assert_eq!(rep_wifi.irq_tasks_woken, 1);
    assert_eq!(rep_usb4.irq_tasks_woken, 1);
    assert_eq!(rep_tun.irq_tasks_woken, 1);

    {
        let sched = SCHEDULER.lock();
        for tid in [t_port, t_wifi, t_usb4, t_tunnel] {
            assert_eq!(
                sched.task(sched.find_by_tid(tid).unwrap()).unwrap().state,
                TaskState::Ready
            );
        }
    }
}
