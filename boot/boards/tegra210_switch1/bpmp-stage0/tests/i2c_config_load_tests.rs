#[path = "../src/i2c.rs"]
pub mod i2c;

use std::cell::RefCell;
use std::collections::VecDeque;

const BASE: u32 = 0x7000_d000;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Operation {
    Read(u32),
    Write(u32, u32),
    Delay(u32),
}

#[derive(Default)]
struct TestBus {
    config_reads: VecDeque<u32>,
    status_reads: VecDeque<u32>,
    config_fallback: u32,
    operations: Vec<Operation>,
}

thread_local! {
    static BUS: RefCell<TestBus> = RefCell::new(TestBus::default());
}

fn arrange(config_reads: &[u32], config_fallback: u32, status_reads: &[u32]) {
    BUS.with(|bus| {
        *bus.borrow_mut() = TestBus {
            config_reads: config_reads.iter().copied().collect(),
            status_reads: status_reads.iter().copied().collect(),
            config_fallback,
            operations: Vec::new(),
        };
    });
}

fn operations() -> Vec<Operation> {
    BUS.with(|bus| bus.borrow().operations.clone())
}

pub mod bringup {
    use super::{BASE, BUS, Operation};

    pub(crate) fn mmio_read32(address: u32) -> u32 {
        BUS.with(|bus| {
            let mut bus = bus.borrow_mut();
            bus.operations.push(Operation::Read(address));
            match address.checked_sub(BASE) {
                Some(0x8c) => bus.config_reads.pop_front().unwrap_or(bus.config_fallback),
                Some(0x1c) => bus.status_reads.pop_front().unwrap_or(0),
                Some(0x68 | 0x88) => 0,
                _ => panic!("unexpected I2C read at {address:#x}"),
            }
        })
    }

    pub(crate) fn mmio_write32(address: u32, value: u32) {
        BUS.with(|bus| {
            bus.borrow_mut()
                .operations
                .push(Operation::Write(address, value))
        });
    }

    pub(crate) fn usleep(microseconds: u32) {
        BUS.with(|bus| {
            bus.borrow_mut()
                .operations
                .push(Operation::Delay(microseconds))
        });
    }
}

#[test]
fn transaction_waits_for_config_load_to_clear_before_go() {
    arrange(&[1, 0], 0, &[1 << 8, 0]);

    assert_eq!(i2c::i2c_write_reg(BASE, 0x3c, 0x27, 0xf2), Ok(()));
    assert_eq!(
        operations(),
        [
            Operation::Write(BASE + 0x04, 0x78),
            Operation::Write(BASE + 0x0c, 0xf227),
            Operation::Write(BASE, 0x2802),
            Operation::Write(BASE + 0x8c, 0x25),
            Operation::Read(BASE + 0x8c),
            Operation::Delay(1),
            Operation::Read(BASE + 0x8c),
            Operation::Write(BASE, 0x2a02),
            Operation::Read(BASE + 0x1c),
            Operation::Read(BASE + 0x1c),
        ]
    );
}

#[test]
fn stuck_config_load_never_issues_go_even_after_retries() {
    arrange(&[], 1, &[]);

    assert_eq!(
        i2c::i2c_write_reg(BASE, 0x3c, 0x27, 0xf2),
        Err("I2C config load timeout")
    );
    let events = operations();
    assert_eq!(
        events
            .iter()
            .filter(|event| **event == Operation::Read(BASE + 0x8c))
            .count(),
        80
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| **event == Operation::Write(BASE + 0x8c, 0x25))
            .count(),
        4
    );
    assert!(!events.iter().any(|event| matches!(event, Operation::Write(address, value) if *address == BASE && value & (1 << 9) != 0)));
    assert!(
        !events
            .iter()
            .any(|event| *event == Operation::Read(BASE + 0x1c))
    );
}

#[test]
fn init_reports_stuck_config_load_before_clearing_interrupts() {
    arrange(&[], 1, &[]);

    assert_eq!(i2c::i2c_init(BASE), Err("I2C config load timeout"));
    let events = operations();
    assert_eq!(events[0], Operation::Write(BASE + 0x6c, 0x0019_0001));
    assert_eq!(events[1], Operation::Write(BASE + 0x84, 0));
    assert!(events.contains(&Operation::Write(BASE + 0x8c, 0x25)));
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Operation::Read(address) if *address == BASE + 0x68))
    );
}
