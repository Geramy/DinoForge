//! Extracted core pipe-table unit test (`Test 8` from former `src/tests.rs`).

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use kernel_core::pipe::{MAX_PIPES, PIPE_CAPACITY, PipeError, PipeTable};

#[test]
fn pipe_table_ring_wraparound_eof_broken_pipe_and_capacity() {
    let mut tbl = alloc::boxed::Box::new(PipeTable::new());
    let p = tbl.create_pipe().unwrap();
    assert_eq!(tbl.active_count(), 1);

    let mut out = vec![0u8; PIPE_CAPACITY];
    assert_eq!(tbl.read(p, &mut out[..16]), Err(PipeError::WouldBlock));

    let chunk_a = vec![0x11u8; 3000];
    assert_eq!(tbl.write(p, &chunk_a), Ok(3000));
    assert_eq!(tbl.available_bytes(p), 3000);

    assert_eq!(tbl.read(p, &mut out[..2000]), Ok(2000));
    assert!(out[..2000].iter().all(|&b| b == 0x11));
    assert_eq!(tbl.available_bytes(p), 1000);

    let chunk_b = vec![0x22u8; PIPE_CAPACITY - 1000];
    assert_eq!(tbl.write(p, &chunk_b), Ok(PIPE_CAPACITY - 1000));
    assert_eq!(tbl.available_bytes(p), PIPE_CAPACITY);
    assert_eq!(tbl.write(p, b"x"), Err(PipeError::WouldBlock));

    tbl.close_write(p).unwrap();
    assert_eq!(tbl.read(p, &mut out), Ok(PIPE_CAPACITY));
    assert!(out[..1000].iter().all(|&b| b == 0x11));
    assert!(out[1000..].iter().all(|&b| b == 0x22));
    assert_eq!(tbl.read(p, &mut out), Ok(0));

    tbl.close_read(p).unwrap();
    assert_eq!(tbl.active_count(), 0);
    assert_eq!(tbl.read(p, &mut out), Err(PipeError::InvalidPipe));

    let p2 = tbl.create_pipe().unwrap();
    assert_ne!(p, p2);
    tbl.close_read(p2).unwrap();
    assert_eq!(tbl.write(p2, b"boom"), Err(PipeError::BrokenPipe));
    tbl.close_write(p2).unwrap();

    let mut ids = Vec::new();
    for _ in 0..MAX_PIPES {
        ids.push(tbl.create_pipe().unwrap());
    }
    assert_eq!(tbl.create_pipe(), Err(PipeError::TableFull));
    for id in ids {
        tbl.close_read(id).unwrap();
        tbl.close_write(id).unwrap();
    }
    assert_eq!(tbl.active_count(), 0);
}
