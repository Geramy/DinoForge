use kernel_core::cap::{
    CHANNEL_MAX_CAPS, CHANNEL_MAX_MSG_BYTES, CHANNEL_QUEUE_LEN, CapObject, CapTable,
    ChannelError, ChannelTable, decode_cap_id,
};
use kernel_hal::HalError;
use runtime_abi::syscall::{CapId, CapRights};

#[test]
fn cap_table_generation_prevents_aba_collisions() {
    let mut tbl = CapTable::new();
    let id1 = tbl
        .insert(
            CapObject::Vmo {
                phys_base: 0x1000,
                size_bytes: 4096,
            },
            CapRights(CapRights::READ.0 | CapRights::WRITE.0),
        )
        .unwrap();
    assert_eq!(decode_cap_id(id1), (0, 1));
    assert!(tbl.get(id1, CapRights::READ).is_some());

    assert!(tbl.remove(id1).is_some());
    assert!(tbl.get(id1, CapRights::READ).is_none());
    assert!(tbl.remove(id1).is_none());

    let id2 = tbl
        .insert(
            CapObject::Vmo {
                phys_base: 0x2000,
                size_bytes: 8192,
            },
            CapRights::READ,
        )
        .unwrap();
    assert_eq!(decode_cap_id(id2), (0, 2));
    assert_ne!(id1, id2);

    assert!(tbl.get(id1, CapRights::READ).is_none());
    assert!(tbl.get_mut(id1, CapRights::READ).is_none());
    assert!(tbl.remove(id1).is_none());
    assert_eq!(tbl.duplicate(id1, CapRights::READ), Err(HalError::NotMapped));

    let e = tbl.get(id2, CapRights::READ).unwrap();
    assert_eq!(
        e.object,
        CapObject::Vmo {
            phys_base: 0x2000,
            size_bytes: 8192,
        }
    );
}

#[test]
fn cap_duplicate_attenuates_and_forbids_escalation() {
    let mut tbl = CapTable::new();
    let rw = tbl
        .insert(
            CapObject::Fence { value: 7 },
            CapRights(CapRights::READ.0 | CapRights::WRITE.0),
        )
        .unwrap();

    let ro = tbl.duplicate(rw, CapRights::READ).unwrap();
    assert_ne!(rw, ro);
    assert!(tbl.get(ro, CapRights::READ).is_some());
    assert!(tbl.get(ro, CapRights::WRITE).is_none());

    assert_eq!(
        tbl.duplicate(ro, CapRights(CapRights::READ.0 | CapRights::WRITE.0)),
        Err(HalError::Unsupported)
    );
    assert_eq!(tbl.duplicate(rw, CapRights::DMA), Err(HalError::Unsupported));
    let none_cap = tbl.duplicate(ro, CapRights::NONE).unwrap();
    assert!(tbl.get(none_cap, CapRights::NONE).is_some());
    assert!(tbl.get(none_cap, CapRights::READ).is_none());
}

#[test]
fn channel_table_ring_caps_and_peer_closed() {
    let mut table = Box::new(ChannelTable::new());
    let ch = table.create_channel().unwrap();
    assert_eq!(table.active_count(), 1);
    assert!(!table.is_peer_closed(ch));

    let mut out_buf = vec![0u8; CHANNEL_MAX_MSG_BYTES];
    let mut out_caps = [CapId(0); CHANNEL_MAX_CAPS];

    assert_eq!(
        table.recv(ch, &mut out_buf, &mut out_caps),
        Err(ChannelError::Empty)
    );

    let big = vec![0u8; CHANNEL_MAX_MSG_BYTES + 1];
    assert_eq!(table.send(ch, &big, &[]), Err(ChannelError::MessageTooLarge));
    let many_caps = [CapId(1); CHANNEL_MAX_CAPS + 1];
    assert_eq!(table.send(ch, b"hi", &many_caps), Err(ChannelError::TooManyCaps));

    for i in 0..CHANNEL_QUEUE_LEN {
        let msg = [i as u8; 8];
        let caps = [CapId(100 + i as u32), CapId(200 + i as u32)];
        table.send(ch, &msg, &caps).unwrap();
    }
    assert_eq!(table.pending_count(ch), CHANNEL_QUEUE_LEN);
    assert_eq!(table.send(ch, b"overflow", &[]), Err(ChannelError::QueueFull));

    for i in 0..(CHANNEL_QUEUE_LEN - 1) {
        let (mlen, clen) = table.recv(ch, &mut out_buf, &mut out_caps).unwrap();
        assert_eq!(mlen, 8);
        assert_eq!(clen, 2);
        assert_eq!(&out_buf[..8], &[i as u8; 8]);
        assert_eq!(out_caps[0], CapId(100 + i as u32));
        assert_eq!(out_caps[1], CapId(200 + i as u32));
    }

    table.close(ch).unwrap();
    assert!(table.is_peer_closed(ch));

    assert_eq!(table.send(ch, b"late", &[]), Err(ChannelError::PeerClosed));

    let (mlen, clen) = table.recv(ch, &mut out_buf, &mut out_caps).unwrap();
    assert_eq!(mlen, 8);
    assert_eq!(clen, 2);
    assert_eq!(&out_buf[..8], &[(CHANNEL_QUEUE_LEN - 1) as u8; 8]);

    assert_eq!(
        table.recv(ch, &mut out_buf, &mut out_caps),
        Err(ChannelError::PeerClosed)
    );

    table.close(ch).unwrap();
    assert_eq!(table.active_count(), 0);
    assert_eq!(table.close(ch), Err(ChannelError::InvalidChannel));

    let ch2 = table.create_channel().unwrap();
    assert_ne!(ch, ch2, "reused channel slot must have bumped generation");
}
