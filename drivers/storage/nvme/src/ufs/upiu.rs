use super::proto::*;

/// UFS Command UPIU (32 bytes per JEDEC JESD220F Section 10.7.1) carrying a 16-byte SCSI CDB.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UfsCommandUpiu {
    pub trans_type: u8,
    pub flags: u8,
    pub lun: u8,
    pub task_tag: u8,
    pub cmd_set_type: u8,
    pub query_fn: u8,
    pub response: u8,
    pub status: u8,
    pub ehs_len: u8,
    pub dev_info: u8,
    pub data_seg_len: [u8; 2],
    pub exp_data_xfer_len: [u8; 4],
    pub cdb: [u8; 16],
}

const _: () = assert!(core::mem::size_of::<UfsCommandUpiu>() == 32);

impl UfsCommandUpiu {
    pub const fn zeroed() -> Self {
        Self {
            trans_type: 0,
            flags: 0,
            lun: 0,
            task_tag: 0,
            cmd_set_type: 0,
            query_fn: 0,
            response: 0,
            status: 0,
            ehs_len: 0,
            dev_info: 0,
            data_seg_len: [0; 2],
            exp_data_xfer_len: [0; 4],
            cdb: [0; 16],
        }
    }

    /// Encodes a SCSI `READ(10)` (`0x28`) Command UPIU (big-endian LBA & transfer length).
    pub const fn scsi_read10(
        lun: u8,
        task_tag: u8,
        lba: u32,
        block_count: u16,
        sector_size: u32,
    ) -> Self {
        let xfer_bytes = (block_count as u32).saturating_mul(sector_size);
        let lba_be = lba.to_be_bytes();
        let cnt_be = block_count.to_be_bytes();
        let mut cdb = [0u8; 16];
        cdb[0] = SCSI_OP_READ_10;
        cdb[2] = lba_be[0];
        cdb[3] = lba_be[1];
        cdb[4] = lba_be[2];
        cdb[5] = lba_be[3];
        cdb[7] = cnt_be[0];
        cdb[8] = cnt_be[1];

        Self {
            trans_type: UPIU_TRANSACTION_COMMAND,
            flags: UPIU_CMD_FLAGS_READ,
            lun,
            task_tag,
            cmd_set_type: 0, // SCSI
            query_fn: 0,
            response: 0,
            status: 0,
            ehs_len: 0,
            dev_info: 0,
            data_seg_len: [0, 0],
            exp_data_xfer_len: xfer_bytes.to_be_bytes(),
            cdb,
        }
    }

    /// Encodes a SCSI `WRITE(10)` (`0x2A`) Command UPIU (big-endian LBA & transfer length).
    pub const fn scsi_write10(
        lun: u8,
        task_tag: u8,
        lba: u32,
        block_count: u16,
        sector_size: u32,
    ) -> Self {
        let xfer_bytes = (block_count as u32).saturating_mul(sector_size);
        let lba_be = lba.to_be_bytes();
        let cnt_be = block_count.to_be_bytes();
        let mut cdb = [0u8; 16];
        cdb[0] = SCSI_OP_WRITE_10;
        cdb[2] = lba_be[0];
        cdb[3] = lba_be[1];
        cdb[4] = lba_be[2];
        cdb[5] = lba_be[3];
        cdb[7] = cnt_be[0];
        cdb[8] = cnt_be[1];

        Self {
            trans_type: UPIU_TRANSACTION_COMMAND,
            flags: UPIU_CMD_FLAGS_WRITE,
            lun,
            task_tag,
            cmd_set_type: 0,
            query_fn: 0,
            response: 0,
            status: 0,
            ehs_len: 0,
            dev_info: 0,
            data_seg_len: [0, 0],
            exp_data_xfer_len: xfer_bytes.to_be_bytes(),
            cdb,
        }
    }

    /// Encodes a SCSI `SYNCHRONIZE_CACHE(10)` (`0x35`) Command UPIU for durable flush barriers.
    pub const fn scsi_sync_cache10(lun: u8, task_tag: u8) -> Self {
        let mut cdb = [0u8; 16];
        cdb[0] = SCSI_OP_SYNCHRONIZE_CACHE_10;
        Self {
            trans_type: UPIU_TRANSACTION_COMMAND,
            flags: UPIU_CMD_FLAGS_NONE,
            lun,
            task_tag,
            cmd_set_type: 0,
            query_fn: 0,
            response: 0,
            status: 0,
            ehs_len: 0,
            dev_info: 0,
            data_seg_len: [0, 0],
            exp_data_xfer_len: [0; 4],
            cdb,
        }
    }

    pub const fn scsi_opcode(&self) -> u8 {
        self.cdb[0]
    }

    pub const fn expected_xfer_len(&self) -> u32 {
        u32::from_be_bytes(self.exp_data_xfer_len)
    }

    pub const fn cdb_lba10(&self) -> u32 {
        u32::from_be_bytes([self.cdb[2], self.cdb[3], self.cdb[4], self.cdb[5]])
    }

    pub const fn cdb_blocks10(&self) -> u16 {
        u16::from_be_bytes([self.cdb[7], self.cdb[8]])
    }
}

