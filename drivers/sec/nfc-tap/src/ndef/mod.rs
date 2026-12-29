//! NFC Forum NDEF Tag Read/Write Helpers & Bluetooth / Wi-Fi OOB Tap-to-Pair Handoff Builder.

mod oob;
mod records;

pub use oob::{
    BluetoothOobInfo, MIME_BLUETOOTH_OOB, MIME_WIFI_WSC_OOB, WSC_AUTH_WPA2_PSK, WSC_ENC_AES,
    WifiWscOobInfo, build_bluetooth_oob_handoff, build_wifi_oob_handoff,
    parse_bluetooth_oob_handoff, parse_wifi_oob_handoff,
};
pub use records::{
    NDEF_FLAG_CF, NDEF_FLAG_IL, NDEF_FLAG_MB, NDEF_FLAG_ME, NDEF_FLAG_SR, NdefRecordView, NdefTnf,
    decode_ndef_record, decode_ndef_text, decode_ndef_uri, encode_ndef_record, encode_ndef_text,
    encode_ndef_uri,
};
