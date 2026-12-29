//! ISO 14443-4 / EMV Contactless Tap-to-Pay (HCE + eSE) State Machine & APDU Responder.

mod apdu;
mod apdu_handlers;
mod engine;

pub use apdu::{
    AID_DINOPAY, AID_MASTERCARD, AID_VISA, CardNetwork, CommandApdu, EmvSessionState, INS_GPO,
    INS_READ_RECORD, INS_SELECT, MAX_AID_LEN, MAX_CARD_LABEL_LEN, MAX_PAYMENT_CARDS, PPSE_AID,
    PaymentCardSlot, SW_CLA_NOT_SUPPORTED, SW_CONDITIONS_NOT_SATISFIED, SW_FILE_NOT_FOUND,
    SW_FUNC_NOT_SUPPORTED, SW_INCORRECT_P1P2, SW_INS_NOT_SUPPORTED, SW_OK,
    SW_SECURITY_STATUS_NOT_SATISFIED, SW_WRONG_LENGTH, build_gpo_apdu, build_select_apdu,
    classify_aid, extract_arqc_from_gpo_response, extract_sw,
};
pub use engine::EmvTapEngine;
