#![cfg(feature = "lpp")]

use onwai_nas::lpp_slpp::lpp;
use onwai_nas::{Direction, Positioning, PositioningMessage, decode, positioning};

/// LPP-Message: transaction 1 of the location server, request capabilities.
const LPP: [u8; 4] = [0x90, 0x02, 0x00, 0x00];

fn found(bytes: &[u8]) -> Vec<Positioning> {
    positioning(&decode(bytes, Direction::Downlink).expect("a NAS message"))
}

fn expected(place: &'static str) -> Vec<Positioning> {
    vec![Positioning {
        place,
        message: PositioningMessage::Lpp(lpp::decode(&LPP).map(Box::new)),
    }]
}

#[test]
fn five_gs_payload_container() {
    // DL NAS TRANSPORT, payload container type 3, container of four octets
    let pdu = [&[0x7e, 0x00, 0x68, 0x03, 0x00, 0x04][..], &LPP].concat();
    assert_eq!(found(&pdu), expected("payload container: LPP"));
}

#[test]
fn eps_generic_container() {
    // DOWNLINK GENERIC NAS TRANSPORT, container type 1
    let pdu = [&[0x07, 0x68, 0x01, 0x00, 0x04][..], &LPP].concat();
    assert_eq!(found(&pdu), expected("generic message container: LPP"));
}

#[test]
fn an_entry_of_multiple_payloads() {
    // one entry: length 5, no optional IEs and type 3, then the message
    let entries = [&[0x01, 0x00, 0x05, 0x03][..], &LPP].concat();
    let pdu = [&[0x7e, 0x00, 0x68, 0x0f, 0x00, 0x08][..], &entries].concat();
    assert_eq!(found(&pdu), expected("payload container: LPP"));
}

#[test]
fn slpp_and_what_does_not_decode() {
    let pdu = [0x7e, 0x00, 0x68, 0x0c, 0x00, 0x01, 0xff];
    let found = found(&pdu);
    assert!(
        matches!(
            found.as_slice(),
            [Positioning {
                message: PositioningMessage::Slpp(Err(_)),
                ..
            }]
        ),
        "{found:?}"
    );
}

#[test]
fn other_containers_are_left_alone() {
    // payload container type 2, SMS
    let pdu = [0x7e, 0x00, 0x68, 0x02, 0x00, 0x01, 0x00];
    assert_eq!(found(&pdu), []);
}
