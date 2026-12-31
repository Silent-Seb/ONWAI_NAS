use onwai_nas::{Direction, Error, Generation, Pdu, Received, decode, nested, receive};

#[test]
fn both_generations_are_told_apart() {
    assert!(matches!(
        decode(&[0x7E, 0x00, 0x64, 96], Direction::Uplink),
        Ok(Pdu::FiveGs(_))
    ));
    assert!(matches!(
        decode(&[0x07, 0x60, 96], Direction::Uplink),
        Ok(Pdu::Eps(_))
    ));
    assert_eq!(
        decode(&[0x05, 0x08], Direction::Uplink),
        Err(Error::Discriminator(5))
    );
    assert_eq!(decode(&[0x7E], Direction::Uplink), Err(Error::TooShort));
    assert!(matches!(
        receive(&[0x07, 0xFE], Direction::Uplink),
        Received::Eps(_)
    ));
}

#[test]
fn protected_forms() {
    let Ok(Pdu::Protected(p)) = decode(
        &[0x7E, 0x01, 1, 2, 3, 4, 7, 0x7E, 0x00, 0x64, 96],
        Direction::Uplink,
    ) else {
        panic!()
    };
    assert_eq!(
        (p.generation, p.sequence_number, p.is_ciphered()),
        (Generation::FiveGs, 7, false)
    );
    assert!(matches!(
        p.unverified_plain(Direction::Uplink),
        Some(Ok(Pdu::FiveGs(_)))
    ));
    // SERVICE REQUEST: KSI 2, sequence number 3, short MAC
    let Ok(Pdu::EpsServiceRequest(s)) = decode(&[0xC7, 0x43, 0xAB, 0xCD], Direction::Uplink) else {
        panic!()
    };
    assert_eq!(
        (s.ksi, s.sequence_number, s.short_mac),
        (2, 3, [0xAB, 0xCD])
    );
}

#[test]
fn a_session_management_message_inside_a_transport() {
    // UL NAS TRANSPORT of N1 SM information holding a 5GSM STATUS, PDU session 5
    let bytes = [
        0x7E, 0x00, 0x67, 0x01, 0x00, 0x05, 0x2E, 5, 1, 0xD6, 96, 0x12, 0x05,
    ];
    let pdu = decode(&bytes, Direction::Uplink).unwrap();
    let inner = nested(&pdu, Direction::Uplink);
    assert_eq!(inner.len(), 1);
    assert!(matches!(inner[0].message, Ok(Pdu::FiveGs(_))));
}

#[test]
fn a_session_management_message_returned_by_the_network() {
    // DL NAS TRANSPORT with 5GMM cause #90: the UE's PDU SESSION RELEASE REQUEST (session 6, PTI 1) comes back
    let single = [
        0x7E, 0x00, 0x68, 0x01, 0x00, 0x04, 0x2E, 6, 1, 0xD1, 0x12, 0x06, 0x58, 90,
    ];
    // the same as the only entry of a "multiple payloads" container: PDU session ID and 5GMM cause as optional IEs
    let multiple = [
        0x7E, 0x00, 0x68, 0x0F, 0x00, 0x0E, 1, 0x00, 0x0B, 0x21, 0x12, 1, 6, 0x58, 1, 90, 0x2E, 6,
        1, 0xD1,
    ];
    for bytes in [&single[..], &multiple[..]] {
        let pdu = decode(bytes, Direction::Downlink).unwrap();
        let inner = nested(&pdu, Direction::Downlink);
        assert_eq!(inner.len(), 1);
        assert_eq!(inner[0].place, "payload container: 5GSM, not forwarded");
        assert!(inner[0].message.is_ok(), "{:?}", inner[0].message);
    }
    // without a cause the payload is a downlink message, where a release request does not exist
    let pdu = decode(&single[..12], Direction::Downlink).unwrap();
    assert!(nested(&pdu, Direction::Downlink)[0].message.is_err());
}

#[test]
fn elements_that_are_not_used_keep_their_order() {
    // an ATTACH ACCEPT with two copies of an element, neither of which decodes: rewriting used to swap them for ever
    let hex = [
    "07420101060000f11000010003010101500bf600f110000101000000011300f11000012505f400000001530217015901",
    "4a0300f1103404030111f2640100f15e01016a01016e011265020101e1d16b0101c16c01017a000b000211f206706f6c",
    "6963657c00200101010101010101010101010101010101010101010101010101010101010101660101b1350101360101",
    "380201011d060000f11000011e060000f11000011f010120020101210101220201012402010125032af11026020101",
    ]
    .concat();
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let rewrite = |b: &[u8]| {
        let onwai_nas::Pdu::Eps(d) = onwai_nas::decode(b, onwai_nas::Direction::Downlink).unwrap()
        else {
            panic!("not an EPS message")
        };
        d.message.encode().unwrap()
    };
    let first = rewrite(&bytes);
    let second = rewrite(&first);
    assert_eq!(rewrite(&second), second);
}
