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
