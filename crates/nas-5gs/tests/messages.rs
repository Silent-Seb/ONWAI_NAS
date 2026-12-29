//! Every message with every element present survives encode, decode, encode; plus vectors written from the figures of TS 24.501.

use nas_5gs::{
    Body, DecodeError, Direction, Finding, Header, Message, Protocol, decode, decode_upds,
};
use proptest::prelude::*;

fn wrap(body: Body) -> Message {
    match body.protocol() {
        Protocol::Mm => Message::mm(body),
        Protocol::Sm => Message::sm(5, 1, body),
        Protocol::Upds => Message::upds(1, body),
    }
}

fn decode_as(
    protocol: Protocol,
    bytes: &[u8],
    direction: Direction,
) -> Result<nas_5gs::Decoded, DecodeError> {
    match protocol {
        Protocol::Upds => decode_upds(bytes, direction),
        _ => decode(bytes, direction),
    }
}

#[test]
fn every_message_round_trips_fully_populated() {
    let samples = Body::samples();
    assert_eq!(samples.len(), 61); // 62 tables, one of them the security protected message
    for body in samples {
        let direction = body.direction().unwrap_or(Direction::Uplink);
        let protocol = body.protocol();
        let message = wrap(body);
        let name = message.body.name();
        let bytes = message.encode().unwrap_or_else(|e| panic!("{name}: {e}"));
        let decoded =
            decode_as(protocol, &bytes, direction).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(decoded.findings, Vec::<Finding>::new(), "{name}");
        assert_eq!(decoded.message, message, "{name}");
        assert_eq!(decoded.message.encode().unwrap(), bytes, "{name}");
    }
}

#[test]
fn a_registration_request_written_from_the_tables() {
    // EPD, plain, message type, ngKSI 7 | registration type 1 (initial, FOR set = 9), 5GS mobile identity (SUCI, LV-E),
    // UE security capability (IEI 2E). SUCI: IMSI, PLMN 001-01, routing indicator 123, null scheme, MSIN 012345
    let bytes = [
        0x7E, 0x00, 0x41, 0x79, 0x00, 0x0B, 0x01, 0x00, 0xF1, 0x10, 0x21, 0xF3, 0x00, 0x00, 0x10,
        0x32, 0x54, 0x2E, 0x02, 0x80, 0x20,
    ];
    let decoded = decode(&bytes, Direction::Uplink).unwrap();
    assert_eq!(decoded.message.header, Header::Mm);
    let Body::RegistrationRequest(r) = &decoded.message.body else {
        panic!("{:?}", decoded.message.body)
    };
    assert_eq!(r.fivegs_registration_type.value, 1);
    assert!(r.fivegs_registration_type.follow_on_request);
    assert_eq!(r.ngksi.ksi, 7);
    assert!(matches!(
        r.fivegs_mobile_identity,
        nas_5gs_ie::FivegsMobileIdentity::Suci(_)
    ));
    assert!(r.ue_security_capability.as_ref().unwrap().supports_ea(0));
    assert_eq!(decoded.message.encode().unwrap(), bytes);
}

#[test]
fn errors_and_findings() {
    assert_eq!(
        decode(&[0x7E, 0x00], Direction::Uplink),
        Err(DecodeError::TooShort)
    );
    assert_eq!(
        decode(&[0x55, 0x00, 0x41], Direction::Uplink),
        Err(DecodeError::Discriminator(0x55))
    );
    assert!(matches!(
        decode(&[0x7E, 0x02, 1, 2, 3, 4, 5], Direction::Uplink),
        Err(DecodeError::Protected {
            security_header_type: 2
        })
    ));
    assert!(matches!(
        decode(&[0x7E, 0x00, 0x99], Direction::Uplink),
        Err(DecodeError::UnknownMessageType {
            message_type: 0x99,
            ..
        })
    ));
    // a downlink message type received uplink is not defined in that direction
    assert!(matches!(
        decode(&[0x7E, 0x00, 0x42], Direction::Uplink),
        Err(DecodeError::UnknownMessageType { .. })
    ));
    // Registration Request without its mobile identity
    assert!(matches!(
        decode(&[0x7E, 0x00, 0x41, 0x79], Direction::Uplink),
        Err(DecodeError::Invalid { .. })
    ));
    // 5GMM STATUS with an unknown TLV, then one that requires comprehension
    let ok = decode(
        &[0x7E, 0x00, 0x64, 0x60, 0x6F, 0x01, 0xAA],
        Direction::Uplink,
    )
    .unwrap();
    assert_eq!(ok.findings, [Finding::UnknownIe { iei: 0x6F }]);
    assert_eq!(
        ok.message.encode().unwrap(),
        [0x7E, 0x00, 0x64, 0x60, 0x6F, 0x01, 0xAA]
    );
    assert!(matches!(
        decode(
            &[0x7E, 0x00, 0x64, 0x60, 0x01, 0x01, 0xAA],
            Direction::Uplink
        ),
        Err(DecodeError::Invalid { .. })
    ));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn decoding_never_panics_and_reencodes_decodably(
        head in prop_oneof![Just(vec![0x7E, 0x00]), Just(vec![0x2E, 0x01, 0x01]), Just(vec![0x01])],
        message_type: u8,
        tail in proptest::collection::vec(any::<u8>(), 0..120),
        uplink: bool,
    ) {
        let direction = if uplink { Direction::Uplink } else { Direction::Downlink };
        let protocol = if head.len() == 1 { Protocol::Upds } else { Protocol::Mm };
        let mut bytes = head;
        bytes.push(message_type);
        bytes.extend(tail);
        if let Ok(d) = decode_as(protocol, &bytes, direction)
            && d.findings.is_empty()
        {
            let again = d.message.encode().unwrap();
            prop_assert_eq!(decode_as(protocol, &again, direction).unwrap().message, d.message);
        }
    }
}
