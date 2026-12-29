//! Every message with every element present survives encode, decode, encode; plus vectors written from the figures of TS 24.301.

use nas_eps::{Body, DecodeError, Direction, Finding, Header, Message, Protocol, decode};
use proptest::prelude::*;

fn wrap(body: Body) -> Message {
    match body.protocol() {
        Protocol::Emm => Message::emm(body),
        Protocol::Esm => Message::esm(5, 1, body),
    }
}

#[test]
fn every_message_round_trips_fully_populated() {
    let samples = Body::samples();
    assert_eq!(samples.len(), 61); // 64 tables, less SERVICE REQUEST, EMM TRANSPORT and the security protected message
    for body in samples {
        let direction = body.direction().unwrap_or(Direction::Uplink);
        let message = wrap(body);
        let name = message.body.name();
        let bytes = message.encode().unwrap_or_else(|e| panic!("{name}: {e}"));
        let decoded = decode(&bytes, direction).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(decoded.findings, Vec::<Finding>::new(), "{name}");
        assert_eq!(decoded.message, message, "{name}");
        assert_eq!(decoded.message.encode().unwrap(), bytes, "{name}");
    }
}

#[test]
fn an_attach_complete_written_from_the_tables() {
    // PD 7, plain, ATTACH COMPLETE, ESM message container (LV-E) with an Activate Default EPS Bearer Context Accept
    let bytes = [0x07, 0x43, 0x00, 0x03, 0x52, 0x00, 0xC2];
    let decoded = decode(&bytes, Direction::Uplink).unwrap();
    assert_eq!(decoded.message.header, Header::Emm);
    let Body::AttachComplete(a) = &decoded.message.body else {
        panic!("{:?}", decoded.message.body)
    };
    let inner = decode(&a.esm_message_container.0, Direction::Uplink).unwrap();
    assert_eq!(
        inner.message.header,
        Header::Esm {
            eps_bearer_identity: 5,
            pti: 0
        }
    );
    assert_eq!(decoded.message.encode().unwrap(), bytes);
}

#[test]
fn errors() {
    assert_eq!(
        decode(&[0x07], Direction::Uplink),
        Err(DecodeError::TooShort)
    );
    assert_eq!(
        decode(&[0x05, 0x41], Direction::Uplink),
        Err(DecodeError::Discriminator(5))
    );
    assert!(matches!(
        decode(&[0x17, 1, 2, 3], Direction::Uplink),
        Err(DecodeError::Protected {
            security_header_type: 1
        })
    ));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn decoding_never_panics_and_reencodes_decodably(
        head in prop_oneof![Just(vec![0x07]), Just(vec![0x52, 0x01])],
        message_type: u8,
        tail in proptest::collection::vec(any::<u8>(), 0..120),
        uplink: bool,
    ) {
        let direction = if uplink { Direction::Uplink } else { Direction::Downlink };
        let mut bytes = head;
        bytes.push(message_type);
        bytes.extend(tail);
        if let Ok(d) = decode(&bytes, direction)
            && d.findings.is_empty()
        {
            let again = d.message.encode().unwrap();
            prop_assert_eq!(decode(&again, direction).unwrap().message, d.message);
        }
    }
}
