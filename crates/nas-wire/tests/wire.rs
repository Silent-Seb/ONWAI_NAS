//! Vectors written from the rules of TS 24.007 clause 11, and properties.

use nas_wire::header::Header;
use nas_wire::{Error, Family, Format, RawIe, Reader, Writer, bcd};
use proptest::prelude::*;

#[test]
fn unknown_iei_formats_follow_clause_11_2_4() {
    for iei in 0x80..=0xFF {
        assert_eq!(Family::Eps.unknown_format(iei), Format::T);
        assert_eq!(Family::FiveGs.unknown_format(iei), Format::T);
    }
    // EPS: 78 to 7F are TLV-E, 00 to 77 TLV
    assert_eq!(Family::Eps.unknown_format(0x77), Format::Tlv);
    assert_eq!(Family::Eps.unknown_format(0x78), Format::TlvE);
    // 5GS: 70 to 7F are TLV-E, 00 to 6F TLV
    assert_eq!(Family::FiveGs.unknown_format(0x6F), Format::Tlv);
    assert_eq!(Family::FiveGs.unknown_format(0x70), Format::TlvE);
}

#[test]
fn comprehension_required_iei() {
    let required: Vec<u8> = (0..=0xFF)
        .filter(|&i| Family::comprehension_required(i))
        .collect();
    let mut expected: Vec<u8> = (0x00..=0x0F).collect();
    expected.extend([0x7E, 0x7F]);
    assert_eq!(required, expected);
}

#[test]
fn headers() {
    let cases: [(&[u8], Header); 4] = [
        (
            &[0x7E, 0x00, 0x41],
            Header::Mm5g {
                security_header_type: 0,
                message_type: 0x41,
            },
        ),
        (
            &[0x2E, 0x05, 0x01, 0xC1],
            Header::Sm5g {
                pdu_session_id: 5,
                pti: 1,
                message_type: 0xC1,
            },
        ),
        (
            &[0x07, 0x41],
            Header::Emm {
                security_header_type: 0,
                message_type: 0x41,
            },
        ),
        (
            &[0x52, 0x01, 0xC1],
            Header::Esm {
                eps_bearer_identity: 5,
                pti: 1,
                message_type: 0xC1,
            },
        ),
    ];
    for (i, (octets, header)) in cases.into_iter().enumerate() {
        let mut r = Reader::new(octets);
        let read = if i < 2 {
            Header::read_5gs(&mut r)
        } else {
            Header::read_eps(&mut r)
        };
        assert_eq!(read, Ok(header));
        assert!(r.is_empty());
        let mut w = Writer::new();
        header.write(&mut w).unwrap();
        assert_eq!(w.as_slice(), octets);
    }
}

#[test]
fn digits() {
    assert_eq!(bcd::decode(&[0x21, 0x43, 0xF5]).unwrap(), "12345");
    assert_eq!(bcd::encode("12345").unwrap(), [0x21, 0x43, 0xF5]);
    assert!(bcd::decode(&[0xF1, 0x21]).is_err());
    assert!(bcd::decode(&[0x0A]).is_err());
    assert!(bcd::encode("1a").is_err());
}

#[test]
fn a_length_that_does_not_fit_writes_nothing() {
    let mut w = Writer::new();
    w.u8(1);
    let r = w.lv(|w| {
        w.bytes(&[0; 256]);
        Ok(())
    });
    assert_eq!(
        r,
        Err(Error::TooLong {
            length: 256,
            maximum: 255
        })
    );
    assert_eq!(w.as_slice(), [1]);
}

proptest! {
    #[test]
    fn unknown_ies_reencode_identically(data in proptest::collection::vec(any::<u8>(), 0..600), five_gs: bool) {
        let family = if five_gs { Family::FiveGs } else { Family::Eps };
        let mut r = Reader::new(&data);
        let mut w = Writer::new();
        let mut consumed = 0;
        while !r.is_empty() {
            let Ok(ie) = RawIe::read_unknown(&mut r, family) else { break };
            ie.write(&mut w).unwrap();
            consumed = data.len() - r.remaining();
        }
        prop_assert_eq!(w.as_slice(), &data[..consumed]);
    }

    #[test]
    fn digits_round_trip(s in "[0-9]{0,30}") {
        prop_assert_eq!(bcd::decode(&bcd::encode(&s).unwrap()).unwrap(), s);
    }
}
