//! Vectors written from TS 24.011, TS 23.040 and TS 23.038.

use nas_containers::sms::alphabet::{gsm7_septets, gsm7_text, pack, unpack};
use nas_containers::sms::cp::{CpBody, CpMessage};
use nas_containers::sms::rp::{RpBody, RpMessage};
use nas_containers::sms::tpdu::{Address, Body, Context, Tpdu, ValidityPeriod};

#[test]
fn a_submitted_message_through_the_three_layers() {
    let octets = [
        0x19, 0x01, 0x14, // CP-DATA, transaction 1, 20 octets
        0x00, 0x2A, 0x00, 0x03, 0x91, 0x21, 0xF3,
        0x0C, // RP-DATA from the MS, reference 42, centre +123
        0x11, 0x07, 0x03, 0x91, 0x21, 0xF3, 0x00, 0x00, 0xAA, 0x02, 0xE8,
        0x34, // SUBMIT "hi" to +123
    ];
    let cp = CpMessage::decode(&octets).unwrap();
    let CpBody::Data(rpdu) = &cp.body else {
        panic!("{cp:?}")
    };
    let rp = RpMessage::decode(rpdu).unwrap();
    let RpBody::Data { user_data, .. } = &rp.body else {
        panic!("{rp:?}")
    };
    let tpdu = Tpdu::decode(
        user_data,
        Context {
            from_centre: false,
            in_error: false,
        },
    )
    .unwrap();
    let Body::Submit {
        destination,
        data_coding_scheme,
        validity,
        user_data: ud,
        ..
    } = &tpdu.body
    else {
        panic!("{tpdu:?}")
    };
    assert_eq!(destination.text(), "123");
    assert_eq!(destination, &Address::international("123").unwrap());
    assert_eq!(*validity, Some(ValidityPeriod::Relative(0xAA)));
    assert_eq!(
        ud.text(*data_coding_scheme, tpdu.has_header()).unwrap(),
        "hi"
    );
    assert_eq!(&tpdu.encode().unwrap(), user_data);
    assert_eq!(&rp.encode().unwrap(), rpdu);
    assert_eq!(cp.encode().unwrap(), octets);
}

#[test]
fn reports_and_errors() {
    for (octets, from_centre, in_error) in [
        (vec![0x00, 0x00], false, false),
        (vec![0x00, 0xD3, 0x00], false, true),
        (
            vec![0x01, 0x00, 0x62, 0x10, 0x10, 0x10, 0x10, 0x10, 0x00],
            true,
            false,
        ),
        (
            vec![
                0x01, 0xC3, 0x01, 0x62, 0x10, 0x10, 0x10, 0x10, 0x10, 0x00, 0x00,
            ],
            true,
            true,
        ),
    ] {
        let context = Context {
            from_centre,
            in_error,
        };
        assert_eq!(
            Tpdu::decode(&octets, context).unwrap().encode().unwrap(),
            octets
        );
    }
    let error = [0x05, 0x07, 0x01, 0x26, 0x41, 0x02, 0x00, 0x00];
    assert_eq!(RpMessage::decode(&error).unwrap().encode().unwrap(), error);
}

#[test]
fn the_default_alphabet() {
    // the letters keep their ASCII positions; the euro sign needs the escape
    assert_eq!(gsm7_septets("hello").unwrap(), b"hello");
    assert_eq!(pack(b"hello"), [0xE8, 0x32, 0x9B, 0xFD, 0x06]);
    assert_eq!(unpack(&[0xE8, 0x32, 0x9B, 0xFD, 0x06], 5), b"hello");
    assert_eq!(gsm7_text(&gsm7_septets("Δ€@à{").unwrap()), "Δ€@à{");
    assert_eq!(gsm7_septets("€").unwrap(), [0x1B, 0x65]);
}
