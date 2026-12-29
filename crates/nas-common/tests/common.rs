//! Vectors written from the figures of TS 24.008.

use nas_common::tft::{Component, FilterList, Operation, PacketFilter, Tft};
use nas_common::{Apn, GprsTimer, GprsTimer3, PcoToNetwork, PcoToUe, PlmnId};
use nas_wire::IeValue;
use proptest::prelude::*;
use std::time::Duration;

#[test]
fn plmn_figure_10_5_3() {
    // MCC 001, MNC 01: digit order MCC2|MCC1, MNC3|MCC3, MNC2|MNC1
    let p = PlmnId::new("001", "01").unwrap();
    assert_eq!(p.to_octets(), [0x00, 0xF1, 0x10]);
    assert_eq!(p.to_string(), "001-01");
    let p: PlmnId = "310-260".parse().unwrap();
    assert_eq!(p.to_octets(), [0x13, 0x00, 0x62]);
    assert_eq!(PlmnId::from_octets([0x13, 0x00, 0x62]), Ok(p));
    assert!(PlmnId::from_octets([0x1A, 0x00, 0x62]).is_err());
    assert!(PlmnId::new("01", "01").is_err());
}

#[test]
fn timers() {
    assert_eq!(GprsTimer(0x21).duration(), Some(Duration::from_secs(60)));
    assert_eq!(
        GprsTimer(0x49).duration(),
        Some(Duration::from_secs(9 * 360))
    );
    assert_eq!(GprsTimer(0xE0).duration(), None);
    // T3512 of 54 minutes: unit 1 minute would be 101 in GPRS timer 3
    assert_eq!(GprsTimer3::new(5, 30).unwrap().0, 0xBE);
    assert_eq!(GprsTimer3(0xBE).duration(), Some(Duration::from_secs(1800)));
}

#[test]
fn apn_labels() {
    let a = Apn::from_dotted("internet").unwrap();
    assert_eq!(a.to_value().unwrap(), b"\x08internet");
    assert_eq!(
        Apn::decode(b"\x03ims\x04gprs").unwrap().to_string(),
        "ims.gprs"
    );
    assert!(Apn::decode(b"\x04ims").is_err());
    assert!(Apn::from_dotted("a..b").is_err());
}

#[test]
fn pco_units_and_direction_dependent_length() {
    // IPv4 link MTU request (000C), empty contents
    let request = PcoToNetwork::decode(&[0x80, 0x00, 0x0C, 0x00]).unwrap();
    assert_eq!(request.get(0x000C), Some(&[][..]));
    assert_eq!(request.to_value().unwrap(), [0x80, 0x00, 0x0C, 0x00]);
    // 0023 has a two-octet length only toward the UE
    let octets = [0x80, 0x00, 0x23, 0x00, 0x02, 0xAA, 0xBB];
    let pco = PcoToUe::decode(&octets).unwrap();
    assert_eq!(pco.get(0x0023), Some(&[0xAA, 0xBB][..]));
    assert_eq!(pco.to_value().unwrap(), octets);
    assert_eq!(
        PcoToNetwork::decode(&[0x80, 0x00, 0x23, 0x00])
            .unwrap()
            .get(0x0023),
        Some(&[][..])
    );
}

#[test]
fn tft_create_with_one_filter() {
    // create new TFT, one filter: id 1, bidirectional, precedence 7, protocol 17, remote port 5060
    let octets = [0x21, 0x31, 0x07, 0x05, 0x30, 0x11, 0x50, 0x13, 0xC4];
    let tft = Tft::decode(&octets).unwrap();
    assert_eq!(tft.operation, Operation::CreateNew);
    let expected = PacketFilter {
        identifier: 1,
        direction: 3,
        precedence: 7,
        components: vec![Component::Protocol(17), Component::RemotePort(5060)],
    };
    assert_eq!(tft.filters, FilterList::Filters(vec![expected]));
    assert_eq!(tft.to_value().unwrap(), octets);
}

#[test]
fn tft_delete_filters_and_parameters() {
    let octets = [0xB2, 0x01, 0x02, 0x03, 0x01, 0x09];
    let tft = Tft::decode(&octets).unwrap();
    assert_eq!(tft.filters, FilterList::Identifiers(vec![1, 2]));
    assert_eq!(tft.parameters.as_ref().unwrap()[0].identifier, 3);
    assert_eq!(tft.to_value().unwrap(), octets);
}

proptest! {
    #[test]
    fn decoding_never_panics_and_reencodes(data in proptest::collection::vec(any::<u8>(), 0..80)) {
        if let Ok(v) = Tft::decode(&data)
            && let Ok(again) = v.to_value()
        {
            prop_assert_eq!(Tft::decode(&again).unwrap(), v);
        }
        if let Ok(v) = PcoToUe::decode(&data) {
            prop_assert_eq!(PcoToUe::decode(&v.to_value().unwrap()).unwrap(), v);
        }
        if let Ok(v) = Apn::decode(&data) {
            prop_assert_eq!(v.to_value().unwrap(), data.clone());
        }
        if let Ok(octets) = <[u8; 3]>::try_from(data.as_slice())
            && let Ok(v) = PlmnId::from_octets(octets)
        {
            prop_assert_eq!(v.to_octets().to_vec(), data);
        }
    }
}
