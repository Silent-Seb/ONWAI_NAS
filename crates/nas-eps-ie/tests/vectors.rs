//! Vectors written from the figures of TS 24.301 and TS 24.008.

use nas_common::PlmnId;
use nas_eps_ie::*;
use nas_wire::IeValue;

fn check<T: IeValue + PartialEq + std::fmt::Debug>(octets: &[u8], value: T) {
    assert_eq!(T::decode(octets).unwrap(), value);
    assert_eq!(value.to_value().unwrap(), octets);
}

#[test]
fn identities() {
    let plmn = PlmnId::new("001", "01").unwrap();
    // figure 9.9.3.12.1: GUTI
    check(
        &[
            0xF6, 0x00, 0xF1, 0x10, 0x80, 0x01, 0x02, 0xC0, 0x00, 0x00, 0x01,
        ],
        EpsMobileIdentity::Guti(Guti {
            plmn,
            mme_group_id: 0x8001,
            mme_code: 2,
            m_tmsi: 0xC000_0001,
        }),
    );
    // figure 9.9.3.12.2: IMSI 001010123456789 (15 digits, odd)
    check(
        &[0x09, 0x10, 0x10, 0x10, 0x32, 0x54, 0x76, 0x98],
        EpsMobileIdentity::Imsi("001010123456789".into()),
    );
    check(
        &[0xF4, 0x12, 0x34, 0x56, 0x78],
        MobileIdentity::Tmsi(0x1234_5678),
    );
    check(
        &[0x00, 0xF1, 0x10, 0x00, 0x2A],
        LocationAreaIdentification { plmn, lac: 42 },
    );
}

#[test]
fn security_and_mobility() {
    check(
        &[0x09],
        NasKeySetIdentifier {
            mapped: true,
            ksi: 1,
        },
    );
    check(
        &[0x21],
        NasSecurityAlgorithms {
            ciphering: 2,
            integrity: 1,
        },
    );
    check(&[0x20, 0x00], EpsBearerContextStatus::new([5]));
    assert!(
        EpsBearerContextStatus::decode(&[0, 0x01])
            .unwrap()
            .is_active(8)
    );
    let c = UeNetworkCapability::decode(&[0xF0, 0x70]).unwrap();
    assert!(c.supports_eea(0) && c.supports_eea(3) && !c.supports_eea(4));
    assert!(!c.supports_eia(0) && c.supports_eia(1) && c.supports_eia(3));
    assert!(EmmCause(96).name() == Some("Invalid mandatory information"));
}

#[test]
fn session() {
    use std::net::Ipv4Addr;
    // figure 9.9.4.9.1
    check(
        &[0x01, 10, 45, 0, 2],
        PdnAddress::Ipv4(Ipv4Addr::new(10, 45, 0, 2)),
    );
    check(&[0x06, 0, 0, 0, 0], PdnAddress::Ethernet);
    check(
        &[0x09, 0x41, 0x81, 0x41, 0x81],
        EpsQos {
            qci: 9,
            bit_rates: vec![0x41, 0x81, 0x41, 0x81],
        },
    );
    assert_eq!(basic_kbps(0x41), Some(72));
    assert_eq!(basic_kbps(0x81), Some(640));
    assert_eq!(basic_kbps(255), Some(0));
    // unit 3 is 4 Mbps
    assert_eq!(ExtendedApnAmbr::bps(3, 100), Some(400_000_000));
    assert_eq!(ExtendedApnAmbr::bps(7, 2), Some(2_000_000_000));
    check(
        &[0x03, 0x00, 0x64, 0x03, 0x00, 0x32],
        ExtendedApnAmbr {
            downlink_unit: 3,
            downlink: 100,
            uplink_unit: 3,
            uplink: 50,
        },
    );
}
