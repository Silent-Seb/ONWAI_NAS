//! Vectors written octet by octet from the figures of TS 24.501 clause 9.11.3.

use nas_5gs_ie::*;
use nas_common::PlmnId;
use nas_wire::IeValue;
use proptest::prelude::*;

fn check<T: IeValue + PartialEq + std::fmt::Debug>(octets: &[u8], value: T) {
    assert_eq!(T::decode(octets).unwrap(), value);
    assert_eq!(value.to_value().unwrap(), octets);
}

#[test]
fn mobile_identity_figures() {
    // Figure 9.11.3.4.1: 5G-GUTI, AMF region 2, set 0x040, pointer 1
    check(
        &[
            0xF2, 0x00, 0xF1, 0x10, 0x02, 0x10, 0x01, 0xDE, 0xAD, 0xBE, 0xEF,
        ],
        FivegsMobileIdentity::Guti(Guti {
            plmn: PlmnId::new("001", "01").unwrap(),
            amf_region_id: 2,
            amf_set_id: 0x040,
            amf_pointer: 1,
            tmsi: 0xDEAD_BEEF,
        }),
    );
    // Figure 9.11.3.4.3 and 9.11.3.4.3a: SUCI, null scheme
    let suci = FivegsMobileIdentity::Suci(Suci::Imsi {
        plmn: PlmnId::new("001", "01").unwrap(),
        routing_indicator: "567".into(),
        protection_scheme: 0,
        home_network_public_key_id: 0,
        scheme_output: vec![0x10, 0x32, 0x54, 0x76, 0xF8],
    });
    let octets = [
        0x01, 0x00, 0xF1, 0x10, 0x65, 0xF7, 0x00, 0x00, 0x10, 0x32, 0x54, 0x76, 0xF8,
    ];
    check(&octets, suci);
    let Ok(FivegsMobileIdentity::Suci(s)) = FivegsMobileIdentity::decode(&octets) else {
        panic!()
    };
    assert_eq!(s.msin().unwrap(), "012345678");
    // Figure 9.11.3.4.2: IMEI (15 digits, odd) and IMEISV (16 digits, even)
    check(
        &[0x3B, 0x65, 0x09, 0x87, 0x09, 0x21, 0x43, 0x65],
        FivegsMobileIdentity::Imei("356907890123456".into()),
    );
    check(
        &[0x35, 0x65, 0x09, 0x87, 0x09, 0x21, 0x43, 0x65, 0xF7],
        FivegsMobileIdentity::Imeisv("3569078901234567".into()),
    );
    // Figure 9.11.3.4.5: 5G-S-TMSI
    check(
        &[0xF4, 0x00, 0x41, 0x00, 0x00, 0x00, 0x07],
        FivegsMobileIdentity::STmsi(STmsi {
            amf_set_id: 1,
            amf_pointer: 1,
            tmsi: 7,
        }),
    );
    check(&[0x00], FivegsMobileIdentity::NoIdentity);
    check(
        &[0x0E, 1, 2, 3, 4, 5, 6],
        FivegsMobileIdentity::MacAddress {
            address: [1, 2, 3, 4, 5, 6],
            not_usable_as_equipment_identifier: true,
        },
    );
    check(
        &[0x07, 1, 2, 3, 4, 5, 6, 7, 8],
        FivegsMobileIdentity::Eui64([1, 2, 3, 4, 5, 6, 7, 8]),
    );
}

#[test]
fn registration_and_security_octets() {
    check(
        &[0x09],
        FivegsRegistrationType {
            follow_on_request: true,
            value: 1,
        },
    );
    check(
        &[0x09],
        DeregistrationType {
            switch_off: true,
            re_registration_required: false,
            access_type: 1,
        },
    );
    check(
        &[0x0F],
        NasKeySetIdentifier {
            mapped: true,
            ksi: 7,
        },
    );
    check(
        &[0x21],
        NasSecurityAlgorithms {
            ciphering: 2,
            integrity: 1,
        },
    );
    check(
        &[0x02],
        AdditionalSecurityInformation {
            kamf_derivation_required: false,
            retransmission_requested: true,
        },
    );
    check(&[0x2E], FivegsRegistrationResult(0x2E));
    assert!(FivegsRegistrationResult(0x29).sms_allowed());
    assert!(FivegsRegistrationResult(0x29).emergency_registered());
    assert_eq!(FivegsDrxParameters(2).cycle(), Some(64));
}

#[test]
fn capabilities_name_their_bits() {
    let mut c = FivegmmCapability::default();
    c.set(FivegmmCapability::S1_MODE, true);
    c.set(FivegmmCapability::RACS, true);
    assert_eq!(c.0, [0x01, 0x80]);
    assert_eq!(c.names().collect::<Vec<_>>(), ["S1 mode", "RACS"]);
    let u = UeSecurityCapability::new(&[0, 2], &[2]);
    assert_eq!(u.0, [0xA0, 0x20]);
    assert!(u.supports_ea(2) && !u.supports_ea(1) && u.supports_ia(2) && !u.supports_eea(0));
    let n = FivegsNetworkFeatureSupport(vec![0x15]);
    assert_eq!((n.emc(), n.emf()), (1, 1));
    assert!(n.has(FivegsNetworkFeatureSupport::IMS_VOPS_3GPP));
}

#[test]
fn cause_names() {
    assert_eq!(FivegmmCause(21).name(), Some("Synch failure"));
    assert_eq!(FivegmmCause::INVALID_MANDATORY_INFORMATION.0, 96);
    assert_eq!(FivegmmCause(200).name(), None);
    let b = PsiBitmap::new([1, 5, 9]);
    assert_eq!(b.0, [0x22, 0x02]);
    assert_eq!(b.identities().collect::<Vec<_>>(), [1, 5, 9]);
}

proptest! {
    #[test]
    fn identity_decoding_never_panics_and_is_stable(data in proptest::collection::vec(any::<u8>(), 0..40)) {
        if let Ok(v) = FivegsMobileIdentity::decode(&data)
            && let Ok(again) = v.to_value()
        {
            prop_assert_eq!(FivegsMobileIdentity::decode(&again).unwrap(), v);
        }
    }
}
