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

#[test]
fn slices_and_areas() {
    use nas_common::tai::{PartialList, ServiceAreaList, TaiList};
    // Table 9.11.2.8.1: SST; SST and SD
    check(&[0x01], SNssai::new(1, None));
    check(&[0x01, 0x01, 0x02, 0x03], SNssai::new(1, Some(0x010203)));
    assert!(SNssai::decode(&[1, 2, 3]).is_err());
    check(
        &[0x01, 0x01, 0x04, 0x02, 0xFF, 0xFF, 0xFF],
        Nssai(vec![SNssai::new(1, None), SNssai::new(2, Some(0xFF_FFFF))]),
    );
    check(
        &[0x10, 0x01],
        RejectedNssai(vec![RejectedSNssai {
            cause: 0,
            sst: 1,
            sd: None,
        }]),
    );
    let plmn = PlmnId::new("001", "01").unwrap();
    // type "00", two codes; then type "01", three consecutive
    check(
        &[
            0x01, 0x00, 0xF1, 0x10, 0, 0, 1, 0, 0, 5, 0x22, 0x00, 0xF1, 0x10, 0, 1, 0,
        ],
        TaiList::<3>(vec![
            PartialList::Codes {
                plmn,
                tacs: vec![1, 5],
            },
            PartialList::Consecutive {
                plmn,
                first: 0x100,
                count: 3,
            },
        ]),
    );
    check(
        &[0xE0, 0x00, 0xF1, 0x10],
        ServiceAreaList::<3> {
            non_allowed: true,
            lists: vec![PartialList::AllOfPlmn(plmn)],
        },
    );
    assert!(TaiList::<3>::decode(&[0x60, 0x00, 0xF1, 0x10]).is_err());
}

#[test]
fn time_and_names() {
    use nas_common::info::{EmergencyNumberList, NetworkName, TimeZone, TimeZoneAndTime};
    // +02:00 is 8 quarters: units in bits 5 to 8, tens and sign in bits 1 to 4
    assert_eq!(TimeZone(0x80).minutes(), Some(120));
    assert_eq!(TimeZone::from_minutes(-300), Some(TimeZone(0x0A)));
    assert_eq!(TimeZone(0x0A).minutes(), Some(-300));
    let t = TimeZoneAndTime::decode(&[0x62, 0x21, 0x03, 0x41, 0x95, 0x95, 0x80]).unwrap();
    assert_eq!(
        (t.year, t.month, t.day, t.hour, t.minute, t.second),
        (26, 12, 30, 14, 59, 59)
    );
    let n = NetworkName::decode(&[0x90, 0x00, b'O', 0x00, b'N']).unwrap();
    assert_eq!(n.ucs2().unwrap(), "ON");
    let e = EmergencyNumberList::decode(&[0x03, 0x01, 0x11, 0xF2]).unwrap();
    assert_eq!((e.0[0].category, e.0[0].digits.as_str()), (1, "112"));
    assert_eq!(e.to_value().unwrap(), [0x03, 0x01, 0x11, 0xF2]);
}

#[test]
fn transport_elements() {
    // figures 9.11.3.39.2 to .4: one entry of type 1 (N1 SM information) with PDU session ID (IEI 12) 5
    let value = [0x01, 0x00, 0x06, 0x11, 0x12, 0x01, 0x05, 0x2E, 0x01];
    let entry = PayloadEntry {
        payload_type: 1,
        optional: vec![(0x12, vec![5])],
        contents: vec![0x2E, 0x01],
    };
    assert_eq!(
        PayloadContainer(value.to_vec()).entries().unwrap(),
        vec![entry.clone()]
    );
    assert_eq!(PayloadContainer::from_entries(&[entry]).unwrap().0, value);
    check(&[0x05, 0x1A], ReactivationResultErrorCause(vec![(5, 26)]));
    check(
        &[0x32],
        TruncatedStmsiConfiguration {
            amf_set_id_bits: 3,
            amf_pointer_bits: 2,
        },
    );
}

#[test]
fn extended_emergency_numbers() {
    use nas_common::info::ExtendedEmergencyNumberList;
    let value = [0x01, 0x02, 0x11, 0xF2, 0x03, b'g', b'a', b's'];
    let list = ExtendedEmergencyNumberList::decode(&value).unwrap();
    assert!(list.only_in_this_country);
    assert_eq!(
        (
            list.numbers[0].digits.as_str(),
            list.numbers[0].sub_services.as_slice()
        ),
        ("112", &b"gas"[..])
    );
    assert_eq!(list.to_value().unwrap(), value);
}

#[test]
fn qos_rules_and_flows() {
    use nas_common::bitrate::{BitRate, unit_bps};
    use nas_common::tft::Component;
    // figure 9.11.4.13.2: rule 1, create new, default, one bidirectional match-all filter, precedence 255, QFI 1
    let rules = QosRules::decode(&[0x01, 0x00, 0x06, 0x31, 0x31, 0x01, 0x01, 0xFF, 0x01]).unwrap();
    assert_eq!(
        (
            rules.0[0].identifier,
            rules.0[0].operation,
            rules.0[0].default_rule
        ),
        (1, RuleOperation::Create, true)
    );
    assert_eq!(rules.0[0].precedence, Some(255));
    assert_eq!(rules.0[0].segregation_qfi, Some((false, 1)));
    let RuleFilters::Filters(f) = &rules.0[0].filters else {
        panic!("filters")
    };
    assert_eq!(
        (f[0].direction, f[0].identifier, f[0].components.clone()),
        (3, 1, vec![Component::MatchAll])
    );
    assert_eq!(
        rules.to_value().unwrap(),
        [0x01, 0x00, 0x06, 0x31, 0x31, 0x01, 0x01, 0xFF, 0x01]
    );
    // delete the rule: length 1
    check(
        &[0x02, 0x00, 0x01, 0x40],
        QosRules(vec![QosRule {
            identifier: 2,
            operation: RuleOperation::Delete,
            default_rule: false,
            filters: RuleFilters::Filters(vec![]),
            precedence: None,
            segregation_qfi: None,
        }]),
    );
    // figure 9.11.4.12.2: QFI 9, create, E bit, 5QI 9 and GFBR uplink 100 Mbps (unit 6 = 1 Mbps)
    check(
        &[
            0x09, 0x20, 0x42, 0x01, 0x01, 0x09, 0x02, 0x03, 0x06, 0x00, 0x64,
        ],
        QosFlowDescriptions(vec![QosFlowDescription {
            qfi: 9,
            operation: 1,
            e_bit: true,
            parameters: vec![
                FlowParameter::FiveQi(9),
                FlowParameter::GfbrUplink(BitRate {
                    unit: 6,
                    value: 100,
                }),
            ],
        }]),
    );
    check(
        &[0x06, 0x00, 0x64, 0x06, 0x00, 0x32],
        SessionAmbr {
            downlink: BitRate {
                unit: 6,
                value: 100,
            },
            uplink: BitRate { unit: 6, value: 50 },
        },
    );
    assert_eq!(unit_bps(1), Some(1_000));
    assert_eq!(unit_bps(5), Some(256_000));
    assert_eq!(unit_bps(6), Some(1_000_000));
    assert_eq!(unit_bps(11), Some(1_000_000_000));
    assert_eq!(unit_bps(0), None);
    assert_eq!(
        BitRate::from_bps(100_000_000),
        BitRate {
            unit: 2,
            value: 25000
        }
    );
}

#[test]
fn session_elements() {
    use std::net::Ipv4Addr;
    check(
        &[0x01, 10, 45, 0, 2],
        PduAddress {
            ipv4: Some(Ipv4Addr::new(10, 45, 0, 2)),
            ipv6_interface_identifier: None,
            smf_link_local: None,
        },
    );
    check(
        &[0x03, 1, 2, 3, 4, 5, 6, 7, 8, 10, 45, 0, 2],
        PduAddress {
            ipv4: Some(Ipv4Addr::new(10, 45, 0, 2)),
            ipv6_interface_identifier: Some([1, 2, 3, 4, 5, 6, 7, 8]),
            smf_link_local: None,
        },
    );
    check(&[0x04, 0x00], MaximumPacketFilters(32));
    check(
        &[0xFF, 0xFF],
        IntegrityMaximumDataRate {
            uplink: 255,
            downlink: 255,
        },
    );
    let c = FivegsmCapability::decode(&[0x09]).unwrap();
    assert!(c.has(FivegsmCapability::RQOS));
    assert_eq!(c.atsss_st(), 1);
}

#[test]
fn ue_policy_section_management() {
    use nas_5gs_ie::UePolicySectionManagementList as List;
    use nas_wire::IeValue;
    // figures D.6.2.3 to D.6.2.7: sublist of PLMN 001/01; instruction for UPSC 5 with one URSP part of two octets
    let octets = [
        0x00, 0x0E, 0x00, 0xF1, 0x10, 0x00, 0x07, 0x00, 0x05, 0x00, 0x03, 0x01, 0xAA, 0xBB,
    ];
    let v = List::decode(&octets);
    assert!(
        v.is_err(),
        "sublist length counts the PLMN and the instructions"
    );
    let octets = [
        0x00, 0x0C, 0x00, 0xF1, 0x10, 0x00, 0x07, 0x00, 0x05, 0x00, 0x03, 0x01, 0xAA, 0xBB,
    ];
    let v = List::decode(&octets).unwrap();
    assert_eq!(v.0[0].instructions[0].upsc, 5);
    assert_eq!(v.0[0].instructions[0].parts[0].part_type, 1);
    assert_eq!(v.to_value().unwrap(), octets);
}

#[test]
fn upsi_list_and_vps_ursp_configuration() {
    use nas_5gs_ie::policy::NetworkDescriptor;
    use nas_5gs_ie::{UpsiList, VpsUrspConfiguration};
    use nas_wire::IeValue;
    let octets = [0x00, 0x07, 0x00, 0xF1, 0x10, 0x00, 0x01, 0x00, 0x02];
    let v = UpsiList::decode(&octets).unwrap();
    assert_eq!(v.0[0].upscs, [1, 2]);
    assert_eq!(v.to_value().unwrap(), octets);
    // figures D.6.8.7 to D.6.8.9: full list; tuple 9 for the MCCs 234, 310 and 001
    let octets = [
        0x02, 0x00, 0x0B, 0x09, 0x01, 0x02, 0x03, 0x32, 0x04, 0x13, 0x00, 0x01, 0x00, 0x07,
    ];
    let v = VpsUrspConfiguration::decode(&octets).unwrap();
    assert_eq!(
        v.tuples[0].networks[0],
        NetworkDescriptor::Mccs(vec![[2, 3, 4], [3, 1, 0], [0, 0, 1]])
    );
    assert_eq!(v.tuples[0].upscs, [7]);
    assert_eq!(v.to_value().unwrap(), octets);
}

#[test]
fn mapped_and_alternative_nssai() {
    use nas_5gs_ie::{AlternativeNssai, MappedNssai};
    use nas_wire::IeValue;
    // figures 9.11.3.31B.2 and 9.11.3.97.2
    let octets = [0x01, 0x01, 0x04, 0x02, 0xAA, 0xBB, 0xCC];
    let v = MappedNssai::decode(&octets).unwrap();
    assert_eq!(v.0[1].sd, Some([0xAA, 0xBB, 0xCC]));
    assert_eq!(v.to_value().unwrap(), octets);
    let octets = [0x01, 0x01, 0x01, 0x02];
    assert_eq!(
        AlternativeNssai::decode(&octets)
            .unwrap()
            .to_value()
            .unwrap(),
        octets
    );
}

#[test]
fn access_categories_rejected_slices_and_cag() {
    use nas_5gs_ie::{AccessCategoryDefinitions, CagInformationList, ExtendedRejectedNssai};
    use nas_wire::IeValue;
    // figure 9.11.3.38.2: category 33 for the DNN "a" (in labels), with standardized access category 7
    let octets = [0x09, 0x05, 0x81, 0x05, 0x00, 0x01, 0x02, 0x01, 0x61, 0x07];
    let v = AccessCategoryDefinitions::decode(&octets).unwrap();
    assert_eq!((v.0[0].number, v.0[0].standardized), (33, Some(7)));
    assert_eq!(v.to_value().unwrap(), octets);
    // figures 9.11.3.75.3 and 9.11.3.75.4: one entry with a back-off timer, SST 1 and SD
    let octets = [0x10, 0x21, 0x43, 0x01, 0x00, 0x00, 0x05];
    let v = ExtendedRejectedNssai::decode(&octets).unwrap();
    assert_eq!((v.0[0].back_off, v.0[0].entries[0].cause), (Some(0x21), 3));
    assert_eq!(v.to_value().unwrap(), octets);
    // figure 9.11.3.18A.2: PLMN 001/01, CAG cells only, one CAG-ID
    let octets = [0x08, 0x00, 0xF1, 0x10, 0x01, 0x00, 0x00, 0x00, 0x07];
    let v = CagInformationList::decode(&octets).unwrap();
    assert!(v.0[0].cag_only());
    assert_eq!(v.0[0].cag_ids, [7]);
    assert_eq!(v.to_value().unwrap(), octets);
}
