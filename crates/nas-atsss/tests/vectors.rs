//! Vectors written from the figures of TS 24.193 clause 6.

use nas_atsss::container::*;
use nas_atsss::pco::AtsssRequest;
use nas_atsss::pmfp::{Body, Message};
use nas_common::traffic::TrafficComponent;
use nas_wire::IeValue;

#[test]
fn a_rule_that_balances_the_load() {
    // figures 6.1.2-2 and 6.1.3.2-2: rules parameter; rule 1, add, precedence 1, match-all, ATSSS-LL, load balancing 50/50
    let octets = [
        0x01, 0x00, 0x0C, 0x00, 0x0A, 0x01, 0x01, 0x01, 0x00, 0x01, 0x01, 0x03, 0x03, 0x03, 0x06,
    ];
    let c = AtsssContainer::decode(&octets).unwrap();
    let Parameter::Rules(rules) = &c.0[0] else {
        panic!("{c:?}")
    };
    let body = rules[0].contents.as_ref().unwrap();
    assert_eq!(body.traffic_descriptor, vec![TrafficComponent::MatchAll]);
    assert_eq!(
        body.access_selection.functionality,
        SteeringFunctionality::ATSSS_LL
    );
    assert_eq!(body.access_selection.mode, SteeringMode::LOAD_BALANCING);
    assert_eq!(body.access_selection.information, Some(6));
    assert_eq!(c.to_value().unwrap(), octets);
}

#[test]
fn what_cannot_be_decoded_is_kept() {
    let octets = [0x09, 0x00, 0x01, 0xAA, 0x02, 0x00, 0x01, 0xBB];
    let c = AtsssContainer::decode(&octets).unwrap();
    assert!(matches!(c.0[0], Parameter::Raw { identifier: 9, .. }));
    assert!(matches!(c.0[1], Parameter::Raw { identifier: 2, .. }));
    assert_eq!(c.to_value().unwrap(), octets);
}

#[test]
fn measurement_assistance_and_capability() {
    // IPv4 10.0.0.1, ports 8080 and 8081, report availability
    let octets = [1, 10, 0, 0, 1, 0x1F, 0x90, 0x1F, 0x91, 0x01];
    let m = IpMeasurementAssistance::decode_ip(&octets).unwrap();
    assert_eq!(
        (
            m.default.tgpp,
            m.default.non_3gpp,
            m.report_access_availability
        ),
        (8080, 8081, true)
    );
    let mut w = nas_wire::Writer::new();
    m.encode(&mut w).unwrap();
    assert_eq!(w.into_vec(), octets);
    let r = AtsssRequest::decode(&[0x43, 0x04]).unwrap();
    assert_eq!(
        (r.atsss_st(), r.mptcp(), r.mpquic_udp(), r.rules_via_eps()),
        (3, true, false, true)
    );
}

#[test]
fn pmfp_messages() {
    for (octets, body) in [
        (
            vec![0x01, 0x00, 0x05, 0x07],
            Body::EchoRequest {
                request_identity: 7,
                padding: None,
            },
        ),
        (
            vec![0x03, 0x80, 0x00, 0x03],
            Body::AccessReport { availability: 3 },
        ),
        (
            vec![0x08, 0x00, 0x01, 0, 0, 0, 9, 0xA1],
            Body::PlrReportResponse {
                counting_result: 9,
                restart_counting: Some(true),
            },
        ),
        (
            vec![0x0D, 0x00, 0x01, 0xB1],
            Body::TdsRequest {
                traffic_type: Some(1),
            },
        ),
    ] {
        let m = Message::decode(&octets).unwrap();
        assert_eq!(m.body, body);
        assert_eq!(m.encode().unwrap(), octets);
    }
}
