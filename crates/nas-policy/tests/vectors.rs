//! Vectors written from the figures of TS 24.526 clause 5.2.

use nas_common::traffic::TrafficComponent;
use nas_policy::ursp::*;

#[test]
fn a_default_rule_and_one_for_a_port() {
    let octets = [
        // rule: precedence 255, match-all; one descriptor: precedence 1, SSC mode 1, DNN "a", multi-access preference
        0x00, 0x13, 0xFF, 0x00, 0x01, 0x01, 0x00, 0x0C, 0x00, 0x0A, 0x01, 0x00, 0x07, 0x01, 0x01,
        0x04, 0x02, 0x01, 0x61, 0x11, 0x01,
        // rule: precedence 1, remote port 443; descriptor with an S-NSSAI of SST 1 and a NR cell
        0x00, 0x1C, 0x01, 0x00, 0x03, 0x50, 0x01, 0xBB, 0x00, 0x14, 0x00, 0x12, 0x02, 0x00, 0x0F,
        0x02, 0x01, 0x01, 0x40, 0x0A, 0x02, 0x01, 1, 2, 3, 4, 5, 6, 7, 8,
    ];
    let ursp = Ursp::decode(&octets).unwrap();
    assert_eq!(
        ursp.0[0].traffic_descriptor,
        vec![TrafficComponent::MatchAll]
    );
    assert!(ursp.0[0].reports_enforcement());
    assert_eq!(
        ursp.0[0].route_selection_descriptors[0].components[2],
        RouteComponent::MultiAccessPreference
    );
    assert!(matches!(
        ursp.0[1].route_selection_descriptors[0].components[1],
        RouteComponent::LocationCriteria(ref a) if a[0] == LocationArea::NrCells(vec![[1, 2, 3, 4, 5, 6, 7, 8]])
    ));
    assert_eq!(ursp.encode().unwrap(), octets);
}
