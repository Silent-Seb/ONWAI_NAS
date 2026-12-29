//! No octets make a decoder panic; a decoded container is written back as received.

use nas_atsss::container::{
    AtsssContainer, EthernetMeasurementAssistance, IpMeasurementAssistance,
};
use nas_atsss::pmfp::Message;
use nas_wire::IeValue;
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn arbitrary_octets(bytes in prop::collection::vec(any::<u8>(), 0..100), id in 0u8..6) {
        let _ = IpMeasurementAssistance::decode_ip(&bytes);
        let _ = EthernetMeasurementAssistance::decode_ethernet(&bytes);
        let _ = Message::decode(&bytes);
        let mut container = vec![id];
        container.extend(u16::try_from(bytes.len()).unwrap().to_be_bytes());
        container.extend(&bytes);
        let decoded = AtsssContainer::decode(&container).unwrap();
        let written = decoded.to_value().unwrap();
        prop_assert_eq!(AtsssContainer::decode(&written).unwrap(), decoded);
    }
}
