//! No octets make an SMS decoder panic, and what decodes can be written and read again.

use nas_containers::sms::cp::CpMessage;
use nas_containers::sms::rp::RpMessage;
use nas_containers::sms::tpdu::{Context, Tpdu};
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8192))]

    #[test]
    fn arbitrary_octets(bytes in prop::collection::vec(any::<u8>(), 0..60), from_centre in any::<bool>(), in_error in any::<bool>()) {
        if let Ok(m) = CpMessage::decode(&bytes) {
            prop_assert_eq!(CpMessage::decode(&m.encode().unwrap()).unwrap(), m);
        }
        if let Ok(m) = RpMessage::decode(&bytes) {
            prop_assert_eq!(RpMessage::decode(&m.encode().unwrap()).unwrap(), m);
        }
        let context = Context { from_centre, in_error };
        if let Ok(m) = Tpdu::decode(&bytes, context) {
            if let nas_containers::sms::tpdu::Body::Deliver { user_data, data_coding_scheme, .. } = &m.body {
                let _ = (user_data.header(), user_data.text(*data_coding_scheme, m.has_header()));
            }
            let written = m.encode().unwrap();
            prop_assert_eq!(Tpdu::decode(&written, context).unwrap(), m);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn arbitrary_shapes(octets in prop::collection::vec(any::<u8>(), 0..100)) {
        if let Ok(shape) = nas_containers::geo::Shape::decode(&octets) {
            let written = shape.encode().unwrap();
            prop_assert_eq!(nas_containers::geo::Shape::decode(&written).unwrap(), shape);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn arbitrary_tsn(kind in 1u8..7, port in any::<bool>(), body in prop::collection::vec(any::<u8>(), 0..60)) {
        use nas_containers::tsn::{Message, Service};
        let service = if port { Service::Port } else { Service::UserPlaneNode };
        let mut octets = vec![kind];
        octets.extend(&body);
        if let Ok(message) = Message::decode(service, &octets) {
            let written = message.encode(service).unwrap();
            prop_assert_eq!(Message::decode(service, &written).unwrap(), message);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn arbitrary_supplementary_services(octets in prop::collection::vec(any::<u8>(), 0..80)) {
        use nas_containers::ss::{Message, components};
        if let Ok(message) = Message::decode(&octets) {
            let written = message.encode().unwrap();
            prop_assert_eq!(Message::decode(&written).unwrap(), message);
        }
        if let Ok(list) = components(&octets) {
            for component in list {
                // a rebuilt component can exceed what was read only in its length forms
                if let Ok(built) = component.encode() {
                    prop_assert_eq!(components(&built).unwrap(), vec![component]);
                }
            }
        }
    }
}
