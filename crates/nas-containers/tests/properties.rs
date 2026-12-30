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
