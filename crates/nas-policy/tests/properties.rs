//! No octets make the URSP decoder panic, and what decodes can be written and read again.

use nas_policy::andsp::Andsp;
use nas_policy::ursp::Ursp;
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn arbitrary_rules(body in prop::collection::vec(any::<u8>(), 0..80)) {
        let mut rule = u16::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        rule.extend(&body);
        if let Ok(ursp) = Ursp::decode(&rule) {
            let written = ursp.encode().unwrap();
            prop_assert_eq!(Ursp::decode(&written).unwrap(), ursp);
        }
    }

    #[test]
    fn arbitrary_andsp(kind in 0u8..4, body in prop::collection::vec(any::<u8>(), 0..80)) {
        let mut info = vec![kind];
        info.extend(u16::try_from(body.len()).unwrap().to_be_bytes());
        info.extend(&body);
        for octets in [&info, &body] {
            if let Ok(andsp) = Andsp::decode(octets) {
                let written = andsp.encode().unwrap();
                prop_assert_eq!(&written, octets);
            }
        }
    }
}
