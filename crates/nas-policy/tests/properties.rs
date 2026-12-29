//! No octets make the URSP decoder panic, and what decodes can be written and read again.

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
}
