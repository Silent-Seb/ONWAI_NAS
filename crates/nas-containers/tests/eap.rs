#![cfg(feature = "eap")]

use nas_containers::eap::Eap;

#[test]
fn an_eap_success_from_the_eap_message_element() {
    // RFC 3748: code 3, identifier 1, length 4
    let octets = [0x03, 0x01, 0x00, 0x04];
    assert_eq!(Eap::parse(&octets).unwrap().encode().unwrap(), octets);
}
