#![cfg(feature = "security")]

use onwai_nas::sec_nas::{Connection, HeaderType, Keys, Role};
use onwai_nas::{Generation, Pdu, Session};
use sec_ciphers::{CipherAlg, IntegrityAlg};
use sec_core::Key128;

fn keys() -> Keys {
    Keys {
        int_key: Key128::new([1; 16]),
        enc_key: Key128::new([2; 16]),
        int_alg: IntegrityAlg::Aes,
        enc_alg: CipherAlg::Aes,
    }
}

#[test]
fn a_message_protected_by_one_end_is_opened_by_the_other() {
    for generation in [Generation::FiveGs, Generation::Eps] {
        let mut ue = Session::new(generation, Role::Ue, keys(), Connection::ThreeGpp);
        let mut network = Session::new(generation, Role::Network, keys(), Connection::ThreeGpp);
        let plain: &[u8] = match generation {
            Generation::FiveGs => &[0x7E, 0x00, 0x64, 96],
            Generation::Eps => &[0x07, 0x60, 96],
        };
        let wire = ue
            .protect(HeaderType::IntegrityProtectedAndCiphered, plain)
            .unwrap();
        assert!(matches!(
            onwai_nas::decode(&wire, network.receive_direction()),
            Ok(Pdu::Protected(_))
        ));
        let opened = network.open(&wire).unwrap();
        assert_eq!(opened.bytes, plain);
        assert!(opened.message.is_ok());
        // the same COUNT is not accepted twice
        assert!(network.open(&wire).is_err());
    }
}

#[test]
fn the_eps_only_header_types() {
    let mut ue = Session::new(Generation::Eps, Role::Ue, keys(), Connection::ThreeGpp);
    let mut network = Session::new(Generation::Eps, Role::Network, keys(), Connection::ThreeGpp);

    // CONTROL PLANE SERVICE REQUEST with a NAS message container: only its value is ciphered
    let plain = [0x07, 0x4D, 0x00, 0x67, 0x04, 0x09, 0x01, 0x04, 0x00];
    let wire = ue
        .protect(HeaderType::IntegrityProtectedAndPartiallyCiphered, &plain)
        .unwrap();
    assert_eq!(wire[6..11], plain[..5]);
    assert_ne!(wire[11..], plain[5..]);
    let opened = network.open(&wire).unwrap();
    assert_eq!(opened.bytes, plain);
    assert!(matches!(opened.message, Ok(Pdu::Eps(_))));

    // EMM TRANSPORT: the data container is returned and not read as a message, even if it looks like one
    let data = [0x07, 0x60, 96];
    let wire = ue.protect(HeaderType::EmmTransport, &data).unwrap();
    let opened = network.open(&wire).unwrap();
    assert_eq!(opened.bytes, data);
    assert_eq!(opened.message, Err(onwai_nas::Error::DataContainer));
}
