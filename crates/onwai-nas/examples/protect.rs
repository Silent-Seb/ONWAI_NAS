//! The security example of the README. Run with `cargo run -p onwai-nas --features security --example protect`.

use onwai_nas::sec_nas::{Connection, HeaderType, Keys, Role};
use onwai_nas::{Generation, Session};
use sec_ciphers::{CipherAlg, IntegrityAlg};
use sec_core::Key128;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // keys come from the key hierarchy (ONWAI_security); these are placeholders
    let keys = || Keys {
        int_key: Key128::new([1; 16]),
        enc_key: Key128::new([2; 16]),
        int_alg: IntegrityAlg::Aes,
        enc_alg: CipherAlg::Aes,
    };
    let mut ue = Session::new(Generation::FiveGs, Role::Ue, keys(), Connection::ThreeGpp);
    let mut amf = Session::new(
        Generation::FiveGs,
        Role::Network,
        keys(),
        Connection::ThreeGpp,
    );

    let plain = [0x7E, 0x00, 0x64, 0x60]; // 5GMM STATUS
    let wire = ue.protect(HeaderType::IntegrityProtectedAndCiphered, &plain)?;
    let opened = amf.open(&wire)?;
    assert_eq!(opened.bytes, plain);
    println!("{:?}", opened.message);
    Ok(())
}
