//! The examples of the README. Run with `cargo run -p onwai-nas --example usage`.

use onwai_nas::nas_5gs::{self, Body, Message, Outcome, msg::RegistrationRequest};
use onwai_nas::nas_5gs_ie::{FivegsMobileIdentity, FivegsRegistrationType, NasKeySetIdentifier};
use onwai_nas::{Direction, IeValue, Pdu, decode, nested};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // build a message: a SUCI with the null protection scheme for IMSI 001-01-012345
    let identity = FivegsMobileIdentity::decode(&[
        0x01, 0x00, 0xF1, 0x10, 0x21, 0xF3, 0x00, 0x00, 0x10, 0x32, 0x54,
    ])?;
    let request = RegistrationRequest::new(
        FivegsRegistrationType {
            follow_on_request: true,
            value: 1,
        },
        NasKeySetIdentifier {
            mapped: false,
            ksi: 7,
        },
        identity,
    );
    let wire = Message::mm(request).encode()?;

    // decode: 4G or 5G, plain or protected
    match decode(&wire, Direction::Uplink)? {
        Pdu::FiveGs(d) => println!("{}: {:?}", d.message.body.name(), d.findings),
        Pdu::Eps(d) => println!("{}: {:?}", d.message.body.name(), d.findings),
        other => println!("security protected: {other:?}"),
    }

    // receive as clause 7 of TS 24.501 says
    match nas_5gs::receive(&wire, Direction::Uplink) {
        Outcome::Accept(d) => {
            if let Body::RegistrationRequest(r) = &d.message.body {
                println!("registration type {}", r.fivegs_registration_type.value);
            }
        }
        Outcome::Ignore(why) => println!("ignored: {why:?}"),
        Outcome::Reject(r) => println!("cause {}, answer with {:?}", r.cause, r.reply),
    }

    // messages carried inside a message
    let pdu = decode(&wire, Direction::Uplink)?;
    for n in nested(&pdu, Direction::Uplink) {
        println!("{}: {:?}", n.place, n.message);
    }
    Ok(())
}
