//! The receive rules of TS 24.301 clause 7.

use nas_eps::{Direction, Ignored, Outcome, Reason, receive};

fn reply(outcome: Outcome) -> (u8, Vec<u8>) {
    let Outcome::Reject(r) = outcome else {
        panic!("not rejected: {outcome:?}")
    };
    (r.cause, r.reply.expect("reply").encode().unwrap())
}

#[test]
fn too_short_and_foreign_messages() {
    assert_eq!(
        receive(&[0x07], Direction::Uplink),
        Outcome::Ignore(Ignored::TooShort)
    );
    assert_eq!(
        receive(&[0x05, 0x41], Direction::Uplink),
        Outcome::Ignore(Ignored::Discriminator(5))
    );
    // a security header, and the SERVICE REQUEST (security header type 12)
    assert_eq!(
        receive(&[0x27, 0, 0], Direction::Uplink),
        Outcome::Ignore(Ignored::Protected)
    );
    assert_eq!(
        receive(&[0xC7, 0x01, 0x02, 0x03], Direction::Uplink),
        Outcome::Ignore(Ignored::Protected)
    );
}

#[test]
fn unknown_and_invalid() {
    assert_eq!(
        reply(receive(&[0x07, 0xFE], Direction::Uplink)),
        (97, vec![0x07, 0x60, 97])
    );
    // ATTACH REQUEST with nothing in it: EMM STATUS
    assert_eq!(reply(receive(&[0x07, 0x41], Direction::Uplink)).0, 96);
    // PDN CONNECTIVITY REQUEST without its PDN type octet: reject
    assert_eq!(
        reply(receive(&[0x02, 0x01, 0xD0], Direction::Uplink)),
        (96, vec![0x02, 0x01, 0xD1, 96])
    );
}

#[test]
fn transaction_and_bearer_identities() {
    let connect = |ebi: u8, pti| receive(&[ebi << 4 | 0x02, pti, 0xD0, 0x11], Direction::Uplink);
    assert!(matches!(connect(0, 1), Outcome::Accept(_)));
    assert_eq!(reply(connect(0, 0)), (81, vec![0x02, 0x00, 0xD1, 81]));
    assert_eq!(reply(connect(0, 255)).0, 81);
    assert_eq!(reply(connect(5, 1)), (43, vec![0x02, 0x01, 0xD1, 43]));
    // DEACTIVATE EPS BEARER CONTEXT REQUEST for an unassigned identity: accept
    assert_eq!(
        reply(receive(&[0x02, 0x00, 0xCD, 36], Direction::Downlink)).1,
        [0x02, 0x00, 0xCE]
    );
}

#[test]
fn conditional_elements() {
    // SERVICE REJECT with cause #39 requires the T3442 value (IEI 5B)
    let Outcome::Reject(r) = receive(&[0x07, 0x4E, 39], Direction::Downlink) else {
        panic!()
    };
    assert_eq!(
        (r.cause, r.reason),
        (
            100,
            Reason::ConditionalIe {
                name: "T3442 value"
            }
        )
    );
    assert!(matches!(
        receive(&[0x07, 0x4E, 39, 0x5B, 0x21], Direction::Downlink),
        Outcome::Accept(_)
    ));
}

#[test]
fn csfb_response_goes_with_one_service_type_only() {
    // EXTENDED SERVICE REQUEST: service type in bits 1 to 4, KSI 0, M-TMSI; the CSFB response has IEI B-, value 1 "accepted"
    let request = |service_type: u8, csfb: &[u8]| {
        let mut bytes = vec![0x07, 0x4C, service_type, 0x05, 0xF4, 1, 2, 3, 4];
        bytes.extend_from_slice(csfb);
        receive(&bytes, Direction::Uplink)
    };
    // mobile terminating CS fallback or 1xCS fallback: the UE includes it for the former and not for the latter
    assert!(matches!(request(1, &[]), Outcome::Accept(_)));
    assert!(matches!(request(1, &[0xB1]), Outcome::Accept(_)));
    // mobile originating CS fallback: it is not to be included
    assert!(matches!(request(0, &[]), Outcome::Accept(_)));
    assert_eq!(reply(request(0, &[0xB1])).0, 100);
}
