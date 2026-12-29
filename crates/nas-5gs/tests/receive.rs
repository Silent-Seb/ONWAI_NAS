//! The receive rules of TS 24.501 clause 7.

use nas_5gs::{Direction, Finding, Ignored, Outcome, Reason, receive};

fn reply(outcome: Outcome) -> (u8, Vec<u8>) {
    let Outcome::Reject(r) = outcome else {
        panic!("not rejected: {outcome:?}")
    };
    (r.cause, r.reply.expect("reply").encode().unwrap())
}

#[test]
fn too_short_and_foreign_messages_are_ignored() {
    assert_eq!(
        receive(&[0x7E, 0x00], Direction::Uplink),
        Outcome::Ignore(Ignored::TooShort)
    );
    assert_eq!(
        receive(&[0x07, 0x00, 0x41], Direction::Uplink),
        Outcome::Ignore(Ignored::Discriminator(0x07))
    );
    assert_eq!(
        receive(&[0x7E, 0x02, 0, 0], Direction::Uplink),
        Outcome::Ignore(Ignored::Protected)
    );
}

#[test]
fn unknown_message_type_is_answered_with_cause_97() {
    assert_eq!(
        reply(receive(&[0x7E, 0x00, 0xFE], Direction::Uplink)),
        (97, vec![0x7E, 0x00, 0x64, 97])
    );
    // a type of the other direction is unknown (note of clause 7.4)
    assert_eq!(reply(receive(&[0x7E, 0x00, 0x42], Direction::Uplink)).0, 97);
    assert_eq!(
        reply(receive(&[0x2E, 5, 1, 0xFE], Direction::Uplink)),
        (97, vec![0x2E, 5, 1, 0xD6, 97])
    );
}

#[test]
fn invalid_mandatory_information_is_answered_as_clause_7_5_says() {
    // 5GMM: 5GMM STATUS
    assert_eq!(
        reply(receive(&[0x7E, 0x00, 0x56], Direction::Downlink)),
        (96, vec![0x7E, 0x00, 0x64, 96])
    );
    // PDU session establishment request without its integrity protection maximum data rate: establishment reject
    assert_eq!(
        reply(receive(&[0x2E, 5, 1, 0xC1], Direction::Uplink)),
        (96, vec![0x2E, 5, 1, 0xC3, 96])
    );
    // release command without cause: release complete with cause
    assert_eq!(
        reply(receive(&[0x2E, 5, 1, 0xD3], Direction::Downlink)),
        (96, vec![0x2E, 5, 1, 0xD4, 0x59, 96])
    );
}

#[test]
fn identities_are_checked() {
    let establish = |psi, pti| receive(&[0x2E, psi, pti, 0xC1, 0xFF, 0xFF], Direction::Uplink);
    assert!(matches!(establish(5, 1), Outcome::Accept(_)));
    assert_eq!(establish(5, 255), Outcome::Ignore(Ignored::ReservedPti));
    assert_eq!(reply(establish(5, 0)).0, 81);
    assert_eq!(
        establish(0, 1),
        Outcome::Ignore(Ignored::PduSessionIdentity)
    );
    // release request with an unassigned PDU session identity: release reject with #43
    assert_eq!(
        reply(receive(&[0x2E, 0, 1, 0xD1], Direction::Uplink)),
        (43, vec![0x2E, 0, 1, 0xD2, 43])
    );
}

#[test]
fn conditional_elements_of_the_nas_transport() {
    // UL NAS TRANSPORT of N1 SM information: the PDU session ID is required
    let without = [0x7E, 0x00, 0x67, 0x01, 0x00, 0x01, 0xAA];
    let Outcome::Reject(r) = receive(&without, Direction::Uplink) else {
        panic!()
    };
    assert_eq!(
        (r.cause, r.reason),
        (
            100,
            Reason::ConditionalIe {
                name: "PDU session ID"
            }
        )
    );
    let with = [0x7E, 0x00, 0x67, 0x01, 0x00, 0x01, 0xAA, 0x12, 0x05];
    assert!(matches!(
        receive(&with, Direction::Uplink),
        Outcome::Accept(_)
    ));
    // of an SMS: it must not be there
    let sms = [0x7E, 0x00, 0x67, 0x02, 0x00, 0x01, 0xAA, 0x12, 0x05];
    assert_eq!(reply(receive(&sms, Direction::Uplink)).0, 100);
}

#[test]
fn comprehension_required_and_unknown_elements() {
    let transport = |extra: &[u8]| {
        let mut bytes = vec![0x7E, 0x00, 0x67, 0x02, 0x00, 0x01, 0xAA];
        bytes.extend_from_slice(extra);
        receive(&bytes, Direction::Uplink)
    };
    let Outcome::Accept(d) = transport(&[0x5F, 0x01, 0x00]) else {
        panic!()
    };
    assert_eq!(d.findings, vec![Finding::UnknownIe { iei: 0x5F }]);
    assert_eq!(reply(transport(&[0x0F, 0x01, 0x00])).0, 96);
}
