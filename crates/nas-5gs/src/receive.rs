//! What a receiver does with the octets of a plain 5GMM or 5GSM message (TS 24.501 clause 7).
//!
//! The checks that need no state are applied. Those that do are the caller's: whether a procedure transaction identity or a
//! PDU session identity is in use (clause 7.3, causes #47 and #43) and whether a message fits the protocol state (cause #98).
//! Semantic errors (cause #95) belong to the procedures.

use nas_5gs_ie::{FivegmmCause, FivegsmCause, PayloadContainerType};
use nas_wire::Reader;
use nas_wire::header::EPD_5GSM;

use crate::{Body, DecodeError, Decoded, Direction, Finding, Header, Message, decode, msg};

const UNASSIGNED_PTI: u8 = 0;
const RESERVED_PTI: u8 = 255;

/// The result of receiving a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The message is to be processed; the findings say what was ignored in it.
    Accept(Decoded),
    /// The message is to be ignored.
    Ignore(Ignored),
    /// The message is not to be processed and clause 7 calls for a reaction. "Should" and "may" reactions of the network are
    /// included; the network may choose to treat some messages instead.
    Reject(Rejection),
}

/// Why a message is ignored without an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ignored {
    /// Too short to hold a message type (clause 7.2.1).
    TooShort,
    /// Not a 5GMM or 5GSM extended protocol discriminator.
    Discriminator(u8),
    /// Security protected: remove the protection first.
    Protected,
    /// The PTI is the reserved value 255 (clause 7.3.1).
    ReservedPti,
    /// A network answer with no PTI assigned (clause 7.3.1, UE item e).
    UnassignedPti,
    /// A PDU session identity that is not assigned or is reserved (clause 7.3.2).
    PduSessionIdentity,
    /// A 5GSM STATUS that is itself unusable: no status message answers a status message.
    UnusableStatus,
}

/// Why a message is rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    /// Clause 7.4.
    UnknownMessageType { message_type: u8 },
    /// Clause 7.5.
    InvalidMandatory(DecodeError),
    /// Clause 7.7.2.
    ConditionalIe { name: &'static str },
    /// Clause 7.3.1.
    Pti,
    /// Clause 7.3.2.
    PduSessionIdentity,
}

/// A rejected message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    pub reason: Reason,
    /// The 5GMM or 5GSM cause value.
    pub cause: u8,
    /// The message clause 7 has the receiver answer with.
    pub reply: Option<Message>,
}

fn mm_status(cause: u8) -> Message {
    Message::mm(msg::FivegmmStatus::new(FivegmmCause(cause)))
}

fn sm_status(pdu_session_id: u8, pti: u8, cause: u8) -> Message {
    Message::sm(
        pdu_session_id,
        pti,
        msg::FivegsmStatus::new(FivegsmCause(cause)),
    )
}

/// The answer to an unusable 5GSM message (clause 7.5.3), else a 5GSM STATUS.
fn sm_invalid_mandatory(message_type: u8, direction: Direction, psi: u8, pti: u8) -> Message {
    let cause = FivegsmCause(96);
    let body: Option<Body> = match (direction, message_type) {
        (Direction::Uplink, msg::PduSessionEstablishmentRequest::TYPE) => {
            Some(msg::PduSessionEstablishmentReject::new(cause).into())
        }
        (Direction::Uplink, msg::PduSessionModificationRequest::TYPE) => {
            Some(msg::PduSessionModificationReject::new(cause).into())
        }
        (Direction::Uplink, msg::PduSessionReleaseRequest::TYPE) => {
            Some(msg::PduSessionReleaseReject::new(cause).into())
        }
        (Direction::Downlink, msg::PduSessionEstablishmentAccept::TYPE) => {
            let mut release = msg::PduSessionReleaseRequest::new();
            release.fivegsm_cause = Some(cause);
            Some(release.into())
        }
        (Direction::Downlink, msg::PduSessionReleaseCommand::TYPE) => {
            let mut complete = msg::PduSessionReleaseComplete::new();
            complete.fivegsm_cause = Some(cause);
            Some(complete.into())
        }
        _ => None,
    };
    body.map_or_else(
        || sm_status(psi, pti, 96),
        |body| Message::sm(psi, pti, body),
    )
}

fn rejected(reason: Reason, cause: u8, reply: Option<Message>) -> Outcome {
    Outcome::Reject(Rejection {
        reason,
        cause,
        reply,
    })
}

/// The identity checks of clause 7.3 that need no state.
fn identities(message_type: u8, direction: Direction, psi: u8, pti: u8) -> Option<Outcome> {
    use msg as sm;
    if pti == RESERVED_PTI {
        return Some(Outcome::Ignore(Ignored::ReservedPti));
    }
    let uplink = direction == Direction::Uplink;
    if !(1..=15).contains(&psi) {
        let cause = FivegsmCause(43);
        let reject: Option<Body> = match message_type {
            sm::PduSessionModificationRequest::TYPE if uplink => {
                Some(sm::PduSessionModificationReject::new(cause).into())
            }
            sm::PduSessionReleaseRequest::TYPE if uplink => {
                Some(sm::PduSessionReleaseReject::new(cause).into())
            }
            _ => None,
        };
        return Some(match reject {
            Some(body) => rejected(
                Reason::PduSessionIdentity,
                43,
                Some(Message::sm(psi, pti, body)),
            ),
            None => Outcome::Ignore(Ignored::PduSessionIdentity),
        });
    }
    let invalid_pti = match message_type {
        sm::PduSessionEstablishmentRequest::TYPE
        | sm::PduSessionModificationRequest::TYPE
        | sm::PduSessionReleaseRequest::TYPE => uplink && pti == UNASSIGNED_PTI,
        sm::PduSessionAuthenticationComplete::TYPE
        | sm::ServiceLevelAuthenticationComplete::TYPE => uplink && pti != UNASSIGNED_PTI,
        sm::PduSessionAuthenticationCommand::TYPE
        | sm::PduSessionAuthenticationResult::TYPE
        | sm::ServiceLevelAuthenticationCommand::TYPE => !uplink && pti != UNASSIGNED_PTI,
        sm::PduSessionEstablishmentAccept::TYPE
        | sm::PduSessionEstablishmentReject::TYPE
        | sm::PduSessionModificationReject::TYPE
        | sm::PduSessionReleaseReject::TYPE
            if !uplink && pti == UNASSIGNED_PTI =>
        {
            return Some(Outcome::Ignore(Ignored::UnassignedPti));
        }
        _ => false,
    };
    invalid_pti.then(|| rejected(Reason::Pti, 81, Some(sm_status(psi, pti, 81))))
}

/// The conditional elements of clause 8: present exactly when the payload container type calls for it (clauses 8.2.10.2, 8.2.11.2
/// and 8.2.30.5). Returns the name of the element in error.
fn conditional(body: &Body, findings: &[Finding]) -> Option<&'static str> {
    const NAME: &str = "PDU session ID";
    let n1_or_ciot = |t: PayloadContainerType| {
        t == PayloadContainerType::N1_SM_INFORMATION || t == PayloadContainerType::CIOT_USER_DATA
    };
    let (required, present) = match body {
        Body::UlNasTransport(m) => (
            n1_or_ciot(m.payload_container_type),
            m.pdu_session_id.is_some(),
        ),
        Body::DlNasTransport(m) => (
            n1_or_ciot(m.payload_container_type),
            m.pdu_session_id.is_some(),
        ),
        Body::ControlPlaneServiceRequest(m) => (
            m.payload_container_type == Some(PayloadContainerType::CIOT_USER_DATA),
            m.pdu_session_id.is_some(),
        ),
        _ => return None,
    };
    let syntax_error = findings
        .iter()
        .any(|f| matches!(f, Finding::Syntax { name: NAME, .. }));
    (required != present || syntax_error).then_some(NAME)
}

/// Receives a plain 5GMM or 5GSM message sent in `direction`.
pub fn receive(bytes: &[u8], direction: Direction) -> Outcome {
    let mut r = Reader::new(bytes);
    // the identities of a 5GSM message, checked before anything else (clause 7.3 precedes 7.4 and 7.5)
    if let Ok([EPD_5GSM, psi, pti, message_type]) = r.array()
        && let Some(outcome) = identities(message_type, direction, psi, pti)
    {
        return outcome;
    }
    match decode(bytes, direction) {
        Ok(decoded) => match conditional(&decoded.message.body, &decoded.findings) {
            None => Outcome::Accept(decoded),
            Some(name) => {
                let reply = match decoded.message.header {
                    Header::Sm {
                        pdu_session_id,
                        pti,
                    } => sm_status(pdu_session_id, pti, 100),
                    _ => mm_status(100),
                };
                rejected(Reason::ConditionalIe { name }, 100, Some(reply))
            }
        },
        Err(DecodeError::TooShort) => Outcome::Ignore(Ignored::TooShort),
        Err(DecodeError::Discriminator(d)) => Outcome::Ignore(Ignored::Discriminator(d)),
        Err(DecodeError::Protected { .. }) => Outcome::Ignore(Ignored::Protected),
        Err(DecodeError::UnknownMessageType {
            header,
            message_type,
        }) => {
            let reply = match header {
                Header::Sm {
                    pdu_session_id,
                    pti,
                } => sm_status(pdu_session_id, pti, 97),
                _ => mm_status(97),
            };
            rejected(Reason::UnknownMessageType { message_type }, 97, Some(reply))
        }
        Err(
            error @ DecodeError::Invalid {
                header,
                message_type,
                ..
            },
        ) => {
            let reply = match header {
                Header::Sm { .. } if message_type == msg::FivegsmStatus::TYPE => {
                    return Outcome::Ignore(Ignored::UnusableStatus);
                }
                Header::Mm if message_type == msg::FivegmmStatus::TYPE => {
                    return Outcome::Ignore(Ignored::UnusableStatus);
                }
                Header::Sm {
                    pdu_session_id,
                    pti,
                } => sm_invalid_mandatory(message_type, direction, pdu_session_id, pti),
                _ => mm_status(96),
            };
            rejected(Reason::InvalidMandatory(error), 96, Some(reply))
        }
    }
}
