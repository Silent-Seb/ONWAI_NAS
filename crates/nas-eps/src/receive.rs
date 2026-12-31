//! What a receiver does with the octets of a plain EMM or ESM message (TS 24.301 clause 7).
//!
//! The checks that need no state are applied. Those that do are the caller's: whether a procedure transaction identity or an
//! EPS bearer identity is in use (clause 7.3) and whether a message fits the protocol state (cause #98). Semantic errors
//! (cause #95) belong to the procedures.

use nas_eps_ie::{EmmCause, EsmCause, ServiceType};

use nas_wire::Reader;
use nas_wire::header::PD_ESM;

use crate::{Body, DecodeError, Decoded, Direction, Finding, Header, Message, decode, msg};

const UNASSIGNED: u8 = 0;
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
    /// Too short to hold a message type (clause 7.2).
    TooShort,
    /// Not the EMM or ESM protocol discriminator.
    Discriminator(u8),
    /// Security protected, or a SERVICE REQUEST: remove the protection first.
    Protected,
    /// A procedure transaction identity clause 7.3.1 says to ignore.
    Pti,
    /// An EPS bearer identity clause 7.3.2 says to ignore.
    EpsBearerIdentity,
    /// A status message that is itself unusable: no status message answers a status message.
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
    EpsBearerIdentity,
}

/// A rejected message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    pub reason: Reason,
    /// The EMM or ESM cause value.
    pub cause: u8,
    /// The message clause 7 has the receiver answer with.
    pub reply: Option<Message>,
}

fn emm_status(cause: u8) -> Message {
    Message::emm(msg::EmmStatus::new(EmmCause(cause)))
}

fn esm_status(ebi: u8, pti: u8, cause: u8) -> Message {
    Message::esm(ebi, pti, msg::EsmStatus::new(EsmCause(cause)))
}

/// The message that refuses a request (clauses 7.3 and 7.5.3), for the request types that have one.
fn refusal(message_type: u8, direction: Direction, cause: u8) -> Option<Body> {
    let cause = EsmCause(cause);
    let uplink = direction == Direction::Uplink;
    Some(match message_type {
        msg::PdnConnectivityRequest::TYPE if uplink => {
            msg::PdnConnectivityReject::new(cause).into()
        }
        msg::PdnDisconnectRequest::TYPE if uplink => msg::PdnDisconnectReject::new(cause).into(),
        msg::BearerResourceAllocationRequest::TYPE if uplink => {
            msg::BearerResourceAllocationReject::new(cause).into()
        }
        msg::BearerResourceModificationRequest::TYPE if uplink => {
            msg::BearerResourceModificationReject::new(cause).into()
        }
        msg::ActivateDefaultEpsBearerContextRequest::TYPE if !uplink => {
            msg::ActivateDefaultEpsBearerContextReject::new(cause).into()
        }
        msg::ActivateDedicatedEpsBearerContextRequest::TYPE if !uplink => {
            msg::ActivateDedicatedEpsBearerContextReject::new(cause).into()
        }
        msg::ModifyEpsBearerContextRequest::TYPE if !uplink => {
            msg::ModifyEpsBearerContextReject::new(cause).into()
        }
        _ => return None,
    })
}

fn rejected(reason: Reason, cause: u8, reply: Option<Message>) -> Outcome {
    Outcome::Reject(Rejection {
        reason,
        cause,
        reply,
    })
}

/// The identity checks of clause 7.3 that need no state; the procedure transaction identity first.
fn identities(message_type: u8, direction: Direction, ebi: u8, pti: u8) -> Option<Outcome> {
    use msg as m;
    let uplink = direction == Direction::Uplink;
    let bad_pti = pti == UNASSIGNED || pti == RESERVED_PTI;
    let pti_reject = |cause, reply| Some(rejected(Reason::Pti, cause, Some(reply)));
    let ebi_reject = |reply| Some(rejected(Reason::EpsBearerIdentity, 43, Some(reply)));
    // a refusal of an uplink request carries no EPS bearer identity, one by the UE carries the one received
    let refuse = |cause: u8| {
        let ebi = if uplink { UNASSIGNED } else { ebi };
        refusal(message_type, direction, cause).map(|body| Message::esm(ebi, pti, body))
    };
    let ignore_pti = Some(Outcome::Ignore(Ignored::Pti));
    let ignore_ebi = Some(Outcome::Ignore(Ignored::EpsBearerIdentity));

    match (uplink, message_type) {
        // network, items a) to d)
        (
            true,
            m::PdnConnectivityRequest::TYPE
            | m::PdnDisconnectRequest::TYPE
            | m::BearerResourceAllocationRequest::TYPE
            | m::BearerResourceModificationRequest::TYPE,
        ) => {
            if bad_pti {
                pti_reject(81, refuse(81)?)
            } else if ebi != UNASSIGNED {
                ebi_reject(refuse(43)?)
            } else {
                None
            }
        }
        (true, m::EsmInformationResponse::TYPE) => {
            if bad_pti {
                ignore_pti
            } else if ebi != UNASSIGNED {
                ignore_ebi
            } else {
                None
            }
        }
        (true, _) => (pti == RESERVED_PTI).then_some(Outcome::Ignore(Ignored::Pti)),
        // UE, items a) to d)
        (
            false,
            m::PdnConnectivityReject::TYPE
            | m::PdnDisconnectReject::TYPE
            | m::BearerResourceAllocationReject::TYPE
            | m::BearerResourceModificationReject::TYPE,
        ) => {
            if bad_pti {
                ignore_pti
            } else if ebi != UNASSIGNED {
                ignore_ebi
            } else {
                None
            }
        }
        (false, m::EsmInformationRequest::TYPE) => {
            if bad_pti {
                ignore_pti
            } else if ebi != UNASSIGNED {
                ebi_reject(esm_status(ebi, pti, 43))
            } else {
                None
            }
        }
        (false, m::Notification::TYPE) => {
            if pti == RESERVED_PTI {
                pti_reject(81, esm_status(ebi, pti, 81))
            } else if pti == UNASSIGNED && ebi == UNASSIGNED {
                ebi_reject(esm_status(ebi, pti, 43))
            } else {
                None
            }
        }
        (false, m::ActivateDefaultEpsBearerContextRequest::TYPE) if bad_pti => {
            pti_reject(81, refuse(81)?)
        }
        (
            false,
            m::ActivateDedicatedEpsBearerContextRequest::TYPE
            | m::ModifyEpsBearerContextRequest::TYPE,
        ) if pti == RESERVED_PTI => pti_reject(81, refuse(81)?),
        (
            false,
            m::ActivateDefaultEpsBearerContextRequest::TYPE
            | m::ActivateDedicatedEpsBearerContextRequest::TYPE
            | m::ModifyEpsBearerContextRequest::TYPE,
        ) => (ebi == UNASSIGNED)
            .then(|| ebi_reject(refuse(43)?))
            .flatten(),
        (false, m::DeactivateEpsBearerContextRequest::TYPE) => {
            if pti == RESERVED_PTI {
                pti_reject(47, esm_status(ebi, pti, 47))
            } else if ebi == UNASSIGNED {
                // item j): the context is taken to be gone
                ebi_reject(Message::esm(
                    ebi,
                    pti,
                    m::DeactivateEpsBearerContextAccept::new(),
                ))
            } else {
                None
            }
        }
        // items k) to n)
        (false, _) => {
            if pti == RESERVED_PTI {
                ignore_pti
            } else if ebi == UNASSIGNED && message_type != m::EsmDataTransport::TYPE {
                ignore_ebi
            } else {
                None
            }
        }
    }
}

/// The conditional elements of clause 8: CSFB response (clause 8.2.15.2) and T3442 value (clause 8.2.24.2).
fn conditional(body: &Body, findings: &[Finding]) -> Option<&'static str> {
    let (name, wrong) = match body {
        // included "only if" the service type is "mobile terminating CS fallback or 1xCS fallback"; a UE leaves it out for 1xCS
        // fallback, which the message does not tell apart, so its absence is no error
        Body::ExtendedServiceRequest(m) => (
            "CSFB response",
            m.csfb_response.is_some() && m.service_type != ServiceType(1),
        ),
        // required with, and only with, cause #39, "CS service temporarily not available"
        Body::ServiceReject(m) => (
            "T3442 value",
            m.t3442_value.is_some() != (m.emm_cause == EmmCause(39)),
        ),
        _ => return None,
    };
    let syntax_error = findings
        .iter()
        .any(|f| matches!(f, Finding::Syntax { name: n, .. } if *n == name));
    (wrong || syntax_error).then_some(name)
}

/// Receives a plain EMM or ESM message sent in `direction`.
pub fn receive(bytes: &[u8], direction: Direction) -> Outcome {
    // the identities of an ESM message, checked before anything else (clause 7.3 precedes 7.4 and 7.5)
    let mut r = Reader::new(bytes);
    if let Ok([first, pti, message_type]) = r.array()
        && first & 0x0F == PD_ESM
        && let Some(outcome) = identities(message_type, direction, first >> 4, pti)
    {
        return outcome;
    }
    match decode(bytes, direction) {
        Ok(decoded) => match conditional(&decoded.message.body, &decoded.findings) {
            None => Outcome::Accept(decoded),
            Some(name) => {
                let reply = match decoded.message.header {
                    Header::Esm {
                        eps_bearer_identity,
                        pti,
                    } => esm_status(eps_bearer_identity, pti, 100),
                    Header::Emm => emm_status(100),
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
                Header::Esm {
                    eps_bearer_identity,
                    pti,
                } => esm_status(eps_bearer_identity, pti, 97),
                Header::Emm => emm_status(97),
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
                Header::Esm { .. } if message_type == msg::EsmStatus::TYPE => {
                    return Outcome::Ignore(Ignored::UnusableStatus);
                }
                Header::Emm if message_type == msg::EmmStatus::TYPE => {
                    return Outcome::Ignore(Ignored::UnusableStatus);
                }
                Header::Esm {
                    eps_bearer_identity,
                    pti,
                } => {
                    let ebi = if direction == Direction::Uplink {
                        UNASSIGNED
                    } else {
                        eps_bearer_identity
                    };
                    if direction == Direction::Downlink
                        && message_type == msg::DeactivateEpsBearerContextRequest::TYPE
                    {
                        Message::esm(ebi, pti, msg::DeactivateEpsBearerContextAccept::new())
                    } else {
                        refusal(message_type, direction, 96).map_or_else(
                            || esm_status(eps_bearer_identity, pti, 96),
                            |b| Message::esm(ebi, pti, b),
                        )
                    }
                }
                Header::Emm => emm_status(96),
            };
            rejected(Reason::InvalidMandatory(error), 96, Some(reply))
        }
    }
}
