//! EPS NAS messages (TS 24.301): EMM and ESM.
//!
//! The message types in [`msg`] are generated from the tables of clause 8. This module adds the header and the entry points
//! [`decode`] and [`Message::encode`]. Security protected messages, the SERVICE REQUEST and the EMM TRANSPORT message have no
//! message type octet and are not decoded here.
#![forbid(unsafe_code)]

mod generated;
mod receive;

use std::fmt;

use nas_wire::header::{PD_EMM, PD_ESM};
use nas_wire::message::Decoder;
use nas_wire::{Error, Family, Reader, Writer};

pub use nas_wire::message::{Direction, Finding, Reject};

/// The messages and information element containers.
pub mod msg {
    pub use crate::generated::*;
}
pub use generated::{Body, Protocol};
pub use receive::{Ignored, Outcome, Reason, Rejection, receive};

/// The fields of the header other than the message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Header {
    /// EPS mobility management; the security header type of a plain message is 0.
    Emm,
    /// EPS session management.
    Esm { eps_bearer_identity: u8, pti: u8 },
}

/// A plain message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub header: Header,
    pub body: Body,
}

/// A decoded message and what was ignored in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    pub message: Message,
    pub findings: Vec<Finding>,
}

/// Why octets are not a usable plain message.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// Too short to hold a message type (clause 7.2.1).
    TooShort,
    /// Not the EMM or ESM protocol discriminator.
    Discriminator(u8),
    /// An EMM message with a security header.
    Protected { security_header_type: u8 },
    /// The message type is not defined for this protocol and direction (clause 7.4).
    UnknownMessageType { header: Header, message_type: u8 },
    /// The mandatory part is unusable (clause 7.5).
    Invalid {
        header: Header,
        message_type: u8,
        reject: Reject,
    },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => f.write_str("message too short"),
            Self::Discriminator(d) => write!(f, "unknown protocol discriminator 0x{d:02x}"),
            Self::Protected {
                security_header_type,
            } => {
                write!(
                    f,
                    "security protected message (header type {security_header_type})"
                )
            }
            Self::UnknownMessageType { message_type, .. } => {
                write!(f, "unknown message type 0x{message_type:02x}")
            }
            Self::Invalid {
                message_type,
                reject,
                ..
            } => {
                write!(f, "message type 0x{message_type:02x}: {reject}")
            }
        }
    }
}

impl std::error::Error for DecodeError {}

fn finish(
    header: Header,
    message_type: u8,
    body: Option<Result<Body, Reject>>,
    decoder: Decoder,
) -> Result<Decoded, DecodeError> {
    match body {
        None => Err(DecodeError::UnknownMessageType {
            header,
            message_type,
        }),
        Some(Err(reject)) => Err(DecodeError::Invalid {
            header,
            message_type,
            reject,
        }),
        Some(Ok(body)) => Ok(Decoded {
            message: Message { header, body },
            findings: decoder.findings,
        }),
    }
}

/// Decodes a plain EMM or ESM message.
pub fn decode(bytes: &[u8], direction: Direction) -> Result<Decoded, DecodeError> {
    let short = |_| DecodeError::TooShort;
    let mut r = Reader::new(bytes);
    let mut d = Decoder::new(Family::Eps);
    let first = r.u8().map_err(short)?;
    match first & 0x0F {
        PD_EMM => {
            let security_header_type = first >> 4;
            if security_header_type != 0 {
                return Err(DecodeError::Protected {
                    security_header_type,
                });
            }
            let message_type = r.u8().map_err(short)?;
            let body = Body::decode_emm(message_type, direction, &mut r, &mut d);
            finish(Header::Emm, message_type, body, d)
        }
        PD_ESM => {
            let [pti, message_type] = r.array().map_err(short)?;
            let header = Header::Esm {
                eps_bearer_identity: first >> 4,
                pti,
            };
            let body = Body::decode_esm(message_type, direction, &mut r, &mut d);
            finish(header, message_type, body, d)
        }
        other => Err(DecodeError::Discriminator(other)),
    }
}

impl Message {
    /// An EMM message.
    pub fn emm(body: impl Into<Body>) -> Self {
        Self {
            header: Header::Emm,
            body: body.into(),
        }
    }

    /// An ESM message.
    pub fn esm(eps_bearer_identity: u8, pti: u8, body: impl Into<Body>) -> Self {
        Self {
            header: Header::Esm {
                eps_bearer_identity,
                pti,
            },
            body: body.into(),
        }
    }

    /// The octets of the plain message. Fails if the header is not the one of the body's protocol, or a value does not fit.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new();
        let message_type = self.body.message_type();
        match (self.header, self.body.protocol()) {
            (Header::Emm, Protocol::Emm) => w.bytes(&[PD_EMM, message_type]),
            (
                Header::Esm {
                    eps_bearer_identity,
                    pti,
                },
                Protocol::Esm,
            ) if eps_bearer_identity <= 0x0F => {
                w.bytes(&[eps_bearer_identity << 4 | PD_ESM, pti, message_type]);
            }
            _ => {
                return Err(Error::Invalid {
                    what: "header for this message",
                });
            }
        }
        self.body.encode_body(&mut w)?;
        Ok(w.into_vec())
    }
}
