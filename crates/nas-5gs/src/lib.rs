//! 5GS NAS messages (TS 24.501): 5GMM, 5GSM and the UE policy delivery service of Annex D.
//!
//! The message types in [`msg`] are generated from the tables of clause 8 and Annex D.5. This module adds the header and the
//! entry points [`decode`], [`decode_upds`] and [`Message::encode`], and [`receive`], which applies the rules of clause 7. Security protected messages are not decoded here: remove
//! the protection first.
#![forbid(unsafe_code)]

mod generated;
mod receive;

use std::fmt;

use nas_wire::header::{EPD_5GMM, EPD_5GSM};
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
    /// 5GS mobility management; the security header type of a plain message is 0.
    Mm,
    /// 5GS session management.
    Sm { pdu_session_id: u8, pti: u8 },
    /// UE policy delivery service.
    Upds { pti: u8 },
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
    /// Not a 5GMM or 5GSM extended protocol discriminator.
    Discriminator(u8),
    /// A 5GMM message with a security header.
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
            Self::Discriminator(d) => {
                write!(f, "unknown extended protocol discriminator 0x{d:02x}")
            }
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

/// Decodes a plain 5GMM or 5GSM message.
pub fn decode(bytes: &[u8], direction: Direction) -> Result<Decoded, DecodeError> {
    let short = |_| DecodeError::TooShort;
    let mut r = Reader::new(bytes);
    let mut d = Decoder::new(Family::FiveGs);
    match r.u8().map_err(short)? {
        EPD_5GMM => {
            let security_header_type = r.u8().map_err(short)? & 0x0F;
            if security_header_type != 0 {
                return Err(DecodeError::Protected {
                    security_header_type,
                });
            }
            let message_type = r.u8().map_err(short)?;
            let body = Body::decode_mm(message_type, direction, &mut r, &mut d);
            finish(Header::Mm, message_type, body, d)
        }
        EPD_5GSM => {
            let [pdu_session_id, pti, message_type] = r.array().map_err(short)?;
            let body = Body::decode_sm(message_type, direction, &mut r, &mut d);
            finish(
                Header::Sm {
                    pdu_session_id,
                    pti,
                },
                message_type,
                body,
                d,
            )
        }
        other => Err(DecodeError::Discriminator(other)),
    }
}

/// Decodes a UE policy delivery service message (the content of a payload container of type "UE policy container").
pub fn decode_upds(bytes: &[u8], direction: Direction) -> Result<Decoded, DecodeError> {
    let mut r = Reader::new(bytes);
    let mut d = Decoder::new(Family::FiveGs);
    let [pti, message_type] = r.array().map_err(|_| DecodeError::TooShort)?;
    let body = Body::decode_upds(message_type, direction, &mut r, &mut d);
    finish(Header::Upds { pti }, message_type, body, d)
}

impl Message {
    /// A 5GMM message.
    pub fn mm(body: impl Into<Body>) -> Self {
        Self {
            header: Header::Mm,
            body: body.into(),
        }
    }

    /// A 5GSM message.
    pub fn sm(pdu_session_id: u8, pti: u8, body: impl Into<Body>) -> Self {
        Self {
            header: Header::Sm {
                pdu_session_id,
                pti,
            },
            body: body.into(),
        }
    }

    /// A UE policy delivery message.
    pub fn upds(pti: u8, body: impl Into<Body>) -> Self {
        Self {
            header: Header::Upds { pti },
            body: body.into(),
        }
    }

    /// The octets of the plain message. Fails if the header is not the one of the body's protocol, or a value does not fit.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new();
        let message_type = self.body.message_type();
        match (self.header, self.body.protocol()) {
            (Header::Mm, Protocol::Mm) => w.bytes(&[EPD_5GMM, 0, message_type]),
            (
                Header::Sm {
                    pdu_session_id,
                    pti,
                },
                Protocol::Sm,
            ) => {
                w.bytes(&[EPD_5GSM, pdu_session_id, pti, message_type]);
            }
            (Header::Upds { pti }, Protocol::Upds) => w.bytes(&[pti, message_type]),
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
