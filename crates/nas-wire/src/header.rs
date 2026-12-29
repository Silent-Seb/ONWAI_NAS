//! Message headers. 5GS: TS 24.501 clauses 9.1 to 9.7; EPS: TS 24.301 clauses 9.1 to 9.8.

use crate::{Error, Reader, Writer};

/// Extended protocol discriminator of 5GS mobility management messages (TS 24.007 clause 11.2.3.1.1A).
pub const EPD_5GMM: u8 = 0x7E;
/// Extended protocol discriminator of 5GS session management messages.
pub const EPD_5GSM: u8 = 0x2E;
/// Protocol discriminator of EPS mobility management messages (TS 24.007 clause 11.2.3.1.1).
pub const PD_EMM: u8 = 0x7;
/// Protocol discriminator of EPS session management messages.
pub const PD_ESM: u8 = 0x2;

/// The octets before the information elements of a plain message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Header {
    /// EPD, security header type and spare half octet, message type.
    Mm5g {
        security_header_type: u8,
        message_type: u8,
    },
    /// EPD, PDU session identity, procedure transaction identity, message type.
    Sm5g {
        pdu_session_id: u8,
        pti: u8,
        message_type: u8,
    },
    /// Security header type and protocol discriminator, message type.
    Emm {
        security_header_type: u8,
        message_type: u8,
    },
    /// EPS bearer identity and protocol discriminator, procedure transaction identity, message type.
    Esm {
        eps_bearer_identity: u8,
        pti: u8,
        message_type: u8,
    },
    /// Procedure transaction identity, message type (TS 24.501 Annex D).
    Upds { pti: u8, message_type: u8 },
}

impl Header {
    pub fn message_type(&self) -> u8 {
        match *self {
            Self::Mm5g { message_type, .. }
            | Self::Sm5g { message_type, .. }
            | Self::Emm { message_type, .. }
            | Self::Esm { message_type, .. }
            | Self::Upds { message_type, .. } => message_type,
        }
    }

    /// Reads the header of a plain 5GS NAS message (5GMM or 5GSM).
    pub fn read_5gs(r: &mut Reader<'_>) -> Result<Self, Error> {
        match r.u8()? {
            EPD_5GMM => Ok(Self::Mm5g {
                security_header_type: r.u8()? & 0x0F,
                message_type: r.u8()?,
            }),
            EPD_5GSM => Ok(Self::Sm5g {
                pdu_session_id: r.u8()?,
                pti: r.u8()?,
                message_type: r.u8()?,
            }),
            _ => Err(Error::Invalid {
                what: "extended protocol discriminator",
            }),
        }
    }

    /// Reads the header of a plain EPS NAS message (EMM or ESM).
    pub fn read_eps(r: &mut Reader<'_>) -> Result<Self, Error> {
        let first = r.u8()?;
        match first & 0x0F {
            PD_EMM => Ok(Self::Emm {
                security_header_type: first >> 4,
                message_type: r.u8()?,
            }),
            PD_ESM => Ok(Self::Esm {
                eps_bearer_identity: first >> 4,
                pti: r.u8()?,
                message_type: r.u8()?,
            }),
            _ => Err(Error::Invalid {
                what: "protocol discriminator",
            }),
        }
    }

    /// Reads the header of a UE policy delivery service message.
    pub fn read_upds(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self::Upds {
            pti: r.u8()?,
            message_type: r.u8()?,
        })
    }

    pub fn write(&self, w: &mut Writer) -> Result<(), Error> {
        let nibble = |v: u8, what| {
            if v <= 0x0F {
                Ok(v)
            } else {
                Err(Error::Invalid { what })
            }
        };
        match *self {
            Self::Mm5g {
                security_header_type,
                message_type,
            } => {
                w.u8(EPD_5GMM);
                w.u8(nibble(security_header_type, "security header type")?);
                w.u8(message_type);
            }
            Self::Sm5g {
                pdu_session_id,
                pti,
                message_type,
            } => w.bytes(&[EPD_5GSM, pdu_session_id, pti, message_type]),
            Self::Emm {
                security_header_type,
                message_type,
            } => {
                w.u8(nibble(security_header_type, "security header type")? << 4 | PD_EMM);
                w.u8(message_type);
            }
            Self::Esm {
                eps_bearer_identity,
                pti,
                message_type,
            } => {
                w.u8(nibble(eps_bearer_identity, "EPS bearer identity")? << 4 | PD_ESM);
                w.u8(pti);
                w.u8(message_type);
            }
            Self::Upds { pti, message_type } => w.bytes(&[pti, message_type]),
        }
        Ok(())
    }
}
