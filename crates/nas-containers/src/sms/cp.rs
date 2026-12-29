//! CM layer of SMS (TS 24.011 clauses 7.2 and 8.1).

use nas_wire::{Error, Reader, Writer};

/// Protocol discriminator of SMS messages (TS 24.007).
pub const PROTOCOL_DISCRIMINATOR: u8 = 0x9;

const BAD: Error = Error::Invalid { what: "CP message" };

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CpBody {
    /// CP-DATA: an RP message.
    Data(Vec<u8>),
    Ack,
    Error {
        cause: u8,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CpMessage {
    /// Transaction identifier with its flag, bits 8 to 5 of the first octet.
    pub transaction: u8,
    pub body: CpBody,
}

impl CpMessage {
    pub fn decode(octets: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(octets);
        let first = r.u8()?;
        if first & 0x0F != PROTOCOL_DISCRIMINATOR {
            return Err(BAD);
        }
        let body = match r.u8()? {
            0x01 => CpBody::Data(r.lv()?.to_vec()),
            0x04 => CpBody::Ack,
            0x10 => CpBody::Error { cause: r.u8()? },
            _ => return Err(BAD),
        };
        if !r.is_empty() {
            return Err(BAD);
        }
        Ok(Self {
            transaction: first >> 4,
            body,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new();
        w.u8(self.transaction << 4 | PROTOCOL_DISCRIMINATOR);
        match &self.body {
            CpBody::Data(rpdu) => {
                w.u8(0x01);
                w.lv(|w| {
                    w.bytes(rpdu);
                    Ok(())
                })?;
            }
            CpBody::Ack => w.u8(0x04),
            CpBody::Error { cause } => w.bytes(&[0x10, *cause]),
        }
        Ok(w.into_vec())
    }
}
