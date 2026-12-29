//! Relay layer of SMS (TS 24.011 clauses 7.3 and 8.2).

use nas_wire::{Error, Reader, Writer};

const BAD: Error = Error::Invalid { what: "RP message" };
const USER_DATA_IEI: u8 = 0x41;

/// A service centre address: the octets after the length (type of number and numbering plan, then BCD digits).
/// Empty in the direction that does not use it.
pub type Address = Vec<u8>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RpBody {
    Data {
        originator: Address,
        destination: Address,
        user_data: Vec<u8>,
    },
    Ack {
        user_data: Option<Vec<u8>>,
    },
    Error {
        cause: u8,
        diagnostic: Vec<u8>,
        user_data: Option<Vec<u8>>,
    },
    /// The mobile station has memory again.
    Smma,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RpMessage {
    /// True for a message sent by the network.
    pub from_network: bool,
    pub reference: u8,
    pub body: RpBody,
}

fn optional_user_data(r: &mut Reader<'_>) -> Result<Option<Vec<u8>>, Error> {
    if r.is_empty() {
        return Ok(None);
    }
    if r.u8()? != USER_DATA_IEI {
        return Err(BAD);
    }
    Ok(Some(r.lv()?.to_vec()))
}

fn put_lv(w: &mut Writer, octets: &[u8]) -> Result<(), Error> {
    w.lv(|w| {
        w.bytes(octets);
        Ok(())
    })
}

impl RpMessage {
    pub fn decode(octets: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(octets);
        let mti = r.u8()? & 0x07;
        let reference = r.u8()?;
        let from_network = mti & 1 != 0;
        let body = match mti {
            0 | 1 => RpBody::Data {
                originator: r.lv()?.to_vec(),
                destination: r.lv()?.to_vec(),
                user_data: r.lv()?.to_vec(),
            },
            2 | 3 => RpBody::Ack {
                user_data: optional_user_data(&mut r)?,
            },
            4 | 5 => {
                let mut cause = Reader::new(r.lv()?);
                RpBody::Error {
                    cause: cause.u8()? & 0x7F,
                    diagnostic: cause.rest().to_vec(),
                    user_data: optional_user_data(&mut r)?,
                }
            }
            6 => RpBody::Smma,
            _ => return Err(BAD),
        };
        if !r.is_empty() {
            return Err(BAD);
        }
        Ok(Self {
            from_network,
            reference,
            body,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new();
        let kind = match self.body {
            RpBody::Data { .. } => 0,
            RpBody::Ack { .. } => 2,
            RpBody::Error { .. } => 4,
            RpBody::Smma if self.from_network => return Err(BAD),
            RpBody::Smma => 6,
        };
        w.u8(kind | u8::from(self.from_network));
        w.u8(self.reference);
        let user = |w: &mut Writer, user_data: &Option<Vec<u8>>| match user_data {
            Some(u) => {
                w.u8(USER_DATA_IEI);
                put_lv(w, u)
            }
            None => Ok(()),
        };
        match &self.body {
            RpBody::Data {
                originator,
                destination,
                user_data,
            } => {
                put_lv(&mut w, originator)?;
                put_lv(&mut w, destination)?;
                put_lv(&mut w, user_data)?;
            }
            RpBody::Ack { user_data } => user(&mut w, user_data)?,
            RpBody::Error {
                cause,
                diagnostic,
                user_data,
            } => {
                w.lv(|w| {
                    w.u8(cause & 0x7F);
                    w.bytes(diagnostic);
                    Ok(())
                })?;
                user(&mut w, user_data)?;
            }
            RpBody::Smma => {}
        }
        Ok(w.into_vec())
    }
}
