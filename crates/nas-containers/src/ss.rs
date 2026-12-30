//! Call independent supplementary service messages (TS 24.080 clauses 2 and 3): REGISTER, FACILITY
//! and RELEASE COMPLETE, and the components of the Facility element.
//!
//! The components are BER (ITU-T X.690). The Facility element keeps its octets, so that a message is
//! written back as it was received whatever length forms the sender used; [`components`] reads
//! them and [`Component::encode`] builds new ones with definite, shortest lengths. Operation
//! parameters stay as their BER octets.

use nas_wire::{Error, Reader, Writer};

const BAD: Error = Error::Invalid {
    what: "supplementary service message",
};

/// Protocol discriminator of call independent supplementary services.
const PD: u8 = 0x0B;

/// The transaction identifier (TS 24.007 clause 11.2.3.1.3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct TransactionId {
    /// Set in messages to the side that allocated the identifier.
    pub flag: bool,
    /// 0 to 6, or 0 to 127 with the extension octet.
    pub value: u8,
}

/// A message body.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Body {
    /// Message type 0x3B.
    Register {
        facility: Vec<u8>,
        /// Elements after the Facility: identifier and value (7F is the SS version).
        others: Vec<(u8, Vec<u8>)>,
    },
    /// Message type 0x3A.
    Facility {
        facility: Vec<u8>,
        others: Vec<(u8, Vec<u8>)>,
    },
    /// Message type 0x2A; 08 is the cause and 1C the Facility.
    ReleaseComplete { elements: Vec<(u8, Vec<u8>)> },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Message {
    pub transaction: TransactionId,
    /// Bits 8 and 7 of the message type octet, the send sequence number.
    pub sequence: u8,
    pub body: Body,
}

const FACILITY_IEI: u8 = 0x1C;

fn read_elements(r: &mut Reader<'_>) -> Result<Vec<(u8, Vec<u8>)>, Error> {
    let mut list = Vec::new();
    while !r.is_empty() {
        list.push((r.u8()?, r.lv()?.to_vec()));
    }
    Ok(list)
}

fn write_value(w: &mut Writer, value: &[u8]) -> Result<(), Error> {
    w.lv(|w| {
        w.bytes(value);
        Ok(())
    })
}

fn write_elements(w: &mut Writer, list: &[(u8, Vec<u8>)]) -> Result<(), Error> {
    for (iei, value) in list {
        w.u8(*iei);
        write_value(w, value)?;
    }
    Ok(())
}

impl Message {
    pub fn decode(octets: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(octets);
        let first = r.u8()?;
        if first & 0x0F != PD {
            return Err(BAD);
        }
        let mut value = first >> 4 & 0x07;
        if value == 7 {
            let extension = r.u8()?;
            if extension & 0x80 == 0 {
                return Err(BAD);
            }
            value = extension & 0x7F;
        }
        let transaction = TransactionId {
            flag: first & 0x80 != 0,
            value,
        };
        let kind = r.u8()?;
        let body = match kind & 0x3F {
            0x3B => {
                if r.u8()? != FACILITY_IEI {
                    return Err(BAD);
                }
                Body::Register {
                    facility: r.lv()?.to_vec(),
                    others: read_elements(&mut r)?,
                }
            }
            0x3A => Body::Facility {
                facility: r.lv()?.to_vec(),
                others: read_elements(&mut r)?,
            },
            0x2A => Body::ReleaseComplete {
                elements: read_elements(&mut r)?,
            },
            _ => return Err(BAD),
        };
        Ok(Self {
            transaction,
            sequence: kind >> 6,
            body,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let TransactionId { flag, value } = self.transaction;
        if value > 127 || self.sequence > 3 {
            return Err(BAD);
        }
        let mut w = Writer::new();
        let short = value.min(7);
        w.u8(u8::from(flag) << 7 | short << 4 | PD);
        if short == 7 {
            w.u8(0x80 | value);
        }
        let sequence = self.sequence << 6;
        match &self.body {
            Body::Register { facility, others } => {
                w.u8(sequence | 0x3B);
                w.u8(FACILITY_IEI);
                write_value(&mut w, facility)?;
                write_elements(&mut w, others)?;
            }
            Body::Facility { facility, others } => {
                w.u8(sequence | 0x3A);
                write_value(&mut w, facility)?;
                write_elements(&mut w, others)?;
            }
            Body::ReleaseComplete { elements } => {
                w.u8(sequence | 0x2A);
                write_elements(&mut w, elements)?;
            }
        }
        Ok(w.into_vec())
    }
}

/// How deep constructed values of indefinite length may nest.
const DEPTH: u8 = 16;

/// Reads one BER value: its tag octet, its contents and what follows it.
fn ber(octets: &[u8], depth: u8) -> Result<(u8, &[u8], &[u8]), Error> {
    let (&tag, rest) = octets.split_first().ok_or(BAD)?;
    // tag numbers above 30 are not used here
    if tag & 0x1F == 0x1F {
        return Err(BAD);
    }
    let (&first, rest) = rest.split_first().ok_or(BAD)?;
    if first == 0x80 {
        // indefinite: constructed, up to the end-of-contents octets
        if tag & 0x20 == 0 || depth == 0 {
            return Err(BAD);
        }
        let mut inner = rest;
        loop {
            if let Some(after) = inner.strip_prefix(&[0, 0]) {
                let length = rest.len() - inner.len();
                return Ok((tag, &rest[..length], after));
            }
            inner = ber(inner, depth - 1)?.2;
        }
    }
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7F);
        if n > 3 || n > rest.len() {
            return Err(BAD);
        }
        let (digits, rest) = rest.split_at(n);
        (digits.iter().fold(0, |v, &d| v << 8 | usize::from(d)), rest)
    };
    if length > rest.len() {
        return Err(BAD);
    }
    Ok((tag, &rest[..length], &rest[length..]))
}

/// A BER value of one octet with the given tag.
fn one(octets: &[u8], tag: u8) -> Result<(u8, &[u8]), Error> {
    match ber(octets, 0)? {
        (t, &[v], rest) if t == tag => Ok((v, rest)),
        _ => Err(BAD),
    }
}

fn put(out: &mut Vec<u8>, tag: u8, contents: &[u8]) -> Result<(), Error> {
    out.push(tag);
    match contents.len() {
        n @ 0..=0x7F => out.push(n as u8),
        n @ 0x80..=0xFF => out.extend([0x81, n as u8]),
        n @ 0x100..=0xFFFF => {
            out.push(0x82);
            out.extend((n as u16).to_be_bytes());
        }
        length => {
            return Err(Error::TooLong {
                length,
                maximum: 0xFFFF,
            });
        }
    }
    out.extend(contents);
    Ok(())
}

/// A component of the Facility element (tables 3.3 to 3.6).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Component {
    Invoke {
        invoke_id: u8,
        linked_id: Option<u8>,
        operation: u8,
        /// The BER octets of the parameter, empty if there is none.
        parameter: Vec<u8>,
    },
    ReturnResult {
        invoke_id: u8,
        /// Operation code and parameter, together in a sequence.
        result: Option<(u8, Vec<u8>)>,
    },
    ReturnError {
        invoke_id: u8,
        error_code: u8,
        parameter: Vec<u8>,
    },
    Reject {
        /// `None` when the identifier was not available (a universal NULL).
        invoke_id: Option<u8>,
        /// 0x80 general, 0x81 invoke, 0x82 return result, 0x83 return error problem.
        problem_tag: u8,
        problem: u8,
    },
}

const INTEGER: u8 = 0x02;
const NULL: u8 = 0x05;
const LINKED_ID: u8 = 0x80;
const SEQUENCE: u8 = 0x30;

impl Component {
    fn read(tag: u8, contents: &[u8]) -> Result<Self, Error> {
        Ok(match tag {
            0xA1 => {
                let (invoke_id, mut rest) = one(contents, INTEGER)?;
                let mut linked_id = None;
                if rest.first() == Some(&LINKED_ID) {
                    let (id, after) = one(rest, LINKED_ID)?;
                    linked_id = Some(id);
                    rest = after;
                }
                let (operation, parameter) = one(rest, INTEGER)?;
                Self::Invoke {
                    invoke_id,
                    linked_id,
                    operation,
                    parameter: parameter.to_vec(),
                }
            }
            0xA2 => {
                let (invoke_id, rest) = one(contents, INTEGER)?;
                let result = if rest.is_empty() {
                    None
                } else {
                    let (SEQUENCE, sequence, []) = ber(rest, DEPTH)? else {
                        return Err(BAD);
                    };
                    let (operation, parameter) = one(sequence, INTEGER)?;
                    Some((operation, parameter.to_vec()))
                };
                Self::ReturnResult { invoke_id, result }
            }
            0xA3 => {
                let (invoke_id, rest) = one(contents, INTEGER)?;
                let (error_code, parameter) = one(rest, INTEGER)?;
                Self::ReturnError {
                    invoke_id,
                    error_code,
                    parameter: parameter.to_vec(),
                }
            }
            0xA4 => {
                let (invoke_id, rest) = match ber(contents, 0)? {
                    (NULL, [], rest) => (None, rest),
                    _ => {
                        let (id, rest) = one(contents, INTEGER)?;
                        (Some(id), rest)
                    }
                };
                let (problem_tag @ 0x80..=0x83, &[problem], []) = ber(rest, 0)? else {
                    return Err(BAD);
                };
                Self::Reject {
                    invoke_id,
                    problem_tag,
                    problem,
                }
            }
            _ => return Err(BAD),
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut c = Vec::new();
        let tag = match self {
            Self::Invoke {
                invoke_id,
                linked_id,
                operation,
                parameter,
            } => {
                put(&mut c, INTEGER, &[*invoke_id])?;
                if let Some(id) = linked_id {
                    put(&mut c, LINKED_ID, &[*id])?;
                }
                put(&mut c, INTEGER, &[*operation])?;
                c.extend(parameter);
                0xA1
            }
            Self::ReturnResult { invoke_id, result } => {
                put(&mut c, INTEGER, &[*invoke_id])?;
                if let Some((operation, parameter)) = result {
                    let mut sequence = Vec::new();
                    put(&mut sequence, INTEGER, &[*operation])?;
                    sequence.extend(parameter);
                    put(&mut c, SEQUENCE, &sequence)?;
                }
                0xA2
            }
            Self::ReturnError {
                invoke_id,
                error_code,
                parameter,
            } => {
                put(&mut c, INTEGER, &[*invoke_id])?;
                put(&mut c, INTEGER, &[*error_code])?;
                c.extend(parameter);
                0xA3
            }
            Self::Reject {
                invoke_id,
                problem_tag,
                problem,
            } => {
                match invoke_id {
                    Some(id) => put(&mut c, INTEGER, &[*id])?,
                    None => put(&mut c, NULL, &[])?,
                }
                if !(0x80..=0x83).contains(problem_tag) {
                    return Err(BAD);
                }
                put(&mut c, *problem_tag, &[*problem])?;
                0xA4
            }
        };
        let mut out = Vec::new();
        put(&mut out, tag, &c)?;
        Ok(out)
    }
}

/// The components of the contents of a Facility element.
pub fn components(mut facility: &[u8]) -> Result<Vec<Component>, Error> {
    let mut list = Vec::new();
    while !facility.is_empty() {
        let (tag, contents, rest) = ber(facility, DEPTH)?;
        list.push(Component::read(tag, contents)?);
        facility = rest;
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_with_an_invoke() {
        // table 2.4 and 3.3: REGISTER from the MS, transaction 0, invoke 1 of operation 59 with a
        // parameter, then the SS version indicator
        let octets = [
            0x0B, 0x3B, 0x1C, 0x0D, 0xA1, 0x0B, 0x02, 0x01, 0x01, 0x02, 0x01, 0x3B, 0x30, 0x03,
            0x04, 0x01, 0x0F, 0x7F, 0x01, 0x00,
        ];
        let message = Message::decode(&octets).unwrap();
        assert_eq!(message.encode().unwrap(), octets);
        let Body::Register { facility, others } = &message.body else {
            panic!("REGISTER expected");
        };
        assert_eq!(others[0], (0x7F, vec![0]));
        let list = components(facility).unwrap();
        assert!(matches!(
            list[..],
            [Component::Invoke {
                invoke_id: 1,
                operation: 59,
                ..
            }]
        ));
        assert_eq!(list[0].encode().unwrap(), facility.as_slice());
    }

    #[test]
    fn other_components_and_length_forms() {
        // tables 3.4 to 3.6, the first with an indefinite length
        let indefinite = [0xA2, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00];
        assert_eq!(
            components(&indefinite).unwrap(),
            [Component::ReturnResult {
                invoke_id: 5,
                result: None
            }]
        );
        for component in [
            Component::ReturnError {
                invoke_id: 1,
                error_code: 34,
                parameter: Vec::new(),
            },
            Component::Reject {
                invoke_id: None,
                problem_tag: 0x80,
                problem: 1,
            },
        ] {
            let octets = component.encode().unwrap();
            assert_eq!(components(&octets).unwrap(), [component]);
        }
        assert!(components(&[0xA1, 0x80, 0x02]).is_err());
    }

    #[test]
    fn extended_transaction_identifier() {
        let octets = [0xFB, 0x89, 0x2A];
        let message = Message::decode(&octets).unwrap();
        assert_eq!(
            message.transaction,
            TransactionId {
                flag: true,
                value: 9
            }
        );
        assert_eq!(message.encode().unwrap(), octets);
    }
}
