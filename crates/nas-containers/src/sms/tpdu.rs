//! Transfer layer of SMS (TS 23.040 clause 9).

use nas_wire::{Error, Reader, Writer};

use super::alphabet::{Alphabet, alphabet, gsm7_text, unpack};

const BAD: Error = Error::Invalid { what: "SMS TPDU" };

/// Who sent the TPDU and in what; both are needed to tell what the message type indicator means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Context {
    /// True if the service centre sent it.
    pub from_centre: bool,
    /// True if it came in an RP-ERROR: reports then carry a failure cause.
    pub in_error: bool,
}

/// An address of the transfer layer (clause 9.1.2.5).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Address {
    /// Number of useful semi-octets.
    pub digits: u8,
    /// Bit 8 set, type of number in bits 5 to 7, numbering plan in bits 1 to 4.
    pub type_of_address: u8,
    pub value: Vec<u8>,
}

impl Address {
    /// The digits, or the text of an alphanumeric address.
    pub fn text(&self) -> String {
        if self.type_of_address >> 4 & 7 == 5 {
            return gsm7_text(&unpack(&self.value, usize::from(self.digits) * 4 / 7));
        }
        self.value
            .iter()
            .flat_map(|o| [o & 0x0F, o >> 4])
            .take(usize::from(self.digits))
            .filter_map(|d| "0123456789*#abc".chars().nth(usize::from(d)))
            .collect()
    }

    /// An address of an international number.
    pub fn international(digits: &str) -> Option<Self> {
        let d: Vec<u8> = digits
            .chars()
            .map(|c| c.to_digit(10).map(|v| v as u8))
            .collect::<Option<_>>()?;
        let value = d
            .chunks(2)
            .map(|c| c[0] | c.get(1).copied().unwrap_or(0x0F) << 4)
            .collect();
        Some(Self {
            digits: u8::try_from(d.len()).ok()?,
            type_of_address: 0x91,
            value,
        })
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let digits = r.u8()?;
        let type_of_address = r.u8()?;
        let value = r.bytes(usize::from(digits).div_ceil(2))?.to_vec();
        Ok(Self {
            digits,
            type_of_address,
            value,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), Error> {
        if self.value.len() != usize::from(self.digits).div_ceil(2) {
            return Err(BAD);
        }
        w.u8(self.digits);
        w.u8(self.type_of_address);
        w.bytes(&self.value);
        Ok(())
    }
}

/// The user data with its length: septets for the default alphabet, else octets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct UserData {
    pub length: u8,
    pub octets: Vec<u8>,
}

impl UserData {
    fn octet_count(length: u8, dcs: u8) -> usize {
        match alphabet(dcs) {
            Alphabet::Gsm7 => (usize::from(length) * 7).div_ceil(8),
            _ => usize::from(length),
        }
    }

    fn read(r: &mut Reader<'_>, dcs: u8) -> Result<Self, Error> {
        let length = r.u8()?;
        let octets = r.bytes(Self::octet_count(length, dcs))?.to_vec();
        Ok(Self { length, octets })
    }

    fn write(&self, w: &mut Writer, dcs: u8) -> Result<(), Error> {
        if self.octets.len() != Self::octet_count(self.length, dcs) {
            return Err(BAD);
        }
        w.u8(self.length);
        w.bytes(&self.octets);
        Ok(())
    }

    /// The information elements of the user data header as (identifier, data), if the first octet of the TPDU says there
    /// is one (clause 9.2.3.24). `None` if the lengths do not fit.
    pub fn header(&self) -> Option<Vec<(u8, &[u8])>> {
        let length = usize::from(*self.octets.first()?);
        let mut r = Reader::new(self.octets.get(1..=length)?);
        let mut list = Vec::new();
        while !r.is_empty() {
            let identifier = r.u8().ok()?;
            list.push((identifier, r.lv().ok()?));
        }
        Some(list)
    }

    /// The text of the message; `with_header` is the TP-UDHI bit. `None` for 8 bit and compressed data.
    pub fn text(&self, dcs: u8, with_header: bool) -> Option<String> {
        let header = if with_header {
            usize::from(*self.octets.first()?) + 1
        } else {
            0
        };
        match alphabet(dcs) {
            Alphabet::Gsm7 => {
                let septets = unpack(&self.octets, usize::from(self.length));
                Some(gsm7_text(septets.get((header * 8).div_ceil(7)..)?))
            }
            Alphabet::Ucs2 => {
                let units = self.octets.get(header..)?.as_chunks::<2>().0;
                Some(String::from_utf16_lossy(
                    &units
                        .iter()
                        .map(|c| u16::from_be_bytes(*c))
                        .collect::<Vec<_>>(),
                ))
            }
            _ => None,
        }
    }
}

/// Validity period of a submitted message (clause 9.2.3.12); the format is in the first octet of the TPDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValidityPeriod {
    Relative(u8),
    Enhanced([u8; 7]),
    Absolute([u8; 7]),
}

/// Time of the service centre in semi-octets: year, month, day, hour, minute, second, time zone.
pub type Timestamp = [u8; 7];

/// The optional parameters of reports, announced by TP-Parameter-Indicator (clause 9.2.3.27).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Parameters {
    /// Bits 8 to 4 of the indicator, which are kept as received.
    pub indicator: u8,
    pub protocol_identifier: Option<u8>,
    pub data_coding_scheme: Option<u8>,
    pub user_data: Option<UserData>,
}

impl Parameters {
    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let indicator = r.u8()?;
        if indicator & 0x80 != 0 {
            return Err(BAD);
        }
        let protocol_identifier = if indicator & 1 != 0 {
            Some(r.u8()?)
        } else {
            None
        };
        let data_coding_scheme = if indicator & 2 != 0 {
            Some(r.u8()?)
        } else {
            None
        };
        let user_data = if indicator & 4 != 0 {
            Some(UserData::read(r, data_coding_scheme.unwrap_or(0))?)
        } else {
            None
        };
        Ok(Self {
            indicator: indicator & !7,
            protocol_identifier,
            data_coding_scheme,
            user_data,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(self.indicator & !0x87
            | u8::from(self.protocol_identifier.is_some())
            | u8::from(self.data_coding_scheme.is_some()) << 1
            | u8::from(self.user_data.is_some()) << 2);
        self.protocol_identifier.into_iter().for_each(|v| w.u8(v));
        self.data_coding_scheme.into_iter().for_each(|v| w.u8(v));
        match &self.user_data {
            Some(u) => u.write(w, self.data_coding_scheme.unwrap_or(0)),
            None => Ok(()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Body {
    Deliver {
        originator: Address,
        protocol_identifier: u8,
        data_coding_scheme: u8,
        timestamp: Timestamp,
        user_data: UserData,
    },
    /// The validity period format in bits 4 and 5 of the first octet follows `validity`.
    Submit {
        reference: u8,
        destination: Address,
        protocol_identifier: u8,
        data_coding_scheme: u8,
        validity: Option<ValidityPeriod>,
        user_data: UserData,
    },
    DeliverReport {
        failure_cause: Option<u8>,
        parameters: Parameters,
    },
    SubmitReport {
        failure_cause: Option<u8>,
        parameters: Parameters,
        timestamp: Timestamp,
    },
    StatusReport {
        reference: u8,
        recipient: Address,
        timestamp: Timestamp,
        discharge_time: Timestamp,
        status: u8,
        parameters: Option<Parameters>,
    },
    Command {
        reference: u8,
        protocol_identifier: u8,
        command_type: u8,
        message_number: u8,
        destination: Address,
        command_data: Vec<u8>,
    },
}

/// A TPDU. `flags` are bits 3 to 8 of the first octet (TP-MMS, TP-UDHI, TP-RP and the like).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tpdu {
    pub flags: u8,
    pub body: Body,
}

impl Tpdu {
    /// TP-User-Data-Header-Indicator.
    pub fn has_header(&self) -> bool {
        self.flags & 0x40 != 0
    }

    pub fn decode(octets: &[u8], context: Context) -> Result<Self, Error> {
        let mut r = Reader::new(octets);
        let first = r.u8()?;
        let flags = first & !3;
        let cause = |r: &mut Reader<'_>| {
            if context.in_error {
                r.u8().map(Some)
            } else {
                Ok(None)
            }
        };
        let body = match (context.from_centre, first & 3) {
            (true, 0) => {
                let originator = Address::read(&mut r)?;
                let protocol_identifier = r.u8()?;
                let data_coding_scheme = r.u8()?;
                Body::Deliver {
                    originator,
                    protocol_identifier,
                    data_coding_scheme,
                    timestamp: r.array()?,
                    user_data: UserData::read(&mut r, data_coding_scheme)?,
                }
            }
            (false, 1) => {
                let reference = r.u8()?;
                let destination = Address::read(&mut r)?;
                let protocol_identifier = r.u8()?;
                let data_coding_scheme = r.u8()?;
                let validity = match first >> 3 & 3 {
                    0 => None,
                    1 => Some(ValidityPeriod::Enhanced(r.array()?)),
                    2 => Some(ValidityPeriod::Relative(r.u8()?)),
                    _ => Some(ValidityPeriod::Absolute(r.array()?)),
                };
                Body::Submit {
                    reference,
                    destination,
                    protocol_identifier,
                    data_coding_scheme,
                    validity,
                    user_data: UserData::read(&mut r, data_coding_scheme)?,
                }
            }
            (false, 0) => Body::DeliverReport {
                failure_cause: cause(&mut r)?,
                parameters: Parameters::read(&mut r)?,
            },
            (true, 1) => {
                let failure_cause = cause(&mut r)?;
                // the service centre time stamp stands between the indicator and the parameters it announces
                let indicator = r.u8()?;
                let timestamp = r.array()?;
                let mut joined = vec![indicator];
                joined.extend_from_slice(r.rest());
                let mut p = Reader::new(&joined);
                let parameters = Parameters::read(&mut p)?;
                if !p.is_empty() {
                    return Err(BAD);
                }
                Body::SubmitReport {
                    failure_cause,
                    parameters,
                    timestamp,
                }
            }
            (true, 2) => Body::StatusReport {
                reference: r.u8()?,
                recipient: Address::read(&mut r)?,
                timestamp: r.array()?,
                discharge_time: r.array()?,
                status: r.u8()?,
                parameters: if r.is_empty() {
                    None
                } else {
                    Some(Parameters::read(&mut r)?)
                },
            },
            (false, 2) => Body::Command {
                reference: r.u8()?,
                protocol_identifier: r.u8()?,
                command_type: r.u8()?,
                message_number: r.u8()?,
                destination: Address::read(&mut r)?,
                command_data: r.lv()?.to_vec(),
            },
            _ => return Err(BAD),
        };
        if !r.is_empty() {
            return Err(BAD);
        }
        Ok(Self { flags, body })
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new();
        let (kind, format) = match &self.body {
            Body::Deliver { .. } | Body::DeliverReport { .. } => (0, None),
            Body::Submit { validity, .. } => (
                1,
                Some(match validity {
                    None => 0,
                    Some(ValidityPeriod::Enhanced(_)) => 1,
                    Some(ValidityPeriod::Relative(_)) => 2,
                    Some(ValidityPeriod::Absolute(_)) => 3,
                }),
            ),
            Body::SubmitReport { .. } => (1, None),
            Body::StatusReport { .. } | Body::Command { .. } => (2, None),
        };
        let mut first = self.flags & !3 | kind;
        if let Some(format) = format {
            first = first & !0x18 | format << 3;
        }
        w.u8(first);
        match &self.body {
            Body::Deliver {
                originator,
                protocol_identifier,
                data_coding_scheme,
                timestamp,
                user_data,
            } => {
                originator.write(&mut w)?;
                w.bytes(&[*protocol_identifier, *data_coding_scheme]);
                w.bytes(timestamp);
                user_data.write(&mut w, *data_coding_scheme)?;
            }
            Body::Submit {
                reference,
                destination,
                protocol_identifier,
                data_coding_scheme,
                validity,
                user_data,
            } => {
                w.u8(*reference);
                destination.write(&mut w)?;
                w.bytes(&[*protocol_identifier, *data_coding_scheme]);
                match validity {
                    Some(ValidityPeriod::Relative(v)) => w.u8(*v),
                    Some(ValidityPeriod::Enhanced(v) | ValidityPeriod::Absolute(v)) => w.bytes(v),
                    None => {}
                }
                user_data.write(&mut w, *data_coding_scheme)?;
            }
            Body::DeliverReport {
                failure_cause,
                parameters,
            } => {
                failure_cause.iter().for_each(|c| w.u8(*c));
                parameters.write(&mut w)?;
            }
            Body::SubmitReport {
                failure_cause,
                parameters,
                timestamp,
            } => {
                failure_cause.iter().for_each(|c| w.u8(*c));
                let mut p = Writer::new();
                parameters.write(&mut p)?;
                let p = p.into_vec();
                w.u8(p[0]);
                w.bytes(timestamp);
                w.bytes(&p[1..]);
            }
            Body::StatusReport {
                reference,
                recipient,
                timestamp,
                discharge_time,
                status,
                parameters,
            } => {
                w.u8(*reference);
                recipient.write(&mut w)?;
                w.bytes(timestamp);
                w.bytes(discharge_time);
                w.u8(*status);
                if let Some(p) = parameters {
                    p.write(&mut w)?;
                }
            }
            Body::Command {
                reference,
                protocol_identifier,
                command_type,
                message_number,
                destination,
                command_data,
            } => {
                w.bytes(&[
                    *reference,
                    *protocol_identifier,
                    *command_type,
                    *message_number,
                ]);
                destination.write(&mut w)?;
                w.lv(|w| {
                    w.bytes(command_data);
                    Ok(())
                })?;
            }
        }
        Ok(w.into_vec())
    }
}
