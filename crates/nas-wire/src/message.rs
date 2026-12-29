//! The engine behind the generated messages (TS 24.007 clause 11.2, TS 24.501 and TS 24.301 clause 7).
//!
//! A message is an imperative part (information elements without IEI, in the order of the table) followed by a non-imperative
//! part (tagged information elements). An error in the first makes the message unusable ([`Reject`]); an error in the second
//! drops the element and is reported as a [`Finding`]. Elements that were not used are kept, so that they are written back.

use std::fmt;

use crate::{Error, Family, Format, IeValue, RawIe, Reader, Writer};

/// Who sent a message. Some message types have a different content in each direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// UE to network.
    Uplink,
    /// Network to UE.
    Downlink,
}

/// One row of a message table. Lengths are those of the value part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    pub name: &'static str,
    /// The IEI; for a type 1 element the IEI is in bits 5 to 8 and bits 1 to 4 are zero.
    pub iei: Option<u8>,
    pub format: Format,
    pub mandatory: bool,
    pub min: usize,
    pub max: Option<usize>,
}

impl Field {
    fn matches(&self, octet: u8) -> bool {
        match (self.iei, self.format) {
            (Some(iei), Format::Tv1) => octet & 0xF0 == iei,
            (Some(iei), _) => octet == iei,
            (None, _) => false,
        }
    }
}

/// The 5GMM cause and 5GSM cause "invalid mandatory information" (and the EMM and ESM causes of the same number).
pub const CAUSE_INVALID_MANDATORY_INFORMATION: u8 = 96;

/// Why a message cannot be used at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reject {
    /// The information element at fault; `None` for an unknown element that requires comprehension.
    pub field: Option<&'static str>,
    pub iei: Option<u8>,
    pub error: Error,
}

impl Reject {
    pub fn cause(&self) -> u8 {
        CAUSE_INVALID_MANDATORY_INFORMATION
    }
}

impl fmt::Display for Reject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.field, self.iei) {
            (Some(name), _) => write!(f, "{name}: {}", self.error),
            (None, Some(iei)) => write!(f, "IEI 0x{iei:02x} requires comprehension"),
            (None, None) => write!(f, "{}", self.error),
        }
    }
}

impl std::error::Error for Reject {}

/// Something in a usable message that a receiver ignored or tolerated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// An IEI the message does not define (clause 7.6.1).
    UnknownIe { iei: u8 },
    /// A second occurrence of an element; only the first is used (clause 7.6.3).
    Repeated { name: &'static str },
    /// An element before one that the table lists earlier. It is used.
    OutOfSequence { name: &'static str },
    /// More octets than the table allows. The element is used.
    TooLong { name: &'static str, length: usize },
    /// An optional element that cannot be decoded is treated as absent (clause 7.7.1).
    Syntax { name: &'static str, error: Error },
    /// The message ends inside an element of the non-imperative part; the octets from it on are ignored.
    Truncated { iei: u8, octets: Vec<u8> },
}

/// State of one decoding.
#[derive(Debug)]
pub struct Decoder {
    family: Family,
    pub findings: Vec<Finding>,
}

fn reject(field: &Field, error: Error) -> Reject {
    Reject {
        field: Some(field.name),
        iei: field.iei,
        error,
    }
}

/// The values found in the non-imperative part.
#[derive(Debug)]
pub struct Slots<'a> {
    fields: &'static [Field],
    values: Vec<Option<&'a [u8]>>,
    half: Vec<u8>,
    /// Position of each value in the order the elements were received.
    position: Vec<usize>,
    /// Elements that were not used, with their positions.
    extra: Vec<(usize, RawIe)>,
}

impl Slots<'_> {
    /// The elements that were not used, in the order they were received.
    pub fn into_extra(mut self) -> Vec<RawIe> {
        self.extra.sort_by_key(|(position, _)| *position);
        self.extra.into_iter().map(|(_, ie)| ie).collect()
    }
}

impl Decoder {
    pub fn new(family: Family) -> Self {
        Self {
            family,
            findings: Vec::new(),
        }
    }

    /// A mandatory element of the imperative part (V, LV or LV-E).
    pub fn mandatory<T: IeValue>(
        &mut self,
        r: &mut Reader<'_>,
        field: &Field,
    ) -> Result<T, Reject> {
        let value = match field.format {
            Format::V if field.max == Some(field.min) => r.bytes(field.min),
            Format::V => Ok(r.rest()),
            Format::Lv => r.lv(),
            Format::LvE => r.lv_e(),
            _ => Err(Error::Invalid {
                what: "format of a mandatory element",
            }),
        }
        .map_err(|e| reject(field, e))?;
        self.check_length(field, value)
            .map_err(|e| reject(field, e))?;
        T::decode(value).map_err(|e| reject(field, e))
    }

    /// Two half-octet elements: the first is in bits 1 to 4, the second in bits 5 to 8.
    pub fn halves(&mut self, r: &mut Reader<'_>, field: &Field) -> Result<[u8; 2], Reject> {
        let octet = r.u8().map_err(|e| reject(field, e))?;
        Ok([octet & 0x0F, octet >> 4])
    }

    /// Decodes a half octet taken by [`Decoder::halves`].
    pub fn half<T: IeValue>(&mut self, nibble: u8, field: &Field) -> Result<T, Reject> {
        T::decode(&[nibble]).map_err(|e| reject(field, e))
    }

    fn check_length(&mut self, field: &Field, value: &[u8]) -> Result<(), Error> {
        if value.len() < field.min {
            return Err(Error::Length {
                what: field.name,
                length: value.len(),
            });
        }
        if field.max.is_some_and(|max| value.len() > max) {
            self.findings.push(Finding::TooLong {
                name: field.name,
                length: value.len(),
            });
        }
        Ok(())
    }

    /// Reads the non-imperative part: all that is left of the message.
    pub fn tagged<'a>(
        &mut self,
        r: &mut Reader<'a>,
        fields: &'static [Field],
    ) -> Result<Slots<'a>, Reject> {
        let mut slots = Slots {
            fields,
            values: vec![None; fields.len()],
            half: vec![0; fields.len()],
            position: vec![0; fields.len()],
            extra: Vec::new(),
        };
        let mut last = 0;
        let mut position = 0;
        while let Some(octet) = r.peek() {
            position += 1;
            let rest = r.clone().rest();
            let truncated = |d: &mut Self| {
                d.findings.push(Finding::Truncated {
                    iei: octet,
                    octets: rest.to_vec(),
                });
            };
            let Some(i) = fields.iter().position(|f| f.matches(octet)) else {
                if Family::comprehension_required(octet) {
                    return Err(Reject {
                        field: None,
                        iei: Some(octet),
                        error: Error::Invalid {
                            what: "unknown IEI",
                        },
                    });
                }
                let Ok(raw) = RawIe::read_unknown(r, self.family) else {
                    truncated(self);
                    break;
                };
                self.findings.push(Finding::UnknownIe { iei: octet });
                slots.extra.push((position, raw));
                continue;
            };
            let field = &fields[i];
            r.u8().map_err(|e| reject(field, e))?;
            let value = match field.format {
                Format::Tv1 => {
                    slots.half[i] = octet & 0x0F;
                    Ok(&[][..])
                }
                Format::T => Ok(&[][..]),
                Format::Tv => r.bytes(field.min),
                Format::Tlv => r.lv(),
                Format::TlvE => r.lv_e(),
                _ => Err(Error::Invalid {
                    what: "format of a tagged element",
                }),
            };
            let Ok(value) = value else {
                truncated(self);
                r.rest();
                break;
            };
            if slots.values[i].is_some() {
                self.findings.push(Finding::Repeated { name: field.name });
                let raw = match field.format {
                    Format::Tv1 => RawIe {
                        iei: octet,
                        format: Format::T,
                        value: Vec::new(),
                    },
                    format => RawIe {
                        iei: octet,
                        format,
                        value: value.to_vec(),
                    },
                };
                slots.extra.push((position, raw));
                continue;
            }
            // an out of sequence element that requires comprehension makes the message unusable (clause 7.5.1)
            if i < last {
                if Family::comprehension_required(octet) {
                    return Err(reject(
                        field,
                        Error::Invalid {
                            what: "element out of sequence",
                        },
                    ));
                }
                self.findings
                    .push(Finding::OutOfSequence { name: field.name });
            }
            last = last.max(i);
            slots.values[i] = Some(value);
            slots.position[i] = position;
        }
        for (field, value) in fields.iter().zip(&slots.values) {
            if field.mandatory && value.is_none() {
                return Err(reject(
                    field,
                    Error::Invalid {
                        what: "missing mandatory element",
                    },
                ));
            }
        }
        Ok(slots)
    }

    /// The mandatory element of row `i` of the non-imperative part.
    pub fn required<T: IeValue>(&mut self, slots: &mut Slots<'_>, i: usize) -> Result<T, Reject> {
        self.optional(slots, i).ok_or_else(|| {
            reject(
                &slots.fields[i],
                Error::Invalid {
                    what: "mandatory element",
                },
            )
        })
    }

    /// The optional element of row `i`, if it is present and decodes.
    pub fn optional<T: IeValue>(&mut self, slots: &mut Slots<'_>, i: usize) -> Option<T> {
        let value = slots.values[i]?;
        let field = &slots.fields[i];
        let decoded = if field.format == Format::Tv1 {
            T::decode(&[slots.half[i]])
        } else {
            self.check_length(field, value)
                .and_then(|()| T::decode(value))
        };
        match decoded {
            Ok(v) => Some(v),
            Err(error) => {
                self.findings.push(Finding::Syntax {
                    name: field.name,
                    error,
                });
                let iei = field.iei.unwrap_or_default();
                let raw = match field.format {
                    Format::Tv1 => RawIe {
                        iei: iei | slots.half[i],
                        format: Format::T,
                        value: Vec::new(),
                    },
                    format => RawIe {
                        iei,
                        format,
                        value: value.to_vec(),
                    },
                };
                slots.extra.push((slots.position[i], raw));
                None
            }
        }
    }
}

fn check_fixed(field: &Field, length: usize) -> Result<(), Error> {
    if length < field.min || (field.max == Some(field.min) && length != field.min) {
        return Err(Error::Length {
            what: field.name,
            length,
        });
    }
    Ok(())
}

fn half_of<T: IeValue>(field: &Field, value: &T) -> Result<u8, Error> {
    match value.to_value()?.as_slice() {
        &[v] if v <= 0x0F => Ok(v),
        _ => Err(Error::Invalid { what: field.name }),
    }
}

/// Writes a mandatory element of the imperative part.
pub fn put_mandatory<T: IeValue>(w: &mut Writer, field: &Field, value: &T) -> Result<(), Error> {
    let body = |w: &mut Writer| {
        let start = w.len();
        value.encode(w)?;
        check_fixed(field, w.len() - start)
    };
    match field.format {
        Format::V => body(w),
        Format::Lv => w.lv(body),
        Format::LvE => w.lv_e(body),
        _ => Err(Error::Invalid {
            what: "format of a mandatory element",
        }),
    }
}

/// Writes two half-octet elements; `None` is a spare half octet.
pub fn put_halves<A: IeValue, B: IeValue>(
    w: &mut Writer,
    low: Option<(&Field, &A)>,
    high: Option<(&Field, &B)>,
) -> Result<(), Error> {
    let low = low.map_or(Ok(0), |(f, v)| half_of(f, v))?;
    let high = high.map_or(Ok(0), |(f, v)| half_of(f, v))?;
    w.u8(high << 4 | low);
    Ok(())
}

/// Writes a tagged element.
pub fn put_tagged<T: IeValue>(w: &mut Writer, field: &Field, value: &T) -> Result<(), Error> {
    let Some(iei) = field.iei else {
        return Err(Error::Invalid {
            what: "element without IEI",
        });
    };
    let body = |w: &mut Writer| {
        let start = w.len();
        value.encode(w)?;
        check_fixed(field, w.len() - start)
    };
    match field.format {
        Format::Tv1 => {
            w.u8(iei | half_of(field, value)?);
            Ok(())
        }
        Format::T => {
            w.u8(iei);
            Ok(())
        }
        Format::Tv => {
            w.u8(iei);
            body(w)
        }
        Format::Tlv => {
            w.u8(iei);
            w.lv(body)
        }
        Format::TlvE => {
            w.u8(iei);
            w.lv_e(body)
        }
        _ => Err(Error::Invalid {
            what: "format of a tagged element",
        }),
    }
}
