//! 5GS mobile identity (clause 9.11.3.4) and identity type (9.11.3.3).

use std::fmt;

use nas_common::{PlmnId, code_ie};
use nas_wire::{Error, IeValue, Reader, Writer, bcd};

code_ie!(
    /// 5GS identity type (clause 9.11.3.3).
    FivegsIdentityType, "5GS identity type", {
        SUCI = 1 => "SUCI",
        FIVEG_GUTI = 2 => "5G-GUTI",
        IMEI = 3 => "IMEI",
        FIVEG_S_TMSI = 4 => "5G-S-TMSI",
        IMEISV = 5 => "IMEISV",
        MAC_ADDRESS = 6 => "MAC address",
        EUI_64 = 7 => "EUI-64",
    }
);

const BAD: Error = Error::Invalid {
    what: "5GS mobile identity",
};

/// 5G globally unique temporary identifier (TS 23.003 clause 2.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Guti {
    pub plmn: PlmnId,
    pub amf_region_id: u8,
    /// 10 bits.
    pub amf_set_id: u16,
    /// 6 bits.
    pub amf_pointer: u8,
    pub tmsi: u32,
}

/// 5G-S-TMSI: the AMF set, pointer and 5G-TMSI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct STmsi {
    pub amf_set_id: u16,
    pub amf_pointer: u8,
    pub tmsi: u32,
}

/// Subscription concealed identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Suci {
    Imsi {
        plmn: PlmnId,
        /// One to four digits; empty if only filler was received.
        routing_indicator: String,
        /// 0 null scheme, 1 ECIES profile A, 2 ECIES profile B.
        protection_scheme: u8,
        home_network_public_key_id: u8,
        scheme_output: Vec<u8>,
    },
    /// SUPI format 1 network specific identifier, 2 GCI, 3 GLI; the SUCI is an NAI.
    Nai { supi_format: u8, nai: Vec<u8> },
}

impl Suci {
    /// The MSIN of an IMSI based SUCI with the null scheme.
    pub fn msin(&self) -> Option<String> {
        match self {
            Self::Imsi {
                protection_scheme: 0,
                scheme_output,
                ..
            } => bcd::decode(scheme_output).ok(),
            _ => None,
        }
    }
}

/// The value of the 5GS mobile identity IE.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FivegsMobileIdentity {
    NoIdentity,
    Suci(Suci),
    Guti(Guti),
    Imei(String),
    STmsi(STmsi),
    Imeisv(String),
    MacAddress {
        address: [u8; 6],
        not_usable_as_equipment_identifier: bool,
    },
    Eui64([u8; 8]),
}

/// IMEI and IMEISV digits: the first digit shares the type octet, and bit 4 of it says whether their number is odd.
fn read_digits(value: &[u8]) -> Result<String, Error> {
    let first = value[0];
    let mut digits = String::from(bcd::digit(first >> 4)?);
    digits.push_str(&bcd::decode(&value[1..])?);
    let odd = first & 0x08 != 0;
    if odd != (digits.len() % 2 == 1) {
        return Err(BAD);
    }
    Ok(digits)
}

fn write_digits(w: &mut Writer, kind: u8, digits: &str) -> Result<(), Error> {
    let mut chars = digits.chars();
    let first = chars.next().and_then(|c| c.to_digit(10)).ok_or(BAD)?;
    let odd = u8::from(digits.len() % 2 == 1);
    w.u8((first as u8) << 4 | odd << 3 | kind);
    w.bytes(&bcd::encode(chars.as_str())?);
    Ok(())
}

fn amf(r: &mut Reader<'_>) -> Result<(u16, u8, u32), Error> {
    let set_pointer = r.u16()?;
    Ok((set_pointer >> 6, (set_pointer & 0x3F) as u8, r.u32()?))
}

fn write_amf(w: &mut Writer, set: u16, pointer: u8, tmsi: u32) -> Result<(), Error> {
    if set > 0x3FF || pointer > 0x3F {
        return Err(BAD);
    }
    w.u16(set << 6 | u16::from(pointer));
    w.u32(tmsi);
    Ok(())
}

impl IeValue for FivegsMobileIdentity {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let first = r.u8()?;
        let exact = |r: &Reader<'_>, v| if r.is_empty() { Ok(v) } else { Err(BAD) };
        match first & 0x07 {
            0 => Ok(Self::NoIdentity),
            1 => match first >> 4 & 0x07 {
                format @ 1..=3 => Ok(Self::Suci(Suci::Nai {
                    supi_format: format,
                    nai: r.rest().to_vec(),
                })),
                // 0 is IMSI, "all other values are interpreted as IMSI"
                _ => {
                    let plmn = PlmnId::read(&mut r)?;
                    let routing = r.array::<2>()?;
                    let protection_scheme = r.u8()? & 0x0F;
                    let home_network_public_key_id = r.u8()?;
                    let mut routing_indicator = String::new();
                    for nibble in [
                        routing[0] & 0xF,
                        routing[0] >> 4,
                        routing[1] & 0xF,
                        routing[1] >> 4,
                    ] {
                        if nibble == 0xF {
                            break;
                        }
                        routing_indicator.push(bcd::digit(nibble)?);
                    }
                    Ok(Self::Suci(Suci::Imsi {
                        plmn,
                        routing_indicator,
                        protection_scheme,
                        home_network_public_key_id,
                        scheme_output: r.rest().to_vec(),
                    }))
                }
            },
            2 => {
                let plmn = PlmnId::read(&mut r)?;
                let amf_region_id = r.u8()?;
                let (amf_set_id, amf_pointer, tmsi) = amf(&mut r)?;
                exact(
                    &r,
                    Self::Guti(Guti {
                        plmn,
                        amf_region_id,
                        amf_set_id,
                        amf_pointer,
                        tmsi,
                    }),
                )
            }
            3 => read_digits(value).map(Self::Imei),
            4 => {
                let (amf_set_id, amf_pointer, tmsi) = amf(&mut r)?;
                exact(
                    &r,
                    Self::STmsi(STmsi {
                        amf_set_id,
                        amf_pointer,
                        tmsi,
                    }),
                )
            }
            5 => read_digits(value).map(Self::Imeisv),
            6 => {
                let address = r.array()?;
                let flag = first & 0x08 != 0;
                exact(
                    &r,
                    Self::MacAddress {
                        address,
                        not_usable_as_equipment_identifier: flag,
                    },
                )
            }
            _ => {
                let eui = r.array()?;
                exact(&r, Self::Eui64(eui))
            }
        }
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        match self {
            Self::NoIdentity => w.u8(0),
            Self::Suci(Suci::Imsi {
                plmn,
                routing_indicator,
                protection_scheme,
                home_network_public_key_id,
                scheme_output,
            }) => {
                // an indicator of filler digits only is not allowed to be sent but is received; it is written back as received
                if *protection_scheme > 0x0F || routing_indicator.len() > 4 {
                    return Err(BAD);
                }
                w.u8(0x01);
                plmn.write(w);
                let mut octets = bcd::encode(routing_indicator)?;
                octets.resize(2, 0xFF);
                w.bytes(&octets);
                w.u8(*protection_scheme);
                w.u8(*home_network_public_key_id);
                w.bytes(scheme_output);
            }
            Self::Suci(Suci::Nai { supi_format, nai }) => {
                if !(1..=3).contains(supi_format) {
                    return Err(BAD);
                }
                w.u8(supi_format << 4 | 0x01);
                w.bytes(nai);
            }
            Self::Guti(g) => {
                w.u8(0xF2);
                g.plmn.write(w);
                w.u8(g.amf_region_id);
                write_amf(w, g.amf_set_id, g.amf_pointer, g.tmsi)?;
            }
            Self::Imei(digits) => write_digits(w, 3, digits)?,
            Self::STmsi(s) => {
                w.u8(0xF4);
                write_amf(w, s.amf_set_id, s.amf_pointer, s.tmsi)?;
            }
            Self::Imeisv(digits) => write_digits(w, 5, digits)?,
            Self::MacAddress {
                address,
                not_usable_as_equipment_identifier,
            } => {
                w.u8(u8::from(*not_usable_as_equipment_identifier) << 3 | 6);
                w.bytes(address);
            }
            Self::Eui64(eui) => {
                w.u8(7);
                w.bytes(eui);
            }
        }
        Ok(())
    }

    fn sample(len: usize) -> Self {
        match len {
            0 | 1 => Self::NoIdentity,
            2..=7 => Self::STmsi(STmsi {
                amf_set_id: 1,
                amf_pointer: 1,
                tmsi: 1,
            }),
            8..=9 => Self::Imeisv("1234567890123456".into()),
            _ => Self::Guti(Guti {
                plmn: PlmnId::sample(3),
                amf_region_id: 1,
                amf_set_id: 1,
                amf_pointer: 1,
                tmsi: 1,
            }),
        }
    }
}

/// Short text for logs, for example `5G-GUTI 001-01 01/001/01 00000001`.
impl fmt::Display for FivegsMobileIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoIdentity => f.write_str("no identity"),
            Self::Suci(
                s @ Suci::Imsi {
                    plmn,
                    protection_scheme,
                    routing_indicator,
                    ..
                },
            ) => {
                write!(
                    f,
                    "SUCI {plmn} RI {routing_indicator} scheme {protection_scheme}"
                )?;
                match s.msin() {
                    Some(msin) => write!(f, " MSIN {msin}"),
                    None => Ok(()),
                }
            }
            Self::Suci(Suci::Nai { nai, .. }) => write!(f, "SUCI {}", nai.escape_ascii()),
            Self::Guti(g) => write!(
                f,
                "5G-GUTI {} {:02x}/{:03x}/{:02x} {:08x}",
                g.plmn, g.amf_region_id, g.amf_set_id, g.amf_pointer, g.tmsi
            ),
            Self::Imei(d) => write!(f, "IMEI {d}"),
            Self::STmsi(s) => write!(
                f,
                "5G-S-TMSI {:03x}/{:02x} {:08x}",
                s.amf_set_id, s.amf_pointer, s.tmsi
            ),
            Self::Imeisv(d) => write!(f, "IMEISV {d}"),
            Self::MacAddress { address, .. } => {
                f.write_str("MAC ")?;
                address
                    .iter()
                    .enumerate()
                    .try_for_each(|(i, b)| write!(f, "{}{b:02x}", if i > 0 { ":" } else { "" }))
            }
            Self::Eui64(e) => {
                f.write_str("EUI-64 ")?;
                e.iter().try_for_each(|b| write!(f, "{b:02x}"))
            }
        }
    }
}
