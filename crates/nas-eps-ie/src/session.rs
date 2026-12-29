//! Elements of EPS session management (clauses 9.9.4.x, with those of TS 24.008 clause 10.5.6).

use std::net::Ipv4Addr;

use nas_common::bitrate::unit_bps;
use nas_wire::{Error, IeValue, Reader, Writer};

use crate::macros::value;

/// The bit rate in kbps of a one-octet bit rate code of the basic range (TS 24.008 Table 10.5.156, used by clauses 9.9.4.2 and
/// 9.9.4.3). `None` for the code 0, which is reserved or means "subscribed".
pub fn basic_kbps(code: u8) -> Option<u32> {
    let v = u32::from(code);
    match code {
        0 => None,
        1..=63 => Some(v),
        64..=127 => Some(64 + (v - 64) * 8),
        128..=254 => Some(576 + (v - 128) * 64),
        255 => Some(0),
    }
}

/// EPS quality of service (clause 9.9.4.3). The bit rate octets after the QCI are kept as sent: none, 4 (basic), 8 (with
/// extended) or 12 (with extended-2), in the order maximum uplink, maximum downlink, guaranteed uplink, guaranteed downlink.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EpsQos {
    pub qci: u8,
    pub bit_rates: Vec<u8>,
}

impl EpsQos {
    /// The basic bit rate codes as kbps: maximum uplink, maximum downlink, guaranteed uplink, guaranteed downlink. The
    /// extended octets, which replace a basic value when not zero, are not applied.
    pub fn basic_rates_kbps(&self) -> [Option<u32>; 4] {
        std::array::from_fn(|i| self.bit_rates.get(i).and_then(|&c| basic_kbps(c)))
    }
}

impl IeValue for EpsQos {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let (&qci, rest) = value.split_first().ok_or(Error::Length {
            what: "EPS quality of service",
            length: 0,
        })?;
        Ok(Self {
            qci,
            bit_rates: rest.to_vec(),
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(self.qci);
        w.bytes(&self.bit_rates);
        Ok(())
    }

    fn sample(len: usize) -> Self {
        Self {
            qci: 9,
            bit_rates: vec![0; len.saturating_sub(1)],
        }
    }
}

/// APN aggregate maximum bit rate (clause 9.9.4.2): downlink and uplink codes, then optionally the extended and extended-2
/// octets.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ApnAmbr {
    pub downlink: u8,
    pub uplink: u8,
    pub extensions: Vec<u8>,
}

impl IeValue for ApnAmbr {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        Ok(Self {
            downlink: r.u8()?,
            uplink: r.u8()?,
            extensions: r.rest().to_vec(),
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(self.downlink);
        w.u8(self.uplink);
        w.bytes(&self.extensions);
        Ok(())
    }

    fn sample(len: usize) -> Self {
        Self {
            downlink: 1,
            uplink: 1,
            extensions: vec![0; len.saturating_sub(2)],
        }
    }
}

/// Extended APN aggregate maximum bit rate (clause 9.9.4.29).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExtendedApnAmbr {
    pub downlink_unit: u8,
    pub downlink: u16,
    pub uplink_unit: u8,
    pub uplink: u16,
}

impl ExtendedApnAmbr {
    /// Bits per second of a value in a unit; units 0 to 2 are not used. Unit 3 is 4 Mbps and each next one four times as much.
    pub fn bps(unit: u8, value: u16) -> Option<u64> {
        let unit = (unit >= 3).then(|| unit.saturating_add(4))?;
        unit_bps(unit)?.checked_mul(u64::from(value))
    }
}

impl IeValue for ExtendedApnAmbr {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let &[du, d1, d2, uu, u1, u2] = value else {
            return Err(Error::Length {
                what: "extended APN-AMBR",
                length: value.len(),
            });
        };
        Ok(Self {
            downlink_unit: du,
            downlink: u16::from_be_bytes([d1, d2]),
            uplink_unit: uu,
            uplink: u16::from_be_bytes([u1, u2]),
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(self.downlink_unit);
        w.u16(self.downlink);
        w.u8(self.uplink_unit);
        w.u16(self.uplink);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            downlink_unit: 3,
            downlink: 1,
            uplink_unit: 3,
            uplink: 1,
        }
    }
}

/// PDN address (clause 9.9.4.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PdnAddress {
    Ipv4(Ipv4Addr),
    /// The interface identifier of the IPv6 address.
    Ipv6([u8; 8]),
    Ipv4v6([u8; 8], Ipv4Addr),
    /// Four spare octets.
    NonIp,
    /// Four spare octets.
    Ethernet,
}

impl IeValue for PdnAddress {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let address = match r.u8()? & 0x07 {
            1 => Self::Ipv4(Ipv4Addr::from(r.array::<4>()?)),
            2 => Self::Ipv6(r.array()?),
            3 => Self::Ipv4v6(r.array()?, Ipv4Addr::from(r.array::<4>()?)),
            kind @ (5 | 6) => {
                r.array::<4>()?;
                if kind == 5 {
                    Self::NonIp
                } else {
                    Self::Ethernet
                }
            }
            _ => {
                return Err(Error::Invalid {
                    what: "PDN address type",
                });
            }
        };
        if r.is_empty() {
            Ok(address)
        } else {
            Err(Error::Length {
                what: "PDN address",
                length: value.len(),
            })
        }
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        match self {
            Self::Ipv4(a) => {
                w.u8(1);
                w.bytes(&a.octets());
            }
            Self::Ipv6(id) => {
                w.u8(2);
                w.bytes(id);
            }
            Self::Ipv4v6(id, a) => {
                w.u8(3);
                w.bytes(id);
                w.bytes(&a.octets());
            }
            Self::NonIp => w.bytes(&[5, 0, 0, 0, 0]),
            Self::Ethernet => w.bytes(&[6, 0, 0, 0, 0]),
        }
        Ok(())
    }

    fn sample(len: usize) -> Self {
        if len >= 9 {
            Self::Ipv6([1; 8])
        } else {
            Self::Ipv4(Ipv4Addr::new(10, 0, 0, 1))
        }
    }
}

value!(
    /// PDN type (clause 9.9.4.10): 1 IPv4, 2 IPv6, 3 IPv4v6, 5 non IP, 6 Ethernet.
    PdnType,
    "PDN type",
    0x07
);
value!(
    /// Request type (TS 24.008 clause 10.5.6.17): 1 initial request, 2 handover, 4 emergency, 6 handover of emergency bearer
    /// services.
    RequestType,
    "request type",
    0x07
);
value!(
    /// ESM information transfer flag (clause 9.9.4.5): 1 security protected ESM information transfer required.
    EsmInformationTransferFlag,
    "ESM information transfer flag",
    0x01
);
value!(
    /// Linked EPS bearer identity (clause 9.9.4.6).
    LinkedEpsBearerIdentity,
    "linked EPS bearer identity",
    0x0F
);
value!(
    /// Notification indicator (clause 9.9.4.7A): 1 SRVCC handover cancelled, IMS session re-establishment required.
    NotificationIndicator,
    "notification indicator",
    0xFF
);
value!(
    /// Radio priority (TS 24.008 clause 10.5.7.2), 1 (highest) to 4.
    RadioPriority,
    "radio priority",
    0x07
);
value!(
    /// LLC service access point identifier (TS 24.008 clause 10.5.6.9).
    LlcSapi,
    "LLC SAPI",
    0x0F
);
value!(
    /// Packet flow identifier (TS 24.008 clause 10.5.6.11).
    PacketFlowIdentifier,
    "packet flow identifier",
    0x7F
);
value!(
    /// Re-attempt indicator (clause 9.9.4.13A): bit 1 no re-attempt in A/Gb, Iu or N1 mode, bit 2 none in equivalent PLMNs.
    ReAttemptIndicator,
    "re-attempt indicator",
    0x03
);
value!(
    /// Release assistance indication (clause 9.9.4.25): 1 no further data expected, 2 one downlink transmission expected.
    ReleaseAssistanceIndication,
    "release assistance indication",
    0x03
);
