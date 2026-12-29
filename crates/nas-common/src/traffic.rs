//! Traffic descriptor components (TS 24.526 Table 5.2.1), used by URSP rules and by ATSSS rules (TS 24.193 clause 6.1.3).
//!
//! The identifiers are not those of the packet filter components of QoS rules: here 0x89 and 0x8A are the extended PCP/DEI types.

use std::net::{Ipv4Addr, Ipv6Addr};

use nas_wire::{Error, IeValue, Reader, Writer};

use crate::Apn;

const BAD: Error = Error::Invalid {
    what: "traffic descriptor",
};

/// The fields of an IP 3 tuple component that are present; at least one, never both addresses or both port forms.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct IpTuple {
    pub ipv4: Option<(Ipv4Addr, Ipv4Addr)>,
    pub ipv6: Option<(Ipv6Addr, u8)>,
    pub protocol: Option<u8>,
    pub port: Option<u16>,
    pub port_range: Option<(u16, u16)>,
}

impl IpTuple {
    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let bitmap = r.u8()?;
        let has = |bit: u8| bitmap & (1 << (bit - 1)) != 0;
        Ok(Self {
            ipv4: if has(1) {
                Some((r.array::<4>()?.into(), r.array::<4>()?.into()))
            } else {
                None
            },
            ipv6: if has(2) {
                Some((r.array::<16>()?.into(), r.u8()?))
            } else {
                None
            },
            protocol: if has(3) { Some(r.u8()?) } else { None },
            port: if has(4) { Some(r.u16()?) } else { None },
            port_range: if has(5) {
                Some((r.u16()?, r.u16()?))
            } else {
                None
            },
        })
    }

    fn write(&self, w: &mut Writer) {
        let present = [
            self.ipv4.is_some(),
            self.ipv6.is_some(),
            self.protocol.is_some(),
            self.port.is_some(),
            self.port_range.is_some(),
        ];
        w.u8(present
            .iter()
            .enumerate()
            .fold(0, |b, (i, &p)| b | u8::from(p) << i));
        if let Some((a, m)) = self.ipv4 {
            w.bytes(&a.octets());
            w.bytes(&m.octets());
        }
        if let Some((a, p)) = self.ipv6 {
            w.bytes(&a.octets());
            w.u8(p);
        }
        if let Some(p) = self.protocol {
            w.u8(p);
        }
        if let Some(p) = self.port {
            w.u16(p);
        }
        if let Some((low, high)) = self.port_range {
            w.u16(low);
            w.u16(high);
        }
    }
}

/// One component of a traffic descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TrafficComponent {
    MatchAll,
    /// OS identity (a UUID) and OS specific application identity.
    OsIdAppId {
        os_id: [u8; 16],
        app_id: Vec<u8>,
    },
    Ipv4Remote {
        address: Ipv4Addr,
        mask: Ipv4Addr,
    },
    Ipv6Remote {
        address: Ipv6Addr,
        prefix_length: u8,
    },
    Protocol(u8),
    RemotePort(u16),
    RemotePortRange {
        low: u16,
        high: u16,
    },
    IpTuple(IpTuple),
    SecurityParameterIndex(u32),
    TypeOfService {
        value: u8,
        mask: u8,
    },
    FlowLabel(u32),
    DestinationMac([u8; 6]),
    CTagVid(u16),
    STagVid(u16),
    CTagPcpDei(u8),
    STagPcpDei(u8),
    Ethertype(u16),
    Dnn(Apn),
    CTagPcpDeiExtended(u8),
    STagPcpDeiExtended(u8),
    ConnectionCapabilities(Vec<u8>),
    DestinationFqdn(Vec<u8>),
    RegularExpression(Vec<u8>),
    OsAppId(Vec<u8>),
    DestinationMacRange {
        low: [u8; 6],
        high: [u8; 6],
    },
    PinId(Vec<u8>),
    ConnectivityGroupId(Vec<u8>),
    /// A spare type identifier: its length is unknown, so it takes the rest of the descriptor.
    Unknown {
        kind: u8,
        rest: Vec<u8>,
    },
}

fn lv(w: &mut Writer, value: &[u8]) -> Result<(), Error> {
    w.lv(|w| {
        w.bytes(value);
        Ok(())
    })
}

impl TrafficComponent {
    /// Reads one component: type identifier and value.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let kind = r.u8()?;
        let octets = |r: &mut Reader<'_>| r.lv().map(<[u8]>::to_vec);
        Ok(match kind {
            0x01 => Self::MatchAll,
            0x08 => Self::OsIdAppId {
                os_id: r.array()?,
                app_id: octets(r)?,
            },
            0x10 => Self::Ipv4Remote {
                address: r.array::<4>()?.into(),
                mask: r.array::<4>()?.into(),
            },
            0x21 => Self::Ipv6Remote {
                address: r.array::<16>()?.into(),
                prefix_length: r.u8()?,
            },
            0x30 => Self::Protocol(r.u8()?),
            0x50 => Self::RemotePort(r.u16()?),
            0x51 => Self::RemotePortRange {
                low: r.u16()?,
                high: r.u16()?,
            },
            0x52 => Self::IpTuple(IpTuple::read(r)?),
            0x60 => Self::SecurityParameterIndex(r.u32()?),
            0x70 => Self::TypeOfService {
                value: r.u8()?,
                mask: r.u8()?,
            },
            0x80 => Self::FlowLabel(r.u24()?),
            0x81 => Self::DestinationMac(r.array()?),
            0x83 => Self::CTagVid(r.u16()?),
            0x84 => Self::STagVid(r.u16()?),
            0x85 => Self::CTagPcpDei(r.u8()?),
            0x86 => Self::STagPcpDei(r.u8()?),
            0x87 => Self::Ethertype(r.u16()?),
            0x88 => Self::Dnn(Apn::decode(r.lv()?)?),
            0x89 => Self::CTagPcpDeiExtended(r.u8()?),
            0x8A => Self::STagPcpDeiExtended(r.u8()?),
            0x90 => Self::ConnectionCapabilities(octets(r)?),
            0x91 => Self::DestinationFqdn(octets(r)?),
            0x92 => Self::RegularExpression(octets(r)?),
            0xA0 => Self::OsAppId(octets(r)?),
            0xA1 => Self::DestinationMacRange {
                low: r.array()?,
                high: r.array()?,
            },
            0xA2 => Self::PinId(octets(r)?),
            0xA3 => Self::ConnectivityGroupId(octets(r)?),
            kind => Self::Unknown {
                kind,
                rest: r.rest().to_vec(),
            },
        })
    }

    /// Writes the type identifier and value.
    pub fn write(&self, w: &mut Writer) -> Result<(), Error> {
        match self {
            Self::MatchAll => w.u8(0x01),
            Self::OsIdAppId { os_id, app_id } => {
                w.u8(0x08);
                w.bytes(os_id);
                lv(w, app_id)?;
            }
            Self::Ipv4Remote { address, mask } => {
                w.u8(0x10);
                w.bytes(&address.octets());
                w.bytes(&mask.octets());
            }
            Self::Ipv6Remote {
                address,
                prefix_length,
            } => {
                w.u8(0x21);
                w.bytes(&address.octets());
                w.u8(*prefix_length);
            }
            Self::Protocol(v) => w.bytes(&[0x30, *v]),
            Self::RemotePort(v) => {
                w.u8(0x50);
                w.u16(*v);
            }
            Self::RemotePortRange { low, high } => {
                w.u8(0x51);
                w.u16(*low);
                w.u16(*high);
            }
            Self::IpTuple(t) => {
                w.u8(0x52);
                t.write(w);
            }
            Self::SecurityParameterIndex(v) => {
                w.u8(0x60);
                w.u32(*v);
            }
            Self::TypeOfService { value, mask } => w.bytes(&[0x70, *value, *mask]),
            Self::FlowLabel(v) => {
                w.u8(0x80);
                w.u24(*v);
            }
            Self::DestinationMac(v) => {
                w.u8(0x81);
                w.bytes(v);
            }
            Self::CTagVid(v) => {
                w.u8(0x83);
                w.u16(*v);
            }
            Self::STagVid(v) => {
                w.u8(0x84);
                w.u16(*v);
            }
            Self::CTagPcpDei(v) => w.bytes(&[0x85, *v]),
            Self::STagPcpDei(v) => w.bytes(&[0x86, *v]),
            Self::Ethertype(v) => {
                w.u8(0x87);
                w.u16(*v);
            }
            Self::Dnn(dnn) => {
                w.u8(0x88);
                w.lv(|w| dnn.encode(w))?;
            }
            Self::CTagPcpDeiExtended(v) => w.bytes(&[0x89, *v]),
            Self::STagPcpDeiExtended(v) => w.bytes(&[0x8A, *v]),
            Self::ConnectionCapabilities(v) => {
                w.u8(0x90);
                lv(w, v)?;
            }
            Self::DestinationFqdn(v) => {
                w.u8(0x91);
                lv(w, v)?;
            }
            Self::RegularExpression(v) => {
                w.u8(0x92);
                lv(w, v)?;
            }
            Self::OsAppId(v) => {
                w.u8(0xA0);
                lv(w, v)?;
            }
            Self::DestinationMacRange { low, high } => {
                w.u8(0xA1);
                w.bytes(low);
                w.bytes(high);
            }
            Self::PinId(v) => {
                w.u8(0xA2);
                lv(w, v)?;
            }
            Self::ConnectivityGroupId(v) => {
                w.u8(0xA3);
                lv(w, v)?;
            }
            Self::Unknown { kind, rest } => {
                w.u8(*kind);
                w.bytes(rest);
            }
        }
        Ok(())
    }
}

/// The components of a traffic descriptor, which fill all the given octets.
pub fn decode_components(octets: &[u8]) -> Result<Vec<TrafficComponent>, Error> {
    let mut r = Reader::new(octets);
    let mut list = Vec::new();
    while !r.is_empty() {
        list.push(TrafficComponent::read(&mut r)?);
    }
    if list.is_empty() { Err(BAD) } else { Ok(list) }
}

pub fn encode_components(list: &[TrafficComponent], w: &mut Writer) -> Result<(), Error> {
    list.iter().try_for_each(|c| c.write(w))
}
