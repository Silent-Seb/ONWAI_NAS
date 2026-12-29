//! Traffic flow template (TS 24.008 clause 10.5.6.12, Table 10.5.162); EPS uses it for TFTs and traffic flow aggregates.

use std::net::{Ipv4Addr, Ipv6Addr};

use nas_wire::{Error, IeValue, Reader, Writer};

/// TFT operation code (bits 6 to 8 of the first octet).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Operation {
    Ignore = 0,
    CreateNew = 1,
    DeleteExisting = 2,
    AddFilters = 3,
    ReplaceFilters = 4,
    DeleteFilters = 5,
    NoOperation = 6,
    Reserved = 7,
}

impl Operation {
    fn from_bits(v: u8) -> Self {
        match v {
            0 => Self::Ignore,
            1 => Self::CreateNew,
            2 => Self::DeleteExisting,
            3 => Self::AddFilters,
            4 => Self::ReplaceFilters,
            5 => Self::DeleteFilters,
            6 => Self::NoOperation,
            _ => Self::Reserved,
        }
    }
}

/// Packet filter component (type identifier and value).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Component {
    Ipv4Remote {
        address: Ipv4Addr,
        mask: Ipv4Addr,
    },
    Ipv4Local {
        address: Ipv4Addr,
        mask: Ipv4Addr,
    },
    Ipv6Remote {
        address: Ipv6Addr,
        mask: Ipv6Addr,
    },
    Ipv6RemotePrefix {
        address: Ipv6Addr,
        prefix_length: u8,
    },
    Ipv6LocalPrefix {
        address: Ipv6Addr,
        prefix_length: u8,
    },
    Protocol(u8),
    LocalPort(u16),
    LocalPortRange {
        low: u16,
        high: u16,
    },
    RemotePort(u16),
    RemotePortRange {
        low: u16,
        high: u16,
    },
    SecurityParameterIndex(u32),
    TypeOfService {
        value: u8,
        mask: u8,
    },
    FlowLabel(u32),
    DestinationMac([u8; 6]),
    SourceMac([u8; 6]),
    CTagVid(u16),
    STagVid(u16),
    CTagPcpDei(u8),
    STagPcpDei(u8),
    Ethertype(u16),
    /// Match all packets (5GS only, TS 24.501 Table 9.11.4.13.1).
    MatchAll,
    /// Destination MAC address range (5GS only).
    DestinationMacRange {
        low: [u8; 6],
        high: [u8; 6],
    },
    /// Source MAC address range (5GS only).
    SourceMacRange {
        low: [u8; 6],
        high: [u8; 6],
    },
    /// Extended C-TAG PCP/DEI, with presence bits (5GS only).
    CTagPcpDeiExtended(u8),
    /// Extended S-TAG PCP/DEI, with presence bits (5GS only).
    STagPcpDeiExtended(u8),
    /// (S)RTP multiplexed media identification information entries, as sent behind their length octets (5GS only).
    RtpMediaIdentification(Vec<Vec<u8>>),
    /// A reserved type identifier: its length is unknown, so it takes the rest of the filter.
    Unknown {
        kind: u8,
        rest: Vec<u8>,
    },
}

impl Component {
    /// Reads one component: type identifier and value.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let kind = r.u8()?;
        let v4 = |r: &mut Reader<'_>| r.array::<4>().map(Ipv4Addr::from);
        let v6 = |r: &mut Reader<'_>| r.array::<16>().map(Ipv6Addr::from);
        Ok(match kind {
            0x10 => Self::Ipv4Remote {
                address: v4(r)?,
                mask: v4(r)?,
            },
            0x11 => Self::Ipv4Local {
                address: v4(r)?,
                mask: v4(r)?,
            },
            0x20 => Self::Ipv6Remote {
                address: v6(r)?,
                mask: v6(r)?,
            },
            0x21 => Self::Ipv6RemotePrefix {
                address: v6(r)?,
                prefix_length: r.u8()?,
            },
            0x23 => Self::Ipv6LocalPrefix {
                address: v6(r)?,
                prefix_length: r.u8()?,
            },
            0x30 => Self::Protocol(r.u8()?),
            0x40 => Self::LocalPort(r.u16()?),
            0x41 => Self::LocalPortRange {
                low: r.u16()?,
                high: r.u16()?,
            },
            0x50 => Self::RemotePort(r.u16()?),
            0x51 => Self::RemotePortRange {
                low: r.u16()?,
                high: r.u16()?,
            },
            0x60 => Self::SecurityParameterIndex(r.u32()?),
            0x70 => Self::TypeOfService {
                value: r.u8()?,
                mask: r.u8()?,
            },
            0x80 => Self::FlowLabel(r.u24()?),
            0x81 => Self::DestinationMac(r.array()?),
            0x82 => Self::SourceMac(r.array()?),
            0x83 => Self::CTagVid(r.u16()?),
            0x84 => Self::STagVid(r.u16()?),
            0x85 => Self::CTagPcpDei(r.u8()?),
            0x86 => Self::STagPcpDei(r.u8()?),
            0x87 => Self::Ethertype(r.u16()?),
            0x01 => Self::MatchAll,
            0x88 => Self::DestinationMacRange {
                low: r.array()?,
                high: r.array()?,
            },
            0x89 => Self::SourceMacRange {
                low: r.array()?,
                high: r.array()?,
            },
            0x8A => Self::CTagPcpDeiExtended(r.u8()?),
            0x8B => Self::STagPcpDeiExtended(r.u8()?),
            0x91 => {
                let count = r.u8()?;
                let entries = (0..count)
                    .map(|_| r.lv().map(<[u8]>::to_vec))
                    .collect::<Result<_, _>>()?;
                Self::RtpMediaIdentification(entries)
            }
            kind => Self::Unknown {
                kind,
                rest: r.rest().to_vec(),
            },
        })
    }

    /// Writes the type identifier and value. Entries of more than 255 octets are cut to what their length octet can say.
    pub fn write(&self, w: &mut Writer) {
        match *self {
            Self::Ipv4Remote { address, mask } => {
                w.u8(0x10);
                w.bytes(&address.octets());
                w.bytes(&mask.octets());
            }
            Self::Ipv4Local { address, mask } => {
                w.u8(0x11);
                w.bytes(&address.octets());
                w.bytes(&mask.octets());
            }
            Self::Ipv6Remote { address, mask } => {
                w.u8(0x20);
                w.bytes(&address.octets());
                w.bytes(&mask.octets());
            }
            Self::Ipv6RemotePrefix {
                address,
                prefix_length,
            } => {
                w.u8(0x21);
                w.bytes(&address.octets());
                w.u8(prefix_length);
            }
            Self::Ipv6LocalPrefix {
                address,
                prefix_length,
            } => {
                w.u8(0x23);
                w.bytes(&address.octets());
                w.u8(prefix_length);
            }
            Self::Protocol(v) => w.bytes(&[0x30, v]),
            Self::LocalPort(v) => {
                w.u8(0x40);
                w.u16(v);
            }
            Self::LocalPortRange { low, high } => {
                w.u8(0x41);
                w.u16(low);
                w.u16(high);
            }
            Self::RemotePort(v) => {
                w.u8(0x50);
                w.u16(v);
            }
            Self::RemotePortRange { low, high } => {
                w.u8(0x51);
                w.u16(low);
                w.u16(high);
            }
            Self::SecurityParameterIndex(v) => {
                w.u8(0x60);
                w.u32(v);
            }
            Self::TypeOfService { value, mask } => w.bytes(&[0x70, value, mask]),
            Self::FlowLabel(v) => {
                w.u8(0x80);
                w.u24(v);
            }
            Self::DestinationMac(v) => {
                w.u8(0x81);
                w.bytes(&v);
            }
            Self::SourceMac(v) => {
                w.u8(0x82);
                w.bytes(&v);
            }
            Self::CTagVid(v) => {
                w.u8(0x83);
                w.u16(v);
            }
            Self::STagVid(v) => {
                w.u8(0x84);
                w.u16(v);
            }
            Self::CTagPcpDei(v) => w.bytes(&[0x85, v]),
            Self::STagPcpDei(v) => w.bytes(&[0x86, v]),
            Self::Ethertype(v) => {
                w.u8(0x87);
                w.u16(v);
            }
            Self::MatchAll => w.u8(0x01),
            Self::DestinationMacRange { low, high } => {
                w.u8(0x88);
                w.bytes(&low);
                w.bytes(&high);
            }
            Self::SourceMacRange { low, high } => {
                w.u8(0x89);
                w.bytes(&low);
                w.bytes(&high);
            }
            Self::CTagPcpDeiExtended(v) => w.bytes(&[0x8A, v]),
            Self::STagPcpDeiExtended(v) => w.bytes(&[0x8B, v]),
            Self::RtpMediaIdentification(ref entries) => {
                w.u8(0x91);
                w.u8(entries.len().min(255) as u8);
                for e in entries.iter().take(255) {
                    let e = &e[..e.len().min(255)];
                    w.u8(e.len() as u8);
                    w.bytes(e);
                }
            }
            Self::Unknown { kind, ref rest } => {
                w.u8(kind);
                w.bytes(rest);
            }
        }
    }
}

/// A packet filter of a "create", "add" or "replace" operation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PacketFilter {
    /// 0 to 15.
    pub identifier: u8,
    /// Bits 5 and 6: 0 pre Release 7, 1 downlink, 2 uplink, 3 bidirectional.
    pub direction: u8,
    /// Evaluation precedence: the higher the value, the lower the precedence.
    pub precedence: u8,
    pub components: Vec<Component>,
}

/// The packet filter list, whose form the operation decides.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FilterList {
    Filters(Vec<PacketFilter>),
    /// "Delete packet filters from existing TFT" lists identifiers only.
    Identifiers(Vec<u8>),
}

/// An entry of the parameters list.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Parameter {
    pub identifier: u8,
    pub contents: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tft {
    pub operation: Operation,
    pub filters: FilterList,
    /// Present exactly when the E bit is set.
    pub parameters: Option<Vec<Parameter>>,
}

const BAD: Error = Error::Invalid {
    what: "traffic flow template",
};

impl IeValue for Tft {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let first = r.u8()?;
        let operation = Operation::from_bits(first >> 5);
        let count = first & 0x0F;
        let filters = if operation == Operation::DeleteFilters {
            let ids = r.bytes(usize::from(count))?;
            FilterList::Identifiers(ids.iter().map(|i| i & 0x0F).collect())
        } else {
            let mut filters = Vec::new();
            for _ in 0..count {
                let head = r.u8()?;
                let precedence = r.u8()?;
                let mut body = Reader::new(r.lv()?);
                let mut components = Vec::new();
                while !body.is_empty() {
                    components.push(Component::read(&mut body)?);
                }
                filters.push(PacketFilter {
                    identifier: head & 0x0F,
                    direction: head >> 4 & 0x03,
                    precedence,
                    components,
                });
            }
            FilterList::Filters(filters)
        };
        let parameters = if first & 0x10 != 0 {
            let mut list = Vec::new();
            while !r.is_empty() {
                list.push(Parameter {
                    identifier: r.u8()?,
                    contents: r.lv()?.to_vec(),
                });
            }
            Some(list)
        } else if r.is_empty() {
            None
        } else {
            return Err(BAD);
        };
        Ok(Self {
            operation,
            filters,
            parameters,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        let count = match &self.filters {
            FilterList::Filters(f) => f.len(),
            FilterList::Identifiers(i) => i.len(),
        };
        let identifiers = matches!(self.filters, FilterList::Identifiers(_));
        if count > 15 || identifiers != (self.operation == Operation::DeleteFilters) && count > 0 {
            return Err(BAD);
        }
        let e = u8::from(self.parameters.is_some()) << 4;
        w.u8((self.operation as u8) << 5 | e | count as u8);
        match &self.filters {
            FilterList::Identifiers(ids) => {
                for &id in ids {
                    if id > 15 {
                        return Err(BAD);
                    }
                    w.u8(id);
                }
            }
            FilterList::Filters(filters) => {
                for f in filters {
                    if f.identifier > 15 || f.direction > 3 {
                        return Err(BAD);
                    }
                    w.u8(f.direction << 4 | f.identifier);
                    w.u8(f.precedence);
                    w.lv(|w| {
                        f.components.iter().for_each(|c| c.write(w));
                        Ok(())
                    })?;
                }
            }
        }
        for p in self.parameters.iter().flatten() {
            w.u8(p.identifier);
            w.lv(|w| {
                w.bytes(&p.contents);
                Ok(())
            })?;
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            operation: Operation::DeleteExisting,
            filters: FilterList::Filters(Vec::new()),
            parameters: None,
        }
    }
}
