//! QoS rules, QoS flow descriptions and session AMBR (clauses 9.11.4.12 to 9.11.4.14).

use nas_common::bitrate::BitRate;
use nas_common::tft::Component;
use nas_wire::{Error, IeValue, Reader, Writer};

const BAD: Error = Error::Invalid { what: "QoS rules" };
const BAD_FLOW: Error = Error::Invalid {
    what: "QoS flow description",
};

/// Rule operation code (bits 6 to 8 of the operation octet).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleOperation {
    Reserved = 0,
    Create = 1,
    Delete = 2,
    AddFilters = 3,
    ReplaceFilters = 4,
    DeleteFilters = 5,
    Modify = 6,
    Reserved7 = 7,
}

impl RuleOperation {
    fn from_bits(v: u8) -> Self {
        match v {
            0 => Self::Reserved,
            1 => Self::Create,
            2 => Self::Delete,
            3 => Self::AddFilters,
            4 => Self::ReplaceFilters,
            5 => Self::DeleteFilters,
            6 => Self::Modify,
            _ => Self::Reserved7,
        }
    }
}

/// A packet filter of a QoS rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct QosPacketFilter {
    /// 1 downlink only, 2 uplink only, 3 bidirectional.
    pub direction: u8,
    /// 0 to 15.
    pub identifier: u8,
    pub components: Vec<Component>,
}

/// The packet filter list, whose form the operation decides.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RuleFilters {
    Filters(Vec<QosPacketFilter>),
    /// "Delete packet filters" lists identifiers only.
    Identifiers(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct QosRule {
    pub identifier: u8,
    pub operation: RuleOperation,
    /// The default QoS rule.
    pub default_rule: bool,
    pub filters: RuleFilters,
    /// The higher the value, the lower the precedence.
    pub precedence: Option<u8>,
    /// Segregation requested (bit 7) and QoS flow identifier; only together with `precedence`.
    pub segregation_qfi: Option<(bool, u8)>,
}

impl QosRule {
    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let identifier = r.u8()?;
        let mut body = Reader::new(r.lv_e()?);
        let head = body.u8()?;
        let operation = RuleOperation::from_bits(head >> 5);
        let count = head & 0x0F;
        let filters = if operation == RuleOperation::DeleteFilters {
            RuleFilters::Identifiers(
                body.bytes(usize::from(count))?
                    .iter()
                    .map(|i| i & 0x0F)
                    .collect(),
            )
        } else {
            let mut filters = Vec::new();
            for _ in 0..count {
                let head = body.u8()?;
                let mut contents = Reader::new(body.lv()?);
                let mut components = Vec::new();
                while !contents.is_empty() {
                    components.push(Component::read(&mut contents)?);
                }
                filters.push(QosPacketFilter {
                    direction: head >> 4 & 0x03,
                    identifier: head & 0x0F,
                    components,
                });
            }
            RuleFilters::Filters(filters)
        };
        let precedence = if body.is_empty() {
            None
        } else {
            Some(body.u8()?)
        };
        let segregation_qfi = if body.is_empty() {
            None
        } else {
            let v = body.u8()?;
            Some((v & 0x40 != 0, v & 0x3F))
        };
        if !body.is_empty() {
            return Err(BAD);
        }
        Ok(Self {
            identifier,
            operation,
            default_rule: head & 0x10 != 0,
            filters,
            precedence,
            segregation_qfi,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), Error> {
        let (count, identifiers) = match &self.filters {
            RuleFilters::Filters(f) => (f.len(), false),
            RuleFilters::Identifiers(i) => (i.len(), true),
        };
        if count > 15
            || (count > 0 && identifiers != (self.operation == RuleOperation::DeleteFilters))
            || (self.segregation_qfi.is_some() && self.precedence.is_none())
        {
            return Err(BAD);
        }
        w.u8(self.identifier);
        w.lv_e(|w| {
            w.u8((self.operation as u8) << 5 | u8::from(self.default_rule) << 4 | count as u8);
            match &self.filters {
                RuleFilters::Identifiers(ids) => {
                    for &id in ids {
                        if id > 15 {
                            return Err(BAD);
                        }
                        w.u8(id);
                    }
                }
                RuleFilters::Filters(filters) => {
                    for f in filters {
                        if f.direction > 3 || f.identifier > 15 {
                            return Err(BAD);
                        }
                        w.u8(f.direction << 4 | f.identifier);
                        w.lv(|w| {
                            f.components.iter().for_each(|c| c.write(w));
                            Ok(())
                        })?;
                    }
                }
            }
            if let Some(p) = self.precedence {
                w.u8(p);
            }
            if let Some((segregation, qfi)) = self.segregation_qfi {
                if qfi > 0x3F {
                    return Err(BAD);
                }
                w.u8(u8::from(segregation) << 6 | qfi);
            }
            Ok(())
        })
    }
}

/// QoS rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct QosRules(pub Vec<QosRule>);

impl IeValue for QosRules {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let mut rules = Vec::new();
        while !r.is_empty() {
            rules.push(QosRule::read(&mut r)?);
        }
        Ok(Self(rules))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        self.0.iter().try_for_each(|r| r.write(w))
    }

    fn sample(_: usize) -> Self {
        let filter = QosPacketFilter {
            direction: 3,
            identifier: 0,
            components: vec![Component::MatchAll],
        };
        Self(vec![QosRule {
            identifier: 1,
            operation: RuleOperation::Create,
            default_rule: true,
            filters: RuleFilters::Filters(vec![filter]),
            precedence: Some(255),
            segregation_qfi: Some((false, 1)),
        }])
    }
}

/// A parameter of a QoS flow description.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FlowParameter {
    FiveQi(u8),
    GfbrUplink(BitRate),
    GfbrDownlink(BitRate),
    MfbrUplink(BitRate),
    MfbrDownlink(BitRate),
    /// In milliseconds.
    AveragingWindow(u16),
    /// The EPS bearer identity in bits 5 to 8.
    EpsBearerIdentity(u8),
    Unknown {
        identifier: u8,
        contents: Vec<u8>,
    },
}

impl FlowParameter {
    fn read(identifier: u8, contents: &[u8]) -> Self {
        let rate = |c: &[u8]| match *c {
            [unit, a, b] => Some(BitRate {
                unit,
                value: u16::from_be_bytes([a, b]),
            }),
            _ => None,
        };
        let known = match (identifier, contents) {
            (1, &[v]) => Some(Self::FiveQi(v)),
            (2, c) => rate(c).map(Self::GfbrUplink),
            (3, c) => rate(c).map(Self::GfbrDownlink),
            (4, c) => rate(c).map(Self::MfbrUplink),
            (5, c) => rate(c).map(Self::MfbrDownlink),
            (6, &[a, b]) => Some(Self::AveragingWindow(u16::from_be_bytes([a, b]))),
            (7, &[v]) => Some(Self::EpsBearerIdentity(v)),
            _ => None,
        };
        known.unwrap_or_else(|| Self::Unknown {
            identifier,
            contents: contents.to_vec(),
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), Error> {
        let (identifier, contents) = match self {
            Self::FiveQi(v) => (1, vec![*v]),
            Self::GfbrUplink(r) => (2, rate_octets(r)),
            Self::GfbrDownlink(r) => (3, rate_octets(r)),
            Self::MfbrUplink(r) => (4, rate_octets(r)),
            Self::MfbrDownlink(r) => (5, rate_octets(r)),
            Self::AveragingWindow(v) => (6, v.to_be_bytes().to_vec()),
            Self::EpsBearerIdentity(v) => (7, vec![*v]),
            Self::Unknown {
                identifier,
                contents,
            } => (*identifier, contents.clone()),
        };
        w.u8(identifier);
        w.lv(|w| {
            w.bytes(&contents);
            Ok(())
        })
    }
}

fn rate_octets(r: &BitRate) -> Vec<u8> {
    let [a, b] = r.value.to_be_bytes();
    vec![r.unit, a, b]
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct QosFlowDescription {
    pub qfi: u8,
    /// 1 create, 2 delete, 3 modify.
    pub operation: u8,
    /// Bit 7 of octet 6: "parameters list is included" (create, delete) or "replace the parameters" (modify).
    pub e_bit: bool,
    pub parameters: Vec<FlowParameter>,
}

/// QoS flow descriptions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct QosFlowDescriptions(pub Vec<QosFlowDescription>);

impl IeValue for QosFlowDescriptions {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let mut list = Vec::new();
        while !r.is_empty() {
            let qfi = r.u8()? & 0x3F;
            let operation = r.u8()? >> 5;
            let head = r.u8()?;
            let parameters = (0..head & 0x3F)
                .map(|_| Ok(FlowParameter::read(r.u8()?, r.lv()?)))
                .collect::<Result<_, Error>>()?;
            list.push(QosFlowDescription {
                qfi,
                operation,
                e_bit: head & 0x40 != 0,
                parameters,
            });
        }
        Ok(Self(list))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for d in &self.0 {
            if d.qfi > 0x3F || d.operation > 7 || d.parameters.len() > 0x3F {
                return Err(BAD_FLOW);
            }
            w.u8(d.qfi);
            w.u8(d.operation << 5);
            w.u8(u8::from(d.e_bit) << 6 | d.parameters.len() as u8);
            d.parameters.iter().try_for_each(|p| p.write(w))?;
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(vec![QosFlowDescription {
            qfi: 1,
            operation: 1,
            e_bit: true,
            parameters: vec![
                FlowParameter::FiveQi(9),
                FlowParameter::AveragingWindow(2000),
            ],
        }])
    }
}

/// Session-AMBR: the downlink and uplink aggregate maximum bit rates of the PDU session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct SessionAmbr {
    pub downlink: BitRate,
    pub uplink: BitRate,
}

impl IeValue for SessionAmbr {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let &[du, d1, d2, uu, u1, u2] = value else {
            return Err(Error::Length {
                what: "Session-AMBR",
                length: value.len(),
            });
        };
        Ok(Self {
            downlink: BitRate {
                unit: du,
                value: u16::from_be_bytes([d1, d2]),
            },
            uplink: BitRate {
                unit: uu,
                value: u16::from_be_bytes([u1, u2]),
            },
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for r in [self.downlink, self.uplink] {
            w.u8(r.unit);
            w.u16(r.value);
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        let rate = BitRate {
            unit: 6,
            value: 100,
        };
        Self {
            downlink: rate,
            uplink: rate,
        }
    }
}
