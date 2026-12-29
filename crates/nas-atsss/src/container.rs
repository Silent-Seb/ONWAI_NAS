//! The contents of the ATSSS container (TS 24.501 clause 9.11.4.22): ATSSS parameters.
//!
//! A parameter whose contents cannot be decoded is kept as [`Parameter::Raw`], so the container re-encodes identically.

use std::net::{Ipv4Addr, Ipv6Addr};

use nas_common::traffic::{TrafficComponent, decode_components, encode_components};
use nas_wire::{Error, IeValue, Reader, Writer};

const BAD: Error = Error::Invalid {
    what: "ATSSS parameter",
};

/// Steering functionality (octet f+2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SteeringFunctionality(pub u8);

impl SteeringFunctionality {
    pub const UE_SUPPORTED: Self = Self(1);
    pub const MPTCP: Self = Self(2);
    pub const ATSSS_LL: Self = Self(3);
    pub const MPQUIC_UDP: Self = Self(4);
    pub const MPQUIC_IP: Self = Self(5);
    pub const MPQUIC_E: Self = Self(6);

    /// The MPQUIC based functionalities, for which a transport mode is given.
    pub fn is_mpquic(self) -> bool {
        (4..=6).contains(&self.0)
    }
}

/// Steering mode (octet f+3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SteeringMode(pub u8);

impl SteeringMode {
    pub const ACTIVE_STANDBY: Self = Self(1);
    pub const SMALLEST_DELAY: Self = Self(2);
    pub const LOAD_BALANCING: Self = Self(3);
    pub const PRIORITY_BASED: Self = Self(4);
    pub const REDUNDANT: Self = Self(5);
}

/// Threshold values: the maximum round trip time in milliseconds and the maximum packet loss rate code.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Thresholds {
    pub max_rtt_ms: Option<u16>,
    pub max_packet_loss_rate: Option<u8>,
}

/// Access selection descriptor. The optional fields follow one another: each needs the one before it, except that the steering
/// mode "smallest delay" has none but the transport mode.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AccessSelection {
    pub functionality: SteeringFunctionality,
    pub mode: SteeringMode,
    /// Steering mode information: the meaning depends on the mode.
    pub information: Option<u8>,
    /// Steering mode additional indicator: bits 1 and 2 the load balancing percentage adjustment operation.
    pub indicator: Option<u8>,
    pub thresholds: Option<Thresholds>,
    pub transport_mode: Option<u8>,
}

impl AccessSelection {
    fn decode(octets: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(octets);
        let functionality = SteeringFunctionality(r.u8()?);
        let mode = SteeringMode(r.u8()?);
        let mut s = Self {
            functionality,
            mode,
            information: None,
            indicator: None,
            thresholds: None,
            transport_mode: None,
        };
        if mode != SteeringMode::SMALLEST_DELAY {
            if !r.is_empty() {
                s.information = Some(r.u8()?);
            }
            if !r.is_empty() {
                s.indicator = Some(r.u8()?);
            }
            if !r.is_empty() {
                let mut t = Reader::new(r.lv()?);
                let (rtt, loss) = match t.remaining() {
                    0 => (false, false),
                    1 => (false, true),
                    2 => (true, false),
                    3 => (true, true),
                    _ => return Err(BAD),
                };
                s.thresholds = Some(Thresholds {
                    max_rtt_ms: if rtt { Some(t.u16()?) } else { None },
                    max_packet_loss_rate: if loss { Some(t.u8()?) } else { None },
                });
            }
        }
        if !r.is_empty() {
            s.transport_mode = Some(r.u8()?);
        }
        if r.is_empty() { Ok(s) } else { Err(BAD) }
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        let smallest = self.mode == SteeringMode::SMALLEST_DELAY;
        let has = [
            self.information.is_some(),
            self.indicator.is_some(),
            self.thresholds.is_some(),
        ];
        let out_of_order = (has[1] && !has[0])
            || (has[2] && !has[1])
            || (smallest && has.contains(&true))
            || (!smallest && self.transport_mode.is_some() && !has[2]);
        if out_of_order {
            return Err(BAD);
        }
        w.u8(self.functionality.0);
        w.u8(self.mode.0);
        if let Some(v) = self.information {
            w.u8(v);
        }
        if let Some(v) = self.indicator {
            w.u8(v);
        }
        if let Some(t) = self.thresholds {
            w.lv(|w| {
                if let Some(rtt) = t.max_rtt_ms {
                    w.u16(rtt);
                }
                if let Some(loss) = t.max_packet_loss_rate {
                    w.u8(loss);
                }
                Ok(())
            })?;
        }
        if let Some(v) = self.transport_mode {
            w.u8(v);
        }
        Ok(())
    }
}

/// What "add or replace" carries.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RuleContents {
    /// The higher the value, the lower the precedence.
    pub precedence: u8,
    pub traffic_descriptor: Vec<TrafficComponent>,
    pub access_selection: AccessSelection,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AtsssRule {
    pub identifier: u8,
    /// 1 add or replace, 2 delete.
    pub operation: u8,
    /// Absent from a rule that carries nothing after the operation (a deletion).
    pub contents: Option<RuleContents>,
}

impl AtsssRule {
    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let mut body = Reader::new(r.lv_e()?);
        let identifier = body.u8()?;
        let operation = body.u8()?;
        let contents = if body.is_empty() {
            None
        } else {
            let precedence = body.u8()?;
            let traffic_descriptor = decode_components(body.lv_e()?)?;
            let access_selection = AccessSelection::decode(body.lv()?)?;
            Some(RuleContents {
                precedence,
                traffic_descriptor,
                access_selection,
            })
        };
        if body.is_empty() {
            Ok(Self {
                identifier,
                operation,
                contents,
            })
        } else {
            Err(BAD)
        }
    }

    fn write(&self, w: &mut Writer) -> Result<(), Error> {
        w.lv_e(|w| {
            w.u8(self.identifier);
            w.u8(self.operation);
            if let Some(c) = &self.contents {
                w.u8(c.precedence);
                w.lv_e(|w| encode_components(&c.traffic_descriptor, w))?;
                w.lv(|w| c.access_selection.encode(w))?;
            }
            Ok(())
        })
    }
}

/// An IP address (or one of each) of a client, proxy or performance measurement function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Addresses {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    /// The prefix length that follows an IPv6 client address.
    pub prefix_length: Option<u8>,
}

impl Addresses {
    fn read(r: &mut Reader<'_>, with_prefix: bool) -> Result<Self, Error> {
        let kind = r.u8()?;
        if !(1..=3).contains(&kind) {
            return Err(BAD);
        }
        let ipv4 = if kind & 1 != 0 {
            Some(r.array::<4>()?.into())
        } else {
            None
        };
        let ipv6 = if kind & 2 != 0 {
            Some(r.array::<16>()?.into())
        } else {
            None
        };
        let prefix_length = if kind & 2 != 0 && with_prefix {
            Some(r.u8()?)
        } else {
            None
        };
        Ok(Self {
            ipv4,
            ipv6,
            prefix_length,
        })
    }

    fn write(&self, w: &mut Writer, with_prefix: bool) -> Result<(), Error> {
        let kind = u8::from(self.ipv4.is_some()) | u8::from(self.ipv6.is_some()) << 1;
        if kind == 0 || self.prefix_length.is_some() != (with_prefix && self.ipv6.is_some()) {
            return Err(BAD);
        }
        w.u8(kind);
        if let Some(a) = self.ipv4 {
            w.bytes(&a.octets());
        }
        if let Some(a) = self.ipv6 {
            w.bytes(&a.octets());
        }
        if let Some(p) = self.prefix_length {
            w.u8(p);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Proxy {
    pub addresses: Addresses,
    pub port: u16,
    /// 1 transport converter (MPTCP), 2 UDP, 3 IP, 4 UDP and IP, 5 Ethernet proxy.
    pub kind: u8,
}

/// Network steering functionalities information (clause 6.1.4), for MPTCP or for MPQUIC.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SteeringInformation {
    pub client_3gpp: Addresses,
    pub client_non_3gpp: Addresses,
    pub proxies: Vec<Proxy>,
}

impl SteeringInformation {
    fn decode(octets: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(octets);
        let client_3gpp = Addresses::read(&mut r, true)?;
        let client_non_3gpp = Addresses::read(&mut r, true)?;
        let mut p = Reader::new(r.lv()?);
        let mut proxies = Vec::new();
        while !p.is_empty() {
            proxies.push(Proxy {
                addresses: Addresses::read(&mut p, false)?,
                port: p.u16()?,
                kind: p.u8()?,
            });
        }
        if r.is_empty() {
            Ok(Self {
                client_3gpp,
                client_non_3gpp,
                proxies,
            })
        } else {
            Err(BAD)
        }
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        self.client_3gpp.write(w, true)?;
        self.client_non_3gpp.write(w, true)?;
        w.lv(|w| {
            for p in &self.proxies {
                p.addresses.write(w, false)?;
                w.u16(p.port);
                w.u8(p.kind);
            }
            Ok(())
        })
    }
}

/// 3GPP and non-3GPP UDP port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ports {
    pub tgpp: u16,
    pub non_3gpp: u16,
}

/// 3GPP and non-3GPP MAC address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Macs {
    pub tgpp: [u8; 6],
    pub non_3gpp: [u8; 6],
}

/// Measurement assistance information (clause 6.1.5). Which of the two forms is sent follows from the PDU session type, which
/// the octets do not say: [`MeasurementAssistance::decode_ip`] or [`MeasurementAssistance::decode_ethernet`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MeasurementAssistance<A, E> {
    pub address: A,
    pub default: E,
    /// Access availability reporting indicator.
    pub report_access_availability: bool,
    /// Access performance measurements use a non-default QoS rule.
    pub per_qos_flow: bool,
    /// (QFI, endpoints) of further QoS flows.
    pub flows: Vec<(u8, E)>,
}

/// The form of IP sessions.
pub type IpMeasurementAssistance = MeasurementAssistance<Addresses, Ports>;
/// The form of Ethernet sessions.
pub type EthernetMeasurementAssistance = MeasurementAssistance<(), Macs>;

fn read_flows<E>(
    r: &mut Reader<'_>,
    one: impl Fn(&mut Reader<'_>) -> Result<E, Error>,
) -> Result<Vec<(u8, E)>, Error> {
    let mut list = Vec::new();
    if !r.is_empty() {
        let mut f = Reader::new(r.lv()?);
        while !f.is_empty() {
            list.push((f.u8()? & 0x3F, one(&mut f)?));
        }
    }
    if r.is_empty() { Ok(list) } else { Err(BAD) }
}

impl IpMeasurementAssistance {
    pub fn decode_ip(octets: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(octets);
        let ports = |r: &mut Reader<'_>| {
            Ok(Ports {
                tgpp: r.u16()?,
                non_3gpp: r.u16()?,
            })
        };
        let address = Addresses::read(&mut r, false)?;
        let default = ports(&mut r)?;
        let flags = r.u8()?;
        Ok(Self {
            address,
            default,
            report_access_availability: flags & 1 != 0,
            per_qos_flow: flags & 2 != 0,
            flows: read_flows(&mut r, ports)?,
        })
    }

    pub fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        let ports = |w: &mut Writer, p: &Ports| {
            w.u16(p.tgpp);
            w.u16(p.non_3gpp);
        };
        self.address.write(w, false)?;
        ports(w, &self.default);
        w.u8(u8::from(self.report_access_availability) | u8::from(self.per_qos_flow) << 1);
        if !self.flows.is_empty() {
            w.lv(|w| {
                for (qfi, p) in &self.flows {
                    w.u8(*qfi & 0x3F);
                    ports(w, p);
                }
                Ok(())
            })?;
        }
        Ok(())
    }
}

impl EthernetMeasurementAssistance {
    pub fn decode_ethernet(octets: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(octets);
        let macs = |r: &mut Reader<'_>| {
            Ok(Macs {
                tgpp: r.array()?,
                non_3gpp: r.array()?,
            })
        };
        let default = macs(&mut r)?;
        let flags = r.u8()?;
        Ok(Self {
            address: (),
            default,
            report_access_availability: flags & 1 != 0,
            per_qos_flow: flags & 2 != 0,
            flows: read_flows(&mut r, macs)?,
        })
    }

    pub fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        let macs = |w: &mut Writer, m: &Macs| {
            w.bytes(&m.tgpp);
            w.bytes(&m.non_3gpp);
        };
        macs(w, &self.default);
        w.u8(u8::from(self.report_access_availability) | u8::from(self.per_qos_flow) << 1);
        if !self.flows.is_empty() {
            w.lv(|w| {
                for (qfi, m) in &self.flows {
                    w.u8(*qfi & 0x3F);
                    macs(w, m);
                }
                Ok(())
            })?;
        }
        Ok(())
    }
}

/// One ATSSS parameter.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Parameter {
    /// Identifier 1.
    Rules(Vec<AtsssRule>),
    /// Identifier 2.
    MptcpInformation(SteeringInformation),
    /// Identifier 3: decode with [`MeasurementAssistance`].
    MeasurementAssistance(Vec<u8>),
    /// Identifier 4.
    MpquicInformation(SteeringInformation),
    /// Identifier 5: 1 MPQUIC-IP functionality not allowed.
    Status(u8),
    /// A spare identifier, or contents that could not be decoded.
    Raw { identifier: u8, contents: Vec<u8> },
}

impl Parameter {
    fn decode(identifier: u8, contents: &[u8]) -> Self {
        let rules = || {
            let mut r = Reader::new(contents);
            let mut list = Vec::new();
            while !r.is_empty() {
                list.push(AtsssRule::read(&mut r)?);
            }
            Ok::<_, Error>(Self::Rules(list))
        };
        let decoded = match (identifier, contents) {
            (1, _) => rules().ok(),
            (2, _) => SteeringInformation::decode(contents)
                .ok()
                .map(Self::MptcpInformation),
            (3, _) => Some(Self::MeasurementAssistance(contents.to_vec())),
            (4, _) => SteeringInformation::decode(contents)
                .ok()
                .map(Self::MpquicInformation),
            (5, &[v]) => Some(Self::Status(v)),
            _ => None,
        };
        decoded.unwrap_or_else(|| Self::Raw {
            identifier,
            contents: contents.to_vec(),
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        let identifier = match self {
            Self::Rules(_) => 1,
            Self::MptcpInformation(_) => 2,
            Self::MeasurementAssistance(_) => 3,
            Self::MpquicInformation(_) => 4,
            Self::Status(_) => 5,
            Self::Raw { identifier, .. } => *identifier,
        };
        w.u8(identifier);
        w.lv_e(|w| {
            match self {
                Self::Rules(rules) => rules.iter().try_for_each(|r| r.write(w))?,
                Self::MptcpInformation(i) | Self::MpquicInformation(i) => i.encode(w)?,
                Self::Status(v) => w.u8(*v),
                Self::MeasurementAssistance(c) | Self::Raw { contents: c, .. } => w.bytes(c),
            }
            Ok(())
        })
    }
}

/// The contents of an ATSSS container.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct AtsssContainer(pub Vec<Parameter>);

impl IeValue for AtsssContainer {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let mut list = Vec::new();
        while !r.is_empty() {
            let identifier = r.u8()?;
            list.push(Parameter::decode(identifier, r.lv_e()?));
        }
        Ok(Self(list))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        self.0.iter().try_for_each(|p| p.encode(w))
    }

    fn sample(_: usize) -> Self {
        Self(vec![Parameter::Status(1)])
    }
}
