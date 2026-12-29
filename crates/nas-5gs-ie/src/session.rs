//! Elements of PDU session management (clauses 9.11.4.x).

use std::net::Ipv4Addr;

use nas_common::bits_ie;
use nas_wire::{Error, IeValue, Reader, Writer};

bits_ie!(
    /// 5GSM capability (clause 9.11.4.1). The multi-bit ATSSS fields are read with [`FivegsmCapability::atsss_st`].
    FivegsmCapability, {
        RQOS = (0, 1) => "reflective QoS",
        MH6_PDU = (0, 2) => "multi-homed IPv6 PDU session",
        EPT_S1 = (0, 3) => "Ethernet PDN type in S1 mode",
        TPMIC = (0, 8) => "port management information containers",
        APMQF = (1, 1) => "access performance measurements per QoS flow",
        SDNAEPC = (1, 2) => "secondary DN authentication over EPC",
        RTPMMII = (1, 3) => "(S)RTP multiplexed media identification",
        MPTCP = (1, 6) => "MPTCP with any steering mode",
        MPQUIC_UDP = (1, 7) => "MPQUIC-UDP with any steering mode",
        MPQUIC_IP = (1, 8) => "MPQUIC-IP with any steering mode",
        MPQUIC_E = (2, 1) => "MPQUIC-E with any steering mode",
        E8PCPDEI = (2, 2) => "extended 802.1Q PCP/DEI filter components",
    }
);

impl FivegsmCapability {
    /// The ATSSS steering functionalities and modes field (ATSSS-ST, bits 4 to 7 of the first octet).
    pub fn atsss_st(&self) -> u8 {
        self.0.first().map_or(0, |v| v >> 3 & 0x0F)
    }

    /// The ATSSS-LL field (bits 4 and 5 of the second octet).
    pub fn atsss_ll(&self) -> u8 {
        self.0.get(1).map_or(0, |v| v >> 3 & 0x03)
    }
}

bits_ie!(
    /// 5GSM network feature support (clause 9.11.4.18).
    FivegsmNetworkFeatureSupport, {
        EPT_S1 = (0, 1) => "Ethernet PDN type in S1 mode",
        NAPS = (0, 2) => "non-3GPP access path switching",
    }
);

/// A one-octet or half-octet value whose meaning is in its doc comment; bits outside `mask` are spare.
macro_rules! value {
    ($(#[$doc:meta])* $name:ident, $what:literal, $mask:literal) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
        pub struct $name(pub u8);

        impl IeValue for $name {
            fn decode(value: &[u8]) -> Result<Self, Error> {
                let v = value.first().ok_or(Error::Length { what: $what, length: 0 })?;
                Ok(Self(v & $mask))
            }

            fn encode(&self, w: &mut Writer) -> Result<(), Error> {
                w.u8(self.0 & $mask);
                Ok(())
            }

            fn sample(_: usize) -> Self {
                Self(1)
            }
        }
    };
}

value!(
    /// PDU session type (clause 9.11.4.11): 1 IPv4, 2 IPv6, 3 IPv4v6, 4 Unstructured, 5 Ethernet.
    PduSessionType,
    "PDU session type",
    0x07
);
value!(
    /// SSC mode (clause 9.11.4.16): 1 to 3.
    SscMode,
    "SSC mode",
    0x07
);
value!(
    /// Allowed SSC mode (clause 9.11.4.5): bit 1 SSC1, bit 2 SSC2, bit 3 SSC3.
    AllowedSscMode,
    "allowed SSC mode",
    0x07
);
value!(
    /// Always-on PDU session indication (clause 9.11.4.3): 1 required.
    AlwaysOnIndication,
    "always-on PDU session indication",
    0x01
);
value!(
    /// Always-on PDU session requested (clause 9.11.4.4): 1 requested.
    AlwaysOnRequested,
    "always-on PDU session requested",
    0x01
);
value!(
    /// Re-attempt indicator (clause 9.11.4.17): bit 1 no re-attempt in S1 mode, bit 2 none in equivalent PLMNs or SNPNs.
    ReAttemptIndicator,
    "re-attempt indicator",
    0x03
);
value!(
    /// 5GSM congestion re-attempt indicator (clause 9.11.4.21): bit 1 back-off in all PLMNs, bit 2 current access type only.
    CongestionReAttemptIndicator,
    "5GSM congestion re-attempt indicator",
    0x03
);

/// Integrity protection maximum data rate (clause 9.11.4.7): 0 is 64 kbps, 1 NULL, 255 full data rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IntegrityMaximumDataRate {
    pub uplink: u8,
    pub downlink: u8,
}

impl IeValue for IntegrityMaximumDataRate {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let &[uplink, downlink] = value else {
            return Err(Error::Length {
                what: "integrity protection maximum data rate",
                length: value.len(),
            });
        };
        Ok(Self { uplink, downlink })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(self.uplink);
        w.u8(self.downlink);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            uplink: 255,
            downlink: 255,
        }
    }
}

/// Maximum number of supported packet filters (clause 9.11.4.9): 11 bits, sent in the high bits of two octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MaximumPacketFilters(pub u16);

impl IeValue for MaximumPacketFilters {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let &[a, b] = value else {
            return Err(Error::Length {
                what: "maximum number of packet filters",
                length: value.len(),
            });
        };
        Ok(Self(u16::from_be_bytes([a, b]) >> 5))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        if self.0 > 0x7FF {
            return Err(Error::Invalid {
                what: "maximum number of packet filters",
            });
        }
        w.u16(self.0 << 5);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(32)
    }
}

/// PDU address (clause 9.11.4.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PduAddress {
    pub ipv4: Option<Ipv4Addr>,
    /// Interface identifier of the IPv6 link local address.
    pub ipv6_interface_identifier: Option<[u8; 8]>,
    /// The SMF's IPv6 link local address (SI6LLA), only towards a W-AGF.
    pub smf_link_local: Option<[u8; 16]>,
}

impl IeValue for PduAddress {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let head = r.u8()?;
        let kind = head & 0x07;
        if !(1..=3).contains(&kind) {
            return Err(Error::Invalid {
                what: "PDU address type",
            });
        }
        let ipv6_interface_identifier = if kind & 2 != 0 {
            Some(r.array()?)
        } else {
            None
        };
        let ipv4 = if kind & 1 != 0 {
            Some(Ipv4Addr::from(r.array::<4>()?))
        } else {
            None
        };
        let smf_link_local = if head & 0x08 != 0 {
            Some(r.array()?)
        } else {
            None
        };
        if !r.is_empty() {
            return Err(Error::Length {
                what: "PDU address",
                length: value.len(),
            });
        }
        Ok(Self {
            ipv4,
            ipv6_interface_identifier,
            smf_link_local,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        let kind =
            u8::from(self.ipv4.is_some()) | u8::from(self.ipv6_interface_identifier.is_some()) << 1;
        if kind == 0 {
            return Err(Error::Invalid {
                what: "PDU address type",
            });
        }
        w.u8(u8::from(self.smf_link_local.is_some()) << 3 | kind);
        if let Some(id) = self.ipv6_interface_identifier {
            w.bytes(&id);
        }
        if let Some(v4) = self.ipv4 {
            w.bytes(&v4.octets());
        }
        if let Some(a) = self.smf_link_local {
            w.bytes(&a);
        }
        Ok(())
    }

    /// The 9 octets of an IPv6 interface identifier if `len` asks for them, else an IPv4 address.
    fn sample(len: usize) -> Self {
        let ipv4 = (len < 9).then(|| Ipv4Addr::new(10, 0, 0, 1));
        let ipv6_interface_identifier = (len >= 9).then_some([1; 8]);
        Self {
            ipv4,
            ipv6_interface_identifier,
            smf_link_local: None,
        }
    }
}

/// An EPS parameter of a mapped EPS bearer context (identifier and contents, as TS 24.301 codes them).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EpsParameter {
    pub identifier: u8,
    pub contents: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MappedEpsBearerContext {
    /// 4 bits, sent in bits 5 to 8.
    pub eps_bearer_identity: u8,
    /// 1 create, 2 delete, 3 modify.
    pub operation: u8,
    /// Bit 5 of octet 7.
    pub e_bit: bool,
    pub parameters: Vec<EpsParameter>,
}

/// Mapped EPS bearer contexts (clause 9.11.4.8).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct MappedEpsBearerContexts(pub Vec<MappedEpsBearerContext>);

impl IeValue for MappedEpsBearerContexts {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let mut list = Vec::new();
        while !r.is_empty() {
            let eps_bearer_identity = r.u8()? >> 4;
            let mut body = Reader::new(r.lv_e()?);
            let head = body.u8()?;
            let parameters = (0..head & 0x0F)
                .map(|_| {
                    Ok(EpsParameter {
                        identifier: body.u8()?,
                        contents: body.lv()?.to_vec(),
                    })
                })
                .collect::<Result<_, Error>>()?;
            if !body.is_empty() {
                return Err(Error::Invalid {
                    what: "mapped EPS bearer context",
                });
            }
            list.push(MappedEpsBearerContext {
                eps_bearer_identity,
                operation: head >> 6,
                e_bit: head & 0x10 != 0,
                parameters,
            });
        }
        Ok(Self(list))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for c in &self.0 {
            if c.eps_bearer_identity > 0x0F || c.operation > 3 || c.parameters.len() > 0x0F {
                return Err(Error::Invalid {
                    what: "mapped EPS bearer context",
                });
            }
            w.u8(c.eps_bearer_identity << 4);
            w.lv_e(|w| {
                w.u8(c.operation << 6 | u8::from(c.e_bit) << 4 | c.parameters.len() as u8);
                for p in &c.parameters {
                    w.u8(p.identifier);
                    w.lv(|w| {
                        w.bytes(&p.contents);
                        Ok(())
                    })?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(vec![MappedEpsBearerContext {
            eps_bearer_identity: 5,
            operation: 1,
            e_bit: true,
            parameters: vec![EpsParameter {
                identifier: 1,
                contents: vec![9],
            }],
        }])
    }
}

/// SM PDU DN request container (clause 9.11.4.15): the DN-specific identity of the UE, a network access identifier in UTF-8.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct DnRequestContainer(pub String);

impl IeValue for DnRequestContainer {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        String::from_utf8(value.to_vec())
            .map(Self)
            .map_err(|_| Error::Invalid {
                what: "DN-specific identity",
            })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.bytes(self.0.as_bytes());
        Ok(())
    }

    fn sample(len: usize) -> Self {
        Self("u".repeat(len.max(1)))
    }
}
