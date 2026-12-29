//! Elements of NAS transport and of the service and registration procedures (clauses 9.11.3.39, 9.11.3.43 and others).

use nas_common::{GprsTimer, PlmnId};
use nas_wire::{Error, IeValue, Reader, Writer};

/// Payload container (clause 9.11.3.39). What it holds depends on the payload container type of the message, so the octets are
/// kept; [`PayloadContainer::entries`] splits the "multiple payloads" form.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct PayloadContainer(pub Vec<u8>);

/// One entry of a "multiple payloads" container.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PayloadEntry {
    /// Payload container type, 4 bits (clause 9.11.3.40).
    pub payload_type: u8,
    /// Optional IEs as (IEI, value); at most 15.
    pub optional: Vec<(u8, Vec<u8>)>,
    pub contents: Vec<u8>,
}

impl PayloadContainer {
    /// The entries of a container of payload container type "multiple payloads".
    pub fn entries(&self) -> Result<Vec<PayloadEntry>, Error> {
        let mut r = Reader::new(&self.0);
        let count = r.u8()?;
        let mut list = Vec::new();
        for _ in 0..count {
            let mut entry = Reader::new(r.lv_e()?);
            let head = entry.u8()?;
            let optional = (0..head >> 4)
                .map(|_| Ok((entry.u8()?, entry.lv()?.to_vec())))
                .collect::<Result<_, Error>>()?;
            list.push(PayloadEntry {
                payload_type: head & 0x0F,
                optional,
                contents: entry.rest().to_vec(),
            });
        }
        if r.is_empty() {
            Ok(list)
        } else {
            Err(Error::Invalid {
                what: "payload container entries",
            })
        }
    }

    /// A "multiple payloads" container.
    pub fn from_entries(entries: &[PayloadEntry]) -> Result<Self, Error> {
        let mut w = Writer::new();
        let count = u8::try_from(entries.len()).map_err(|_| Error::Invalid {
            what: "number of payload entries",
        })?;
        w.u8(count);
        for e in entries {
            if e.payload_type > 0x0F || e.optional.len() > 15 {
                return Err(Error::Invalid {
                    what: "payload container entry",
                });
            }
            w.lv_e(|w| {
                w.u8((e.optional.len() as u8) << 4 | e.payload_type);
                for (iei, value) in &e.optional {
                    w.u8(*iei);
                    w.lv(|w| {
                        w.bytes(value);
                        Ok(())
                    })?;
                }
                w.bytes(&e.contents);
                Ok(())
            })?;
        }
        Ok(Self(w.into_vec()))
    }
}

impl IeValue for PayloadContainer {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        Ok(Self(value.to_vec()))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.bytes(&self.0);
        Ok(())
    }

    fn sample(len: usize) -> Self {
        Self(vec![0; len.max(1)])
    }
}

/// PDU session reactivation result error cause (clause 9.11.3.43): (PDU session identity, 5GMM cause) pairs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct ReactivationResultErrorCause(pub Vec<(u8, u8)>);

impl IeValue for ReactivationResultErrorCause {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        if value.is_empty() || !value.len().is_multiple_of(2) {
            return Err(Error::Length {
                what: "reactivation result error cause",
                length: value.len(),
            });
        }
        Ok(Self(value.chunks(2).map(|c| (c[0], c[1])).collect()))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for &(id, cause) in &self.0 {
            w.u8(id);
            w.u8(cause);
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(vec![(5, 26)])
    }
}

/// A value of one octet or half octet: the bits in `mask` are kept, spare bits are sent as zero.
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
    /// Control plane service type (clause 9.11.3.18D): 0 mobile originating, 1 mobile terminating, 2 emergency, 3 emergency
    /// services fallback.
    ControlPlaneServiceType,
    "control plane service type",
    0x07
);
value!(
    /// MA PDU session information (clause 9.11.3.31A): 1 network upgrade is allowed.
    MaPduSessionInformation,
    "MA PDU session information",
    0x0F
);
value!(
    /// UE radio capability ID deletion indication (clause 9.11.3.69): 1 delete network-assigned identities.
    RadioCapabilityIdDeletion,
    "UE radio capability ID deletion indication",
    0x07
);
value!(
    /// NB-N1 mode DRX parameters (clause 9.11.3.73): 0 not specified, 1..=5 and 7 give T = 32 to 1024.
    NbN1DrxParameters,
    "NB-N1 mode DRX parameters",
    0x0F
);
value!(
    /// Priority indicator (clause 9.11.3.91): bit 1 access identity 1 (MPS), bit 2 access identity 2 (MCS).
    PriorityIndicator,
    "priority indicator",
    0x03
);
value!(
    /// Release assistance indication (TS 24.301 clause 9.9.4.25): downlink data expected, 1 none further, 2 one downlink.
    ReleaseAssistanceIndication,
    "release assistance indication",
    0x03
);

/// Truncated 5G-S-TMSI configuration (clause 9.11.3.70): how many least significant bits of each part are used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TruncatedStmsiConfiguration {
    pub amf_set_id_bits: u8,
    pub amf_pointer_bits: u8,
}

impl IeValue for TruncatedStmsiConfiguration {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let v = *value.first().ok_or(Error::Length {
            what: "truncated 5G-S-TMSI",
            length: 0,
        })?;
        Ok(Self {
            amf_set_id_bits: v >> 4,
            amf_pointer_bits: v & 0x0F,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        if self.amf_set_id_bits > 0x0F || self.amf_pointer_bits > 0x0F {
            return Err(Error::Invalid {
                what: "truncated 5G-S-TMSI",
            });
        }
        w.u8(self.amf_set_id_bits << 4 | self.amf_pointer_bits);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            amf_set_id_bits: 1,
            amf_pointer_bits: 1,
        }
    }
}

/// Registration wait range (clause 9.11.3.84): minimum and maximum, each coded as a GPRS timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RegistrationWaitRange {
    pub minimum: GprsTimer,
    pub maximum: GprsTimer,
}

impl IeValue for RegistrationWaitRange {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let &[min, max] = value else {
            return Err(Error::Length {
                what: "registration wait range",
                length: value.len(),
            });
        };
        Ok(Self {
            minimum: GprsTimer(min),
            maximum: GprsTimer(max),
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(self.minimum.0);
        w.u8(self.maximum.0);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            minimum: GprsTimer(1),
            maximum: GprsTimer(2),
        }
    }
}

/// An SNPN identity: PLMN and the six octets of the network identifier (TS 24.502 clause 9.2.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Snpn {
    pub plmn: PlmnId,
    pub nid: [u8; 6],
}

/// SNPN list (clause 9.11.3.92).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct SnpnList(pub Vec<Snpn>);

impl IeValue for SnpnList {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        if value.is_empty() || !value.len().is_multiple_of(9) {
            return Err(Error::Length {
                what: "SNPN list",
                length: value.len(),
            });
        }
        let mut r = Reader::new(value);
        (0..value.len() / 9)
            .map(|_| {
                Ok(Snpn {
                    plmn: PlmnId::read(&mut r)?,
                    nid: r.array()?,
                })
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for s in &self.0 {
            s.plmn.write(w);
            w.bytes(&s.nid);
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(vec![Snpn {
            plmn: PlmnId::sample(3),
            nid: [1; 6],
        }])
    }
}
