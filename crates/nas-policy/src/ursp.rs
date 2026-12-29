//! UE route selection policy (TS 24.526 clause 5.2): the contents of a UE policy part of type URSP.

use nas_5gs_ie::SNssai;
use nas_common::Apn;
use nas_common::tai::TaiList;
use nas_common::traffic::{TrafficComponent, decode_components, encode_components};
use nas_wire::{Error, IeValue, Reader, Writer};

const BAD: Error = Error::Invalid { what: "URSP" };

/// One location area of the location criteria (figures 5.2.6 to 5.2.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocationArea {
    /// E-UTRA cell identities as in TS 38.413 clause 9.3.1.9.
    EutraCells(Vec<[u8; 7]>),
    /// NR cell identities as in TS 38.413 clause 9.3.1.7.
    NrCells(Vec<[u8; 8]>),
    /// Global gNB identities as in TS 38.413 clause 9.3.1.6.
    GlobalRanNodes(Vec<[u8; 7]>),
    Tais(TaiList<3>),
}

fn read_counted<const N: usize>(r: &mut Reader<'_>) -> Result<Vec<[u8; N]>, Error> {
    let count = r.u8()?;
    (0..count).map(|_| r.array()).collect()
}

fn write_counted<const N: usize>(list: &[[u8; N]], w: &mut Writer) -> Result<(), Error> {
    w.u8(u8::try_from(list.len()).map_err(|_| BAD)?);
    list.iter().for_each(|v| w.bytes(v));
    Ok(())
}

impl LocationArea {
    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.u8()? {
            1 => Self::EutraCells(read_counted(r)?),
            2 => Self::NrCells(read_counted(r)?),
            3 => Self::GlobalRanNodes(read_counted(r)?),
            4 => Self::Tais(TaiList::decode(r.lv()?)?),
            _ => return Err(BAD),
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), Error> {
        match self {
            Self::EutraCells(l) => {
                w.u8(1);
                write_counted(l, w)
            }
            Self::NrCells(l) => {
                w.u8(2);
                write_counted(l, w)
            }
            Self::GlobalRanNodes(l) => {
                w.u8(3);
                write_counted(l, w)
            }
            Self::Tais(l) => {
                w.u8(4);
                w.lv(|w| l.encode(w))
            }
        }
    }
}

/// A route selection descriptor component (Table 5.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RouteComponent {
    SscMode(u8),
    SNssai(SNssai),
    Dnn(Apn),
    PduSessionType(u8),
    PreferredAccessType(u8),
    MultiAccessPreference,
    NonSeamlessNon3gppOffload,
    LocationCriteria(Vec<LocationArea>),
    /// Start and stop time as 64-bit NTP timestamps.
    TimeWindow {
        start: u64,
        stop: u64,
    },
    ProseRelayOffload,
    PduSessionPairId(u8),
    Rsn(u8),
    ProseMultiPathPreference,
    /// A spare identifier; what follows it cannot be delimited, so it ends the descriptor.
    Unknown {
        identifier: u8,
        rest: Vec<u8>,
    },
}

impl RouteComponent {
    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let time = |r: &mut Reader<'_>| Ok::<_, Error>(u64::from_be_bytes(r.array()?));
        let identifier = r.u8()?;
        Ok(match identifier {
            0x01 => Self::SscMode(r.u8()?),
            0x02 => Self::SNssai(SNssai::decode(r.lv()?)?),
            0x04 => Self::Dnn(Apn::decode(r.lv()?)?),
            0x08 => Self::PduSessionType(r.u8()?),
            0x10 => Self::PreferredAccessType(r.u8()?),
            0x11 => Self::MultiAccessPreference,
            0x20 => Self::NonSeamlessNon3gppOffload,
            0x40 => {
                let mut areas = Reader::new(r.lv()?);
                let mut list = Vec::new();
                while !areas.is_empty() {
                    list.push(LocationArea::read(&mut areas)?);
                }
                Self::LocationCriteria(list)
            }
            0x80 => Self::TimeWindow {
                start: time(r)?,
                stop: time(r)?,
            },
            0x81 => Self::ProseRelayOffload,
            0x82 => Self::PduSessionPairId(r.u8()?),
            0x83 => Self::Rsn(r.u8()?),
            0x84 => Self::ProseMultiPathPreference,
            _ => Self::Unknown {
                identifier,
                rest: r.rest().to_vec(),
            },
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), Error> {
        match self {
            Self::SscMode(v) => w.bytes(&[0x01, *v]),
            Self::SNssai(s) => {
                w.u8(0x02);
                w.lv(|w| s.encode(w))?;
            }
            Self::Dnn(d) => {
                w.u8(0x04);
                w.lv(|w| d.encode(w))?;
            }
            Self::PduSessionType(v) => w.bytes(&[0x08, *v]),
            Self::PreferredAccessType(v) => w.bytes(&[0x10, *v]),
            Self::MultiAccessPreference => w.u8(0x11),
            Self::NonSeamlessNon3gppOffload => w.u8(0x20),
            Self::LocationCriteria(areas) => {
                w.u8(0x40);
                w.lv(|w| areas.iter().try_for_each(|a| a.write(w)))?;
            }
            Self::TimeWindow { start, stop } => {
                w.u8(0x80);
                w.bytes(&start.to_be_bytes());
                w.bytes(&stop.to_be_bytes());
            }
            Self::ProseRelayOffload => w.u8(0x81),
            Self::PduSessionPairId(v) => w.bytes(&[0x82, *v]),
            Self::Rsn(v) => w.bytes(&[0x83, *v]),
            Self::ProseMultiPathPreference => w.u8(0x84),
            Self::Unknown { identifier, rest } => {
                w.u8(*identifier);
                w.bytes(rest);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteSelectionDescriptor {
    /// The higher the value, the lower the precedence.
    pub precedence: u8,
    pub components: Vec<RouteComponent>,
}

impl RouteSelectionDescriptor {
    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let mut body = Reader::new(r.lv_e()?);
        let precedence = body.u8()?;
        let mut c = Reader::new(body.lv_e()?);
        let mut components = Vec::new();
        while !c.is_empty() {
            components.push(RouteComponent::read(&mut c)?);
        }
        if body.is_empty() {
            Ok(Self {
                precedence,
                components,
            })
        } else {
            Err(BAD)
        }
    }

    fn write(&self, w: &mut Writer) -> Result<(), Error> {
        w.lv_e(|w| {
            w.u8(self.precedence);
            w.lv_e(|w| self.components.iter().try_for_each(|c| c.write(w)))
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrspRule {
    /// The higher the value, the lower the precedence.
    pub precedence: u8,
    pub traffic_descriptor: Vec<TrafficComponent>,
    pub route_selection_descriptors: Vec<RouteSelectionDescriptor>,
    /// Octets after the list; bit 1 of the first asks for URSP rule enforcement reports.
    pub additional_indications: Vec<u8>,
}

impl UrspRule {
    pub fn reports_enforcement(&self) -> bool {
        self.additional_indications
            .first()
            .is_some_and(|v| v & 1 != 0)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let mut body = Reader::new(r.lv_e()?);
        let precedence = body.u8()?;
        let traffic_descriptor = decode_components(body.lv_e()?)?;
        let mut list = Reader::new(body.lv_e()?);
        let mut route_selection_descriptors = Vec::new();
        while !list.is_empty() {
            route_selection_descriptors.push(RouteSelectionDescriptor::read(&mut list)?);
        }
        let additional_indications = body.rest().to_vec();
        Ok(Self {
            precedence,
            traffic_descriptor,
            route_selection_descriptors,
            additional_indications,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), Error> {
        w.lv_e(|w| {
            w.u8(self.precedence);
            w.lv_e(|w| encode_components(&self.traffic_descriptor, w))?;
            w.lv_e(|w| {
                self.route_selection_descriptors
                    .iter()
                    .try_for_each(|d| d.write(w))
            })?;
            w.bytes(&self.additional_indications);
            Ok(())
        })
    }
}

/// The URSP rules of one UE policy part.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ursp(pub Vec<UrspRule>);

impl Ursp {
    pub fn decode(octets: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(octets);
        let mut rules = Vec::new();
        while !r.is_empty() {
            rules.push(UrspRule::read(&mut r)?);
        }
        Ok(Self(rules))
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new();
        self.0.iter().try_for_each(|r| r.write(&mut w))?;
        Ok(w.into_vec())
    }
}
