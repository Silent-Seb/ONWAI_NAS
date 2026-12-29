//! Messages of the performance measurement function protocol (clause 6.2), sent over the user plane between UE and UPF.

use nas_wire::{Error, Reader, Writer};

const BAD: Error = Error::Invalid {
    what: "PMFP message",
};
const PADDING_IEI: u8 = 0x70;

/// What a message carries, by message type (Table 6.2.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Body {
    EchoRequest {
        request_identity: u8,
        padding: Option<Vec<u8>>,
    },
    EchoResponse {
        request_identity: u8,
        padding: Option<Vec<u8>>,
    },
    /// Bit 1 of the octet: 3GPP access available; bit 2: non-3GPP access available.
    AccessReport {
        availability: u8,
    },
    Acknowledgement,
    PlrCountRequest,
    PlrCountResponse,
    PlrReportRequest {
        restart_counting: Option<bool>,
    },
    PlrReportResponse {
        counting_result: u32,
        restart_counting: Option<bool>,
    },
    /// Downlink distribution as in the load balancing steering mode: 1 (all 3GPP) to 11 (all non-3GPP).
    UadProvisioning {
        dl_distribution: u8,
    },
    UatCommand,
    UatComplete,
    UadProvisioningComplete,
    /// Traffic type: 1 GBR, 2 non-GBR.
    TdsRequest {
        traffic_type: Option<u8>,
    },
    TdsResponse,
    TdrRequest {
        traffic_type: Option<u8>,
    },
    TdrResponse,
}

impl Body {
    pub fn message_type(&self) -> u8 {
        match self {
            Self::EchoRequest { .. } => 1,
            Self::EchoResponse { .. } => 2,
            Self::AccessReport { .. } => 3,
            Self::Acknowledgement => 4,
            Self::PlrCountRequest => 5,
            Self::PlrCountResponse => 6,
            Self::PlrReportRequest { .. } => 7,
            Self::PlrReportResponse { .. } => 8,
            Self::UadProvisioning { .. } => 9,
            Self::UatCommand => 10,
            Self::UatComplete => 11,
            Self::UadProvisioningComplete => 12,
            Self::TdsRequest { .. } => 13,
            Self::TdsResponse => 14,
            Self::TdrRequest { .. } => 15,
            Self::TdrResponse => 16,
        }
    }
}

/// A PMFP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Extended procedure transaction identity: 0x0000 to 0x7FFF started by the UE, the rest by the network.
    pub epti: u16,
    pub body: Body,
}

/// A type 1 optional element: IEI in bits 5 to 8.
fn half(r: &mut Reader<'_>, iei: u8) -> Option<u8> {
    let v = r.peek().filter(|v| v & 0xF0 == iei)?;
    r.u8().ok()?;
    Some(v & 0x0F)
}

impl Message {
    /// Decodes a message. Unknown optional elements and octets after the known ones are ignored.
    pub fn decode(octets: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(octets);
        let message_type = r.u8()?;
        let epti = r.u16()?;
        let echo = |r: &mut Reader<'_>| {
            let request_identity = r.u8()?;
            let padding = if r.peek() == Some(PADDING_IEI) {
                r.u8()?;
                Some(r.lv_e()?.to_vec())
            } else {
                None
            };
            Ok::<_, Error>((request_identity, padding))
        };
        let body = match message_type {
            1 => {
                let (request_identity, padding) = echo(&mut r)?;
                Body::EchoRequest {
                    request_identity,
                    padding,
                }
            }
            2 => {
                let (request_identity, padding) = echo(&mut r)?;
                Body::EchoResponse {
                    request_identity,
                    padding,
                }
            }
            3 => Body::AccessReport {
                availability: r.u8()? & 0x0F,
            },
            4 => Body::Acknowledgement,
            5 => Body::PlrCountRequest,
            6 => Body::PlrCountResponse,
            7 => Body::PlrReportRequest {
                restart_counting: half(&mut r, 0xA0).map(|v| v & 1 != 0),
            },
            8 => Body::PlrReportResponse {
                counting_result: r.u32()?,
                restart_counting: half(&mut r, 0xA0).map(|v| v & 1 != 0),
            },
            9 => Body::UadProvisioning {
                dl_distribution: r.u8()?,
            },
            10 => Body::UatCommand,
            11 => Body::UatComplete,
            12 => Body::UadProvisioningComplete,
            13 => Body::TdsRequest {
                traffic_type: half(&mut r, 0xB0).map(|v| v & 3),
            },
            14 => Body::TdsResponse,
            15 => Body::TdrRequest {
                traffic_type: half(&mut r, 0xB0).map(|v| v & 3),
            },
            16 => Body::TdrResponse,
            _ => return Err(BAD),
        };
        Ok(Self { epti, body })
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new();
        w.u8(self.body.message_type());
        w.u16(self.epti);
        match &self.body {
            Body::EchoRequest {
                request_identity,
                padding,
            }
            | Body::EchoResponse {
                request_identity,
                padding,
            } => {
                w.u8(*request_identity);
                if let Some(p) = padding {
                    w.u8(PADDING_IEI);
                    w.lv_e(|w| {
                        w.bytes(p);
                        Ok(())
                    })?;
                }
            }
            Body::AccessReport { availability } => w.u8(availability & 0x0F),
            Body::PlrReportRequest {
                restart_counting: Some(rc),
            } => w.u8(0xA0 | u8::from(*rc)),
            Body::PlrReportResponse {
                counting_result,
                restart_counting,
            } => {
                w.u32(*counting_result);
                if let Some(rc) = restart_counting {
                    w.u8(0xA0 | u8::from(*rc));
                }
            }
            Body::UadProvisioning { dl_distribution } => w.u8(*dl_distribution),
            Body::TdsRequest {
                traffic_type: Some(t),
            }
            | Body::TdrRequest {
                traffic_type: Some(t),
            } => w.u8(0xB0 | (t & 3)),
            _ => {}
        }
        Ok(w.into_vec())
    }
}
