//! LPP (TS 37.355) and SLPP (TS 38.355) messages in the containers that carry them: the 5GS payload container, alone or
//! as an entry of multiple payloads (TS 24.501 9.11.3.39), and the generic NAS message container of EPS (TS 24.301
//! 9.9.3.43). Each container holds one message.

use nas_5gs::Body as Body5g;
use nas_5gs_ie::{PayloadContainer, PayloadContainerType};
use nas_common::small::GenericMessageContainerType;
use nas_eps::Body as BodyEps;
use onwai_lpp_slpp::{Fault, lpp, slpp};

use crate::Pdu;

/// A decoded container content, or why it is not one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PositioningMessage {
    Lpp(Result<Box<lpp::LPPMessage>, Fault>),
    Slpp(Result<Box<slpp::SLPPMessage>, Fault>),
}

/// A positioning message found in a NAS message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Positioning {
    /// Where it was.
    pub place: &'static str,
    pub message: PositioningMessage,
}

fn lpp_at(place: &'static str, bytes: &[u8]) -> Positioning {
    Positioning {
        place,
        message: PositioningMessage::Lpp(lpp::decode(bytes).map(Box::new)),
    }
}

fn payload(kind: PayloadContainerType, contents: &[u8]) -> Option<Positioning> {
    match kind {
        PayloadContainerType::LPP => Some(lpp_at("payload container: LPP", contents)),
        PayloadContainerType::SLPP => Some(Positioning {
            place: "payload container: SLPP",
            message: PositioningMessage::Slpp(slpp::decode(contents).map(Box::new)),
        }),
        _ => None,
    }
}

fn payloads(kind: PayloadContainerType, contents: &[u8]) -> Vec<Positioning> {
    if kind != PayloadContainerType::MULTIPLE_PAYLOADS {
        return payload(kind, contents).into_iter().collect();
    }
    PayloadContainer(contents.to_vec())
        .entries()
        .unwrap_or_default()
        .iter()
        .filter_map(|e| payload(PayloadContainerType(e.payload_type), &e.contents))
        .collect()
}

/// The LPP and SLPP messages carried by `pdu` itself. Messages inside the NAS messages it carries, and behind a security
/// header, are reached through [`crate::nested`].
pub fn positioning(pdu: &Pdu) -> Vec<Positioning> {
    match pdu {
        Pdu::FiveGs(d) => match &d.message.body {
            Body5g::UlNasTransport(m) => payloads(m.payload_container_type, &m.payload_container.0),
            Body5g::DlNasTransport(m) => payloads(m.payload_container_type, &m.payload_container.0),
            _ => Vec::new(),
        },
        Pdu::Eps(d) => {
            let (kind, container) = match &d.message.body {
                BodyEps::UplinkGenericNasTransport(m) => (
                    m.generic_message_container_type,
                    &m.generic_message_container,
                ),
                BodyEps::DownlinkGenericNasTransport(m) => (
                    m.generic_message_container_type,
                    &m.generic_message_container,
                ),
                _ => return Vec::new(),
            };
            if kind == GenericMessageContainerType::LPP {
                vec![lpp_at("generic message container: LPP", &container.0)]
            } else {
                Vec::new()
            }
        }
        Pdu::Protected(_) | Pdu::EpsServiceRequest(_) => Vec::new(),
    }
}
