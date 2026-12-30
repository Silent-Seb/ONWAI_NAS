//! Messages inside messages: payload containers, NAS message containers and ESM message containers.
//!
//! Containers that are ciphered inside the message (the NAS message container of an initial message) are not opened; the
//! `security` feature deciphers them when the message is received. LPP and SLPP are not NAS messages and
//! come from `positioning` (feature `lpp`); other container contents (SMS and so on) stay octets.

use nas_5gs::Body as Body5g;
use nas_5gs::msg::DlNasTransport;
use nas_5gs_ie::{PayloadContainer, PayloadContainerType};
use nas_eps::Body as BodyEps;

use crate::{Direction, Error, Pdu, decode};

/// A message found inside another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nested {
    /// Where it was.
    pub place: &'static str,
    pub message: Result<Pdu, Error>,
}

fn found(place: &'static str, bytes: &[u8], direction: Direction) -> Nested {
    Nested {
        place,
        message: decode(bytes, direction),
    }
}

fn upds(place: &'static str, bytes: &[u8], direction: Direction) -> Nested {
    let message = nas_5gs::decode_upds(bytes, direction)
        .map(Pdu::FiveGs)
        .map_err(Error::FiveGs);
    Nested { place, message }
}

fn payload(
    kind: PayloadContainerType,
    contents: &[u8],
    direction: Direction,
    out: &mut Vec<Nested>,
) {
    match kind {
        PayloadContainerType::N1_SM_INFORMATION => {
            out.push(found("payload container: 5GSM", contents, direction))
        }
        PayloadContainerType::UE_POLICY_CONTAINER => {
            out.push(upds("payload container: UE policy", contents, direction));
        }
        PayloadContainerType::MULTIPLE_PAYLOADS => {
            if let Ok(entries) = PayloadContainer(contents.to_vec()).entries() {
                for e in entries {
                    // one level only: an entry cannot itself hold multiple payloads
                    if e.payload_type != PayloadContainerType::MULTIPLE_PAYLOADS.0 {
                        payload(
                            PayloadContainerType(e.payload_type),
                            &e.contents,
                            direction,
                            out,
                        );
                    }
                }
            }
        }
        _ => {}
    }
}

/// The messages carried by `pdu`, which was sent in `direction`. Each one may in turn carry messages.
pub fn nested(pdu: &Pdu, direction: Direction) -> Vec<Nested> {
    let mut out = Vec::new();
    match pdu {
        Pdu::FiveGs(d) => match &d.message.body {
            Body5g::UlNasTransport(m) => {
                payload(
                    m.payload_container_type,
                    &m.payload_container.0,
                    direction,
                    &mut out,
                );
            }
            Body5g::DlNasTransport(DlNasTransport {
                payload_container_type,
                payload_container,
                ..
            }) => {
                payload(
                    *payload_container_type,
                    &payload_container.0,
                    direction,
                    &mut out,
                );
            }
            Body5g::RegistrationRequest(m) => {
                if let Some(c) = &m.eps_nas_message_container {
                    out.push(found("EPS NAS message container", &c.0, direction));
                }
            }
            // ciphered as a whole, so its container is plain once the message is
            Body5g::SecurityModeComplete(m) => {
                if let Some(c) = &m.nas_message_container {
                    out.push(found("NAS message container", &c.0, direction));
                }
            }
            _ => {}
        },
        Pdu::Eps(d) => {
            let esm = match &d.message.body {
                BodyEps::AttachRequest(m) => Some(&m.esm_message_container),
                BodyEps::AttachAccept(m) => Some(&m.esm_message_container),
                BodyEps::AttachComplete(m) => Some(&m.esm_message_container),
                BodyEps::AttachReject(m) => m.esm_message_container.as_ref(),
                BodyEps::SecurityModeComplete(m) => {
                    if let Some(c) = &m.replayed_nas_message_container {
                        out.push(found("replayed NAS message container", &c.0, direction));
                    }
                    None
                }
                _ => None,
            };
            if let Some(c) = esm {
                out.push(found("ESM message container", &c.0, direction));
            }
        }
        Pdu::Protected(p) => out.extend(p.unverified_plain(direction).map(|message| Nested {
            place: "integrity protected, not verified",
            message,
        })),
        Pdu::EpsServiceRequest(_) => {}
    }
    out
}
