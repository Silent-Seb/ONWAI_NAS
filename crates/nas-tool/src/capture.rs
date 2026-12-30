//! NAS messages out of a capture, with `tshark` doing the lower layers (SCTP, NGAP, S1AP).

use std::process::Command;

use onwai_nas::Direction;

use crate::parse_hex;

/// The procedures that carry a NAS-PDU from the UE: initialUEMessage and uplinkNASTransport of S1AP (TS 36.413) and InitialUEMessage
/// and UplinkNASTransport of NGAP (TS 38.413). The NAS of every other procedure goes to the UE. Ports do not tell: an eNB or gNB may
/// use the same SCTP port as the core.
const S1AP_UPLINK: [&str; 2] = ["12", "13"];
const NGAP_UPLINK: [&str; 2] = ["15", "46"];

/// Every field `tshark` puts a NAS-PDU in; the names differ only in case between the message and the list item forms.
const NAS_FIELDS: [&str; 5] = [
    "s1ap.NAS_PDU",
    "s1ap.nAS_PDU",
    "ngap.NAS_PDU",
    "ngap.nAS_PDU",
    "ngap.pDUSessionNAS_PDU",
];

pub struct Captured {
    pub frame: u32,
    pub direction: Direction,
    pub bytes: Vec<u8>,
}

/// One line of fields: frame number, S1AP procedure codes, NGAP procedure codes, then the NAS-PDU fields. A frame goes one way, so one
/// uplink procedure in it makes all of it uplink.
pub fn parse_line(line: &str) -> Option<Vec<Captured>> {
    let mut f = line.split('\t');
    let frame = f.next()?.parse().ok()?;
    let uplink = |codes: &str, set: [&str; 2]| codes.split(',').any(|c| set.contains(&c));
    let s1ap = uplink(f.next()?, S1AP_UPLINK);
    let ngap = uplink(f.next()?, NGAP_UPLINK);
    let direction = if s1ap || ngap {
        Direction::Uplink
    } else {
        Direction::Downlink
    };
    Some(
        f.flat_map(|field| field.split(','))
            .filter_map(|hex| parse_hex(hex).ok())
            .map(|bytes| Captured {
                frame,
                direction,
                bytes,
            })
            .collect(),
    )
}

pub fn nas_messages(file: &str) -> Result<Vec<Captured>, String> {
    let filter = NAS_FIELDS.join(" || ");
    let fields = ["frame.number", "s1ap.procedureCode", "ngap.procedureCode"]
        .into_iter()
        .chain(NAS_FIELDS);
    let output = Command::new("tshark")
        .args(["-r", file, "-Y", &filter, "-T", "fields"])
        .args(fields.flat_map(|f| ["-e", f]))
        .output()
        .map_err(|e| format!("cannot run tshark: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "tshark failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(parse_line)
        .flatten()
        .collect())
}
