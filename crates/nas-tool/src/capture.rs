//! NAS messages out of a capture, with `tshark` doing the lower layers (SCTP, NGAP, S1AP).

use std::process::Command;

use onwai_nas::Direction;

use crate::parse_hex;

/// SCTP ports of NGAP and S1AP: what is sent to them is uplink.
const NETWORK_PORTS: [&str; 2] = ["38412", "36412"];

pub struct Captured {
    pub frame: u32,
    pub direction: Direction,
    pub bytes: Vec<u8>,
}

/// One line of fields: frame number, source port, destination port, NGAP NAS PDUs, S1AP NAS PDUs.
pub fn parse_line(line: &str) -> Option<Vec<Captured>> {
    let mut f = line.split('\t');
    let frame = f.next()?.parse().ok()?;
    let _source = f.next()?;
    let destination = f.next()?;
    let direction = if NETWORK_PORTS
        .iter()
        .any(|p| destination.split(',').any(|d| d == *p))
    {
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
    let fields = [
        "frame.number",
        "sctp.srcport",
        "sctp.dstport",
        "ngap.NAS_PDU",
        "s1ap.NAS_PDU",
    ];
    let output = Command::new("tshark")
        .args([
            "-r",
            file,
            "-Y",
            "ngap.NAS_PDU || s1ap.NAS_PDU",
            "-T",
            "fields",
        ])
        .args(fields.iter().flat_map(|f| ["-e", f]))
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
