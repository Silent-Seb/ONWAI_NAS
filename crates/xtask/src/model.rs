//! The structure model extracted by `tools/extract_nas_model.py` (`specs/model/`).

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct Message {
    pub spec: String,
    pub protocol: String,
    pub name: String,
    /// Message type value; `None` for the messages that have no message type octet.
    #[serde(rename = "type")]
    pub message_type: Option<u8>,
    /// `uplink`, `downlink` or `both`.
    pub direction: String,
    pub clause: String,
    /// Names of the header rows (up to and including the message type).
    pub header: Vec<String>,
    pub ies: Vec<Ie>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Ie {
    /// Two hex digits, or one hex digit and `-` for a type 1 IE.
    pub iei: Option<String>,
    pub name: String,
    #[serde(rename = "type")]
    pub type_name: String,
    pub clause: String,
    /// `M`, `O` or `C`.
    pub presence: String,
    /// `V`, `LV`, `LV-E`, `TV`, `TLV` or `TLV-E`.
    pub format: String,
    /// Length of the whole IE in octets as the table gives it (tag and length octets included).
    pub min: u32,
    pub max: Option<u32>,
    pub half: bool,
}

/// Reads `specs/model/messages.json`.
pub fn messages(json: &str) -> serde_json::Result<Vec<Message>> {
    serde_json::from_str(json)
}
