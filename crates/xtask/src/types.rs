//! Which information element has a typed codec. Everything else is carried as `Octets`.

/// The Rust type of the IE of `clause` in `spec`; `downlink` tells the direction of the message that carries it.
pub fn rust_type(_spec: &str, _clause: &str, _downlink: bool) -> &'static str {
    "Octets"
}
