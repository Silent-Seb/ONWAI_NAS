//! Prints one encoding of every message, with all elements present, for `tools/wireshark_check.py`.

use onwai_nas::{nas_5gs, nas_eps};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    for body in nas_5gs::Body::samples() {
        let message = match body.protocol() {
            nas_5gs::Protocol::Mm => nas_5gs::Message::mm(body),
            nas_5gs::Protocol::Sm => nas_5gs::Message::sm(5, 1, body),
            nas_5gs::Protocol::Upds => continue,
        };
        if let Ok(bytes) = message.encode() {
            println!("nas-5gs\t{}\t{}", message.body.name(), hex(&bytes));
        }
    }
    for body in nas_eps::Body::samples() {
        let name = body.name();
        let message = match body.protocol() {
            nas_eps::Protocol::Emm => nas_eps::Message::emm(body),
            nas_eps::Protocol::Esm => nas_eps::Message::esm(5, 1, body),
        };
        if let Ok(bytes) = message.encode() {
            println!("nas-eps_plain\t{name}\t{}", hex(&bytes));
        }
    }
}
