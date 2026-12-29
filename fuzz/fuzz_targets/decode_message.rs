//! The first octet picks the direction; the rest is a NAS message.
#![no_main]

use libfuzzer_sys::fuzz_target;
use onwai_nas::{Direction, Pdu, decode, nested, receive};

fuzz_target!(|data: &[u8]| {
    let Some((&first, bytes)) = data.split_first() else {
        return;
    };
    let direction = if first & 1 == 0 { Direction::Uplink } else { Direction::Downlink };
    let _ = receive(bytes, direction);
    let Ok(pdu) = decode(bytes, direction) else {
        return;
    };
    let _ = nested(&pdu, direction);
    let written = match &pdu {
        Pdu::FiveGs(d) => d.message.encode(),
        Pdu::Eps(d) => d.message.encode(),
        _ => return,
    };
    if let Ok(written) = written {
        decode(&written, direction).expect("what was written decodes");
    }
});
