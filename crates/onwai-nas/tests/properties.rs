//! No octets make a decoder panic, and what decodes can be written and read again.

use onwai_nas::nas_5gs::Body as Body5g;
use onwai_nas::nas_eps::Body as BodyEps;
use onwai_nas::{Direction, Pdu, decode, nested, receive};
use proptest::prelude::*;

fn check(bytes: &[u8], direction: Direction) {
    let _ = receive(bytes, direction);
    let Ok(pdu) = decode(bytes, direction) else {
        return;
    };
    for n in nested(&pdu, direction) {
        if let Ok(inner) = n.message {
            let _ = nested(&inner, direction);
        }
    }
    let Some(written) = encode(&pdu) else { return };
    // An element ignored as out of sequence is written after the others, where it may be in sequence, so the next reading may
    // use it. Each round can do that once more; after a few rounds nothing changes.
    let mut current = written;
    for _ in 0..32 {
        let read = decode(&current, direction).expect("what was written decodes");
        let next = encode(&read).expect("what was read is written");
        if next == current {
            assert_eq!(decode(&next, direction).unwrap(), read);
            return;
        }
        assert_eq!(next.len(), current.len(), "nothing is lost");
        current = next;
    }
    panic!("rewriting does not converge");
}

fn encode(pdu: &Pdu) -> Option<Vec<u8>> {
    match pdu {
        Pdu::FiveGs(d) => d.message.encode().ok(),
        Pdu::Eps(d) => d.message.encode().ok(),
        _ => None,
    }
}

/// Octets that start like a message of each kind, with a message type that has a table.
fn message() -> impl Strategy<Value = Vec<u8>> {
    let types = |samples: Vec<Vec<u8>>| proptest::sample::select(samples);
    let fivegs: Vec<Vec<u8>> = Body5g::samples()
        .into_iter()
        .filter_map(|b| match b.protocol() {
            onwai_nas::nas_5gs::Protocol::Mm => onwai_nas::nas_5gs::Message::mm(b).encode().ok(),
            onwai_nas::nas_5gs::Protocol::Sm => {
                onwai_nas::nas_5gs::Message::sm(5, 1, b).encode().ok()
            }
            onwai_nas::nas_5gs::Protocol::Upds => None,
        })
        .collect();
    let eps: Vec<Vec<u8>> = BodyEps::samples()
        .into_iter()
        .filter_map(|b| match b.protocol() {
            onwai_nas::nas_eps::Protocol::Emm => onwai_nas::nas_eps::Message::emm(b).encode().ok(),
            onwai_nas::nas_eps::Protocol::Esm => {
                onwai_nas::nas_eps::Message::esm(5, 1, b).encode().ok()
            }
        })
        .collect();
    let all: Vec<Vec<u8>> = fivegs.into_iter().chain(eps).collect();
    // a sample message with some octets changed, cut or added
    (
        types(all),
        prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..6),
        any::<prop::sample::Index>(),
    )
        .prop_map(|(mut bytes, changes, cut)| {
            for (at, value) in changes {
                let i = at.index(bytes.len());
                bytes[i] = value;
            }
            if bytes.len() > 4 && bytes.len() % 3 == 0 {
                bytes.truncate(3 + cut.index(bytes.len() - 3));
            }
            bytes
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn arbitrary_octets(bytes in prop::collection::vec(any::<u8>(), 0..200), up in any::<bool>()) {
        check(&bytes, if up { Direction::Uplink } else { Direction::Downlink });
    }

    #[test]
    fn damaged_messages(bytes in message(), up in any::<bool>()) {
        check(&bytes, if up { Direction::Uplink } else { Direction::Downlink });
    }
}
