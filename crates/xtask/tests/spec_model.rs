//! The committed model is the one the tool wrote (pinned hashes) and is self-consistent.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use sha2::{Digest, Sha256};
use xtask::model::{self, Message};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &str) -> String {
    std::fs::read_to_string(root().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn messages() -> Vec<Message> {
    model::messages(&read("specs/model/messages.json")).expect("messages.json")
}

#[test]
fn model_files_match_the_pinned_hashes() {
    let toml = read("codegen/spec-source.toml");
    for name in ["messages.json", "message_types.json"] {
        let hash: String = Sha256::digest(read(&format!("specs/model/{name}")).as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(
            toml.contains(&format!("\"{name}\" = \"{hash}\"")),
            "{name} differs from codegen/spec-source.toml: regenerate with tools/extract_nas_model.py"
        );
    }
}

#[test]
fn counts_are_those_of_the_specifications() {
    let mut by_protocol = BTreeMap::new();
    for m in messages() {
        *by_protocol.entry(m.protocol).or_insert(0) += 1;
    }
    let expected: &[(&str, i32)] = &[
        ("5gmm", 38),
        ("5gsm", 20),
        ("emm", 37),
        ("esm", 27),
        ("upds", 4),
    ];
    assert_eq!(
        by_protocol,
        expected.iter().map(|&(p, n)| (p.to_string(), n)).collect()
    );
}

#[test]
fn type_value_and_direction_identify_a_message() {
    let mut seen = BTreeSet::new();
    for m in messages() {
        let Some(t) = m.message_type else { continue };
        let directions: &[&str] = match m.direction.as_str() {
            "uplink" => &["uplink"],
            "downlink" => &["downlink"],
            "both" => &["uplink", "downlink"],
            other => panic!("{}: direction {other}", m.name),
        };
        for d in directions {
            assert!(
                seen.insert((m.protocol.clone(), t, d.to_string())),
                "{}: {} 0x{t:02x} {d} used twice",
                m.name,
                m.protocol
            );
        }
    }
}

#[test]
fn ie_rows_are_consistent() {
    for m in messages() {
        let mut ieis = BTreeSet::new();
        let mut halves = 0;
        for ie in &m.ies {
            let ctx = format!("{} / {}", m.name, ie.name);
            assert_eq!(
                ie.iei.is_some(),
                ie.format.starts_with('T'),
                "{ctx}: IEI and format"
            );
            assert!(["M", "O", "C"].contains(&ie.presence.as_str()), "{ctx}");
            assert!(ie.max.is_none_or(|max| max >= ie.min), "{ctx}: length");
            if let Some(iei) = &ie.iei {
                assert!(ieis.insert(iei.clone()), "{ctx}: IEI {iei} twice");
            } else if ie.half {
                halves += 1;
            }
        }
        assert_eq!(halves % 2, 0, "{}: half octets come in pairs", m.name);
    }
}

#[test]
fn mandatory_ies_come_before_optional_ones() {
    for m in messages() {
        let first_optional = m.ies.iter().position(|ie| ie.iei.is_some());
        if let Some(i) = first_optional {
            let late: Vec<_> = m.ies[i..]
                .iter()
                .filter(|ie| ie.iei.is_none())
                .map(|ie| &ie.name)
                .collect();
            assert!(
                late.is_empty(),
                "{}: IEs without IEI after optional ones: {late:?}",
                m.name
            );
        }
    }
}
