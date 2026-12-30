//! `onwai-nas`: decode and check 4G and 5G NAS messages.
#![forbid(unsafe_code)]

mod capture;

use std::process::ExitCode;

use onwai_nas::{Direction, Pdu, Received, decode, nested, receive};

const USAGE: &str = "usage:
  onwai-nas decode [--downlink] <hex>    show a NAS message and the messages inside it
  onwai-nas check  [--downlink] <hex>    apply the receive rules of clause 7
  onwai-nas pcap <file>                  decode the NAS messages of a capture (needs tshark)

The direction is uplink unless --downlink is given. Hex may hold spaces and colons.";

fn parse_hex(text: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .map(|c| {
            c.to_digit(16)
                .map(|d| d as u8)
                .ok_or(format!("`{c}` is not a hex digit"))
        })
        .collect::<Result<_, _>>()?;
    let (pairs, odd) = digits.as_chunks::<2>();
    if pairs.is_empty() || !odd.is_empty() {
        return Err("need an even, non-zero number of hex digits".into());
    }
    Ok(pairs.iter().map(|[a, b]| a << 4 | b).collect())
}

/// The message, then what it carries, each level indented once more.
fn describe(pdu: &Pdu, direction: Direction, depth: usize, out: &mut String) {
    let pad = "  ".repeat(depth);
    let mut line = |text: &str| {
        for l in text.lines() {
            out.push_str(&pad);
            out.push_str(l);
            out.push('\n');
        }
    };
    line(&format!("{pdu:#?}"));
    // with the null cipher a ciphered body is readable; say what that reading rests on
    if let Pdu::Protected(p) = pdu
        && p.is_ciphered()
        // the body of EMM TRANSPORT (header type 11) is a data container, not a NAS message
        && p.security_header_type != 11
        && let Ok(inner @ (Pdu::FiveGs(_) | Pdu::Eps(_))) = decode(&p.body, direction)
    {
        line("body, if the null ciphering algorithm was used:");
        describe(&inner, direction, depth + 1, out);
        return;
    }
    #[cfg(feature = "lpp")]
    positioning_lines(pdu, &pad, out);
    for n in nested(pdu, direction) {
        out.push_str(&format!("{pad}{}:\n", n.place));
        match n.message {
            Ok(inner) => describe(&inner, direction, depth + 1, out),
            Err(e) => out.push_str(&format!("{pad}  not decoded: {e}\n")),
        }
    }
}

/// The LPP and SLPP messages carried by `pdu`, each with the findings of its checks.
#[cfg(feature = "lpp")]
fn positioning_lines(pdu: &Pdu, pad: &str, out: &mut String) {
    use onwai_nas::PositioningMessage::{Lpp, Slpp};
    use onwai_nas::lpp_slpp::{lpp, slpp};

    for p in onwai_nas::positioning(pdu) {
        out.push_str(&format!("{pad}{}:\n", p.place));
        let (text, findings) = match &p.message {
            Lpp(Ok(m)) => (Ok(format!("{m:#?}")), lpp::check(m)),
            Slpp(Ok(m)) => (Ok(format!("{m:#?}")), slpp::check(m)),
            Lpp(Err(e)) | Slpp(Err(e)) => (Err(e.to_string()), Ok(Vec::new())),
        };
        match text {
            Ok(text) => {
                for line in text.lines() {
                    out.push_str(&format!("{pad}  {line}\n"));
                }
                // what decodes can be encoded, which is all a check needs
                for finding in findings.unwrap_or_default() {
                    out.push_str(&format!("{pad}  finding: {finding}\n"));
                }
            }
            Err(e) => out.push_str(&format!("{pad}  not decoded: {e}\n")),
        }
    }
}

fn run(args: &[String]) -> Result<String, String> {
    let (command, rest) = args.split_first().ok_or(USAGE)?;
    let downlink = rest.iter().any(|a| a == "--downlink");
    let direction = if downlink {
        Direction::Downlink
    } else {
        Direction::Uplink
    };
    let text: Vec<&str> = rest
        .iter()
        .map(String::as_str)
        .filter(|a| !matches!(*a, "--downlink" | "--uplink"))
        .collect();
    match command.as_str() {
        "decode" => {
            let bytes = parse_hex(&text.concat())?;
            let pdu = decode(&bytes, direction).map_err(|e| e.to_string())?;
            let mut out = String::new();
            describe(&pdu, direction, 0, &mut out);
            Ok(out)
        }
        "check" => {
            let bytes = parse_hex(&text.concat())?;
            match receive(&bytes, direction) {
                Received::Ignored(e) => Err(format!("ignored: {e}")),
                other => Ok(format!("{other:#?}\n")),
            }
        }
        "pcap" => {
            let [file] = text[..] else {
                return Err(USAGE.into());
            };
            let messages = capture::nas_messages(file)?;
            if messages.is_empty() {
                return Err(
                    "no NAS-PDU found: only NAS carried in NGAP or S1AP is read from a capture \
                     (use `decode` for a bare message)"
                        .into(),
                );
            }
            let mut out = String::new();
            for m in messages {
                let way = if m.direction == Direction::Uplink {
                    "uplink"
                } else {
                    "downlink"
                };
                out.push_str(&format!("frame {}, {way}: ", m.frame));
                match decode(&m.bytes, m.direction) {
                    Ok(pdu) => {
                        out.push('\n');
                        describe(&pdu, m.direction, 1, &mut out);
                    }
                    Err(e) => out.push_str(&format!("not decoded: {e}\n")),
                }
            }
            Ok(out)
        }
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn decode_and_check() {
        // 5GMM STATUS with cause 111
        let out = run(&args(&["decode", "7e 00 64 6f"])).unwrap();
        assert!(out.contains("FivegmmStatus"), "{out}");
        assert!(
            run(&args(&["check", "--downlink", "7e00646f"]))
                .unwrap()
                .contains("Accept")
        );
        assert!(run(&args(&["decode", "7e0"])).is_err());
        assert!(run(&args(&["nothing"])).is_err());
    }

    #[cfg(feature = "lpp")]
    #[test]
    fn decode_shows_lpp() {
        // DL NAS TRANSPORT with an LPP RequestCapabilities
        let out = run(&args(&["decode", "--downlink", "7e006803000490020000"])).unwrap();
        assert!(out.contains("payload container: LPP:"), "{out}");
        assert!(out.contains("RequestCapabilities"), "{out}");
    }

    #[test]
    fn capture_lines() {
        // NGAP UplinkNASTransport with two NAS-PDUs
        let m = capture::parse_line("4\t\t46\t\t\t7e004179,7e005e\t\t").unwrap();
        assert_eq!(m.len(), 2);
        assert_eq!((m[0].frame, m[0].direction), (4, Direction::Uplink));
        // S1AP InitialContextSetupRequest: the NAS-PDU of a list item goes to the UE
        let m = capture::parse_line("34\t9\t\t\t0742\t\t\t").unwrap();
        assert_eq!((m.len(), m[0].direction), (1, Direction::Downlink));
    }
}
