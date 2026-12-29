//! Rust identifiers for the names of the specifications.

fn words(name: &str) -> Vec<String> {
    let mut text = String::new();
    let mut depth = 0u32;
    for c in name.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth > 0 => {}
            '\'' | '\u{2019}' => {}
            c if c.is_ascii_alphanumeric() => text.push(c),
            _ => text.push(' '),
        }
    }
    text.split_whitespace()
        .map(|w| {
            // identifiers cannot start with a digit
            let w = w.to_ascii_lowercase();
            for (from, to) in [("5g", "fiveg"), ("3gpp", "tgpp"), ("802", "ieee802")] {
                if let Some(rest) = w.strip_prefix(from) {
                    return format!("{to}{rest}");
                }
            }
            w
        })
        .collect()
}

pub fn snake(name: &str) -> String {
    let s = words(name).join("_");
    match s.as_str() {
        "type" | "match" | "ref" | "box" | "final" | "override" => format!("{s}_"),
        _ => s,
    }
}

pub fn camel(name: &str) -> String {
    words(name)
        .iter()
        .map(|w| {
            let mut c = w.chars();
            let first = c.next().map(|f| f.to_ascii_uppercase());
            first.into_iter().chain(c).collect::<String>()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers() {
        assert_eq!(snake("5GS registration type"), "fivegs_registration_type");
        assert_eq!(snake("UE's usage setting"), "ues_usage_setting");
        assert_eq!(snake("Data container (NOTE)"), "data_container");
        assert_eq!(camel("5GMM STATUS"), "FivegmmStatus");
        assert_eq!(
            camel("SERVICE-LEVEL AUTHENTICATION COMMAND"),
            "ServiceLevelAuthenticationCommand"
        );
    }
}
