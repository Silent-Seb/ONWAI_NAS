//! Binary coded decimal digits as NAS identities use them: the first digit in bits 1 to 4, the next in bits 5 to 8, and `1111` as
//! the filler of an odd last octet (TS 24.008 clause 10.5.1.4, TS 24.501 clause 9.11.3.4).

use crate::Error;

/// The digits of `octets`, low half first; a `1111` filler is allowed only in the high half of the last octet.
pub fn decode(octets: &[u8]) -> Result<String, Error> {
    let mut digits = String::with_capacity(octets.len() * 2);
    for (i, octet) in octets.iter().enumerate() {
        digits.push(digit(octet & 0x0F)?);
        match octet >> 4 {
            0xF if i + 1 == octets.len() => {}
            high => digits.push(digit(high)?),
        }
    }
    Ok(digits)
}

/// Encodes a string of decimal digits, filling an odd count with `1111`.
pub fn encode(digits: &str) -> Result<Vec<u8>, Error> {
    let nibbles = digits
        .bytes()
        .map(|c| {
            c.is_ascii_digit()
                .then(|| c - b'0')
                .ok_or(Error::Invalid { what: "digit" })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(nibbles
        .chunks(2)
        .map(|p| p[0] | p.get(1).copied().unwrap_or(0xF) << 4)
        .collect())
}

/// One half octet as a decimal digit.
pub fn digit(nibble: u8) -> Result<char, Error> {
    char::from_digit(u32::from(nibble), 10).ok_or(Error::Invalid { what: "digit" })
}
