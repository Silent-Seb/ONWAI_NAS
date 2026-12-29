//! Alphabets of short messages (TS 23.038 clauses 4, 6.1.2.1 and 6.2).

/// The GSM 7 bit default alphabet (clause 6.2.1). 0x1B escapes to the extension table.
const DEFAULT: &str = "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\u{1B}ÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?\
¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà";

/// The extension table (clause 6.2.1.1).
const EXTENSION: [(u8, char); 10] = [
    (0x0A, '\u{0C}'),
    (0x14, '^'),
    (0x28, '{'),
    (0x29, '}'),
    (0x2F, '\\'),
    (0x3C, '['),
    (0x3D, '~'),
    (0x3E, ']'),
    (0x40, '|'),
    (0x65, '€'),
];

/// The character coding of the user data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Alphabet {
    Gsm7,
    EightBit,
    Ucs2,
    /// Compressed with TS 23.042; not decompressed here.
    Compressed,
}

/// The alphabet a data coding scheme of a short message indicates (clause 4). Reserved codings mean the default alphabet.
pub fn alphabet(dcs: u8) -> Alphabet {
    match dcs >> 4 {
        0x0..=0x7 => {
            if dcs & 0x20 != 0 {
                Alphabet::Compressed
            } else {
                match dcs >> 2 & 3 {
                    1 => Alphabet::EightBit,
                    2 => Alphabet::Ucs2,
                    _ => Alphabet::Gsm7,
                }
            }
        }
        0xE => Alphabet::Ucs2,
        0xF if dcs & 0x04 != 0 => Alphabet::EightBit,
        _ => Alphabet::Gsm7,
    }
}

/// The first `count` septets of packed octets (clause 6.1.2.1.1); fewer if the octets end earlier.
pub fn unpack(octets: &[u8], count: usize) -> Vec<u8> {
    let count = count.min(octets.len() * 8 / 7);
    (0..count)
        .map(|i| {
            let bit = i * 7;
            let low = u16::from(octets[bit / 8]);
            let high = octets.get(bit / 8 + 1).copied().map_or(0, u16::from);
            ((low | high << 8) >> (bit % 8)) as u8 & 0x7F
        })
        .collect()
}

/// Packs septets into octets.
pub fn pack(septets: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; (septets.len() * 7).div_ceil(8)];
    for (i, s) in septets.iter().enumerate() {
        let bit = i * 7;
        let v = u16::from(s & 0x7F) << (bit % 8);
        out[bit / 8] |= v as u8;
        if v > 0xFF {
            out[bit / 8 + 1] |= (v >> 8) as u8;
        }
    }
    out
}

/// Text of septets of the default alphabet. An unknown escape shows the character of the main table.
pub fn gsm7_text(septets: &[u8]) -> String {
    let main = |s: u8| DEFAULT.chars().nth(usize::from(s & 0x7F)).unwrap_or(' ');
    let mut out = String::new();
    let mut escaped = false;
    for &s in septets {
        if escaped {
            escaped = false;
            let c = EXTENSION.iter().find(|e| e.0 == s).map(|e| e.1);
            out.push(c.unwrap_or_else(|| if s == 0x1B { ' ' } else { main(s) }));
        } else if s == 0x1B {
            escaped = true;
        } else {
            out.push(main(s));
        }
    }
    out
}

/// Septets of a text, or `None` if a character is not in the default alphabet or its extension table.
pub fn gsm7_septets(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for c in text.chars() {
        if let Some(i) = DEFAULT.chars().position(|d| d == c && d != '\u{1B}') {
            out.push(u8::try_from(i).ok()?);
        } else {
            out.extend([0x1B, EXTENSION.iter().find(|e| e.1 == c)?.0]);
        }
    }
    Some(out)
}
