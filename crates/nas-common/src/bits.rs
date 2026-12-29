/// The place of a bit in a value: `octet` from 0, `bit` from 1 (least significant) to 8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Bit {
    pub octet: usize,
    pub bit: u8,
}

pub fn bit_is_set(value: &[u8], bit: Bit) -> bool {
    value
        .get(bit.octet)
        .is_some_and(|o| o & (1 << (bit.bit - 1)) != 0)
}

pub fn set_bit(value: &mut Vec<u8>, bit: Bit, on: bool) {
    if value.len() <= bit.octet {
        if !on {
            return;
        }
        value.resize(bit.octet + 1, 0);
    }
    let mask = 1 << (bit.bit - 1);
    if on {
        value[bit.octet] |= mask;
    } else {
        value[bit.octet] &= !mask;
    }
}
