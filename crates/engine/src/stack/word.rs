use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EvmWord {
    pub bytes: [u8; 32],
}

impl EvmWord {
    pub const ZERO: Self = Self { bytes: [0; 32] };

    pub fn from_u64(value: u64) -> Self {
        let mut bytes = [0; 32];
        bytes[24..].copy_from_slice(&value.to_be_bytes());
        Self { bytes }
    }

    pub fn to_hex(self) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut result = String::with_capacity(66);
        result.push_str("0x");
        for byte in self.bytes {
            result.push(char::from(DIGITS[usize::from(byte >> 4)]));
            result.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
        }
        result
    }
}

pub(super) fn word_from_bytes(input: &[u8]) -> EvmWord {
    let mut bytes = [0; 32];
    let source = if input.len() > 32 {
        &input[input.len() - 32..]
    } else {
        input
    };
    bytes[32 - source.len()..].copy_from_slice(source);
    EvmWord { bytes }
}

pub(super) fn add_words(left: EvmWord, right: EvmWord) -> EvmWord {
    let mut bytes = [0; 32];
    let mut carry = 0u16;
    for index in (0..32).rev() {
        let sum = u16::from(left.bytes[index]) + u16::from(right.bytes[index]) + carry;
        bytes[index] = sum as u8;
        carry = sum >> 8;
    }
    EvmWord { bytes }
}

pub(super) fn sub_words(top: EvmWord, next: EvmWord) -> EvmWord {
    let mut bytes = [0; 32];
    let mut borrow = 0i16;
    for index in (0..32).rev() {
        let difference = i16::from(top.bytes[index]) - i16::from(next.bytes[index]) - borrow;
        if difference < 0 {
            bytes[index] = (difference + 256) as u8;
            borrow = 1;
        } else {
            bytes[index] = difference as u8;
            borrow = 0;
        }
    }
    EvmWord { bytes }
}
