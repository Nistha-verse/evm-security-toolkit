#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackEffect {
    pub required: usize,
    pub pops: usize,
    pub pushes: usize,
}

pub fn stack_effect(byte: u8) -> Option<StackEffect> {
    let effect = match byte {
        0x00 | 0x5b => (0, 0, 0),
        0x30
        | 0x32..=0x34
        | 0x36
        | 0x38
        | 0x3a
        | 0x3d
        | 0x41..=0x45
        | 0x46..=0x48
        | 0x4a
        | 0x58..=0x5a => (0, 0, 1),
        0x01..=0x07 | 0x0a..=0x0b | 0x10..=0x14 | 0x16..=0x18 | 0x1b..=0x1d | 0x20 => (2, 2, 1),
        0x08..=0x09 => (3, 3, 1),
        0x15 | 0x19 => (1, 1, 1),
        0x1a => (2, 2, 1),
        0x31 | 0x35 | 0x3b | 0x3f | 0x40 | 0x49 | 0x51 | 0x54 | 0x5c => (1, 1, 1),
        0x37 | 0x39 | 0x3e | 0x5e => (3, 3, 0),
        0x3c => (4, 4, 0),
        0x50 | 0x56 | 0xff => (1, 1, 0),
        0x52 | 0x53 | 0x55 | 0x5d => (2, 2, 0),
        0x57 => (2, 2, 0),
        0x5f..=0x7f => (0, 0, 1),
        0x80..=0x8f => {
            let depth = usize::from(byte - 0x7f);
            (depth, 0, 1)
        }
        0x90..=0x9f => {
            let depth = usize::from(byte - 0x8f);
            (depth + 1, 0, 0)
        }
        0xa0..=0xa4 => {
            let topics = usize::from(byte - 0xa0);
            (2 + topics, 2 + topics, 0)
        }
        0xf0 | 0xf5 => {
            if byte == 0xf0 {
                (3, 3, 1)
            } else {
                (4, 4, 1)
            }
        }
        0xf1 | 0xf2 => (7, 7, 1),
        0xf3 | 0xfd => (2, 2, 0),
        0xf4 | 0xfa => (6, 6, 1),
        0xfe => (0, 0, 0),
        _ => return None,
    };
    Some(StackEffect {
        required: effect.0,
        pops: effect.1,
        pushes: effect.2,
    })
}
