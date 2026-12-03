use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvmFork {
    Frontier,
    Homestead,
    Byzantium,
    Constantinople,
    Istanbul,
    Berlin,
    London,
    Paris,
    Shanghai,
    Cancun,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpcodeMetadata {
    pub byte: u8,
    pub mnemonic: String,
    pub introduced_in: EvmFork,
    pub immediate_bytes: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Opcode {
    Known { metadata: OpcodeMetadata },
    Undefined { byte: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum OpcodeAvailability {
    Available,
    Unavailable { introduced_in: EvmFork },
    Undefined,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Instruction {
    pub pc: usize,
    pub opcode: Opcode,
    pub availability: OpcodeAvailability,
    pub immediate_data: Vec<u8>,
    pub immediate_bytes_present: u8,
}

impl Instruction {
    pub fn byte(&self) -> u8 {
        match &self.opcode {
            Opcode::Known { metadata } => metadata.byte,
            Opcode::Undefined { byte } => *byte,
        }
    }

    pub fn mnemonic(&self, fork: EvmFork) -> &str {
        match &self.opcode {
            Opcode::Known { metadata } if metadata.byte == 0x44 && fork >= EvmFork::Paris => {
                "PREVRANDAO"
            }
            Opcode::Known { metadata } => &metadata.mnemonic,
            Opcode::Undefined { .. } => "UNDEFINED",
        }
    }

    pub fn encoded_len(&self) -> usize {
        1 + usize::from(self.immediate_bytes_present)
    }

    pub fn is_truncated_push(&self) -> bool {
        matches!(
            &self.opcode,
            Opcode::Known {
                metadata: OpcodeMetadata {
                    immediate_bytes: expected,
                    ..
                }
            } if self.immediate_bytes_present < *expected
        )
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DecodeError {
    #[error("bytecode has an odd number of hexadecimal digits")]
    OddLengthHex,
    #[error("invalid hexadecimal byte at digit {index}")]
    InvalidHex { index: usize },
}

/// Decodes legacy EVM bytecode for the selected fork.
///
/// Truncated PUSH instructions follow EVM execution semantics: missing
/// immediate bytes are zero-padded. `immediate_bytes_present` preserves the
/// number of bytes actually present so callers can report the truncation.
pub fn decode(bytecode: &[u8], fork: EvmFork) -> Vec<Instruction> {
    let mut instructions = Vec::new();
    let mut pc = 0;
    while pc < bytecode.len() {
        let byte = bytecode[pc];
        let metadata = opcode_metadata(byte);
        let (opcode, availability, immediate_count) = match metadata {
            Some(metadata) => {
                let availability = if fork >= metadata.introduced_in {
                    OpcodeAvailability::Available
                } else {
                    OpcodeAvailability::Unavailable {
                        introduced_in: metadata.introduced_in,
                    }
                };
                let immediate_bytes = usize::from(metadata.immediate_bytes);
                (Opcode::Known { metadata }, availability, immediate_bytes)
            }
            None => (Opcode::Undefined { byte }, OpcodeAvailability::Undefined, 0),
        };
        let start = pc + 1;
        let end = start.saturating_add(immediate_count).min(bytecode.len());
        let present = end - start;
        let mut immediate_data = bytecode[start..end].to_vec();
        immediate_data.resize(immediate_count, 0);
        instructions.push(Instruction {
            pc,
            opcode,
            availability,
            immediate_data,
            immediate_bytes_present: present as u8,
        });
        pc = end.max(pc + 1);
    }
    instructions
}

/// Decodes hexadecimal bytecode with an optional `0x` prefix.
pub fn decode_hex(bytecode: &str, fork: EvmFork) -> Result<Vec<Instruction>, DecodeError> {
    let digits = bytecode
        .strip_prefix("0x")
        .or_else(|| bytecode.strip_prefix("0X"))
        .unwrap_or(bytecode);
    if digits.len() & 1 == 1 {
        return Err(DecodeError::OddLengthHex);
    }
    let mut bytes = Vec::with_capacity(digits.len() / 2);
    for (index, pair) in digits.as_bytes().chunks(2).enumerate() {
        let high = hex_digit(pair[0]).ok_or(DecodeError::InvalidHex { index: index * 2 })?;
        let low = hex_digit(pair[1]).ok_or(DecodeError::InvalidHex {
            index: index * 2 + 1,
        })?;
        bytes.push((high << 4) | low);
    }
    Ok(decode(&bytes, fork))
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub fn opcode_metadata(byte: u8) -> Option<OpcodeMetadata> {
    let (mnemonic, introduced_in, immediate_bytes) = match byte {
        0x00 => ("STOP", EvmFork::Frontier, 0),
        0x01 => ("ADD", EvmFork::Frontier, 0),
        0x02 => ("MUL", EvmFork::Frontier, 0),
        0x03 => ("SUB", EvmFork::Frontier, 0),
        0x04 => ("DIV", EvmFork::Frontier, 0),
        0x05 => ("SDIV", EvmFork::Frontier, 0),
        0x06 => ("MOD", EvmFork::Frontier, 0),
        0x07 => ("SMOD", EvmFork::Frontier, 0),
        0x08 => ("ADDMOD", EvmFork::Frontier, 0),
        0x09 => ("MULMOD", EvmFork::Frontier, 0),
        0x0a => ("EXP", EvmFork::Frontier, 0),
        0x0b => ("SIGNEXTEND", EvmFork::Frontier, 0),
        0x10 => ("LT", EvmFork::Frontier, 0),
        0x11 => ("GT", EvmFork::Frontier, 0),
        0x12 => ("SLT", EvmFork::Frontier, 0),
        0x13 => ("SGT", EvmFork::Frontier, 0),
        0x14 => ("EQ", EvmFork::Frontier, 0),
        0x15 => ("ISZERO", EvmFork::Frontier, 0),
        0x16 => ("AND", EvmFork::Frontier, 0),
        0x17 => ("OR", EvmFork::Frontier, 0),
        0x18 => ("XOR", EvmFork::Frontier, 0),
        0x19 => ("NOT", EvmFork::Frontier, 0),
        0x1a => ("BYTE", EvmFork::Frontier, 0),
        0x1b => ("SHL", EvmFork::Constantinople, 0),
        0x1c => ("SHR", EvmFork::Constantinople, 0),
        0x1d => ("SAR", EvmFork::Constantinople, 0),
        0x20 => ("KECCAK256", EvmFork::Frontier, 0),
        0x30 => ("ADDRESS", EvmFork::Frontier, 0),
        0x31 => ("BALANCE", EvmFork::Frontier, 0),
        0x32 => ("ORIGIN", EvmFork::Frontier, 0),
        0x33 => ("CALLER", EvmFork::Frontier, 0),
        0x34 => ("CALLVALUE", EvmFork::Frontier, 0),
        0x35 => ("CALLDATALOAD", EvmFork::Frontier, 0),
        0x36 => ("CALLDATASIZE", EvmFork::Frontier, 0),
        0x37 => ("CALLDATACOPY", EvmFork::Frontier, 0),
        0x38 => ("CODESIZE", EvmFork::Frontier, 0),
        0x39 => ("CODECOPY", EvmFork::Frontier, 0),
        0x3a => ("GASPRICE", EvmFork::Frontier, 0),
        0x3b => ("EXTCODESIZE", EvmFork::Frontier, 0),
        0x3c => ("EXTCODECOPY", EvmFork::Frontier, 0),
        0x3d => ("RETURNDATASIZE", EvmFork::Byzantium, 0),
        0x3e => ("RETURNDATACOPY", EvmFork::Byzantium, 0),
        0x3f => ("EXTCODEHASH", EvmFork::Constantinople, 0),
        0x40 => ("BLOCKHASH", EvmFork::Frontier, 0),
        0x41 => ("COINBASE", EvmFork::Frontier, 0),
        0x42 => ("TIMESTAMP", EvmFork::Frontier, 0),
        0x43 => ("NUMBER", EvmFork::Frontier, 0),
        0x44 => ("DIFFICULTY", EvmFork::Frontier, 0),
        0x45 => ("GASLIMIT", EvmFork::Frontier, 0),
        0x46 => ("CHAINID", EvmFork::Istanbul, 0),
        0x47 => ("SELFBALANCE", EvmFork::Istanbul, 0),
        0x48 => ("BASEFEE", EvmFork::London, 0),
        0x49 => ("BLOBHASH", EvmFork::Cancun, 0),
        0x4a => ("BLOBBASEFEE", EvmFork::Cancun, 0),
        0x50 => ("POP", EvmFork::Frontier, 0),
        0x51 => ("MLOAD", EvmFork::Frontier, 0),
        0x52 => ("MSTORE", EvmFork::Frontier, 0),
        0x53 => ("MSTORE8", EvmFork::Frontier, 0),
        0x54 => ("SLOAD", EvmFork::Frontier, 0),
        0x55 => ("SSTORE", EvmFork::Frontier, 0),
        0x56 => ("JUMP", EvmFork::Frontier, 0),
        0x57 => ("JUMPI", EvmFork::Frontier, 0),
        0x58 => ("PC", EvmFork::Frontier, 0),
        0x59 => ("MSIZE", EvmFork::Frontier, 0),
        0x5a => ("GAS", EvmFork::Frontier, 0),
        0x5b => ("JUMPDEST", EvmFork::Frontier, 0),
        0x5c => ("TLOAD", EvmFork::Cancun, 0),
        0x5d => ("TSTORE", EvmFork::Cancun, 0),
        0x5e => ("MCOPY", EvmFork::Cancun, 0),
        0x5f => ("PUSH0", EvmFork::Shanghai, 0),
        0x60..=0x7f => ("PUSHN", EvmFork::Frontier, byte - 0x5f),
        0x80..=0x8f => ("DUPN", EvmFork::Frontier, 0),
        0x90..=0x9f => ("SWAPN", EvmFork::Frontier, 0),
        0xa0..=0xa4 => ("LOGN", EvmFork::Frontier, 0),
        0xf0 => ("CREATE", EvmFork::Frontier, 0),
        0xf1 => ("CALL", EvmFork::Frontier, 0),
        0xf2 => ("CALLCODE", EvmFork::Frontier, 0),
        0xf3 => ("RETURN", EvmFork::Frontier, 0),
        0xf4 => ("DELEGATECALL", EvmFork::Homestead, 0),
        0xf5 => ("CREATE2", EvmFork::Constantinople, 0),
        0xfa => ("STATICCALL", EvmFork::Byzantium, 0),
        0xfd => ("REVERT", EvmFork::Byzantium, 0),
        0xfe => ("INVALID", EvmFork::Frontier, 0),
        0xff => ("SELFDESTRUCT", EvmFork::Frontier, 0),
        _ => return None,
    };
    const PUSH_NAMES: [&str; 32] = [
        "PUSH1", "PUSH2", "PUSH3", "PUSH4", "PUSH5", "PUSH6", "PUSH7", "PUSH8", "PUSH9", "PUSH10",
        "PUSH11", "PUSH12", "PUSH13", "PUSH14", "PUSH15", "PUSH16", "PUSH17", "PUSH18", "PUSH19",
        "PUSH20", "PUSH21", "PUSH22", "PUSH23", "PUSH24", "PUSH25", "PUSH26", "PUSH27", "PUSH28",
        "PUSH29", "PUSH30", "PUSH31", "PUSH32",
    ];
    const DUP_NAMES: [&str; 16] = [
        "DUP1", "DUP2", "DUP3", "DUP4", "DUP5", "DUP6", "DUP7", "DUP8", "DUP9", "DUP10", "DUP11",
        "DUP12", "DUP13", "DUP14", "DUP15", "DUP16",
    ];
    const SWAP_NAMES: [&str; 16] = [
        "SWAP1", "SWAP2", "SWAP3", "SWAP4", "SWAP5", "SWAP6", "SWAP7", "SWAP8", "SWAP9", "SWAP10",
        "SWAP11", "SWAP12", "SWAP13", "SWAP14", "SWAP15", "SWAP16",
    ];
    const LOG_NAMES: [&str; 5] = ["LOG0", "LOG1", "LOG2", "LOG3", "LOG4"];
    let mnemonic = match byte {
        0x60..=0x7f => PUSH_NAMES[usize::from(byte - 0x60)],
        0x80..=0x8f => DUP_NAMES[usize::from(byte - 0x80)],
        0x90..=0x9f => SWAP_NAMES[usize::from(byte - 0x90)],
        0xa0..=0xa4 => LOG_NAMES[usize::from(byte - 0xa0)],
        _ => mnemonic,
    };
    Some(OpcodeMetadata {
        byte,
        mnemonic: mnemonic.to_owned(),
        introduced_in,
        immediate_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_every_push_width_and_advances_by_instruction_bytes() {
        let mut bytecode = Vec::new();
        for width in 1..=32u8 {
            bytecode.push(0x5f + width);
            bytecode.extend(std::iter::repeat_n(0xaa, usize::from(width)));
        }
        let instructions = decode(&bytecode, EvmFork::Cancun);
        assert_eq!(instructions.len(), 32);
        let mut expected_pc = 0;
        for (index, instruction) in instructions.iter().enumerate() {
            let width = (index + 1) as u8;
            assert_eq!(instruction.pc, expected_pc);
            assert_eq!(instruction.immediate_bytes_present, width);
            assert_eq!(instruction.immediate_data, vec![0xaa; usize::from(width)]);
            assert_eq!(instruction.encoded_len(), usize::from(width) + 1);
            expected_pc += usize::from(width) + 1;
        }
        assert_eq!(expected_pc, bytecode.len());
    }

    #[test]
    fn bytes_inside_push_data_are_never_decoded_as_opcodes() {
        let instructions = decode(&[0x62, 0x5b, 0x56, 0xf4, 0x00], EvmFork::Cancun);
        assert_eq!(instructions.len(), 2);
        assert_eq!(instructions[0].mnemonic(EvmFork::Cancun), "PUSH3");
        assert_eq!(instructions[0].immediate_data, [0x5b, 0x56, 0xf4]);
        assert_eq!(instructions[1].pc, 4);
        assert_eq!(instructions[1].mnemonic(EvmFork::Cancun), "STOP");
    }

    #[test]
    fn push0_has_no_immediate_data_and_advances_one_byte() {
        let instructions = decode(&[0x5f, 0x01], EvmFork::Shanghai);
        assert_eq!(instructions[0].mnemonic(EvmFork::Shanghai), "PUSH0");
        assert!(instructions[0].immediate_data.is_empty());
        assert_eq!(instructions[0].encoded_len(), 1);
        assert_eq!(instructions[1].pc, 1);
    }

    #[test]
    fn truncated_push_uses_evm_zero_padding_and_retains_truncation() {
        let instructions = decode(&[0x63, 0x11, 0x22], EvmFork::Cancun);
        assert_eq!(instructions.len(), 1);
        assert!(instructions[0].is_truncated_push());
        assert_eq!(instructions[0].immediate_bytes_present, 2);
        assert_eq!(instructions[0].immediate_data, [0x11, 0x22, 0x00, 0x00]);
        assert_eq!(instructions[0].encoded_len(), 3);
    }

    #[test]
    fn represents_fork_unavailable_and_undefined_opcodes() {
        let instructions = decode(&[0x5f, 0xf4, 0x0c], EvmFork::Byzantium);
        assert_eq!(
            instructions[0].availability,
            OpcodeAvailability::Unavailable {
                introduced_in: EvmFork::Shanghai
            }
        );
        assert_eq!(instructions[1].availability, OpcodeAvailability::Available);
        assert_eq!(instructions[2].opcode, Opcode::Undefined { byte: 0x0c });
        assert_eq!(instructions[2].availability, OpcodeAvailability::Undefined);
    }

    #[test]
    fn fork_boundaries_cover_opcodes_added_after_frontier() {
        for (byte, before, at) in [
            (0xf4, EvmFork::Frontier, EvmFork::Homestead),
            (0xfd, EvmFork::Homestead, EvmFork::Byzantium),
            (0x1b, EvmFork::Byzantium, EvmFork::Constantinople),
            (0x46, EvmFork::Constantinople, EvmFork::Istanbul),
            (0x48, EvmFork::Berlin, EvmFork::London),
            (0x5f, EvmFork::London, EvmFork::Shanghai),
            (0x5c, EvmFork::Shanghai, EvmFork::Cancun),
        ] {
            let before_instruction = &decode(&[byte], before)[0];
            let at_instruction = &decode(&[byte], at)[0];
            assert!(
                matches!(
                    before_instruction.availability,
                    OpcodeAvailability::Unavailable { .. }
                ),
                "opcode 0x{byte:02x} should not be available in {before:?}"
            );
            assert_eq!(at_instruction.availability, OpcodeAvailability::Available);
        }
    }

    #[test]
    fn difficulty_opcode_name_tracks_the_merge_fork_without_changing_availability() {
        let difficulty = decode(&[0x44], EvmFork::London);
        let prev_randao = decode(&[0x44], EvmFork::Paris);
        assert_eq!(difficulty[0].availability, OpcodeAvailability::Available);
        assert_eq!(prev_randao[0].availability, OpcodeAvailability::Available);
        assert_eq!(difficulty[0].mnemonic(EvmFork::London), "DIFFICULTY");
        assert_eq!(prev_randao[0].mnemonic(EvmFork::Paris), "PREVRANDAO");
    }

    #[test]
    fn empty_and_hex_inputs_are_handled_explicitly() {
        assert!(decode(&[], EvmFork::Cancun).is_empty());
        assert!(decode_hex("0x", EvmFork::Cancun).unwrap().is_empty());
        assert!(matches!(
            decode_hex("0x1", EvmFork::Cancun),
            Err(DecodeError::OddLengthHex)
        ));
        assert!(matches!(
            decode_hex("0x0g", EvmFork::Cancun),
            Err(DecodeError::InvalidHex { index: 1 })
        ));
    }
}
