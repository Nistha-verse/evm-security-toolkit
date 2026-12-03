use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::bytecode::OpcodeAvailability;
use crate::cfg::{BlockReachability, ControlFlowGraph};
use crate::stack::{
    AbstractValue, CreationScheme, EvmWord, StackAnalysis, StackIssue, StorageSpace, SymbolicValue,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageOperation {
    Load,
    Store,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageOpcodeObservation {
    pub pc: usize,
    pub operation: StorageOperation,
    pub space: StorageSpace,
    pub reachability: BlockReachability,
    pub opcode_availability: OpcodeAvailability,
    pub slot: Option<AbstractValue>,
    pub resolved_slot: Option<EvmWord>,
    pub stored_value: Option<AbstractValue>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallKind {
    Call,
    CallCode,
    DelegateCall,
    StaticCall,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallTarget {
    pub value: AbstractValue,
    pub address: Option<[u8; 20]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallOpcodeObservation {
    pub pc: usize,
    pub kind: CallKind,
    pub reachability: BlockReachability,
    pub opcode_availability: OpcodeAvailability,
    pub gas: Option<AbstractValue>,
    pub target: Option<CallTarget>,
    pub value: Option<AbstractValue>,
    pub input_offset: Option<AbstractValue>,
    pub input_size: Option<AbstractValue>,
    pub output_offset: Option<AbstractValue>,
    pub output_size: Option<AbstractValue>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CreationKind {
    Create,
    Create2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreationOpcodeObservation {
    pub pc: usize,
    pub kind: CreationKind,
    pub reachability: BlockReachability,
    pub opcode_availability: OpcodeAvailability,
    pub value: Option<AbstractValue>,
    pub init_code_offset: Option<AbstractValue>,
    pub init_code_size: Option<AbstractValue>,
    pub salt: Option<AbstractValue>,
    pub result: Option<AbstractValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageCallAnalysis {
    pub storage_opcodes: Vec<StorageOpcodeObservation>,
    pub calls: Vec<CallOpcodeObservation>,
    pub creations: Vec<CreationOpcodeObservation>,
    pub stack_issues: Vec<StackIssue>,
}

/// Reports storage, call, and creation opcode observations and their statically
/// propagated operands. CFG reachability indicates a possible graph path, not
/// proven runtime execution.
pub fn analyze_storage_and_calls(
    graph: &ControlFlowGraph,
    stack: &StackAnalysis,
) -> StorageCallAnalysis {
    let stack_states: BTreeMap<usize, _> = stack
        .instructions
        .iter()
        .map(|state| (state.pc, state))
        .collect();
    let mut result = StorageCallAnalysis {
        storage_opcodes: Vec::new(),
        calls: Vec::new(),
        creations: Vec::new(),
        stack_issues: stack.issues.clone(),
    };

    for block in &graph.blocks {
        for instruction in &block.instructions {
            let values = stack_states
                .get(&instruction.pc)
                .and_then(|state| state.before_values.as_deref());
            match instruction.byte() {
                0x54 | 0x55 | 0x5c | 0x5d => {
                    let operation = if matches!(instruction.byte(), 0x54 | 0x5c) {
                        StorageOperation::Load
                    } else {
                        StorageOperation::Store
                    };
                    let slot = value_at(values, 0);
                    result.storage_opcodes.push(StorageOpcodeObservation {
                        pc: instruction.pc,
                        operation,
                        space: if matches!(instruction.byte(), 0x54 | 0x55) {
                            StorageSpace::Persistent
                        } else {
                            StorageSpace::Transient
                        },
                        reachability: block.reachability,
                        opcode_availability: instruction.availability,
                        resolved_slot: slot.as_ref().and_then(resolve_storage_slot),
                        slot,
                        stored_value: (operation == StorageOperation::Store)
                            .then(|| value_at(values, 1))
                            .flatten(),
                    });
                }
                0xf1 | 0xf2 | 0xf4 | 0xfa => {
                    result.calls.push(call_observation(
                        instruction.pc,
                        instruction.byte(),
                        block.reachability,
                        instruction.availability,
                        values,
                    ));
                }
                0xf0 | 0xf5 => {
                    result.creations.push(creation_observation(
                        instruction.pc,
                        instruction.byte(),
                        block.reachability,
                        instruction.availability,
                        values,
                        stack_states
                            .get(&instruction.pc)
                            .and_then(|state| state.after_values.as_deref()),
                    ));
                }
                _ => {}
            }
        }
    }

    result
}

fn call_observation(
    pc: usize,
    opcode: u8,
    reachability: BlockReachability,
    availability: OpcodeAvailability,
    values: Option<&[AbstractValue]>,
) -> CallOpcodeObservation {
    let call_kind = match opcode {
        0xf1 => CallKind::Call,
        0xf2 => CallKind::CallCode,
        0xf4 => CallKind::DelegateCall,
        0xfa => CallKind::StaticCall,
        _ => unreachable!("only call opcodes are passed"),
    };
    let has_value = matches!(call_kind, CallKind::Call | CallKind::CallCode);
    CallOpcodeObservation {
        pc,
        kind: call_kind,
        reachability,
        opcode_availability: availability,
        gas: value_at(values, 0),
        target: value_at(values, 1).map(|value| CallTarget {
            address: address_from_value(&value),
            value,
        }),
        value: has_value.then(|| value_at(values, 2)).flatten(),
        input_offset: value_at(values, if has_value { 3 } else { 2 }),
        input_size: value_at(values, if has_value { 4 } else { 3 }),
        output_offset: value_at(values, if has_value { 5 } else { 4 }),
        output_size: value_at(values, if has_value { 6 } else { 5 }),
    }
}

fn creation_observation(
    pc: usize,
    opcode: u8,
    reachability: BlockReachability,
    availability: OpcodeAvailability,
    values: Option<&[AbstractValue]>,
    after_values: Option<&[AbstractValue]>,
) -> CreationOpcodeObservation {
    let kind = if opcode == 0xf0 {
        CreationKind::Create
    } else {
        CreationKind::Create2
    };
    let result = after_values.and_then(|values| values.last()).cloned();
    let salt = if kind == CreationKind::Create2 {
        value_at(values, 3)
    } else {
        None
    };
    let derived_salt = result.as_ref().and_then(|value| match value {
        AbstractValue::Symbolic(SymbolicValue::CreatedAddress {
            scheme: result_scheme,
            salt,
        }) if *result_scheme
            == match kind {
                CreationKind::Create => CreationScheme::Create,
                CreationKind::Create2 => CreationScheme::Create2,
            } =>
        {
            salt.as_deref().cloned()
        }
        _ => None,
    });
    CreationOpcodeObservation {
        pc,
        kind,
        reachability,
        opcode_availability: availability,
        value: value_at(values, 0),
        init_code_offset: value_at(values, 1),
        init_code_size: value_at(values, 2),
        salt: salt.or(derived_salt),
        result,
    }
}

fn value_at(values: Option<&[AbstractValue]>, index: usize) -> Option<AbstractValue> {
    values
        .and_then(|values| {
            values
                .len()
                .checked_sub(index + 1)
                .map(|index| &values[index])
        })
        .cloned()
}

fn resolve_storage_slot(value: &AbstractValue) -> Option<EvmWord> {
    match value {
        AbstractValue::Constant(word) => Some(*word),
        AbstractValue::Symbolic(SymbolicValue::MappingStorageSlot { derived_slot, .. })
        | AbstractValue::Symbolic(SymbolicValue::WordArrayElementSlot { derived_slot, .. }) => {
            *derived_slot
        }
        AbstractValue::Symbolic(SymbolicValue::WordArrayBaseSlot { derived_slot, .. }) => {
            Some(*derived_slot)
        }
        AbstractValue::Symbolic(_) | AbstractValue::Unknown => None,
    }
}

fn address_from_value(value: &AbstractValue) -> Option<[u8; 20]> {
    let word = match value {
        AbstractValue::Constant(word) => *word,
        AbstractValue::Symbolic(SymbolicValue::MappingStorageSlot {
            derived_slot: Some(word),
            ..
        })
        | AbstractValue::Symbolic(SymbolicValue::WordArrayElementSlot {
            derived_slot: Some(word),
            ..
        }) => *word,
        AbstractValue::Symbolic(SymbolicValue::WordArrayBaseSlot { derived_slot, .. }) => {
            *derived_slot
        }
        AbstractValue::Symbolic(_) | AbstractValue::Unknown => return None,
    };
    word.bytes[12..].try_into().ok()
}

#[cfg(test)]
mod tests;
