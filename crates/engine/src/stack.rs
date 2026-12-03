use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::bytecode::{Instruction, OpcodeAvailability};
use crate::cfg::{
    BlockReachability, ControlFlowEdge, ControlFlowEdgeFeasibility, ControlFlowEdgeKind,
    ControlFlowGraph,
};

mod effects;
mod memory;
#[cfg(test)]
mod tests;
mod word;

pub use self::effects::{StackEffect, stack_effect};
use self::memory::{memory_word, word_to_usize, write_memory};
pub use self::word::EvmWord;
use self::word::{add_words, sub_words, word_from_bytes};

const MAX_STACK_HEIGHT: usize = 1024;
const MAX_TRACKED_MEMORY_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageSpace {
    Persistent,
    Transient,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CreationScheme {
    Create,
    Create2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum SymbolicValue {
    ContractAddress,
    TransactionOrigin,
    MessageCaller,
    MessageValue,
    Environment,
    CalldataLoad {
        offset: Option<EvmWord>,
    },
    BalanceLoad {
        address: Option<EvmWord>,
    },
    StorageLoad {
        space: StorageSpace,
        slot: Option<EvmWord>,
        pc: usize,
    },
    AddressExtraction {
        value: Box<AbstractValue>,
    },
    /// Legacy serialized form. The analyzer no longer infers this from KECCAK
    /// shape alone; it uses [`SymbolicValue::Keccak256Result`] instead.
    MappingStorageSlot {
        key: Box<AbstractValue>,
        base_slot: EvmWord,
        derived_slot: Option<EvmWord>,
    },
    /// Legacy serialized form. The analyzer no longer infers array semantics
    /// from a one-word KECCAK preimage alone.
    WordArrayBaseSlot {
        base_slot: EvmWord,
        derived_slot: EvmWord,
    },
    /// Legacy serialized form. The analyzer no longer infers array semantics
    /// from a KECCAK-plus-ADD pattern alone.
    WordArrayElementSlot {
        base_slot: EvmWord,
        array_base_slot: Option<EvmWord>,
        index: Box<AbstractValue>,
        derived_slot: Option<EvmWord>,
    },
    /// Exact KECCAK256 provenance, without asserting a Solidity storage layout.
    Keccak256Result {
        preimage_words: Vec<AbstractValue>,
        hash: Option<EvmWord>,
    },
    /// Modular addition of an abstract hash and an offset, not proof of an array.
    HashOffset {
        base_hash: Box<AbstractValue>,
        offset: Box<AbstractValue>,
        derived_value: Option<EvmWord>,
    },
    MemoryLoad {
        offset: Option<EvmWord>,
    },
    ExternalCallResult,
    CreatedAddress {
        scheme: CreationScheme,
        salt: Option<Box<AbstractValue>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "value_kind", content = "value", rename_all = "snake_case")]
pub enum AbstractValue {
    Constant(EvmWord),
    Symbolic(SymbolicValue),
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "height_kind", content = "height", rename_all = "snake_case")]
pub enum StackHeight {
    Known(usize),
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StackIssueKind {
    Underflow,
    Overflow,
    InconsistentMerge,
    UnknownStackHeight,
    UndefinedOpcode,
    UnavailableOpcode,
    ExceptionalOpcode,
    UnsupportedOpcode,
    UnknownMemoryOffset,
    MemoryTrackingLimit,
    UnsupportedMemoryWrite,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StackIssue {
    pub pc: usize,
    pub kind: StackIssueKind,
    pub required: Option<usize>,
    pub observed: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstructionStackState {
    pub pc: usize,
    pub before: StackHeight,
    pub after: Option<StackHeight>,
    pub before_values: Option<Vec<AbstractValue>>,
    pub after_values: Option<Vec<AbstractValue>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockStackState {
    pub block_pc: usize,
    pub reachability: BlockReachability,
    pub entry_height: Option<StackHeight>,
    pub exit_height: Option<StackHeight>,
    pub entry_values: Vec<AbstractValue>,
    pub exit_values: Vec<AbstractValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackAnalysis {
    pub blocks: Vec<BlockStackState>,
    pub instructions: Vec<InstructionStackState>,
    pub issues: Vec<StackIssue>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StackState {
    height: StackHeight,
    values: Vec<AbstractValue>,
    memory: BTreeMap<usize, AbstractValue>,
    memory_complete: bool,
}

struct Simulation {
    output: Option<StackState>,
    instructions: Vec<InstructionStackState>,
    issues: BTreeSet<StackIssue>,
}

/// Performs conservative stack-height and constant propagation over a CFG.
///
/// Only directly modeled operations produce constants. Values that cannot be
/// proven are retained as symbolic or unknown; differing merge values become
/// unknown. Dynamic CFG edges carry the post-JUMP stack to every candidate
/// JUMPDEST. Proven-infeasible edges are omitted when the graph was refined by
/// [`crate::cfg::analyze_control_flow_with_stack`].
pub fn analyze_stack(graph: &ControlFlowGraph) -> StackAnalysis {
    let Some(entry_pc) = graph.entry_pc else {
        return StackAnalysis {
            blocks: Vec::new(),
            instructions: Vec::new(),
            issues: Vec::new(),
        };
    };
    let blocks_by_pc: BTreeMap<usize, _> = graph
        .blocks
        .iter()
        .map(|block| (block.start_pc, block))
        .collect();
    let jump_destinations: Vec<usize> = graph
        .blocks
        .iter()
        .filter_map(|block| {
            block
                .instructions
                .first()
                .filter(|instruction| {
                    instruction.byte() == 0x5b
                        && instruction.availability == OpcodeAvailability::Available
                })
                .map(|instruction| instruction.pc)
        })
        .collect();
    let mut outgoing = BTreeMap::<usize, Vec<&ControlFlowEdge>>::new();
    for edge in &graph.edges {
        outgoing.entry(edge.from_pc).or_default().push(edge);
    }

    let mut inputs = BTreeMap::from([(
        entry_pc,
        StackState {
            height: StackHeight::Known(0),
            values: Vec::new(),
            memory: BTreeMap::new(),
            memory_complete: true,
        },
    )]);
    let mut pending = VecDeque::from([entry_pc]);
    let mut queued = BTreeSet::from([entry_pc]);
    let mut issues = BTreeSet::new();

    while let Some(block_pc) = pending.pop_front() {
        queued.remove(&block_pc);
        let (Some(block), Some(input)) = (blocks_by_pc.get(&block_pc), inputs.get(&block_pc))
        else {
            continue;
        };
        let simulation = simulate_block(block, input);
        issues.extend(simulation.issues);
        let Some(output) = simulation.output else {
            continue;
        };
        for edge in outgoing.get(&block_pc).into_iter().flatten() {
            if edge.feasibility == ControlFlowEdgeFeasibility::Infeasible {
                continue;
            }
            match edge.kind {
                ControlFlowEdgeKind::StaticJump
                | ControlFlowEdgeKind::ConditionalJump
                | ControlFlowEdgeKind::Fallthrough => {
                    if let Some(target) = edge.to_pc {
                        propagate_state(
                            target,
                            &output,
                            &mut inputs,
                            &mut pending,
                            &mut queued,
                            &mut issues,
                        );
                    }
                }
                ControlFlowEdgeKind::DynamicJump | ControlFlowEdgeKind::DynamicConditionalJump => {
                    for target in &jump_destinations {
                        propagate_state(
                            *target,
                            &output,
                            &mut inputs,
                            &mut pending,
                            &mut queued,
                            &mut issues,
                        );
                    }
                }
                ControlFlowEdgeKind::InvalidJump | ControlFlowEdgeKind::InvalidConditionalJump => {}
            }
        }
    }

    let mut block_states = Vec::with_capacity(graph.blocks.len());
    let mut instruction_states = Vec::new();
    for block in &graph.blocks {
        let Some(input) = inputs.get(&block.start_pc) else {
            block_states.push(BlockStackState {
                block_pc: block.start_pc,
                reachability: block.reachability,
                entry_height: None,
                exit_height: None,
                entry_values: Vec::new(),
                exit_values: Vec::new(),
            });
            continue;
        };
        let simulation = simulate_block(block, input);
        issues.extend(simulation.issues);
        let output = simulation.output;
        instruction_states.extend(simulation.instructions);
        block_states.push(BlockStackState {
            block_pc: block.start_pc,
            reachability: block.reachability,
            entry_height: Some(input.height),
            exit_height: output.as_ref().map(|state| state.height),
            entry_values: input.values.clone(),
            exit_values: output.map_or_else(Vec::new, |state| state.values),
        });
    }

    StackAnalysis {
        blocks: block_states,
        instructions: instruction_states,
        issues: issues.into_iter().collect(),
    }
}

impl StackState {
    fn known_height(&self) -> Option<usize> {
        match self.height {
            StackHeight::Known(height) => Some(height),
            StackHeight::Unknown => None,
        }
    }
}

fn propagate_state(
    target: usize,
    output: &StackState,
    inputs: &mut BTreeMap<usize, StackState>,
    pending: &mut VecDeque<usize>,
    queued: &mut BTreeSet<usize>,
    issues: &mut BTreeSet<StackIssue>,
) {
    let Some(existing) = inputs.get(&target) else {
        inputs.insert(target, output.clone());
        if queued.insert(target) {
            pending.push_back(target);
        }
        return;
    };
    let (merged, height_conflict) = merge_states(existing, output);
    if height_conflict {
        issues.insert(StackIssue {
            pc: target,
            kind: StackIssueKind::InconsistentMerge,
            required: existing.known_height(),
            observed: output.known_height(),
        });
    }
    if *existing != merged {
        inputs.insert(target, merged);
        if queued.insert(target) {
            pending.push_back(target);
        }
    }
}

fn merge_states(existing: &StackState, incoming: &StackState) -> (StackState, bool) {
    let (memory, memory_complete) = merge_memory(existing, incoming);
    match (existing.height, incoming.height) {
        (StackHeight::Known(left), StackHeight::Known(right)) if left == right => {
            let values = existing
                .values
                .iter()
                .zip(&incoming.values)
                .map(|(left, right)| merge_values(left, right))
                .collect::<Vec<_>>();
            (
                StackState {
                    height: StackHeight::Known(left),
                    values,
                    memory,
                    memory_complete,
                },
                false,
            )
        }
        (StackHeight::Known(left), StackHeight::Known(right)) => (
            StackState {
                height: StackHeight::Unknown,
                values: Vec::new(),
                memory,
                memory_complete,
            },
            left != right,
        ),
        _ => (
            StackState {
                height: StackHeight::Unknown,
                values: Vec::new(),
                memory,
                memory_complete,
            },
            false,
        ),
    }
}

fn merge_memory(left: &StackState, right: &StackState) -> (BTreeMap<usize, AbstractValue>, bool) {
    let complete = left.memory_complete && right.memory_complete;
    let keys: BTreeSet<usize> = left
        .memory
        .keys()
        .chain(right.memory.keys())
        .copied()
        .collect();
    let memory = keys
        .into_iter()
        .map(|offset| {
            let left_value = left.memory.get(&offset).cloned().unwrap_or({
                if left.memory_complete {
                    AbstractValue::Constant(EvmWord::ZERO)
                } else {
                    AbstractValue::Unknown
                }
            });
            let right_value = right.memory.get(&offset).cloned().unwrap_or({
                if right.memory_complete {
                    AbstractValue::Constant(EvmWord::ZERO)
                } else {
                    AbstractValue::Unknown
                }
            });
            (offset, merge_values(&left_value, &right_value))
        })
        .collect();
    (memory, complete)
}

fn merge_values(left: &AbstractValue, right: &AbstractValue) -> AbstractValue {
    if left == right {
        left.clone()
    } else {
        AbstractValue::Unknown
    }
}

fn simulate_block(block: &crate::cfg::BasicBlock, input: &StackState) -> Simulation {
    let mut issues = BTreeSet::new();
    let mut instructions = Vec::with_capacity(block.instructions.len());
    let mut state = input.clone();
    if state.height == StackHeight::Unknown {
        if let Some(first) = block.instructions.first() {
            issues.insert(StackIssue {
                pc: first.pc,
                kind: StackIssueKind::UnknownStackHeight,
                required: None,
                observed: None,
            });
        }
        instructions.extend(
            block
                .instructions
                .iter()
                .map(|instruction| InstructionStackState {
                    pc: instruction.pc,
                    before: StackHeight::Unknown,
                    after: Some(StackHeight::Unknown),
                    before_values: None,
                    after_values: None,
                }),
        );
        return Simulation {
            output: Some(state),
            instructions,
            issues,
        };
    }

    for instruction in &block.instructions {
        let before = state.height;
        let before_values = Some(state.values.clone());
        if instruction.availability == OpcodeAvailability::Undefined {
            issues.insert(StackIssue {
                pc: instruction.pc,
                kind: StackIssueKind::UndefinedOpcode,
                required: None,
                observed: state.known_height(),
            });
            instructions.push(InstructionStackState {
                pc: instruction.pc,
                before,
                after: None,
                before_values,
                after_values: None,
            });
            return Simulation {
                output: None,
                instructions,
                issues,
            };
        }
        if let OpcodeAvailability::Unavailable { .. } = instruction.availability {
            issues.insert(StackIssue {
                pc: instruction.pc,
                kind: StackIssueKind::UnavailableOpcode,
                required: None,
                observed: state.known_height(),
            });
            instructions.push(InstructionStackState {
                pc: instruction.pc,
                before,
                after: None,
                before_values,
                after_values: None,
            });
            return Simulation {
                output: None,
                instructions,
                issues,
            };
        }
        let Some(effect) = stack_effect(instruction.byte()) else {
            issues.insert(StackIssue {
                pc: instruction.pc,
                kind: StackIssueKind::UnsupportedOpcode,
                required: None,
                observed: state.known_height(),
            });
            instructions.push(InstructionStackState {
                pc: instruction.pc,
                before,
                after: None,
                before_values,
                after_values: None,
            });
            return Simulation {
                output: None,
                instructions,
                issues,
            };
        };
        let height = state.values.len();
        if height < effect.required {
            issues.insert(StackIssue {
                pc: instruction.pc,
                kind: StackIssueKind::Underflow,
                required: Some(effect.required),
                observed: Some(height),
            });
            instructions.push(InstructionStackState {
                pc: instruction.pc,
                before,
                after: None,
                before_values,
                after_values: None,
            });
            return Simulation {
                output: None,
                instructions,
                issues,
            };
        }
        let next_height = height - effect.pops + effect.pushes;
        if next_height > MAX_STACK_HEIGHT {
            issues.insert(StackIssue {
                pc: instruction.pc,
                kind: StackIssueKind::Overflow,
                required: Some(MAX_STACK_HEIGHT),
                observed: Some(next_height),
            });
            instructions.push(InstructionStackState {
                pc: instruction.pc,
                before,
                after: None,
                before_values,
                after_values: None,
            });
            return Simulation {
                output: None,
                instructions,
                issues,
            };
        }

        if instruction.byte() == 0xfe {
            issues.insert(StackIssue {
                pc: instruction.pc,
                kind: StackIssueKind::ExceptionalOpcode,
                required: None,
                observed: state.known_height(),
            });
            instructions.push(InstructionStackState {
                pc: instruction.pc,
                before,
                after: None,
                before_values,
                after_values: None,
            });
            return Simulation {
                output: None,
                instructions,
                issues,
            };
        }
        apply_instruction(instruction, effect, &mut state, &mut issues);
        state.height = StackHeight::Known(state.values.len());
        instructions.push(InstructionStackState {
            pc: instruction.pc,
            before,
            after: Some(state.height),
            before_values,
            after_values: Some(state.values.clone()),
        });
    }

    Simulation {
        output: Some(state),
        instructions,
        issues,
    }
}

fn apply_instruction(
    instruction: &Instruction,
    effect: StackEffect,
    state: &mut StackState,
    issues: &mut BTreeSet<StackIssue>,
) {
    let byte = instruction.byte();
    let pc = instruction.pc;
    match byte {
        0x5f => state.values.push(AbstractValue::Constant(EvmWord::ZERO)),
        0x60..=0x7f => {
            state.values.push(AbstractValue::Constant(word_from_bytes(
                &instruction.immediate_data,
            )));
        }
        0x80..=0x8f => {
            let depth = usize::from(byte - 0x7f);
            let value = state.values[state.values.len() - depth].clone();
            state.values.push(value);
        }
        0x90..=0x9f => {
            let depth = usize::from(byte - 0x8f);
            let top = state.values.len() - 1;
            state.values.swap(top, top - depth);
        }
        _ => {
            let mut args = Vec::with_capacity(effect.pops);
            for _ in 0..effect.pops {
                if let Some(value) = state.values.pop() {
                    args.push(value);
                }
            }
            if matches!(byte, 0x52 | 0x53) {
                write_memory(pc, byte, &args, state, issues);
            }
            if effect.pushes == 1 {
                state.values.push(result_value(
                    byte,
                    pc,
                    &args,
                    &state.memory,
                    state.memory_complete,
                ));
            } else {
                state
                    .values
                    .extend((0..effect.pushes).map(|_| AbstractValue::Unknown));
            }
        }
    }
}

fn result_value(
    byte: u8,
    pc: usize,
    args: &[AbstractValue],
    memory: &BTreeMap<usize, AbstractValue>,
    memory_complete: bool,
) -> AbstractValue {
    let constant = |index: usize| args.get(index).and_then(known_word_value);
    match byte {
        0x01 => array_element_add(args).unwrap_or_else(|| match (constant(0), constant(1)) {
            (Some(left), Some(right)) => AbstractValue::Constant(add_words(left, right)),
            _ => AbstractValue::Unknown,
        }),
        0x03 => match (constant(0), constant(1)) {
            (Some(top), Some(next)) => AbstractValue::Constant(sub_words(top, next)),
            _ => AbstractValue::Unknown,
        },
        0x14 => match (constant(0), constant(1)) {
            (Some(left), Some(right)) => {
                AbstractValue::Constant(EvmWord::from_u64(u64::from(left == right)))
            }
            _ => AbstractValue::Unknown,
        },
        0x15 => match constant(0) {
            Some(value) => {
                AbstractValue::Constant(EvmWord::from_u64(u64::from(value == EvmWord::ZERO)))
            }
            None => AbstractValue::Unknown,
        },
        0x16..=0x18 => match (constant(0), constant(1)) {
            (Some(left), Some(right)) => {
                let mut bytes = [0; 32];
                for (index, output_byte) in bytes.iter_mut().enumerate() {
                    *output_byte = match byte {
                        0x16 => left.bytes[index] & right.bytes[index],
                        0x17 => left.bytes[index] | right.bytes[index],
                        0x18 => left.bytes[index] ^ right.bytes[index],
                        _ => return AbstractValue::Unknown,
                    };
                }
                AbstractValue::Constant(EvmWord { bytes })
            }
            _ if byte == 0x16 => address_extraction(args).unwrap_or(AbstractValue::Unknown),
            _ => AbstractValue::Unknown,
        },
        0x19 => match constant(0) {
            Some(value) => AbstractValue::Constant(EvmWord {
                bytes: value.bytes.map(|byte| !byte),
            }),
            None => AbstractValue::Unknown,
        },
        0x20 => keccak_result(args, memory, memory_complete),
        0x30 => AbstractValue::Symbolic(SymbolicValue::ContractAddress),
        0x31 => AbstractValue::Symbolic(SymbolicValue::BalanceLoad {
            address: constant(0),
        }),
        0x32 => AbstractValue::Symbolic(SymbolicValue::TransactionOrigin),
        0x33 => AbstractValue::Symbolic(SymbolicValue::MessageCaller),
        0x34 => AbstractValue::Symbolic(SymbolicValue::MessageValue),
        0x35 => AbstractValue::Symbolic(SymbolicValue::CalldataLoad {
            offset: constant(0),
        }),
        0x40..=0x4a => AbstractValue::Symbolic(SymbolicValue::Environment),
        0x51 => constant(0).and_then(word_to_usize).map_or_else(
            || {
                AbstractValue::Symbolic(SymbolicValue::MemoryLoad {
                    offset: constant(0),
                })
            },
            |offset| memory_word(offset, memory, memory_complete),
        ),
        0x54 => AbstractValue::Symbolic(SymbolicValue::StorageLoad {
            space: StorageSpace::Persistent,
            slot: constant(0),
            pc,
        }),
        0x58 => AbstractValue::Constant(EvmWord::from_u64(pc as u64)),
        0x5c => AbstractValue::Symbolic(SymbolicValue::StorageLoad {
            space: StorageSpace::Transient,
            slot: constant(0),
            pc,
        }),
        0xf0 => AbstractValue::Symbolic(SymbolicValue::CreatedAddress {
            scheme: CreationScheme::Create,
            salt: None,
        }),
        0xf5 => AbstractValue::Symbolic(SymbolicValue::CreatedAddress {
            scheme: CreationScheme::Create2,
            salt: args.get(3).cloned().map(Box::new),
        }),
        0xf1 | 0xf2 | 0xf4 | 0xfa => AbstractValue::Symbolic(SymbolicValue::ExternalCallResult),
        _ => AbstractValue::Unknown,
    }
}

fn address_extraction(args: &[AbstractValue]) -> Option<AbstractValue> {
    let address_mask = |value: &AbstractValue| {
        let AbstractValue::Constant(mask) = value else {
            return false;
        };
        mask.bytes[..12].iter().all(|byte| *byte == 0)
            && mask.bytes[12..].iter().all(|byte| *byte == 0xff)
    };
    match (args.first()?, args.get(1)?) {
        (value, mask) if address_mask(mask) && matches!(value, AbstractValue::Symbolic(_)) => {
            Some(AbstractValue::Symbolic(SymbolicValue::AddressExtraction {
                value: Box::new(value.clone()),
            }))
        }
        (mask, value) if address_mask(mask) && matches!(value, AbstractValue::Symbolic(_)) => {
            Some(AbstractValue::Symbolic(SymbolicValue::AddressExtraction {
                value: Box::new(value.clone()),
            }))
        }
        _ => None,
    }
}

fn array_element_add(args: &[AbstractValue]) -> Option<AbstractValue> {
    let (base_hash, offset) = match (args.first()?, args.get(1)?) {
        (base @ AbstractValue::Symbolic(SymbolicValue::Keccak256Result { .. }), offset)
        | (offset, base @ AbstractValue::Symbolic(SymbolicValue::Keccak256Result { .. })) => {
            (base, offset)
        }
        _ => return None,
    };
    let derived_value = known_word_value(base_hash)
        .zip(known_word_value(offset))
        .map(|(base, offset)| add_words(base, offset));
    Some(AbstractValue::Symbolic(SymbolicValue::HashOffset {
        base_hash: Box::new(base_hash.clone()),
        offset: Box::new(offset.clone()),
        derived_value,
    }))
}

fn keccak_result(
    args: &[AbstractValue],
    memory: &BTreeMap<usize, AbstractValue>,
    memory_complete: bool,
) -> AbstractValue {
    use sha3::{Digest, Keccak256};

    let (Some(offset), Some(size)) = (
        args.first().and_then(abstract_value_as_usize),
        args.get(1).and_then(abstract_value_as_usize),
    ) else {
        return AbstractValue::Unknown;
    };
    if size == 0 {
        return AbstractValue::Constant(EvmWord {
            bytes: Keccak256::digest([]).into(),
        });
    }
    if !matches!(size, 32 | 64) {
        return AbstractValue::Unknown;
    }
    let first = memory_word(offset, memory, memory_complete);
    let second = if size == 64 {
        let Some(second_offset) = offset.checked_add(32) else {
            return AbstractValue::Unknown;
        };
        Some(memory_word(second_offset, memory, memory_complete))
    } else {
        None
    };
    let preimage_words = if let Some(second) = second {
        vec![first, second]
    } else {
        vec![first]
    };
    let hash = preimage_words
        .iter()
        .map(known_word_value)
        .collect::<Option<Vec<_>>>()
        .map(|words| keccak_words(&words));
    AbstractValue::Symbolic(SymbolicValue::Keccak256Result {
        preimage_words,
        hash,
    })
}

fn keccak_words(words: &[EvmWord]) -> EvmWord {
    use sha3::{Digest, Keccak256};

    let bytes = words.iter().flat_map(|word| word.bytes).collect::<Vec<_>>();
    EvmWord {
        bytes: Keccak256::digest(bytes).into(),
    }
}

fn abstract_value_as_word(value: &AbstractValue) -> Option<EvmWord> {
    match value {
        AbstractValue::Constant(word) => Some(*word),
        _ => None,
    }
}

pub(crate) fn known_word_value(value: &AbstractValue) -> Option<EvmWord> {
    match value {
        AbstractValue::Constant(word) => Some(*word),
        AbstractValue::Symbolic(SymbolicValue::MappingStorageSlot { derived_slot, .. })
        | AbstractValue::Symbolic(SymbolicValue::WordArrayElementSlot { derived_slot, .. }) => {
            *derived_slot
        }
        AbstractValue::Symbolic(SymbolicValue::WordArrayBaseSlot { derived_slot, .. }) => {
            Some(*derived_slot)
        }
        AbstractValue::Symbolic(SymbolicValue::Keccak256Result { hash, .. }) => *hash,
        AbstractValue::Symbolic(SymbolicValue::HashOffset { derived_value, .. }) => *derived_value,
        AbstractValue::Symbolic(_) | AbstractValue::Unknown => None,
    }
}

fn abstract_value_as_usize(value: &AbstractValue) -> Option<usize> {
    abstract_value_as_word(value).and_then(word_to_usize)
}
