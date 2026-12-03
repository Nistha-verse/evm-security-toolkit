use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::bytecode::{Instruction, OpcodeAvailability};
use crate::cfg::{BlockReachability, ControlFlowEdge, ControlFlowEdgeKind, ControlFlowGraph};

mod effects;
#[cfg(test)]
mod tests;
mod word;

pub use self::effects::{StackEffect, stack_effect};
pub use self::word::EvmWord;
use self::word::{add_words, sub_words, word_from_bytes};

const MAX_STACK_HEIGHT: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageSpace {
    Persistent,
    Transient,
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
    },
    MemoryLoad {
        offset: Option<EvmWord>,
    },
    ExternalCallResult,
    CreatedAddress,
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
/// JUMPDEST.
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
                },
                false,
            )
        }
        (StackHeight::Known(left), StackHeight::Known(right)) => (
            StackState {
                height: StackHeight::Unknown,
                values: Vec::new(),
            },
            left != right,
        ),
        _ => (
            StackState {
                height: StackHeight::Unknown,
                values: Vec::new(),
            },
            false,
        ),
    }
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
            });
            return Simulation {
                output: None,
                instructions,
                issues,
            };
        }
        apply_instruction(instruction, effect, &mut state.values);
        state.height = StackHeight::Known(state.values.len());
        instructions.push(InstructionStackState {
            pc: instruction.pc,
            before,
            after: Some(state.height),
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
    stack: &mut Vec<AbstractValue>,
) {
    let byte = instruction.byte();
    let pc = instruction.pc;
    match byte {
        0x5f => stack.push(AbstractValue::Constant(EvmWord::ZERO)),
        0x60..=0x7f => {
            stack.push(AbstractValue::Constant(word_from_bytes(
                &instruction.immediate_data,
            )));
        }
        0x80..=0x8f => {
            let depth = usize::from(byte - 0x7f);
            let value = stack[stack.len() - depth].clone();
            stack.push(value);
        }
        0x90..=0x9f => {
            let depth = usize::from(byte - 0x8f);
            let top = stack.len() - 1;
            stack.swap(top, top - depth);
        }
        _ => {
            let mut args = Vec::with_capacity(effect.pops);
            for _ in 0..effect.pops {
                if let Some(value) = stack.pop() {
                    args.push(value);
                }
            }
            if effect.pushes == 1 {
                stack.push(result_value(byte, pc, &args));
            } else {
                stack.extend((0..effect.pushes).map(|_| AbstractValue::Unknown));
            }
        }
    }
}

fn result_value(byte: u8, pc: usize, args: &[AbstractValue]) -> AbstractValue {
    let constant = |index: usize| match args.get(index) {
        Some(AbstractValue::Constant(value)) => Some(*value),
        _ => None,
    };
    match byte {
        0x01 => match (constant(0), constant(1)) {
            (Some(left), Some(right)) => AbstractValue::Constant(add_words(left, right)),
            _ => AbstractValue::Unknown,
        },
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
            _ => AbstractValue::Unknown,
        },
        0x19 => match constant(0) {
            Some(value) => AbstractValue::Constant(EvmWord {
                bytes: value.bytes.map(|byte| !byte),
            }),
            None => AbstractValue::Unknown,
        },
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
        0x51 => AbstractValue::Symbolic(SymbolicValue::MemoryLoad {
            offset: constant(0),
        }),
        0x54 => AbstractValue::Symbolic(SymbolicValue::StorageLoad {
            space: StorageSpace::Persistent,
            slot: constant(0),
        }),
        0x58 => AbstractValue::Constant(EvmWord::from_u64(pc as u64)),
        0x5c => AbstractValue::Symbolic(SymbolicValue::StorageLoad {
            space: StorageSpace::Transient,
            slot: constant(0),
        }),
        0xf0 | 0xf5 => AbstractValue::Symbolic(SymbolicValue::CreatedAddress),
        0xf1 | 0xf2 | 0xf4 | 0xfa => AbstractValue::Symbolic(SymbolicValue::ExternalCallResult),
        _ => AbstractValue::Unknown,
    }
}
