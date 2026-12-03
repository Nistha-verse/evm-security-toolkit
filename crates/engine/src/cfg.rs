use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::bytecode::{
    DecodeError, EvmFork, Instruction, Opcode, OpcodeAvailability, decode, decode_hex,
};
use crate::stack::{EvmWord, StackAnalysis, analyze_stack, known_word_value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockReachability {
    Reachable,
    Unreachable,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasicBlock {
    pub start_pc: usize,
    pub end_pc: usize,
    pub instructions: Vec<Instruction>,
    pub reachability: BlockReachability,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlFlowEdgeKind {
    Fallthrough,
    StaticJump,
    ConditionalJump,
    DynamicJump,
    DynamicConditionalJump,
    InvalidJump,
    InvalidConditionalJump,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlFlowEdgeFeasibility {
    #[default]
    SyntacticOnly,
    Feasible,
    Infeasible,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlFlowEdge {
    pub from_pc: usize,
    pub to_pc: Option<usize>,
    pub kind: ControlFlowEdgeKind,
    pub target_value: Option<String>,
    #[serde(default)]
    pub feasibility: ControlFlowEdgeFeasibility,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlFlowGraph {
    pub fork: EvmFork,
    pub entry_pc: Option<usize>,
    pub blocks: Vec<BasicBlock>,
    pub edges: Vec<ControlFlowEdge>,
}

pub(super) fn decoded_bytecode_bytes(graph: &ControlFlowGraph) -> Vec<u8> {
    graph
        .blocks
        .iter()
        .flat_map(|block| block.instructions.iter())
        .flat_map(|instruction| {
            std::iter::once(instruction.byte()).chain(
                instruction.immediate_data[..usize::from(instruction.immediate_bytes_present)]
                    .iter()
                    .copied(),
            )
        })
        .collect()
}

/// Builds a conservative control-flow graph from bytecode for one EVM fork.
///
/// Jump destinations are inferred only from an immediately preceding PUSH
/// instruction. All other jump targets remain dynamic; this function does not
/// attempt stack or value analysis.
pub fn analyze_control_flow(bytecode: &[u8], fork: EvmFork) -> ControlFlowGraph {
    let instructions = decode(bytecode, fork);
    build_control_flow_graph(instructions, fork)
}

/// Hexadecimal-bytecode variant of [`analyze_control_flow`].
pub fn analyze_control_flow_hex(
    bytecode: &str,
    fork: EvmFork,
) -> Result<ControlFlowGraph, DecodeError> {
    let instructions = decode_hex(bytecode, fork)?;
    Ok(build_control_flow_graph(instructions, fork))
}

/// Builds a syntactic CFG, then refines branch feasibility with stack constants.
///
/// The returned graph retains all syntactic edges. `Infeasible` marks an edge
/// ruled out by a proven JUMPI condition; `Unknown` keeps both outcomes when
/// the condition cannot be determined.
pub fn analyze_control_flow_with_stack(
    bytecode: &[u8],
    fork: EvmFork,
) -> (ControlFlowGraph, StackAnalysis) {
    refine_control_flow(build_control_flow_graph(decode(bytecode, fork), fork))
}

/// Hexadecimal-bytecode variant of [`analyze_control_flow_with_stack`].
pub fn analyze_control_flow_hex_with_stack(
    bytecode: &str,
    fork: EvmFork,
) -> Result<(ControlFlowGraph, StackAnalysis), DecodeError> {
    let instructions = decode_hex(bytecode, fork)?;
    Ok(refine_control_flow(build_control_flow_graph(
        instructions,
        fork,
    )))
}

fn refine_control_flow(mut graph: ControlFlowGraph) -> (ControlFlowGraph, StackAnalysis) {
    loop {
        let stack = analyze_stack(&graph);
        let changed = refine_edge_feasibility(&mut graph, &stack);
        mark_reachability(&mut graph.blocks, &graph.edges);
        if !changed {
            return (graph, stack);
        }
    }
}

fn refine_edge_feasibility(graph: &mut ControlFlowGraph, stack: &StackAnalysis) -> bool {
    let stack_by_pc: BTreeMap<usize, _> = stack
        .instructions
        .iter()
        .map(|state| (state.pc, state))
        .collect();
    let mut changed = false;
    for edge in &mut graph.edges {
        if edge.feasibility == ControlFlowEdgeFeasibility::SyntacticOnly {
            edge.feasibility = if matches!(
                edge.kind,
                ControlFlowEdgeKind::DynamicJump | ControlFlowEdgeKind::DynamicConditionalJump
            ) {
                ControlFlowEdgeFeasibility::Unknown
            } else {
                ControlFlowEdgeFeasibility::Feasible
            };
            changed = true;
        }
    }
    for block in &graph.blocks {
        let Some(jumpi) = block
            .instructions
            .last()
            .filter(|instruction| instruction.byte() == 0x57 && is_executable(instruction))
        else {
            continue;
        };
        let Some(state) = stack_by_pc.get(&jumpi.pc) else {
            for edge in graph
                .edges
                .iter_mut()
                .filter(|edge| edge.from_pc == block.start_pc)
            {
                if matches!(
                    edge.kind,
                    ControlFlowEdgeKind::ConditionalJump
                        | ControlFlowEdgeKind::DynamicConditionalJump
                        | ControlFlowEdgeKind::InvalidConditionalJump
                        | ControlFlowEdgeKind::Fallthrough
                ) && edge.feasibility != ControlFlowEdgeFeasibility::Unknown
                {
                    edge.feasibility = ControlFlowEdgeFeasibility::Unknown;
                    changed = true;
                }
            }
            continue;
        };
        let condition = state
            .before_values
            .as_deref()
            .and_then(|values| {
                values
                    .len()
                    .checked_sub(2)
                    .and_then(|index| values.get(index))
            })
            .and_then(known_word_value)
            .map(|word| word != EvmWord::ZERO);
        for edge in graph
            .edges
            .iter_mut()
            .filter(|edge| edge.from_pc == block.start_pc)
        {
            let feasibility = match (edge.kind, condition) {
                (
                    ControlFlowEdgeKind::ConditionalJump
                    | ControlFlowEdgeKind::DynamicConditionalJump
                    | ControlFlowEdgeKind::InvalidConditionalJump,
                    Some(condition),
                ) => {
                    if condition {
                        ControlFlowEdgeFeasibility::Feasible
                    } else {
                        ControlFlowEdgeFeasibility::Infeasible
                    }
                }
                (ControlFlowEdgeKind::Fallthrough, Some(condition)) => {
                    if condition {
                        ControlFlowEdgeFeasibility::Infeasible
                    } else {
                        ControlFlowEdgeFeasibility::Feasible
                    }
                }
                (
                    ControlFlowEdgeKind::ConditionalJump
                    | ControlFlowEdgeKind::DynamicConditionalJump
                    | ControlFlowEdgeKind::InvalidConditionalJump
                    | ControlFlowEdgeKind::Fallthrough,
                    None,
                ) => ControlFlowEdgeFeasibility::Unknown,
                _ => ControlFlowEdgeFeasibility::Feasible,
            };
            if edge.feasibility != feasibility {
                edge.feasibility = feasibility;
                changed = true;
            }
        }
    }
    changed
}

fn build_control_flow_graph(instructions: Vec<Instruction>, fork: EvmFork) -> ControlFlowGraph {
    if instructions.is_empty() {
        return ControlFlowGraph {
            fork,
            entry_pc: None,
            blocks: Vec::new(),
            edges: Vec::new(),
        };
    }

    let boundaries = block_boundaries(&instructions);
    let mut blocks = split_blocks(instructions, &boundaries);
    let jump_destinations: BTreeSet<usize> = blocks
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
    let mut edges = Vec::new();

    for (index, block) in blocks.iter().enumerate() {
        let Some(last) = block.instructions.last() else {
            continue;
        };
        let next_pc = blocks.get(index + 1).map(|next| next.start_pc);
        match last.byte() {
            0x56 if is_executable(last) => {
                edges.push(jump_edge(block, &jump_destinations, false));
            }
            0x57 if is_executable(last) => {
                edges.push(jump_edge(block, &jump_destinations, true));
                if let Some(to_pc) = next_pc {
                    edges.push(ControlFlowEdge {
                        from_pc: block.start_pc,
                        to_pc: Some(to_pc),
                        kind: ControlFlowEdgeKind::Fallthrough,
                        target_value: None,
                        feasibility: ControlFlowEdgeFeasibility::SyntacticOnly,
                    });
                }
            }
            _ if is_terminating(last) => {}
            _ => {
                if let Some(to_pc) = next_pc {
                    edges.push(ControlFlowEdge {
                        from_pc: block.start_pc,
                        to_pc: Some(to_pc),
                        kind: ControlFlowEdgeKind::Fallthrough,
                        target_value: None,
                        feasibility: ControlFlowEdgeFeasibility::SyntacticOnly,
                    });
                }
            }
        }
    }
    mark_reachability(&mut blocks, &edges);

    ControlFlowGraph {
        fork,
        entry_pc: blocks.first().map(|block| block.start_pc),
        blocks,
        edges,
    }
}

fn block_boundaries(instructions: &[Instruction]) -> BTreeSet<usize> {
    let mut boundaries = BTreeSet::new();
    if let Some(first) = instructions.first() {
        boundaries.insert(first.pc);
    }
    for (index, instruction) in instructions.iter().enumerate() {
        if instruction.byte() == 0x5b && instruction.availability == OpcodeAvailability::Available {
            boundaries.insert(instruction.pc);
        }
        if (is_branch(instruction) || is_terminating(instruction))
            && let Some(next) = instructions.get(index + 1)
        {
            boundaries.insert(next.pc);
        }
    }
    boundaries
}

fn split_blocks(instructions: Vec<Instruction>, boundaries: &BTreeSet<usize>) -> Vec<BasicBlock> {
    let mut blocks = Vec::new();
    let mut current = Vec::new();
    for instruction in instructions {
        if !current.is_empty() && boundaries.contains(&instruction.pc) {
            blocks.push(finish_block(std::mem::take(&mut current)));
        }
        current.push(instruction);
    }
    if !current.is_empty() {
        blocks.push(finish_block(current));
    }
    blocks
}

fn finish_block(instructions: Vec<Instruction>) -> BasicBlock {
    let start_pc = instructions.first().map_or(0, |instruction| instruction.pc);
    let end_pc = instructions.last().map_or(start_pc, |instruction| {
        instruction.pc + instruction.encoded_len()
    });
    BasicBlock {
        start_pc,
        end_pc,
        instructions,
        reachability: BlockReachability::Unknown,
    }
}

fn jump_edge(
    block: &BasicBlock,
    jump_destinations: &BTreeSet<usize>,
    conditional: bool,
) -> ControlFlowEdge {
    let target_value = block
        .instructions
        .get(block.instructions.len().saturating_sub(2))
        .and_then(constant_push_value);
    match target_value {
        Some(value) => {
            let target_pc = value_to_pc(&value);
            if let Some(target_pc) = target_pc
                && jump_destinations.contains(&target_pc)
            {
                return ControlFlowEdge {
                    from_pc: block.start_pc,
                    to_pc: Some(target_pc),
                    kind: if conditional {
                        ControlFlowEdgeKind::ConditionalJump
                    } else {
                        ControlFlowEdgeKind::StaticJump
                    },
                    target_value: Some(format!("0x{}", encode_hex(&value))),
                    feasibility: ControlFlowEdgeFeasibility::SyntacticOnly,
                };
            }
            ControlFlowEdge {
                from_pc: block.start_pc,
                to_pc: None,
                kind: if conditional {
                    ControlFlowEdgeKind::InvalidConditionalJump
                } else {
                    ControlFlowEdgeKind::InvalidJump
                },
                target_value: Some(format!("0x{}", encode_hex(&value))),
                feasibility: ControlFlowEdgeFeasibility::SyntacticOnly,
            }
        }
        None => ControlFlowEdge {
            from_pc: block.start_pc,
            to_pc: None,
            kind: if conditional {
                ControlFlowEdgeKind::DynamicConditionalJump
            } else {
                ControlFlowEdgeKind::DynamicJump
            },
            target_value: None,
            feasibility: ControlFlowEdgeFeasibility::SyntacticOnly,
        },
    }
}

fn constant_push_value(instruction: &Instruction) -> Option<Vec<u8>> {
    if instruction.availability != OpcodeAvailability::Available {
        return None;
    }
    match &instruction.opcode {
        Opcode::Known { metadata } if metadata.byte == 0x5f => Some(vec![0]),
        Opcode::Known { metadata } if (0x60..=0x7f).contains(&metadata.byte) => {
            Some(instruction.immediate_data.clone())
        }
        _ => None,
    }
}

fn value_to_pc(value: &[u8]) -> Option<usize> {
    let Some(first_nonzero) = value.iter().position(|byte| *byte != 0) else {
        return Some(0);
    };
    let significant = &value[first_nonzero..];
    significant.iter().try_fold(0usize, |acc, byte| {
        acc.checked_mul(256)?.checked_add(usize::from(*byte))
    })
}

fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(DIGITS[usize::from(byte >> 4)]));
        encoded.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn is_branch(instruction: &Instruction) -> bool {
    matches!(instruction.byte(), 0x56 | 0x57)
        && instruction.availability == OpcodeAvailability::Available
}

fn is_executable(instruction: &Instruction) -> bool {
    instruction.availability == OpcodeAvailability::Available
}

fn is_terminating(instruction: &Instruction) -> bool {
    if !is_executable(instruction) {
        return true;
    }
    matches!(instruction.byte(), 0x00 | 0xf3 | 0xfd | 0xfe | 0xff)
}

fn mark_reachability(blocks: &mut [BasicBlock], edges: &[ControlFlowEdge]) {
    let Some(entry_pc) = blocks.first().map(|block| block.start_pc) else {
        return;
    };
    let jump_destinations: Vec<usize> = blocks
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
    let mut queue = VecDeque::from([(entry_pc, true)]);
    let mut reachable = BTreeSet::new();
    let mut unknown = BTreeSet::new();
    let mut processed_reachable = BTreeSet::new();
    let mut processed_unknown = BTreeSet::new();
    let mut all_jumpdestinations_maybe_reachable = false;
    let mut outgoing = BTreeMap::<usize, Vec<&ControlFlowEdge>>::new();
    for edge in edges {
        if edge.feasibility == ControlFlowEdgeFeasibility::Infeasible {
            continue;
        }
        outgoing.entry(edge.from_pc).or_default().push(edge);
    }
    while let Some((pc, definite)) = queue.pop_front() {
        if definite {
            if !processed_reachable.insert(pc) {
                continue;
            }
            reachable.insert(pc);
            unknown.remove(&pc);
        } else if reachable.contains(&pc) || !processed_unknown.insert(pc) {
            continue;
        } else {
            unknown.insert(pc);
        }
        for edge in outgoing.get(&pc).into_iter().flatten() {
            if let Some(to_pc) = edge.to_pc {
                if definite {
                    queue.push_back((to_pc, true));
                } else if !reachable.contains(&to_pc) && unknown.insert(to_pc) {
                    queue.push_back((to_pc, false));
                }
            } else if matches!(
                edge.kind,
                ControlFlowEdgeKind::DynamicJump | ControlFlowEdgeKind::DynamicConditionalJump
            ) && !all_jumpdestinations_maybe_reachable
            {
                all_jumpdestinations_maybe_reachable = true;
                for target in &jump_destinations {
                    if !reachable.contains(target) && unknown.insert(*target) {
                        queue.push_back((*target, false));
                    }
                }
            }
        }
    }

    for block in blocks {
        block.reachability = if reachable.contains(&block.start_pc) {
            BlockReachability::Reachable
        } else if unknown.contains(&block.start_pc) {
            BlockReachability::Unknown
        } else {
            BlockReachability::Unreachable
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edge(
        graph: &ControlFlowGraph,
        from_pc: usize,
        kind: ControlFlowEdgeKind,
    ) -> &ControlFlowEdge {
        graph
            .edges
            .iter()
            .find(|edge| edge.from_pc == from_pc && edge.kind == kind)
            .expect("expected control-flow edge")
    }

    #[test]
    fn static_jump_uses_only_valid_jumpdest_boundaries() {
        let graph = analyze_control_flow(&[0x60, 0x04, 0x56, 0x00, 0x5b, 0x00], EvmFork::Frontier);
        assert_eq!(graph.blocks.len(), 3);
        let jump = edge(&graph, 0, ControlFlowEdgeKind::StaticJump);
        assert_eq!(jump.to_pc, Some(4));
        assert_eq!(jump.target_value.as_deref(), Some("0x04"));
        assert_eq!(graph.blocks[2].reachability, BlockReachability::Reachable);
    }

    #[test]
    fn conditional_jump_has_target_and_fallthrough_edges() {
        let graph = analyze_control_flow(
            &[0x60, 0x01, 0x60, 0x06, 0x57, 0x00, 0x5b, 0x00],
            EvmFork::Frontier,
        );
        assert_eq!(
            edge(&graph, 0, ControlFlowEdgeKind::ConditionalJump).to_pc,
            Some(6)
        );
        assert_eq!(
            edge(&graph, 0, ControlFlowEdgeKind::Fallthrough).to_pc,
            Some(5)
        );
        assert_eq!(graph.blocks[1].reachability, BlockReachability::Reachable);
        assert_eq!(graph.blocks[2].reachability, BlockReachability::Reachable);
    }

    #[test]
    fn stack_proven_zero_condition_excludes_the_jump_target() {
        let (graph, _) = analyze_control_flow_with_stack(
            &[
                0x60, 0x01, 0x60, 0x02, 0x14, 0x60, 0x09, 0x57, 0x00, 0x5b, 0x00,
            ],
            EvmFork::Frontier,
        );
        assert_eq!(
            edge(&graph, 0, ControlFlowEdgeKind::ConditionalJump).feasibility,
            ControlFlowEdgeFeasibility::Infeasible
        );
        assert_eq!(
            edge(&graph, 0, ControlFlowEdgeKind::Fallthrough).feasibility,
            ControlFlowEdgeFeasibility::Feasible
        );
        assert_eq!(graph.blocks[2].reachability, BlockReachability::Unreachable);
    }

    #[test]
    fn exact_keccak_value_can_prove_a_nonzero_jumpi_condition() {
        let (graph, _) = analyze_control_flow_with_stack(
            &[
                0x60, 0x07, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0x20, 0x60, 0x0e, 0x57, 0x00,
                0x5b, 0x00,
            ],
            EvmFork::Frontier,
        );

        assert_eq!(
            edge(&graph, 0, ControlFlowEdgeKind::ConditionalJump).feasibility,
            ControlFlowEdgeFeasibility::Feasible
        );
        assert_eq!(
            edge(&graph, 0, ControlFlowEdgeKind::Fallthrough).feasibility,
            ControlFlowEdgeFeasibility::Infeasible
        );
        assert_eq!(graph.blocks[1].reachability, BlockReachability::Unreachable);
    }

    #[test]
    fn stack_proven_nonzero_condition_excludes_fallthrough() {
        let (graph, _) = analyze_control_flow_with_stack(
            &[0x60, 0x01, 0x60, 0x06, 0x57, 0x00, 0x5b, 0x00],
            EvmFork::Frontier,
        );
        assert_eq!(
            edge(&graph, 0, ControlFlowEdgeKind::ConditionalJump).feasibility,
            ControlFlowEdgeFeasibility::Feasible
        );
        assert_eq!(
            edge(&graph, 0, ControlFlowEdgeKind::Fallthrough).feasibility,
            ControlFlowEdgeFeasibility::Infeasible
        );
        assert_eq!(graph.blocks[1].reachability, BlockReachability::Unreachable);
        assert_eq!(graph.blocks[2].reachability, BlockReachability::Reachable);
    }

    #[test]
    fn unknown_condition_preserves_both_syntactic_outcomes() {
        let (graph, _) = analyze_control_flow_with_stack(
            &[0x33, 0x60, 0x05, 0x57, 0x00, 0x5b, 0x00],
            EvmFork::Frontier,
        );
        assert_eq!(
            edge(&graph, 0, ControlFlowEdgeKind::ConditionalJump).feasibility,
            ControlFlowEdgeFeasibility::Unknown
        );
        assert_eq!(
            edge(&graph, 0, ControlFlowEdgeKind::Fallthrough).feasibility,
            ControlFlowEdgeFeasibility::Unknown
        );
        assert_eq!(graph.blocks[1].reachability, BlockReachability::Reachable);
        assert_eq!(graph.blocks[2].reachability, BlockReachability::Reachable);
    }

    #[test]
    fn syntactic_graph_keeps_both_edges_unanalyzed() {
        let graph = analyze_control_flow(
            &[0x60, 0x00, 0x60, 0x06, 0x57, 0x00, 0x5b, 0x00],
            EvmFork::Frontier,
        );
        assert!(
            graph
                .edges
                .iter()
                .filter(|edge| edge.from_pc == 0)
                .all(|edge| { edge.feasibility == ControlFlowEdgeFeasibility::SyntacticOnly })
        );
        assert_eq!(graph.blocks[2].reachability, BlockReachability::Reachable);
    }

    #[test]
    fn sequential_execution_crosses_jumpdest_block_boundaries() {
        let graph = analyze_control_flow(&[0x60, 0x01, 0x5b, 0x00], EvmFork::Frontier);
        assert_eq!(graph.blocks.len(), 2);
        assert_eq!(
            edge(&graph, 0, ControlFlowEdgeKind::Fallthrough).to_pc,
            Some(2)
        );
        assert_eq!(graph.blocks[1].reachability, BlockReachability::Reachable);
    }

    #[test]
    fn dynamic_jumps_remain_unresolved_and_mark_candidate_blocks_unknown() {
        let graph = analyze_control_flow(&[0x56, 0x5b, 0x00], EvmFork::Frontier);
        assert_eq!(
            edge(&graph, 0, ControlFlowEdgeKind::DynamicJump).to_pc,
            None
        );
        assert_eq!(graph.blocks[1].reachability, BlockReachability::Unknown);
    }

    #[test]
    fn invalid_static_destinations_are_not_connected() {
        let graph = analyze_control_flow(&[0x60, 0x02, 0x56, 0x00], EvmFork::Frontier);
        let jump = edge(&graph, 0, ControlFlowEdgeKind::InvalidJump);
        assert_eq!(jump.to_pc, None);
        assert_eq!(jump.target_value.as_deref(), Some("0x02"));
        assert_eq!(graph.blocks[1].reachability, BlockReachability::Unreachable);
    }

    #[test]
    fn oversized_static_destination_is_invalid_not_dynamic() {
        let mut bytecode = vec![0x7f];
        bytecode.extend([0xff; 32]);
        bytecode.push(0x56);
        let graph = analyze_control_flow(&bytecode, EvmFork::Frontier);
        let jump = edge(&graph, 0, ControlFlowEdgeKind::InvalidJump);
        assert_eq!(jump.to_pc, None);
        assert_eq!(jump.target_value.as_deref().map(str::len), Some(66));
    }

    #[test]
    fn invalid_conditional_target_keeps_its_fallthrough_edge() {
        let graph = analyze_control_flow(&[0x60, 0x01, 0x60, 0x02, 0x57, 0x00], EvmFork::Frontier);
        assert!(
            graph
                .edges
                .iter()
                .any(|edge| edge.kind == ControlFlowEdgeKind::InvalidConditionalJump)
        );
        assert_eq!(
            edge(&graph, 0, ControlFlowEdgeKind::Fallthrough).to_pc,
            Some(5)
        );
    }

    #[test]
    fn push0_static_jump_is_proven_invalid_in_legacy_code() {
        let graph = analyze_control_flow(&[0x5f, 0x56, 0x00], EvmFork::Shanghai);
        let jump = edge(&graph, 0, ControlFlowEdgeKind::InvalidJump);
        assert_eq!(jump.target_value.as_deref(), Some("0x00"));
    }

    #[test]
    fn unreachable_blocks_remain_distinct_from_unknown_blocks() {
        let graph = analyze_control_flow(&[0x60, 0x04, 0x56, 0x00, 0x5b, 0x00], EvmFork::Frontier);
        assert_eq!(graph.blocks[1].start_pc, 3);
        assert_eq!(graph.blocks[1].reachability, BlockReachability::Unreachable);
    }

    #[test]
    fn dynamic_jump_does_not_make_non_jumpdest_blocks_unknown() {
        let graph = analyze_control_flow(&[0x56, 0x00, 0x5b, 0x00], EvmFork::Frontier);
        assert_eq!(graph.blocks[1].reachability, BlockReachability::Unreachable);
        assert_eq!(graph.blocks[2].reachability, BlockReachability::Unknown);
    }

    #[test]
    fn malformed_hex_is_reported_and_push_data_is_not_a_jumpdest() {
        assert!(matches!(
            analyze_control_flow_hex("0x5", EvmFork::Cancun),
            Err(DecodeError::OddLengthHex)
        ));
        let graph = analyze_control_flow(&[0x60, 0x03, 0x56, 0x60, 0x5b], EvmFork::Frontier);
        assert_eq!(
            edge(&graph, 0, ControlFlowEdgeKind::InvalidJump).to_pc,
            None
        );
        assert!(graph.blocks.iter().all(|block| {
            block
                .instructions
                .first()
                .is_none_or(|instruction| instruction.byte() != 0x5b)
        }));
    }

    #[test]
    fn empty_bytecode_has_no_entry_or_blocks() {
        let graph = analyze_control_flow(&[], EvmFork::Cancun);
        assert_eq!(graph.entry_pc, None);
        assert!(graph.blocks.is_empty());
        assert!(graph.edges.is_empty());
    }
}
