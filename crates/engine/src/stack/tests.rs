use super::*;
use crate::bytecode::{EvmFork, opcode_metadata};
use crate::cfg::analyze_control_flow;

fn analyze(bytecode: &[u8], fork: EvmFork) -> StackAnalysis {
    analyze_stack(&analyze_control_flow(bytecode, fork))
}

fn block(analysis: &StackAnalysis, pc: usize) -> &BlockStackState {
    analysis
        .blocks
        .iter()
        .find(|block| block.block_pc == pc)
        .expect("block stack state")
}

#[test]
fn detects_stack_underflow_and_does_not_propagate_normal_state() {
    let analysis = analyze(&[0x50], EvmFork::Frontier);
    assert!(analysis.issues.contains(&StackIssue {
        pc: 0,
        kind: StackIssueKind::Underflow,
        required: Some(1),
        observed: Some(0),
    }));
    assert_eq!(block(&analysis, 0).exit_height, None);
}

#[test]
fn propagates_constants_and_evm_subtracts_top_from_next_in_correct_order() {
    let analysis = analyze(&[0x60, 0x02, 0x60, 0x03, 0x03, 0x00], EvmFork::Frontier);
    assert_eq!(
        block(&analysis, 0).exit_values,
        vec![AbstractValue::Constant(EvmWord::from_u64(1))]
    );

    let wrapped = analyze(&[0x60, 0x03, 0x60, 0x02, 0x03, 0x00], EvmFork::Frontier);
    assert_eq!(
        block(&wrapped, 0).exit_values,
        vec![AbstractValue::Constant(EvmWord { bytes: [0xff; 32] })]
    );
}

#[test]
fn propagates_wrapping_addition_and_boolean_constants() {
    let analysis = analyze(
        &[0x60, 0x02, 0x60, 0x03, 0x01, 0x15, 0x00],
        EvmFork::Frontier,
    );
    assert_eq!(
        block(&analysis, 0).exit_values,
        vec![AbstractValue::Constant(EvmWord::ZERO)]
    );
}

#[test]
fn differing_constants_at_equal_height_merge_to_unknown() {
    let graph = analyze_control_flow(
        &[
            0x60, 0x01, 0x60, 0x0a, 0x57, 0x60, 0x02, 0x60, 0x0d, 0x56, 0x5b, 0x60, 0x03, 0x5b,
            0x00,
        ],
        EvmFork::Frontier,
    );
    let analysis = analyze_stack(&graph);
    let joined = block(&analysis, 13);
    assert_eq!(joined.entry_height, Some(StackHeight::Known(1)));
    assert_eq!(joined.entry_values, vec![AbstractValue::Unknown]);
}

#[test]
fn differing_stack_heights_at_a_merge_become_unknown() {
    let graph = analyze_control_flow(
        &[
            0x60, 0x01, 0x60, 0x0a, 0x57, 0x60, 0x02, 0x60, 0x0f, 0x56, 0x5b, 0x60, 0x04, 0x60,
            0x03, 0x5b, 0x00,
        ],
        EvmFork::Frontier,
    );
    let analysis = analyze_stack(&graph);
    let joined = block(&analysis, 15);
    assert_eq!(joined.entry_height, Some(StackHeight::Unknown));
    assert!(
        analysis
            .issues
            .iter()
            .any(|issue| { issue.pc == 15 && issue.kind == StackIssueKind::InconsistentMerge })
    );
}

#[test]
fn dynamic_jump_consumes_its_target_and_propagates_unknown_destination_state() {
    let analysis = analyze(&[0x33, 0x56, 0x5b, 0x00], EvmFork::Frontier);
    let target = block(&analysis, 2);
    assert_eq!(target.reachability, BlockReachability::Unknown);
    assert_eq!(target.entry_height, Some(StackHeight::Known(0)));
}

#[test]
fn dup_and_swap_preserve_the_correct_stack_values() {
    let analysis = analyze(
        &[0x60, 0x02, 0x60, 0x03, 0x90, 0x81, 0x00],
        EvmFork::Frontier,
    );
    assert_eq!(
        block(&analysis, 0).exit_values,
        vec![
            AbstractValue::Constant(EvmWord::from_u64(3)),
            AbstractValue::Constant(EvmWord::from_u64(2)),
            AbstractValue::Constant(EvmWord::from_u64(3)),
        ]
    );
}

#[test]
fn address_and_storage_loads_remain_symbolic_with_known_slots() {
    let analysis = analyze(&[0x60, 0x09, 0x54, 0x33, 0x00], EvmFork::Frontier);
    assert_eq!(
        block(&analysis, 0).exit_values,
        vec![
            AbstractValue::Symbolic(SymbolicValue::StorageLoad {
                space: StorageSpace::Persistent,
                slot: Some(EvmWord::from_u64(9)),
                pc: 2,
            }),
            AbstractValue::Symbolic(SymbolicValue::MessageCaller),
        ]
    );
}

#[test]
fn reports_unavailable_and_undefined_opcodes() {
    let unavailable = analyze(&[0x5f], EvmFork::London);
    assert!(
        unavailable
            .issues
            .iter()
            .any(|issue| issue.kind == StackIssueKind::UnavailableOpcode)
    );
    let undefined = analyze(&[0x0c], EvmFork::Cancun);
    assert!(
        undefined
            .issues
            .iter()
            .any(|issue| issue.kind == StackIssueKind::UndefinedOpcode)
    );
}

#[test]
fn enforces_the_evm_stack_limit() {
    let mut bytecode = vec![0x5f; MAX_STACK_HEIGHT + 1];
    bytecode.push(0x00);
    let analysis = analyze(&bytecode, EvmFork::Shanghai);
    assert!(
        analysis
            .issues
            .iter()
            .any(|issue| issue.kind == StackIssueKind::Overflow)
    );
}

#[test]
fn empty_graph_has_an_empty_stack_analysis() {
    let analysis = analyze(&[], EvmFork::Cancun);
    assert!(analysis.blocks.is_empty());
    assert!(analysis.instructions.is_empty());
    assert!(analysis.issues.is_empty());
}

#[test]
fn every_decoded_opcode_has_a_stack_effect() {
    for byte in 0..=u8::MAX {
        if opcode_metadata(byte).is_some() {
            assert!(
                stack_effect(byte).is_some(),
                "missing stack effect for opcode 0x{byte:02x}"
            );
        }
    }
}
