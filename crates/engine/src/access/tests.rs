use super::*;
use crate::bytecode::EvmFork;
use crate::cfg::analyze_control_flow;
use crate::stack::{StackIssueKind, analyze_stack};
use sha3::{Digest, Keccak256};

fn analyze_accesses(bytecode: &[u8], fork: EvmFork) -> StorageCallAnalysis {
    let graph = analyze_control_flow(bytecode, fork);
    let stack = analyze_stack(&graph);
    analyze_storage_and_calls(&graph, &stack)
}

fn word(value: u64) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[24..].copy_from_slice(&value.to_be_bytes());
    bytes
}

#[test]
fn records_persistent_load_and_store_slots_and_values() {
    let analysis = analyze_accesses(&[0x60, 0x07, 0x54, 0x60, 0x08, 0x55, 0x00], EvmFork::Cancun);
    assert_eq!(analysis.storage_opcodes.len(), 2);
    let load = &analysis.storage_opcodes[0];
    assert_eq!(load.operation, StorageOperation::Load);
    assert_eq!(load.resolved_slot, Some(EvmWord::from_u64(7)));
    assert!(load.stored_value.is_none());
    let store = &analysis.storage_opcodes[1];
    assert_eq!(store.operation, StorageOperation::Store);
    assert_eq!(store.resolved_slot, Some(EvmWord::from_u64(8)));
    assert_eq!(
        store.stored_value,
        Some(AbstractValue::Symbolic(SymbolicValue::StorageLoad {
            space: StorageSpace::Persistent,
            slot: Some(EvmWord::from_u64(7)),
            pc: 2,
        }))
    );
}

#[test]
fn derives_mapping_slot_when_key_and_base_slot_are_provable() {
    let analysis = analyze_accesses(
        &[
            0x60, 0x01, 0x60, 0x00, 0x52, 0x60, 0x00, 0x60, 0x20, 0x52, 0x60, 0x40, 0x60, 0x00,
            0x20, 0x54,
        ],
        EvmFork::Cancun,
    );
    let storage = &analysis.storage_opcodes[0];
    let expected_slot = EvmWord {
        bytes: Keccak256::digest([word(1), word(0)].concat()).into(),
    };
    assert_eq!(storage.resolved_slot, Some(expected_slot));
    assert_eq!(
        storage.slot,
        Some(AbstractValue::Symbolic(SymbolicValue::MappingStorageSlot {
            key: Box::new(AbstractValue::Constant(EvmWord::from_u64(1))),
            base_slot: EvmWord::ZERO,
            derived_slot: Some(expected_slot),
        }))
    );
}

#[test]
fn retains_mapping_formula_for_a_symbolic_calldata_key() {
    let analysis = analyze_accesses(
        &[
            0x60, 0x00, 0x35, 0x60, 0x00, 0x52, 0x60, 0x01, 0x60, 0x20, 0x52, 0x60, 0x40, 0x60,
            0x00, 0x20, 0x54,
        ],
        EvmFork::Cancun,
    );
    let storage = &analysis.storage_opcodes[0];
    assert!(storage.resolved_slot.is_none());
    assert_eq!(
        storage.slot,
        Some(AbstractValue::Symbolic(SymbolicValue::MappingStorageSlot {
            key: Box::new(AbstractValue::Symbolic(SymbolicValue::CalldataLoad {
                offset: Some(EvmWord::ZERO),
            })),
            base_slot: EvmWord::from_u64(1),
            derived_slot: None,
        }))
    );
}

#[test]
fn derives_dynamic_array_element_slot_from_memory_hash_and_index() {
    let analysis = analyze_accesses(
        &[
            0x60, 0x05, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0x20, 0x60, 0x03, 0x01, 0x54,
        ],
        EvmFork::Cancun,
    );
    let storage = &analysis.storage_opcodes[0];
    let array_base = EvmWord {
        bytes: Keccak256::digest(word(5)).into(),
    };
    let expected_slot = {
        let mut bytes = array_base.bytes;
        bytes[31] = bytes[31].wrapping_add(3);
        EvmWord { bytes }
    };
    assert_eq!(storage.resolved_slot, Some(expected_slot));
    assert_eq!(
        storage.slot,
        Some(AbstractValue::Symbolic(
            SymbolicValue::WordArrayElementSlot {
                base_slot: EvmWord::from_u64(5),
                array_base_slot: Some(array_base),
                index: Box::new(AbstractValue::Constant(EvmWord::from_u64(3))),
                derived_slot: Some(expected_slot),
            }
        ))
    );
}

#[test]
fn resolves_call_address_and_keeps_delegatecall_distinct() {
    let address = [0x11; 20];
    let mut target_word = [0x88; 32];
    target_word[12..].copy_from_slice(&address);
    let mut bytecode = vec![0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00];
    bytecode.extend([0x60, 0x00, 0x7f]);
    bytecode.extend(target_word);
    bytecode.extend([0x60, 0xff, 0xf4, 0x00]);
    let analysis = analyze_accesses(&bytecode, EvmFork::Cancun);
    assert_eq!(analysis.calls.len(), 1);
    let call = &analysis.calls[0];
    assert_eq!(call.kind, CallKind::DelegateCall);
    assert_eq!(
        call.target.as_ref().and_then(|target| target.address),
        Some(address)
    );
    assert!(call.value.is_none());
    assert_eq!(
        call.target.as_ref().map(|target| &target.value),
        Some(&AbstractValue::Constant(EvmWord { bytes: target_word }))
    );
}

#[test]
fn records_value_argument_only_for_call_and_callcode() {
    let mut bytecode = Vec::new();
    for opcode in [0xf1, 0xf2, 0xf4, 0xfa] {
        bytecode.extend([0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00]);
        if matches!(opcode, 0xf1 | 0xf2) {
            bytecode.extend([0x60, 0x09]);
        }
        bytecode.extend([0x60, 0x44, 0x60, 0xff, opcode]);
    }
    let analysis = analyze_accesses(&bytecode, EvmFork::Cancun);
    assert_eq!(
        analysis
            .calls
            .iter()
            .map(|call| call.kind)
            .collect::<Vec<_>>(),
        vec![
            CallKind::Call,
            CallKind::CallCode,
            CallKind::DelegateCall,
            CallKind::StaticCall,
        ]
    );
    assert_eq!(
        analysis.calls[0].value,
        Some(AbstractValue::Constant(EvmWord::from_u64(9)))
    );
    assert_eq!(
        analysis.calls[1].value,
        Some(AbstractValue::Constant(EvmWord::from_u64(9)))
    );
    assert!(analysis.calls[2].value.is_none());
    assert!(analysis.calls[3].value.is_none());
}

#[test]
fn propagates_a_storage_loaded_proxy_target_into_delegatecall() {
    let implementation_slot = [
        0x36, 0x08, 0x94, 0xa1, 0x3b, 0xa1, 0x32, 0x1a, 0x06, 0x67, 0xc8, 0x28, 0x49, 0x2d, 0xb9,
        0x8d, 0xca, 0x3e, 0x20, 0x76, 0xcc, 0x37, 0x35, 0xa9, 0x20, 0xa3, 0xca, 0x50, 0x5d, 0x38,
        0x2b, 0xbc,
    ];
    let mut bytecode = vec![0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x7f];
    bytecode.extend(implementation_slot);
    bytecode.extend([0x54, 0x60, 0xff, 0xf4, 0x00]);
    let analysis = analyze_accesses(&bytecode, EvmFork::Cancun);
    let target = &analysis.calls[0]
        .target
        .as_ref()
        .expect("call target")
        .value;
    assert_eq!(
        target,
        &AbstractValue::Symbolic(SymbolicValue::StorageLoad {
            space: StorageSpace::Persistent,
            slot: Some(EvmWord {
                bytes: implementation_slot,
            }),
            pc: 41,
        })
    );
}

#[test]
fn records_create2_salt_and_symbolic_created_address() {
    let analysis = analyze_accesses(
        &[0x60, 0x09, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0xf5],
        EvmFork::Cancun,
    );
    let creation = &analysis.creations[0];
    assert_eq!(creation.kind, CreationKind::Create2);
    assert_eq!(
        creation.salt,
        Some(AbstractValue::Constant(EvmWord::from_u64(9)))
    );
    assert_eq!(
        creation.result,
        Some(AbstractValue::Symbolic(SymbolicValue::CreatedAddress {
            scheme: CreationScheme::Create2,
            salt: Some(Box::new(AbstractValue::Constant(EvmWord::from_u64(9)))),
        }))
    );
}

#[test]
fn reports_transient_storage_underflow_instead_of_accepting_bad_operands() {
    let analysis = analyze_accesses(&[0x60, 0x01, 0x5d], EvmFork::Cancun);
    let store = &analysis.storage_opcodes[0];
    assert_eq!(store.space, StorageSpace::Transient);
    assert_eq!(store.resolved_slot, Some(EvmWord::from_u64(1)));
    assert!(store.stored_value.is_none());
    assert!(
        analysis
            .stack_issues
            .iter()
            .any(|issue| issue.kind == StackIssueKind::Underflow && issue.pc == 2)
    );
}

#[test]
fn distinguishes_opcode_presence_from_static_reachability() {
    let analysis = analyze_accesses(&[0x00, 0x60, 0x01, 0x54], EvmFork::Cancun);
    assert_eq!(
        analysis.storage_opcodes[0].reachability,
        BlockReachability::Unreachable
    );
    assert!(analysis.storage_opcodes[0].slot.is_none());
}

#[test]
fn exposes_unknown_memory_offsets_as_analysis_issues() {
    let analysis = analyze_accesses(
        &[
            0x60, 0x20, 0x60, 0x00, 0x35, 0x52, 0x60, 0x20, 0x60, 0x00, 0x20, 0x54,
        ],
        EvmFork::Cancun,
    );
    assert!(analysis.storage_opcodes[0].resolved_slot.is_none());
    assert!(
        analysis
            .stack_issues
            .iter()
            .any(|issue| { issue.kind == StackIssueKind::UnknownMemoryOffset && issue.pc == 5 })
    );
}

#[test]
fn reports_memory_tracking_limit_without_claiming_a_hash_value() {
    let analysis = analyze_accesses(
        &[
            0x60, 0x01, 0x61, 0x80, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0x20, 0x54,
        ],
        EvmFork::Cancun,
    );
    assert!(
        analysis
            .stack_issues
            .iter()
            .any(|issue| { issue.kind == StackIssueKind::MemoryTrackingLimit && issue.pc == 5 })
    );
    assert!(analysis.storage_opcodes[0].resolved_slot.is_none());
}
