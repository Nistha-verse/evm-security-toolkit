use super::*;
use evm_core::{
    AccountExistence, AccountObservation, BlockReference, DeployedContractObservation,
    EIP1967_BEACON_SLOT, EIP1967_IMPLEMENTATION_SLOT, StorageObservationOrigin,
    StorageSlotObservation,
};

const PROXY_ADDRESS: &str = "0x0000000000000000000000000000000000000010";
const IMPLEMENTATION_ADDRESS: &str = "0x0000000000000000000000000000000000000020";
const BEACON_ADDRESS: &str = "0x0000000000000000000000000000000000000030";
const BLOCK_HASH: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn hex_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).expect("valid hex byte"))
        .collect()
}

fn word(address: &str) -> String {
    format!("0x{:0>64}", address.trim_start_matches("0x"))
}

fn storage_observation(
    slot: &str,
    address: &str,
    origin: StorageObservationOrigin,
) -> StorageSlotObservation {
    StorageSlotObservation {
        slot: slot.to_owned(),
        value: word(address),
        origin,
        rpc_method: "eth_getStorageAt".to_owned(),
    }
}

fn proxy_observation(runtime_bytecode: Vec<u8>) -> DeployedContractObservation {
    DeployedContractObservation {
        chain_id: 1,
        address: PROXY_ADDRESS.to_owned(),
        block: BlockReference {
            number: Some(100),
            hash: Some(BLOCK_HASH.to_owned()),
        },
        account: AccountObservation {
            address: PROXY_ADDRESS.to_owned(),
            balance_wei: "0".to_owned(),
            nonce: 1,
            runtime_bytecode: format!("0x{}", encode_hex(&runtime_bytecode)),
            runtime_bytecode_keccak256: None,
            code_exists: !runtime_bytecode.is_empty(),
            existence: AccountExistence::ConfirmedByObservedState,
            balance_rpc_method: "eth_getBalance".to_owned(),
            nonce_rpc_method: "eth_getTransactionCount".to_owned(),
            code_rpc_method: "eth_getCode".to_owned(),
        },
        storage: Vec::new(),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(char::from(DIGITS[usize::from(byte >> 4)]));
        result.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    result
}

fn implementation_delegatecall_bytecode() -> Vec<u8> {
    let mut code = vec![0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x7f];
    code.extend(hex_bytes(
        EIP1967_IMPLEMENTATION_SLOT.trim_start_matches("0x"),
    ));
    code.extend([0x54, 0x60, 0xff, 0xf4, 0x00]);
    code
}

#[test]
fn links_implementation_slot_load_to_delegatecall_and_pinned_value() {
    let mut proxy = proxy_observation(implementation_delegatecall_bytecode());
    proxy.storage.push(storage_observation(
        EIP1967_IMPLEMENTATION_SLOT,
        IMPLEMENTATION_ADDRESS,
        StorageObservationOrigin::Erc1967ImplementationSlot,
    ));
    let analysis = analyze_proxy_execution(&proxy, None, EvmFork::Cancun).expect("analysis");
    let path = &analysis.dispatch_paths[0];
    assert_eq!(
        path.route,
        ProxyDispatchRoute::ImplementationSlotDelegateCall
    );
    assert_eq!(path.status, ProxyDispatchStatus::Candidate);
    assert_eq!(path.reachability, BlockReachability::Reachable);
    assert_eq!(path.storage_load_pc, Some(41));
    assert_eq!(path.call_pc, 44);
    assert_eq!(
        path.observed_target_address.as_deref(),
        Some(IMPLEMENTATION_ADDRESS)
    );
    assert!(path.evidence_refs.iter().any(|reference| {
        analysis
            .evidence
            .iter()
            .any(|evidence| evidence.id == *reference && evidence.kind == EvidenceKind::Bytecode)
    }));
    assert_eq!(analysis.storage_loads[0].linked_call_pcs, vec![44]);
    assert_eq!(
        analysis.coverage.status_for(Capability::SymbolicExecution),
        Some(CapabilityStatus::Unavailable)
    );
}

#[test]
fn delegatecall_behind_a_proven_impossible_jumpi_is_unreachable() {
    let mut code = vec![0x60, 0x00, 0x60, 0x06, 0x57, 0x00, 0x5b];
    code.extend(implementation_delegatecall_bytecode());
    let mut proxy = proxy_observation(code);
    proxy.storage.push(storage_observation(
        EIP1967_IMPLEMENTATION_SLOT,
        IMPLEMENTATION_ADDRESS,
        StorageObservationOrigin::Erc1967ImplementationSlot,
    ));

    let analysis = analyze_proxy_execution(&proxy, None, EvmFork::Cancun).expect("analysis");

    assert!(
        analysis.dispatch_paths.iter().all(|path| {
            path.reachability == BlockReachability::Unreachable
                && path.status == ProxyDispatchStatus::Unreachable
        }),
        "impossible-branch calls must not produce feasible dispatch paths: {:?}",
        analysis.dispatch_paths
    );
    assert!(analysis.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == ProxyExecutionDiagnosticCode::ImplementationSlotNotRead
    }));
}

#[test]
fn links_a_masked_implementation_slot_load_to_delegatecall() {
    let mut code = vec![0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x7f];
    code.extend(hex_bytes(
        EIP1967_IMPLEMENTATION_SLOT.trim_start_matches("0x"),
    ));
    code.push(0x54);
    code.extend([0x7f]);
    code.extend([0; 12]);
    code.extend([0xff; 20]);
    code.extend([0x16, 0x60, 0xff, 0xf4, 0x00]);
    let mut proxy = proxy_observation(code);
    proxy.storage.push(storage_observation(
        EIP1967_IMPLEMENTATION_SLOT,
        IMPLEMENTATION_ADDRESS,
        StorageObservationOrigin::Erc1967ImplementationSlot,
    ));
    let analysis = analyze_proxy_execution(&proxy, None, EvmFork::Cancun).expect("analysis");
    let path = &analysis.dispatch_paths[0];
    assert_eq!(
        path.route,
        ProxyDispatchRoute::ImplementationSlotDelegateCall
    );
    assert_eq!(path.status, ProxyDispatchStatus::Candidate);
    assert_eq!(path.storage_load_pc, Some(41));
    assert_eq!(
        path.observed_target_address.as_deref(),
        Some(IMPLEMENTATION_ADDRESS)
    );
}

#[test]
fn reports_implementation_slot_reads_without_delegatecall_dataflow() {
    let mut code = vec![0x7f];
    code.extend(hex_bytes(
        EIP1967_IMPLEMENTATION_SLOT.trim_start_matches("0x"),
    ));
    code.extend([0x54, 0x50, 0x00]);
    let mut proxy = proxy_observation(code);
    proxy.storage.push(storage_observation(
        EIP1967_IMPLEMENTATION_SLOT,
        IMPLEMENTATION_ADDRESS,
        StorageObservationOrigin::Erc1967ImplementationSlot,
    ));
    let analysis = analyze_proxy_execution(&proxy, None, EvmFork::Cancun).expect("analysis");
    assert!(analysis.storage_loads.iter().any(|load| {
        load.resolved_slot
            .is_some_and(|slot| is_eip1967_slot(slot, EIP1967_IMPLEMENTATION_SLOT))
    }));
    assert!(analysis.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == ProxyExecutionDiagnosticCode::ImplementationSlotNotUsedByDelegateCall
    }));
    assert!(analysis.dispatch_paths.is_empty());
}

#[test]
fn beacon_slot_call_remains_unresolved_without_selector_or_result_linkage() {
    let mut code = vec![0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x7f];
    code.extend(hex_bytes(EIP1967_BEACON_SLOT.trim_start_matches("0x")));
    code.extend([0x54, 0x60, 0xff, 0xfa, 0x00]);
    let mut proxy = proxy_observation(code);
    proxy.storage.push(storage_observation(
        EIP1967_BEACON_SLOT,
        BEACON_ADDRESS,
        StorageObservationOrigin::Erc1967BeaconSlot,
    ));
    let analysis = analyze_proxy_execution(&proxy, None, EvmFork::Cancun).expect("analysis");
    let path = &analysis.dispatch_paths[0];
    assert_eq!(path.route, ProxyDispatchRoute::BeaconSlotCall);
    assert_eq!(path.status, ProxyDispatchStatus::Unresolved);
    assert_eq!(
        path.observed_target_address.as_deref(),
        Some(BEACON_ADDRESS)
    );
    assert!(analysis.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == ProxyExecutionDiagnosticCode::BeaconDispatchUnresolved
    }));
}

#[test]
fn calldata_delegatecall_target_is_kept_unresolved() {
    let mut code = vec![0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00];
    code.extend([0x60, 0x00, 0x35, 0x60, 0xff, 0xf4, 0x00]);
    let proxy = proxy_observation(code);
    let analysis = analyze_proxy_execution(&proxy, None, EvmFork::Cancun).expect("analysis");
    let path = &analysis.dispatch_paths[0];
    assert_eq!(path.route, ProxyDispatchRoute::UnresolvedDelegateCall);
    assert_eq!(path.status, ProxyDispatchStatus::Unresolved);
    assert_eq!(
        path.target,
        Some(AbstractValue::Symbolic(SymbolicValue::CalldataLoad {
            offset: Some(crate::stack::EvmWord::ZERO),
        }))
    );
}

#[test]
fn conflicting_slot_observations_do_not_select_an_implementation() {
    let mut proxy = proxy_observation(implementation_delegatecall_bytecode());
    proxy.storage.extend([
        storage_observation(
            EIP1967_IMPLEMENTATION_SLOT,
            IMPLEMENTATION_ADDRESS,
            StorageObservationOrigin::Erc1967ImplementationSlot,
        ),
        storage_observation(
            EIP1967_IMPLEMENTATION_SLOT,
            BEACON_ADDRESS,
            StorageObservationOrigin::Erc1967ImplementationSlot,
        ),
    ]);
    let analysis = analyze_proxy_execution(&proxy, None, EvmFork::Cancun).expect("analysis");
    assert_eq!(
        analysis.dispatch_paths[0].status,
        ProxyDispatchStatus::Conflicting
    );
    assert!(analysis.dispatch_paths[0].observed_target_address.is_none());
}

#[test]
fn mismatched_account_identity_prevents_chain_slot_correlation() {
    let mut proxy = proxy_observation(implementation_delegatecall_bytecode());
    proxy.account.address = BEACON_ADDRESS.to_owned();
    proxy.storage.push(storage_observation(
        EIP1967_IMPLEMENTATION_SLOT,
        IMPLEMENTATION_ADDRESS,
        StorageObservationOrigin::Erc1967ImplementationSlot,
    ));
    let analysis = analyze_proxy_execution(&proxy, None, EvmFork::Cancun).expect("analysis");
    let path = &analysis.dispatch_paths[0];
    assert_eq!(path.status, ProxyDispatchStatus::Unresolved);
    assert!(path.observed_target_address.is_none());
    assert!(analysis.diagnostics.iter().any(
        |diagnostic| diagnostic.code == ProxyExecutionDiagnosticCode::InconsistentProxyContext
    ));
}

#[test]
fn inconsistent_code_existence_prevents_chain_slot_correlation() {
    let mut proxy = proxy_observation(implementation_delegatecall_bytecode());
    proxy.account.code_exists = false;
    proxy.storage.push(storage_observation(
        EIP1967_IMPLEMENTATION_SLOT,
        IMPLEMENTATION_ADDRESS,
        StorageObservationOrigin::Erc1967ImplementationSlot,
    ));
    let analysis = analyze_proxy_execution(&proxy, None, EvmFork::Cancun).expect("analysis");
    let path = &analysis.dispatch_paths[0];
    assert_eq!(path.status, ProxyDispatchStatus::Unresolved);
    assert!(path.observed_target_address.is_none());
    assert!(analysis.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == ProxyExecutionDiagnosticCode::RuntimeCodeObservationInconsistent
    }));
}

#[test]
fn mismatched_runtime_code_hash_prevents_chain_slot_correlation() {
    let mut proxy = proxy_observation(implementation_delegatecall_bytecode());
    proxy.account.runtime_bytecode_keccak256 = Some(format!("0x{}", "00".repeat(32)));
    proxy.storage.push(storage_observation(
        EIP1967_IMPLEMENTATION_SLOT,
        IMPLEMENTATION_ADDRESS,
        StorageObservationOrigin::Erc1967ImplementationSlot,
    ));
    let analysis = analyze_proxy_execution(&proxy, None, EvmFork::Cancun).expect("analysis");
    let path = &analysis.dispatch_paths[0];
    assert_eq!(path.status, ProxyDispatchStatus::Unresolved);
    assert!(path.observed_target_address.is_none());
    assert!(analysis.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == ProxyExecutionDiagnosticCode::RuntimeCodeObservationInconsistent
    }));
}

#[test]
fn matching_runtime_code_hash_allows_chain_slot_correlation() {
    let code = implementation_delegatecall_bytecode();
    let mut proxy = proxy_observation(code.clone());
    proxy.account.runtime_bytecode_keccak256 =
        Some(format!("0x{}", hex_lower(&Keccak256::digest(&code))));
    proxy.storage.push(storage_observation(
        EIP1967_IMPLEMENTATION_SLOT,
        IMPLEMENTATION_ADDRESS,
        StorageObservationOrigin::Erc1967ImplementationSlot,
    ));
    let analysis = analyze_proxy_execution(&proxy, None, EvmFork::Cancun).expect("analysis");
    assert_eq!(
        analysis.dispatch_paths[0].status,
        ProxyDispatchStatus::Candidate
    );
}

#[test]
fn malformed_runtime_bytecode_returns_a_structured_error() {
    let mut proxy = proxy_observation(Vec::new());
    proxy.account.runtime_bytecode = "0x0".to_owned();
    assert!(matches!(
        analyze_proxy_execution(&proxy, None, EvmFork::Cancun),
        Err(ProxyExecutionError::InvalidRuntimeBytecode(
            DecodeError::OddLengthHex
        ))
    ));
}

#[test]
fn static_unreachable_delegatecall_is_not_reported_as_a_candidate() {
    let mut code = vec![0x00];
    code.extend(implementation_delegatecall_bytecode());
    let mut proxy = proxy_observation(code);
    proxy.storage.push(storage_observation(
        EIP1967_IMPLEMENTATION_SLOT,
        IMPLEMENTATION_ADDRESS,
        StorageObservationOrigin::Erc1967ImplementationSlot,
    ));
    let analysis = analyze_proxy_execution(&proxy, None, EvmFork::Cancun).expect("analysis");
    assert!(
        analysis
            .dispatch_paths
            .iter()
            .all(|path| { path.status == ProxyDispatchStatus::Unreachable })
    );
}
