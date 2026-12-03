use evm_core::{
    AnalysisCoverage, Capability, CapabilityStatus, Confidence, CoverageEntry,
    DeployedContractObservation, EIP1967_BEACON_SLOT, EIP1967_IMPLEMENTATION_SLOT,
    Eip1967TargetObservations, Evidence, EvidenceKind, EvidenceOrigin, ValidationStatus,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use thiserror::Error;

use crate::access::{CallKind, StorageCallAnalysis, StorageOperation, analyze_storage_and_calls};
use crate::bytecode::{DecodeError, EvmFork};
use crate::cfg::{BlockReachability, ControlFlowGraph, analyze_control_flow_hex};
use crate::eip1967::{
    ProxyAnalysis, ProxyRelationshipKind, ProxyRelationshipStatus, reconstruct_eip1967,
};
use crate::stack::{AbstractValue, StorageSpace, SymbolicValue, analyze_stack};

#[derive(Debug, Error)]
pub enum ProxyExecutionError {
    #[error("invalid proxy runtime bytecode: {0}")]
    InvalidRuntimeBytecode(#[from] DecodeError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyDispatchRoute {
    ImplementationSlotDelegateCall,
    BeaconSlotCall,
    BeaconSlotDelegateCall,
    OtherStorageSlotDelegateCall,
    ConstantDelegateCall,
    UnresolvedDelegateCall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyDispatchStatus {
    Candidate,
    Unresolved,
    Conflicting,
    NoEvidence,
    Unreachable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyStorageLoad {
    pub pc: usize,
    pub slot: Option<AbstractValue>,
    pub resolved_slot: Option<crate::stack::EvmWord>,
    pub reachability: BlockReachability,
    pub linked_call_pcs: Vec<usize>,
    pub evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyDispatchPath {
    pub route: ProxyDispatchRoute,
    pub status: ProxyDispatchStatus,
    pub reachability: BlockReachability,
    pub storage_load_pc: Option<usize>,
    pub call_pc: usize,
    pub call_kind: CallKind,
    pub storage_slot: Option<crate::stack::EvmWord>,
    pub target: Option<AbstractValue>,
    pub observed_target_address: Option<String>,
    pub confidence: Confidence,
    pub validation_status: ValidationStatus,
    pub evidence_refs: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyExecutionDiagnosticCode {
    RuntimeCodeUnavailable,
    RuntimeCodeObservationInconsistent,
    ImplementationSlotNotRead,
    ImplementationSlotNotUsedByDelegateCall,
    BeaconDispatchUnresolved,
    DelegateCallTargetUnresolved,
    DynamicControlFlow,
    ConflictingProxySlots,
    InconsistentProxyContext,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyExecutionDiagnostic {
    pub code: ProxyExecutionDiagnosticCode,
    pub message: String,
    pub pc: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyExecutionAnalysis {
    pub observation_analysis: ProxyAnalysis,
    pub fork: EvmFork,
    pub storage_calls: StorageCallAnalysis,
    pub storage_loads: Vec<ProxyStorageLoad>,
    pub dispatch_paths: Vec<ProxyDispatchPath>,
    pub coverage: AnalysisCoverage,
    pub evidence: Vec<Evidence>,
    pub diagnostics: Vec<ProxyExecutionDiagnostic>,
}

struct ProxyContextValidity {
    root_context: bool,
    code_observation: bool,
    observations_correlatable: bool,
}

/// Combines pinned EIP-1967 observations with a static bytecode/dataflow
/// reconstruction. This does not execute the proxy or prove runtime behavior.
pub fn analyze_proxy_execution(
    proxy: &DeployedContractObservation,
    targets: Option<&Eip1967TargetObservations>,
    fork: EvmFork,
) -> Result<ProxyExecutionAnalysis, ProxyExecutionError> {
    let observation_analysis = reconstruct_eip1967(proxy, targets);
    let graph = analyze_control_flow_hex(&proxy.account.runtime_bytecode, fork)?;
    let stack = analyze_stack(&graph);
    let storage_calls = analyze_storage_and_calls(&graph, &stack);
    let root_context_valid = has_valid_root_context(proxy);
    let code_existence_consistent = proxy.account.code_exists == !graph.blocks.is_empty();
    let runtime_code_hash = decoded_runtime_code_hash(&graph);
    let code_hash_consistent = proxy
        .account
        .runtime_bytecode_keccak256
        .as_deref()
        .is_none_or(|observed_hash| {
            normalize_hash(observed_hash).as_deref() == Some(runtime_code_hash.as_str())
        });
    let code_observation_consistent = code_existence_consistent && code_hash_consistent;
    let observations_correlatable = root_context_valid && code_observation_consistent;
    let bytecode_evidence = runtime_code_evidence(proxy, &runtime_code_hash);
    let mut evidence = observation_analysis.evidence.clone();
    evidence.push(bytecode_evidence.clone());
    let mut diagnostics = Vec::new();

    if !code_observation_consistent {
        diagnostics.push(ProxyExecutionDiagnostic {
            code: ProxyExecutionDiagnosticCode::RuntimeCodeObservationInconsistent,
            message: if !code_existence_consistent && proxy.account.code_exists {
                "The account observation reports code but the supplied runtime bytecode is empty."
                    .to_owned()
            } else if !code_existence_consistent {
                "Runtime bytecode is non-empty although the account observation reports no code."
                    .to_owned()
            } else {
                "The reported runtime bytecode Keccak-256 does not match the supplied bytecode."
                    .to_owned()
            },
            pc: None,
        });
    }
    if !root_context_valid {
        diagnostics.push(ProxyExecutionDiagnostic {
            code: ProxyExecutionDiagnosticCode::InconsistentProxyContext,
            message: "Proxy address, account address, or pinned block identity is invalid; on-chain slot values cannot be correlated with bytecode paths."
                .to_owned(),
            pc: None,
        });
    }
    if observation_analysis.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == crate::eip1967::ProxyDiagnosticCode::ConflictingProxySlots
    }) {
        diagnostics.push(ProxyExecutionDiagnostic {
            code: ProxyExecutionDiagnosticCode::ConflictingProxySlots,
            message: "Both EIP-1967 implementation and beacon slots are non-zero; bytecode evidence is retained without selecting a mechanism."
                .to_owned(),
            pc: None,
        });
    }
    if graph.blocks.is_empty() {
        diagnostics.push(ProxyExecutionDiagnostic {
            code: ProxyExecutionDiagnosticCode::RuntimeCodeUnavailable,
            message: "No non-empty runtime bytecode is available for proxy dispatch analysis."
                .to_owned(),
            pc: None,
        });
    }

    let mut dispatch_paths = build_dispatch_paths(
        proxy,
        &observation_analysis,
        &storage_calls,
        &bytecode_evidence.id,
        ProxyContextValidity {
            root_context: root_context_valid,
            code_observation: code_observation_consistent,
            observations_correlatable,
        },
        &mut evidence,
        &mut diagnostics,
    );
    if !dispatch_paths
        .iter()
        .any(|path| path.route == ProxyDispatchRoute::ImplementationSlotDelegateCall)
    {
        let implementation_slot_read = storage_calls.storage_opcodes.iter().any(|access| {
            access.operation == StorageOperation::Load
                && access.space == StorageSpace::Persistent
                && access
                    .resolved_slot
                    .is_some_and(|slot| is_eip1967_slot(slot, EIP1967_IMPLEMENTATION_SLOT))
                && access.reachability != BlockReachability::Unreachable
        });
        diagnostics.push(ProxyExecutionDiagnostic {
            code: if implementation_slot_read {
                ProxyExecutionDiagnosticCode::ImplementationSlotNotUsedByDelegateCall
            } else {
                ProxyExecutionDiagnosticCode::ImplementationSlotNotRead
            },
            message: if implementation_slot_read {
                "The implementation slot is read, but its loaded value was not linked to a DELEGATECALL target."
                    .to_owned()
            } else {
                "No statically reachable read of the EIP-1967 implementation slot was identified."
                    .to_owned()
            },
            pc: None,
        });
    }
    if dispatch_paths
        .iter()
        .any(|path| path.route == ProxyDispatchRoute::BeaconSlotCall)
    {
        diagnostics.push(ProxyExecutionDiagnostic {
            code: ProxyExecutionDiagnosticCode::BeaconDispatchUnresolved,
            message: "The beacon slot influences a call target, but the implementation() selector and a link from returned data to DELEGATECALL were not established."
                .to_owned(),
            pc: None,
        });
    }
    if dispatch_paths.iter().any(|path| {
        path.route == ProxyDispatchRoute::UnresolvedDelegateCall
            && path.status != ProxyDispatchStatus::Unreachable
    }) {
        diagnostics.push(ProxyExecutionDiagnostic {
            code: ProxyExecutionDiagnosticCode::DelegateCallTargetUnresolved,
            message: "A DELEGATECALL is present, but its target is not statically linked to a known storage load or constant address."
                .to_owned(),
            pc: None,
        });
    }
    if dispatch_paths.iter().any(|path| {
        path.status == ProxyDispatchStatus::Unresolved
            && storage_calls
                .calls
                .iter()
                .find(|call| call.pc == path.call_pc)
                .is_some_and(|call| call.reachability == BlockReachability::Unknown)
    }) {
        diagnostics.push(ProxyExecutionDiagnostic {
            code: ProxyExecutionDiagnosticCode::DynamicControlFlow,
            message: "Dynamic control flow prevents a concrete static path proof for one or more proxy calls."
                .to_owned(),
            pc: None,
        });
    }

    dispatch_paths.sort_by_key(|path| (path.call_pc, path.route as u8));
    let storage_loads = build_storage_loads(
        proxy,
        &observation_analysis,
        &storage_calls,
        &dispatch_paths,
        &bytecode_evidence.id,
        &mut evidence,
    );
    diagnostics.sort_by_key(|diagnostic| {
        (
            diagnostic.code as u8,
            diagnostic.pc,
            diagnostic.message.clone(),
        )
    });
    evidence.sort_by(|left, right| left.id.cmp(&right.id));
    evidence.dedup_by(|left, right| left.id == right.id);

    let mut coverage = observation_analysis.coverage.clone();
    let bytecode_status = if !proxy.account.code_exists && graph.blocks.is_empty() {
        CapabilityStatus::Unavailable
    } else if proxy.account.code_exists && !graph.blocks.is_empty() && root_context_valid {
        CapabilityStatus::Available
    } else {
        CapabilityStatus::Partial
    };
    coverage.entries.push(CoverageEntry {
        capability: Capability::BytecodeAnalysis,
        status: bytecode_status,
        detail: Some(
            "Fork-aware decoding, CFG and abstract stack propagation were applied to the supplied runtime bytecode."
                .to_owned(),
        ),
    });
    coverage.entries.push(CoverageEntry {
        capability: Capability::SymbolicExecution,
        status: CapabilityStatus::Unavailable,
        detail: Some(
            "No EVM execution or general symbolic execution is performed; unresolved paths remain explicit."
                .to_owned(),
        ),
    });

    Ok(ProxyExecutionAnalysis {
        observation_analysis,
        fork,
        storage_calls,
        storage_loads,
        dispatch_paths,
        coverage,
        evidence,
        diagnostics,
    })
}

fn build_dispatch_paths(
    proxy: &DeployedContractObservation,
    observations: &ProxyAnalysis,
    storage_calls: &StorageCallAnalysis,
    bytecode_evidence_id: &str,
    context_validity: ProxyContextValidity,
    evidence: &mut Vec<Evidence>,
    diagnostics: &mut Vec<ProxyExecutionDiagnostic>,
) -> Vec<ProxyDispatchPath> {
    let mut paths = Vec::new();
    for call in &storage_calls.calls {
        let target = call.target.as_ref().map(|target| target.value.clone());
        let storage_source = target.as_ref().and_then(storage_load_source);
        let route = match (call.kind, storage_source) {
            (CallKind::DelegateCall, Some((_, Some(slot), StorageSpace::Persistent)))
                if is_eip1967_slot(slot, EIP1967_IMPLEMENTATION_SLOT) =>
            {
                ProxyDispatchRoute::ImplementationSlotDelegateCall
            }
            (CallKind::DelegateCall, Some((_, Some(slot), StorageSpace::Persistent)))
                if is_eip1967_slot(slot, EIP1967_BEACON_SLOT) =>
            {
                ProxyDispatchRoute::BeaconSlotDelegateCall
            }
            (CallKind::DelegateCall, Some((_, Some(_), _))) => {
                ProxyDispatchRoute::OtherStorageSlotDelegateCall
            }
            (CallKind::DelegateCall, None)
                if target
                    .as_ref()
                    .is_some_and(|target| matches!(target, AbstractValue::Constant(_))) =>
            {
                ProxyDispatchRoute::ConstantDelegateCall
            }
            (CallKind::DelegateCall, None) => ProxyDispatchRoute::UnresolvedDelegateCall,
            (
                CallKind::StaticCall | CallKind::Call,
                Some((_, Some(slot), StorageSpace::Persistent)),
            ) if is_eip1967_slot(slot, EIP1967_BEACON_SLOT) => ProxyDispatchRoute::BeaconSlotCall,
            _ => continue,
        };
        let storage_slot = storage_source.and_then(|(_, slot, _)| slot);
        let storage_load_pc = storage_source.map(|(pc, _, _)| pc);
        let observed_target_address = context_validity
            .observations_correlatable
            .then(|| match route {
                ProxyDispatchRoute::ImplementationSlotDelegateCall => {
                    relationship_target(observations, ProxyRelationshipKind::Implementation)
                }
                ProxyDispatchRoute::BeaconSlotCall | ProxyDispatchRoute::BeaconSlotDelegateCall => {
                    relationship_target(observations, ProxyRelationshipKind::Beacon)
                }
                _ => None,
            })
            .flatten();
        let mut status = dispatch_status(
            route,
            call.reachability,
            context_validity.observations_correlatable,
            observations,
            observed_target_address.as_deref(),
        );
        if matches!(
            route,
            ProxyDispatchRoute::BeaconSlotCall | ProxyDispatchRoute::BeaconSlotDelegateCall
        ) {
            status = match call.reachability {
                BlockReachability::Unreachable => ProxyDispatchStatus::Unreachable,
                _ => ProxyDispatchStatus::Unresolved,
            };
        }
        let mut limitations = vec![
            "Static CFG and abstract dataflow establish a possible path, not runtime execution."
                .to_owned(),
        ];
        match route {
            ProxyDispatchRoute::BeaconSlotCall => limitations.push(
                "The call selector is not verified as implementation(), and returned data is not linked to DELEGATECALL."
                    .to_owned(),
            ),
            ProxyDispatchRoute::BeaconSlotDelegateCall => limitations.push(
                "A direct DELEGATECALL to the beacon slot does not establish standard beacon implementation dispatch."
                    .to_owned(),
            ),
            ProxyDispatchRoute::UnresolvedDelegateCall => limitations.push(
                "The DELEGATECALL target is unknown or not tied to a specific storage load."
                    .to_owned(),
            ),
            ProxyDispatchRoute::OtherStorageSlotDelegateCall => limitations.push(
                "The storage slot is not one of the EIP-1967 implementation or beacon slots."
                    .to_owned(),
            ),
            ProxyDispatchRoute::ConstantDelegateCall => limitations.push(
                "The target is constant in bytecode and is not linked to an EIP-1967 slot."
                    .to_owned(),
            ),
            ProxyDispatchRoute::ImplementationSlotDelegateCall => {}
        }
        if call.reachability == BlockReachability::Unknown {
            limitations
                .push("Dynamic control flow prevents a concrete static path proof.".to_owned());
        }
        if !context_validity.root_context {
            limitations.push(
                "The proxy observation context is inconsistent or lacks a valid pinned block."
                    .to_owned(),
            );
        }
        if !context_validity.code_observation {
            limitations.push(
                "The account code-existence flag and supplied runtime bytecode disagree; chain slot values cannot be correlated with these bytes."
                    .to_owned(),
            );
        }
        if route == ProxyDispatchRoute::ImplementationSlotDelegateCall
            && observations.relationships.iter().any(|relationship| {
                relationship.kind == ProxyRelationshipKind::Implementation
                    && relationship.status == ProxyRelationshipStatus::Conflicting
            })
        {
            limitations.push(
                "The EIP-1967 implementation and beacon observations conflict; the observed code path is reported without choosing between slot mechanisms."
                    .to_owned(),
            );
        }
        let mut evidence_refs = vec![bytecode_evidence_id.to_owned()];
        if let Some(slot) = storage_slot
            && let Some(slot_ref) = slot_evidence_ref(observations, slot)
        {
            evidence_refs.push(slot_ref);
        }
        let source_summary = format!(
            "{:?} path at call PC {} from storage load PC {:?} using slot {:?}.",
            route, call.pc, storage_load_pc, storage_slot
        );
        let analysis_evidence_id = format!(
            "proxy-dispatch:{}:{}:{}:{:?}",
            proxy.chain_id,
            proxy.block.hash.as_deref().unwrap_or_default(),
            call.pc,
            route
        );
        add_analysis_evidence(
            evidence,
            analysis_evidence_id.clone(),
            source_summary,
            Some(format!("pc:{}", call.pc)),
        );
        evidence_refs.push(analysis_evidence_id);
        evidence_refs.sort();
        evidence_refs.dedup();
        if call.reachability == BlockReachability::Unknown {
            diagnostics.push(ProxyExecutionDiagnostic {
                code: ProxyExecutionDiagnosticCode::DynamicControlFlow,
                message: format!(
                    "Call at PC {} is associated with a block whose reachability is unknown.",
                    call.pc
                ),
                pc: Some(call.pc),
            });
        }
        paths.push(ProxyDispatchPath {
            route,
            status,
            reachability: call.reachability,
            storage_load_pc,
            call_pc: call.pc,
            call_kind: call.kind,
            storage_slot,
            target,
            observed_target_address,
            confidence: if status == ProxyDispatchStatus::Candidate {
                Confidence::Medium
            } else {
                Confidence::Low
            },
            validation_status: if status == ProxyDispatchStatus::Candidate {
                ValidationStatus::PartiallyValidated
            } else {
                ValidationStatus::Inconclusive
            },
            evidence_refs,
            limitations,
        });
    }
    paths
}

fn dispatch_status(
    route: ProxyDispatchRoute,
    reachability: BlockReachability,
    observations_correlatable: bool,
    observations: &ProxyAnalysis,
    observed_target_address: Option<&str>,
) -> ProxyDispatchStatus {
    if reachability == BlockReachability::Unreachable {
        return ProxyDispatchStatus::Unreachable;
    }
    if reachability == BlockReachability::Unknown || !observations_correlatable {
        return ProxyDispatchStatus::Unresolved;
    }
    if route == ProxyDispatchRoute::UnresolvedDelegateCall {
        return ProxyDispatchStatus::Unresolved;
    }
    if matches!(
        route,
        ProxyDispatchRoute::OtherStorageSlotDelegateCall | ProxyDispatchRoute::ConstantDelegateCall
    ) {
        return ProxyDispatchStatus::Candidate;
    }
    if route == ProxyDispatchRoute::ImplementationSlotDelegateCall
        && let Some(relationship) = observations
            .relationships
            .iter()
            .find(|relationship| relationship.kind == ProxyRelationshipKind::Implementation)
    {
        if relationship.status == ProxyRelationshipStatus::Conflicting {
            return ProxyDispatchStatus::Conflicting;
        }
        if relationship.status == ProxyRelationshipStatus::NoEvidence {
            return ProxyDispatchStatus::NoEvidence;
        }
        if observed_target_address.is_some() {
            return ProxyDispatchStatus::Candidate;
        }
    }
    ProxyDispatchStatus::Unresolved
}

fn build_storage_loads(
    proxy: &DeployedContractObservation,
    observations: &ProxyAnalysis,
    analysis: &StorageCallAnalysis,
    paths: &[ProxyDispatchPath],
    bytecode_evidence_id: &str,
    evidence: &mut Vec<Evidence>,
) -> Vec<ProxyStorageLoad> {
    let mut loads = analysis
        .storage_opcodes
        .iter()
        .filter(|access| {
            access.operation == StorageOperation::Load && access.space == StorageSpace::Persistent
        })
        .map(|access| {
            let mut linked_call_pcs = paths
                .iter()
                .filter(|path| path.storage_load_pc == Some(access.pc))
                .map(|path| path.call_pc)
                .collect::<Vec<_>>();
            linked_call_pcs.sort_unstable();
            linked_call_pcs.dedup();
            let analysis_evidence_id = format!(
                "proxy-storage-load:{}:{}:{}",
                proxy.chain_id,
                proxy.block.hash.as_deref().unwrap_or_default(),
                access.pc
            );
            add_analysis_evidence(
                evidence,
                analysis_evidence_id.clone(),
                format!(
                    "Persistent SLOAD at PC {} uses slot {:?}.",
                    access.pc, access.slot
                ),
                Some(format!("pc:{}", access.pc)),
            );
            let mut evidence_refs = vec![bytecode_evidence_id.to_owned(), analysis_evidence_id];
            if let Some(slot) = access.resolved_slot
                && let Some(slot_ref) = slot_evidence_ref(observations, slot)
            {
                evidence_refs.push(slot_ref);
            }
            evidence_refs.sort();
            evidence_refs.dedup();
            ProxyStorageLoad {
                pc: access.pc,
                slot: access.slot.clone(),
                resolved_slot: access.resolved_slot,
                reachability: access.reachability,
                linked_call_pcs,
                evidence_refs,
            }
        })
        .collect::<Vec<_>>();
    loads.sort_by_key(|load| load.pc);
    loads
}

fn storage_load_source(
    value: &AbstractValue,
) -> Option<(usize, Option<crate::stack::EvmWord>, StorageSpace)> {
    match value {
        AbstractValue::Symbolic(SymbolicValue::StorageLoad { space, slot, pc }) => {
            Some((*pc, *slot, *space))
        }
        AbstractValue::Symbolic(SymbolicValue::AddressExtraction { value }) => {
            storage_load_source(value)
        }
        _ => None,
    }
}

fn relationship_target(analysis: &ProxyAnalysis, kind: ProxyRelationshipKind) -> Option<String> {
    analysis
        .relationships
        .iter()
        .find(|relationship| relationship.kind == kind)
        .and_then(|relationship| relationship.target_address.clone())
}

fn slot_evidence_ref(analysis: &ProxyAnalysis, slot: crate::stack::EvmWord) -> Option<String> {
    let slot = slot.to_hex();
    analysis
        .evidence
        .iter()
        .find(|evidence| {
            evidence.kind == EvidenceKind::ChainObservation
                && evidence.location.as_deref().is_some_and(|value| {
                    value.eq_ignore_ascii_case(EIP1967_IMPLEMENTATION_SLOT)
                        || value.eq_ignore_ascii_case(EIP1967_BEACON_SLOT)
                })
                && (slot.eq_ignore_ascii_case(EIP1967_IMPLEMENTATION_SLOT)
                    && evidence.location.as_deref() == Some(EIP1967_IMPLEMENTATION_SLOT)
                    || slot.eq_ignore_ascii_case(EIP1967_BEACON_SLOT)
                        && evidence.location.as_deref() == Some(EIP1967_BEACON_SLOT))
        })
        .map(|evidence| evidence.id.clone())
}

fn is_eip1967_slot(slot: crate::stack::EvmWord, expected: &str) -> bool {
    slot.to_hex().eq_ignore_ascii_case(expected)
}

fn has_valid_root_context(proxy: &DeployedContractObservation) -> bool {
    normalize_address(&proxy.address)
        .zip(normalize_address(&proxy.account.address))
        .is_some_and(|(address, account_address)| address == account_address)
        && proxy.block.number.is_some()
        && proxy
            .block
            .hash
            .as_deref()
            .is_some_and(|hash| normalize_hash(hash).is_some())
}

fn normalize_address(address: &str) -> Option<String> {
    let digits = address
        .strip_prefix("0x")
        .or_else(|| address.strip_prefix("0X"))?;
    (digits.len() == 40 && digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| format!("0x{}", digits.to_ascii_lowercase()))
}

fn normalize_hash(hash: &str) -> Option<String> {
    let digits = hash
        .strip_prefix("0x")
        .or_else(|| hash.strip_prefix("0X"))?;
    (digits.len() == 64 && digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| format!("0x{}", digits.to_ascii_lowercase()))
}

fn runtime_code_evidence(proxy: &DeployedContractObservation, code_hash: &str) -> Evidence {
    let id = format!(
        "runtime-bytecode:{}:{}:{}:{}",
        proxy.chain_id,
        proxy.block.hash.as_deref().unwrap_or_default(),
        proxy.account.address.to_ascii_lowercase(),
        code_hash
    );
    Evidence {
        id,
        kind: EvidenceKind::Bytecode,
        origin: EvidenceOrigin::Chain,
        summary: format!(
            "Runtime bytecode supplied for account observation {} in proxy record {}; decoded-byte Keccak-256 is {code_hash}.",
            proxy.account.address, proxy.address
        ),
        location: Some(proxy.account.code_rpc_method.clone()),
        data: Some(proxy.account.runtime_bytecode.clone()),
    }
}

fn decoded_runtime_code_hash(graph: &ControlFlowGraph) -> String {
    let bytes = graph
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
        .collect::<Vec<_>>();
    format!("0x{}", hex_lower(&Keccak256::digest(&bytes)))
}

fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(char::from(DIGITS[usize::from(byte >> 4)]));
        result.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    result
}

fn add_analysis_evidence(
    evidence: &mut Vec<Evidence>,
    id: String,
    summary: String,
    location: Option<String>,
) {
    evidence.push(Evidence {
        id,
        kind: EvidenceKind::AnalysisEngineOutput,
        origin: EvidenceOrigin::AnalysisEngine,
        summary,
        location,
        data: None,
    });
}

#[cfg(test)]
mod tests;
