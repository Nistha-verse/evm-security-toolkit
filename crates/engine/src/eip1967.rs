use std::collections::BTreeSet;

use evm_core::{
    AddressCodeObservation, AnalysisCoverage, BlockReference, Capability, CapabilityStatus,
    Confidence, DeployedContractObservation, EIP1967_ADMIN_SLOT, EIP1967_BEACON_SLOT,
    EIP1967_IMPLEMENTATION_SLOT, Eip1967TargetObservations, Evidence, EvidenceKind, EvidenceOrigin,
    ReadOnlyCallFailure, ReadOnlyCallObservation, ReadOnlyCallResult, StorageObservationOrigin,
    StorageSlotObservation, ValidationStatus,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyRelationshipKind {
    Implementation,
    Beacon,
    BeaconImplementation,
    Admin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyRelationshipStatus {
    Candidate,
    Observed,
    NoEvidence,
    Unresolved,
    Conflicting,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyRelationship {
    pub source_address: String,
    pub target_address: Option<String>,
    pub chain_id: u64,
    pub block: BlockReference,
    pub kind: ProxyRelationshipKind,
    pub status: ProxyRelationshipStatus,
    pub evidence_refs: Vec<String>,
    pub validation_status: ValidationStatus,
    pub confidence: Confidence,
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyDiagnosticCode {
    MissingSlotObservation,
    InvalidSlotObservation,
    ConflictingSlotObservations,
    ZeroAddressInSlot,
    TargetObservationMissing,
    TargetHasNoCode,
    BeaconHasNoCode,
    ConflictingTargetObservations,
    ConflictingBeaconCalls,
    ConflictingProxySlots,
    MissingBeaconCall,
    BeaconCallFailed,
    BeaconCallTimedOut,
    InvalidBeaconReturnData,
    InconsistentProxyObservation,
    InconsistentTargetObservation,
    TargetCodeObservationMissing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyDiagnostic {
    pub code: ProxyDiagnosticCode,
    pub message: String,
    pub relationship: Option<ProxyRelationshipKind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyAnalysis {
    pub source_address: String,
    pub chain_id: u64,
    pub block: BlockReference,
    pub coverage: AnalysisCoverage,
    pub relationships: Vec<ProxyRelationship>,
    pub evidence: Vec<Evidence>,
    pub diagnostics: Vec<ProxyDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SlotValue {
    Missing,
    Invalid(String),
    Conflict(Vec<String>),
    Value { raw: String, address: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelatedObservationStatus {
    Missing,
    Inconsistent,
    Conflicting,
    HasCode,
    NoCode,
}

struct RelatedObservationContext<'a> {
    targets: Option<&'a Eip1967TargetObservations>,
    context_valid: bool,
    block: &'a BlockReference,
    chain_id: u64,
}

/// Decodes a canonical 32-byte EIP-1967 address word.
///
/// The high 12 bytes must be zero; non-canonical words are rejected rather
/// than silently truncated. The zero address is returned distinctly.
pub fn decode_eip1967_address(value: &str) -> Result<String, String> {
    let word = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .ok_or_else(|| "storage word must have a 0x prefix".to_owned())?;
    if word.len() != 64 || !word.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("storage word must contain exactly 32 bytes of hexadecimal data".to_owned());
    }
    if word[..24].bytes().any(|byte| byte != b'0') {
        return Err("storage word has non-zero bits above the 20-byte address".to_owned());
    }
    Ok(format!("0x{}", word[24..].to_ascii_lowercase()))
}

/// Returns canonical, non-zero slot addresses that need code/call acquisition.
/// The returned order is stable and duplicate addresses are removed.
pub fn eip1967_target_addresses(proxy: &DeployedContractObservation) -> Vec<String> {
    let mut targets = BTreeSet::new();
    for (slot, origin) in [
        (
            EIP1967_IMPLEMENTATION_SLOT,
            StorageObservationOrigin::Erc1967ImplementationSlot,
        ),
        (
            EIP1967_BEACON_SLOT,
            StorageObservationOrigin::Erc1967BeaconSlot,
        ),
    ] {
        if let SlotValue::Value { address, .. } = read_slot(proxy, slot, origin)
            && !is_zero_address(&address)
        {
            targets.insert(address);
        }
    }
    targets.into_iter().collect()
}

/// Returns the canonical, non-zero beacon-slot address, if unambiguous.
pub fn eip1967_beacon_addresses(proxy: &DeployedContractObservation) -> Vec<String> {
    let SlotValue::Value { address, .. } = read_slot(
        proxy,
        EIP1967_BEACON_SLOT,
        StorageObservationOrigin::Erc1967BeaconSlot,
    ) else {
        return Vec::new();
    };
    if is_zero_address(&address) {
        Vec::new()
    } else {
        vec![address]
    }
}

/// Reconstructs evidence-backed EIP-1967 candidates without performing I/O.
///
/// Supplemental target observations must be produced from the same chain and
/// pinned block as `proxy`. Missing or contradictory data remains unresolved.
pub fn reconstruct_eip1967(
    proxy: &DeployedContractObservation,
    targets: Option<&Eip1967TargetObservations>,
) -> ProxyAnalysis {
    let mut evidence = Vec::new();
    let mut diagnostics = Vec::new();
    let mut relationships = Vec::new();

    let proxy_address =
        normalize_address(&proxy.address).unwrap_or_else(|| proxy.address.to_ascii_lowercase());
    if normalize_address(&proxy.account.address).as_deref() != Some(proxy_address.as_str()) {
        diagnostics.push(ProxyDiagnostic {
            code: ProxyDiagnosticCode::InconsistentProxyObservation,
            message:
                "The account observation address does not match the inspected contract address."
                    .to_owned(),
            relationship: None,
        });
    }

    let implementation_slot = read_slot(
        proxy,
        EIP1967_IMPLEMENTATION_SLOT,
        StorageObservationOrigin::Erc1967ImplementationSlot,
    );
    let beacon_slot = read_slot(
        proxy,
        EIP1967_BEACON_SLOT,
        StorageObservationOrigin::Erc1967BeaconSlot,
    );
    let admin_slot = read_slot(
        proxy,
        EIP1967_ADMIN_SLOT,
        StorageObservationOrigin::Erc1967AdminSlot,
    );

    let implementation_slot_address = slot_address(
        &implementation_slot,
        ProxyRelationshipKind::Implementation,
        &proxy_address,
        &mut evidence,
        &mut diagnostics,
    );
    let beacon_slot_address = slot_address(
        &beacon_slot,
        ProxyRelationshipKind::Beacon,
        &proxy_address,
        &mut evidence,
        &mut diagnostics,
    );
    let admin_slot_address = slot_address(
        &admin_slot,
        ProxyRelationshipKind::Admin,
        &proxy_address,
        &mut evidence,
        &mut diagnostics,
    );

    let root_identity_valid = normalize_address(&proxy.address)
        .zip(normalize_address(&proxy.account.address))
        .is_some_and(|(address, account_address)| address == account_address);
    let root_context_valid = root_identity_valid
        && proxy.block.number.is_some()
        && proxy
            .block
            .hash
            .as_deref()
            .is_some_and(|hash| normalize_hash(hash).is_some());
    let targets_context_valid = targets.is_some_and(|targets| {
        targets.chain_id == proxy.chain_id
            && same_block(&targets.block, &proxy.block)
            && root_context_valid
            && targets.address_code.iter().all(|observation| {
                observation.chain_id == proxy.chain_id
                    && same_block(&observation.block, &proxy.block)
            })
            && targets
                .beacon_implementation_calls
                .iter()
                .all(|observation| {
                    observation.chain_id == proxy.chain_id
                        && same_block(&observation.block, &proxy.block)
                })
    });
    let related_context = RelatedObservationContext {
        targets,
        context_valid: targets_context_valid,
        block: &proxy.block,
        chain_id: proxy.chain_id,
    };
    if targets.is_some() && !targets_context_valid {
        diagnostics.push(ProxyDiagnostic {
            code: ProxyDiagnosticCode::InconsistentTargetObservation,
            message: "Related-account observations do not all match the proxy chain, block number, and block hash; they were not used."
                .to_owned(),
            relationship: None,
        });
    }
    if !root_context_valid {
        diagnostics.push(ProxyDiagnostic {
            code: ProxyDiagnosticCode::InconsistentProxyObservation,
            message: "The proxy observation is missing a pinned block number or valid block hash."
                .to_owned(),
            relationship: None,
        });
    }

    let implementation_is_set = implementation_slot_address
        .as_deref()
        .is_some_and(|address| !is_zero_address(address));
    let beacon_is_set = beacon_slot_address
        .as_deref()
        .is_some_and(|address| !is_zero_address(address));
    let conflicting_mechanisms = implementation_is_set && beacon_is_set;
    if conflicting_mechanisms {
        diagnostics.push(ProxyDiagnostic {
            code: ProxyDiagnosticCode::ConflictingProxySlots,
            message: "Both the EIP-1967 implementation and beacon slots contain non-zero addresses; neither mechanism was selected."
                .to_owned(),
            relationship: None,
        });
    }

    let implementation_code = implementation_slot_address
        .as_deref()
        .filter(|address| !is_zero_address(address))
        .map(|address| {
            related_code_status(
                &related_context,
                address,
                &mut evidence,
                &mut diagnostics,
                ProxyRelationshipKind::Implementation,
            )
        });
    relationships.push(slot_relationship(
        proxy,
        ProxyRelationshipKind::Implementation,
        &implementation_slot,
        implementation_slot_address.as_deref(),
        implementation_code,
        conflicting_mechanisms,
        &evidence,
    ));

    let beacon_code = beacon_slot_address
        .as_deref()
        .filter(|address| !is_zero_address(address))
        .map(|address| {
            related_code_status(
                &related_context,
                address,
                &mut evidence,
                &mut diagnostics,
                ProxyRelationshipKind::Beacon,
            )
        });
    relationships.push(slot_relationship(
        proxy,
        ProxyRelationshipKind::Beacon,
        &beacon_slot,
        beacon_slot_address.as_deref(),
        beacon_code,
        conflicting_mechanisms,
        &evidence,
    ));

    if let Some(beacon) = beacon_slot_address
        .as_deref()
        .filter(|address| !is_zero_address(address))
    {
        let beacon_call = if targets_context_valid {
            match targets.and_then(|targets| {
                unique_call_observation(targets, beacon, &proxy.block, proxy.chain_id)
            }) {
                Some(Ok(call)) => Some(call),
                Some(Err(())) => {
                    diagnostics.push(ProxyDiagnostic {
                        code: ProxyDiagnosticCode::ConflictingBeaconCalls,
                        message: format!(
                            "Conflicting implementation() call observations were supplied for beacon {beacon}."
                        ),
                        relationship: Some(ProxyRelationshipKind::BeaconImplementation),
                    });
                    None
                }
                None => None,
            }
        } else {
            None
        };
        let mut call_evidence = Vec::new();
        if beacon_code == Some(RelatedObservationStatus::HasCode)
            && targets_context_valid
            && let Some(targets) = targets
        {
            for call in targets
                .beacon_implementation_calls
                .iter()
                .filter(|call| normalize_address(&call.to).as_deref() == Some(beacon))
                .filter(|call| {
                    call.chain_id == proxy.chain_id && same_block(&call.block, &proxy.block)
                })
            {
                let id = record_call_evidence(proxy, call, &mut evidence);
                if !call_evidence.contains(&id) {
                    call_evidence.push(id);
                }
            }
        }
        let (implementation, resolved_call_evidence, call_status) = if beacon_code
            == Some(RelatedObservationStatus::HasCode)
        {
            resolve_beacon_call(proxy, beacon, beacon_call, &mut evidence, &mut diagnostics)
        } else {
            let (code, message) = match beacon_code {
                Some(RelatedObservationStatus::NoCode) => (
                    ProxyDiagnosticCode::BeaconHasNoCode,
                    format!(
                        "Beacon {beacon} has no code at the pinned block; implementation() was not called."
                    ),
                ),
                Some(RelatedObservationStatus::Conflicting) => (
                    ProxyDiagnosticCode::ConflictingTargetObservations,
                    format!(
                        "Conflicting code observations for beacon {beacon} prevent a beacon call."
                    ),
                ),
                _ => (
                    ProxyDiagnosticCode::TargetObservationMissing,
                    format!(
                        "Beacon {beacon} code was not established at the pinned block; implementation() was not called."
                    ),
                ),
            };
            diagnostics.push(ProxyDiagnostic {
                code,
                message,
                relationship: Some(ProxyRelationshipKind::BeaconImplementation),
            });
            (None, Vec::new(), CallStatus::Failed)
        };
        for id in resolved_call_evidence {
            if !call_evidence.contains(&id) {
                call_evidence.push(id);
            }
        }
        let implementation_status = implementation.as_deref().map(|address| {
            related_code_status(
                &related_context,
                address,
                &mut evidence,
                &mut diagnostics,
                ProxyRelationshipKind::BeaconImplementation,
            )
        });
        if let Some(address) = implementation.as_deref() {
            for code_evidence_id in code_evidence_ids(proxy, address, &evidence) {
                if !call_evidence.contains(&code_evidence_id) {
                    call_evidence.push(code_evidence_id);
                }
            }
        }
        call_evidence.sort();
        let (status, validation_status, confidence, target_address) =
            match (call_status, implementation_status) {
                (CallStatus::Valid, Some(RelatedObservationStatus::HasCode)) => (
                    ProxyRelationshipStatus::Candidate,
                    ValidationStatus::PartiallyValidated,
                    Confidence::Medium,
                    implementation.clone(),
                ),
                (CallStatus::Valid, Some(RelatedObservationStatus::NoCode)) => (
                    ProxyRelationshipStatus::Unresolved,
                    ValidationStatus::Inconclusive,
                    Confidence::Medium,
                    implementation.clone(),
                ),
                (CallStatus::Valid, Some(_)) | (CallStatus::Valid, None) => (
                    ProxyRelationshipStatus::Unresolved,
                    ValidationStatus::Inconclusive,
                    Confidence::Low,
                    implementation.clone(),
                ),
                (CallStatus::Failed, _) => (
                    ProxyRelationshipStatus::Unresolved,
                    ValidationStatus::Inconclusive,
                    Confidence::Low,
                    None,
                ),
            };
        relationships.push(ProxyRelationship {
            source_address: beacon.to_owned(),
            target_address,
            chain_id: proxy.chain_id,
            block: proxy.block.clone(),
            kind: ProxyRelationshipKind::BeaconImplementation,
            status,
            evidence_refs: call_evidence,
            validation_status,
            confidence,
            diagnostics: diagnostics
                .iter()
                .filter(|diagnostic| {
                    diagnostic.relationship == Some(ProxyRelationshipKind::BeaconImplementation)
                })
                .map(|diagnostic| diagnostic.message.clone())
                .collect(),
        });
    }

    relationships.push(slot_relationship(
        proxy,
        ProxyRelationshipKind::Admin,
        &admin_slot,
        admin_slot_address.as_deref(),
        None,
        false,
        &evidence,
    ));
    if let Some(admin) = admin_slot_address.as_deref()
        && !is_zero_address(admin)
        && let Some(relationship) = relationships.last_mut()
    {
        if root_context_valid {
            relationship.status = ProxyRelationshipStatus::Observed;
            relationship.validation_status = ValidationStatus::Unvalidated;
            relationship.confidence = Confidence::High;
            relationship.diagnostics.push(
                "The admin slot value is observed; this does not establish upgrade authority."
                    .to_owned(),
            );
        } else {
            relationship.status = ProxyRelationshipStatus::Unresolved;
            relationship.validation_status = ValidationStatus::Inconclusive;
            relationship.confidence = Confidence::Low;
            relationship.diagnostics.push(
                "The admin slot value cannot be attributed to the requested contract because its observation context is inconsistent or unpinned."
                    .to_owned(),
            );
        }
    }

    relationships.sort_by_key(|relationship| {
        (
            relationship.kind as u8,
            relationship.source_address.clone(),
            relationship.target_address.clone(),
        )
    });
    evidence.sort_by(|left, right| left.id.cmp(&right.id));
    diagnostics.sort_by_key(|diagnostic| {
        (
            diagnostic.code as u8,
            diagnostic.relationship.map(|kind| kind as u8),
            diagnostic.message.clone(),
        )
    });

    let complete_slots = [&implementation_slot, &beacon_slot, &admin_slot]
        .iter()
        .all(|slot| matches!(slot, SlotValue::Value { .. }));
    let targets_needed = implementation_is_set || beacon_is_set;
    let target_data_complete = !targets_needed
        || (targets_context_valid
            && targets.is_some_and(|target_observations| {
                target_observations.address_code.iter().all(|observation| {
                    observation.chain_id == proxy.chain_id
                        && same_block(&observation.block, &proxy.block)
                })
            }));
    let coverage_incomplete = diagnostics.iter().any(|diagnostic| {
        !matches!(
            diagnostic.code,
            ProxyDiagnosticCode::ZeroAddressInSlot | ProxyDiagnosticCode::TargetHasNoCode
        )
    });
    let coverage = AnalysisCoverage {
        entries: vec![evm_core::CoverageEntry {
            capability: Capability::ChainData,
            status: if complete_slots && target_data_complete && !coverage_incomplete {
                CapabilityStatus::Available
            } else {
                CapabilityStatus::Partial
            },
            detail: Some(
                "EIP-1967 storage, related code, and beacon call observations are evaluated only at the recorded block."
                    .to_owned(),
            ),
        }],
    };

    ProxyAnalysis {
        source_address: proxy_address,
        chain_id: proxy.chain_id,
        block: proxy.block.clone(),
        coverage,
        relationships,
        evidence,
        diagnostics,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallStatus {
    Valid,
    Failed,
}

fn slot_address(
    slot: &SlotValue,
    kind: ProxyRelationshipKind,
    source: &str,
    evidence: &mut Vec<Evidence>,
    diagnostics: &mut Vec<ProxyDiagnostic>,
) -> Option<String> {
    match slot {
        SlotValue::Value { raw, address } => {
            add_evidence(
                evidence,
                format!("slot:{source}:{}:{raw}", kind as u8),
                EvidenceKind::ChainObservation,
                format!("Observed raw EIP-1967 slot value {raw}."),
                Some(match kind {
                    ProxyRelationshipKind::Implementation => EIP1967_IMPLEMENTATION_SLOT.to_owned(),
                    ProxyRelationshipKind::Beacon => EIP1967_BEACON_SLOT.to_owned(),
                    ProxyRelationshipKind::Admin => EIP1967_ADMIN_SLOT.to_owned(),
                    ProxyRelationshipKind::BeaconImplementation => String::new(),
                }),
                Some(raw.clone()),
            );
            if is_zero_address(address) {
                diagnostics.push(ProxyDiagnostic {
                    code: ProxyDiagnosticCode::ZeroAddressInSlot,
                    message: "The EIP-1967 slot contains the zero address; it provides no target evidence."
                        .to_owned(),
                    relationship: Some(kind),
                });
            }
            Some(address.clone())
        }
        SlotValue::Missing => {
            diagnostics.push(ProxyDiagnostic {
                code: ProxyDiagnosticCode::MissingSlotObservation,
                message: format!(
                    "No observation was supplied for the EIP-1967 {} slot; its value is unknown.",
                    kind_name(kind)
                ),
                relationship: Some(kind),
            });
            None
        }
        SlotValue::Invalid(reason) => {
            diagnostics.push(ProxyDiagnostic {
                code: ProxyDiagnosticCode::InvalidSlotObservation,
                message: format!(
                    "The EIP-1967 {} slot observation is invalid: {reason}.",
                    kind_name(kind)
                ),
                relationship: Some(kind),
            });
            None
        }
        SlotValue::Conflict(values) => {
            diagnostics.push(ProxyDiagnostic {
                code: ProxyDiagnosticCode::ConflictingSlotObservations,
                message: format!(
                    "Conflicting values were supplied for the EIP-1967 {} slot: {}.",
                    kind_name(kind),
                    values.join(", ")
                ),
                relationship: Some(kind),
            });
            None
        }
    }
}

fn slot_relationship(
    proxy: &DeployedContractObservation,
    kind: ProxyRelationshipKind,
    slot: &SlotValue,
    target: Option<&str>,
    target_status: Option<RelatedObservationStatus>,
    mechanisms_conflict: bool,
    evidence: &[Evidence],
) -> ProxyRelationship {
    let mut slot_evidence: Vec<String> = evidence
        .iter()
        .filter(|item| {
            item.location
                .as_deref()
                .is_some_and(|location| location == slot_key_for_kind(kind))
        })
        .map(|item| item.id.clone())
        .collect();
    if let Some(target) = target {
        slot_evidence.extend(code_evidence_ids(proxy, target, evidence));
    }
    slot_evidence.sort();
    slot_evidence.dedup();
    let (status, validation_status, confidence, relationship_diagnostics) = match slot {
        SlotValue::Missing | SlotValue::Invalid(_) => (
            ProxyRelationshipStatus::Unresolved,
            ValidationStatus::Inconclusive,
            Confidence::Low,
            vec!["The slot value could not be established.".to_owned()],
        ),
        SlotValue::Conflict(_) => (
            ProxyRelationshipStatus::Conflicting,
            ValidationStatus::Inconclusive,
            Confidence::Low,
            vec!["Conflicting values were supplied for this EIP-1967 slot.".to_owned()],
        ),
        SlotValue::Value { .. } if target.is_some_and(is_zero_address) => (
            ProxyRelationshipStatus::NoEvidence,
            ValidationStatus::Inconclusive,
            Confidence::High,
            vec!["Zero slot value is not evidence of a target relationship.".to_owned()],
        ),
        SlotValue::Value { .. } if kind == ProxyRelationshipKind::Admin => (
            ProxyRelationshipStatus::Observed,
            ValidationStatus::Unvalidated,
            Confidence::High,
            vec!["Observed admin-slot address; upgrade authority has not been established."
                .to_owned()],
        ),
        SlotValue::Value { .. } if mechanisms_conflict => (
            ProxyRelationshipStatus::Conflicting,
            ValidationStatus::Inconclusive,
            Confidence::Medium,
            vec!["Implementation and beacon slots are both non-zero; the active mechanism is unknown."
                .to_owned()],
        ),
        SlotValue::Value { .. } => match target_status {
            Some(RelatedObservationStatus::HasCode) => (
                ProxyRelationshipStatus::Candidate,
                ValidationStatus::PartiallyValidated,
                Confidence::Medium,
                vec!["Slot target has code at the pinned block; proxy dispatch behavior is not established."
                    .to_owned()],
            ),
            Some(RelatedObservationStatus::NoCode) => (
                ProxyRelationshipStatus::Unresolved,
                ValidationStatus::Inconclusive,
                Confidence::Medium,
                vec!["The slot target has no deployed code at the pinned block.".to_owned()],
            ),
            Some(RelatedObservationStatus::Conflicting) => (
                ProxyRelationshipStatus::Conflicting,
                ValidationStatus::Inconclusive,
                Confidence::Low,
                vec!["Conflicting target code observations were supplied.".to_owned()],
            ),
            Some(RelatedObservationStatus::Missing | RelatedObservationStatus::Inconsistent)
            | None => (
                ProxyRelationshipStatus::Unresolved,
                ValidationStatus::Inconclusive,
                Confidence::Low,
                vec!["Target code was not established at the pinned block.".to_owned()],
            ),
        },
    };
    ProxyRelationship {
        source_address: normalize_address(&proxy.address)
            .unwrap_or_else(|| proxy.address.to_ascii_lowercase()),
        target_address: target.map(str::to_owned),
        chain_id: proxy.chain_id,
        block: proxy.block.clone(),
        kind,
        status,
        evidence_refs: slot_evidence,
        validation_status,
        confidence,
        diagnostics: relationship_diagnostics,
    }
}

fn related_code_status(
    context: &RelatedObservationContext<'_>,
    address: &str,
    evidence: &mut Vec<Evidence>,
    diagnostics: &mut Vec<ProxyDiagnostic>,
    kind: ProxyRelationshipKind,
) -> RelatedObservationStatus {
    if !context.context_valid {
        diagnostics.push(ProxyDiagnostic {
            code: ProxyDiagnosticCode::InconsistentTargetObservation,
            message: "Related code observations are missing or pinned to another chain or block."
                .to_owned(),
            relationship: Some(kind),
        });
        return RelatedObservationStatus::Inconsistent;
    }
    let Some(targets) = context.targets else {
        diagnostics.push(ProxyDiagnostic {
            code: ProxyDiagnosticCode::TargetObservationMissing,
            message: "No related-account code observations were supplied.".to_owned(),
            relationship: Some(kind),
        });
        return RelatedObservationStatus::Missing;
    };
    let matches: Vec<_> = targets
        .address_code
        .iter()
        .filter(|observation| normalize_address(&observation.address).as_deref() == Some(address))
        .filter(|observation| {
            observation.chain_id == context.chain_id
                && same_block(&observation.block, context.block)
        })
        .collect();
    if matches.is_empty() {
        diagnostics.push(ProxyDiagnostic {
            code: ProxyDiagnosticCode::TargetCodeObservationMissing,
            message: format!("No code observation was supplied for related address {address}."),
            relationship: Some(kind),
        });
        return RelatedObservationStatus::Missing;
    }
    for observation in &matches {
        record_code_evidence(context.chain_id, context.block, observation, evidence);
    }
    let first = matches[0];
    if matches.iter().skip(1).any(|observation| {
        observation.code_exists != first.code_exists
            || observation.runtime_bytecode != first.runtime_bytecode
            || observation.runtime_bytecode_keccak256 != first.runtime_bytecode_keccak256
    }) {
        diagnostics.push(ProxyDiagnostic {
            code: ProxyDiagnosticCode::ConflictingTargetObservations,
            message: format!("Conflicting code observations were supplied for {address}."),
            relationship: Some(kind),
        });
        return RelatedObservationStatus::Conflicting;
    }
    let Some(observed_code_exists) = code_presence(&first.runtime_bytecode) else {
        diagnostics.push(ProxyDiagnostic {
            code: ProxyDiagnosticCode::InconsistentTargetObservation,
            message: format!("Code observation for {address} contains malformed bytecode data."),
            relationship: Some(kind),
        });
        return RelatedObservationStatus::Inconsistent;
    };
    if observed_code_exists != first.code_exists {
        diagnostics.push(ProxyDiagnostic {
            code: ProxyDiagnosticCode::InconsistentTargetObservation,
            message: format!(
                "Code-existence flag and bytecode disagree for related address {address}."
            ),
            relationship: Some(kind),
        });
        return RelatedObservationStatus::Inconsistent;
    }
    if first.code_exists {
        RelatedObservationStatus::HasCode
    } else {
        diagnostics.push(ProxyDiagnostic {
            code: ProxyDiagnosticCode::TargetHasNoCode,
            message: format!("Related address {address} has no deployed code at the pinned block."),
            relationship: Some(kind),
        });
        RelatedObservationStatus::NoCode
    }
}

fn resolve_beacon_call(
    proxy: &DeployedContractObservation,
    beacon: &str,
    call: Option<&ReadOnlyCallObservation>,
    evidence: &mut Vec<Evidence>,
    diagnostics: &mut Vec<ProxyDiagnostic>,
) -> (Option<String>, Vec<String>, CallStatus) {
    let Some(call) = call else {
        diagnostics.push(ProxyDiagnostic {
            code: ProxyDiagnosticCode::MissingBeaconCall,
            message: format!(
                "No pinned implementation() call observation was supplied for beacon {beacon}."
            ),
            relationship: Some(ProxyRelationshipKind::BeaconImplementation),
        });
        return (None, Vec::new(), CallStatus::Failed);
    };
    let evidence_id = record_call_evidence(proxy, call, evidence);
    let evidence_refs = vec![evidence_id.clone()];
    let (data, input) = match &call.result {
        ReadOnlyCallResult::Returned { return_data } => (return_data, &call.input),
        ReadOnlyCallResult::Failed {
            reason: ReadOnlyCallFailure::TimedOut,
        } => {
            diagnostics.push(ProxyDiagnostic {
                code: ProxyDiagnosticCode::BeaconCallTimedOut,
                message: format!("The pinned implementation() call to beacon {beacon} timed out."),
                relationship: Some(ProxyRelationshipKind::BeaconImplementation),
            });
            return (None, evidence_refs, CallStatus::Failed);
        }
        ReadOnlyCallResult::Failed {
            reason: ReadOnlyCallFailure::RpcOrExecutionError,
        } => {
            diagnostics.push(ProxyDiagnostic {
                code: ProxyDiagnosticCode::BeaconCallFailed,
                message: format!("The pinned implementation() call to beacon {beacon} failed."),
                relationship: Some(ProxyRelationshipKind::BeaconImplementation),
            });
            return (None, evidence_refs, CallStatus::Failed);
        }
    };
    if call.chain_id != proxy.chain_id
        || !same_block(&call.block, &proxy.block)
        || normalize_address(&call.to).as_deref() != Some(beacon)
    {
        diagnostics.push(ProxyDiagnostic {
            code: ProxyDiagnosticCode::InconsistentTargetObservation,
            message: "Beacon call target, chain, or block does not match the expected observation."
                .to_owned(),
            relationship: Some(ProxyRelationshipKind::BeaconImplementation),
        });
        return (None, evidence_refs, CallStatus::Failed);
    }
    if !input.eq_ignore_ascii_case("0x5c60da1b") {
        diagnostics.push(ProxyDiagnostic {
            code: ProxyDiagnosticCode::InvalidBeaconReturnData,
            message: "The call observation is not for implementation().".to_owned(),
            relationship: Some(ProxyRelationshipKind::BeaconImplementation),
        });
        return (None, evidence_refs, CallStatus::Failed);
    }
    match decode_eip1967_address(data) {
        Ok(address) if !is_zero_address(&address) => {
            (Some(address), evidence_refs, CallStatus::Valid)
        }
        _ => {
            diagnostics.push(ProxyDiagnostic {
                code: ProxyDiagnosticCode::InvalidBeaconReturnData,
                message: "Beacon implementation() returned an invalid or zero address word."
                    .to_owned(),
                relationship: Some(ProxyRelationshipKind::BeaconImplementation),
            });
            (None, evidence_refs, CallStatus::Failed)
        }
    }
}

fn unique_call_observation<'a>(
    targets: &'a Eip1967TargetObservations,
    beacon: &str,
    block: &BlockReference,
    chain_id: u64,
) -> Option<Result<&'a ReadOnlyCallObservation, ()>> {
    let calls: Vec<_> = targets
        .beacon_implementation_calls
        .iter()
        .filter(|call| normalize_address(&call.to).as_deref() == Some(beacon))
        .filter(|call| call.chain_id == chain_id && same_block(&call.block, block))
        .collect();
    let first = *calls.first()?;
    Some(if calls.iter().skip(1).all(|call| call == &first) {
        Ok(first)
    } else {
        Err(())
    })
}

fn read_slot(
    proxy: &DeployedContractObservation,
    expected_slot: &str,
    expected_origin: StorageObservationOrigin,
) -> SlotValue {
    let candidates: Vec<&StorageSlotObservation> = proxy
        .storage
        .iter()
        .filter(|observation| {
            observation.slot.eq_ignore_ascii_case(expected_slot)
                || observation.origin == expected_origin
        })
        .collect();
    if candidates.is_empty() {
        return SlotValue::Missing;
    }
    let mut values = BTreeSet::new();
    for candidate in candidates {
        if !candidate.slot.eq_ignore_ascii_case(expected_slot) {
            return SlotValue::Invalid("slot key does not match its EIP-1967 role".to_owned());
        }
        let address = match decode_eip1967_address(&candidate.value) {
            Ok(address) => address,
            Err(error) => return SlotValue::Invalid(error),
        };
        values.insert((candidate.value.to_ascii_lowercase(), address));
    }
    if values.len() > 1 {
        return SlotValue::Conflict(values.into_iter().map(|(value, _)| value).collect());
    }
    let Some((raw, address)) = values.into_iter().next() else {
        return SlotValue::Missing;
    };
    SlotValue::Value { raw, address }
}

fn add_evidence(
    evidence: &mut Vec<Evidence>,
    id: String,
    kind: EvidenceKind,
    summary: String,
    location: Option<String>,
    data: Option<String>,
) {
    if evidence.iter().any(|item| item.id == id) {
        return;
    }
    evidence.push(Evidence {
        id,
        kind,
        origin: EvidenceOrigin::Chain,
        summary,
        location,
        data,
    });
}

fn code_evidence_ids(
    proxy: &DeployedContractObservation,
    address: &str,
    evidence: &[Evidence],
) -> Vec<String> {
    let prefix = format!(
        "code:{}:{}:{address}:",
        proxy.chain_id,
        proxy.block.hash.as_deref().unwrap_or_default()
    );
    evidence
        .iter()
        .filter(|item| item.id.starts_with(&prefix))
        .map(|item| item.id.clone())
        .collect()
}

fn record_code_evidence(
    chain_id: u64,
    block: &BlockReference,
    observation: &AddressCodeObservation,
    evidence: &mut Vec<Evidence>,
) -> String {
    let id = format!(
        "code:{chain_id}:{}:{}:{}:{}",
        block.hash.as_deref().unwrap_or_default(),
        observation.address.to_ascii_lowercase(),
        observation.code_exists,
        observation.runtime_bytecode
    );
    add_evidence(
        evidence,
        id.clone(),
        EvidenceKind::ChainObservation,
        format!(
            "Pinned eth_getCode observation for {}: code {}.",
            observation.address,
            if observation.code_exists {
                "exists"
            } else {
                "is empty"
            }
        ),
        Some("eth_getCode".to_owned()),
        Some(observation.runtime_bytecode.clone()),
    );
    id
}

fn record_call_evidence(
    proxy: &DeployedContractObservation,
    call: &ReadOnlyCallObservation,
    evidence: &mut Vec<Evidence>,
) -> String {
    let result_data = match &call.result {
        ReadOnlyCallResult::Returned { return_data } => return_data.clone(),
        ReadOnlyCallResult::Failed { reason } => format!("failed:{reason:?}"),
    };
    let id = format!(
        "call:{}:{}:{}:{}:{}:{}",
        proxy.chain_id,
        proxy.block.hash.as_deref().unwrap_or_default(),
        call.to.to_ascii_lowercase(),
        call.rpc_method,
        call.input.to_ascii_lowercase(),
        result_data
    );
    add_evidence(
        evidence,
        id.clone(),
        EvidenceKind::ChainObservation,
        format!(
            "Pinned {} observation for beacon {}.",
            call.rpc_method, call.to
        ),
        Some(call.input.to_ascii_lowercase()),
        Some(result_data),
    );
    id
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

fn code_presence(bytecode: &str) -> Option<bool> {
    let digits = bytecode
        .strip_prefix("0x")
        .or_else(|| bytecode.strip_prefix("0X"))?;
    (digits.len() % 2 == 0 && digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then_some(!digits.is_empty())
}

fn same_block(left: &BlockReference, right: &BlockReference) -> bool {
    left.number == right.number
        && left.hash.as_deref().and_then(normalize_hash)
            == right.hash.as_deref().and_then(normalize_hash)
        && left.hash.as_deref().and_then(normalize_hash).is_some()
}

fn is_zero_address(address: &str) -> bool {
    address == "0x0000000000000000000000000000000000000000"
}

fn kind_name(kind: ProxyRelationshipKind) -> &'static str {
    match kind {
        ProxyRelationshipKind::Implementation => "implementation",
        ProxyRelationshipKind::Beacon => "beacon",
        ProxyRelationshipKind::BeaconImplementation => "beacon implementation",
        ProxyRelationshipKind::Admin => "admin",
    }
}

fn slot_key_for_kind(kind: ProxyRelationshipKind) -> &'static str {
    match kind {
        ProxyRelationshipKind::Implementation => EIP1967_IMPLEMENTATION_SLOT,
        ProxyRelationshipKind::Beacon => EIP1967_BEACON_SLOT,
        ProxyRelationshipKind::Admin => EIP1967_ADMIN_SLOT,
        ProxyRelationshipKind::BeaconImplementation => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use evm_core::{
        AccountExistence, AccountObservation, AddressCodeObservation, EIP1967_ADMIN_SLOT,
        EIP1967_BEACON_SLOT, EIP1967_IMPLEMENTATION_SLOT, Eip1967TargetObservations,
        ReadOnlyCallFailure, ReadOnlyCallObservation, ReadOnlyCallResult, StorageSlotObservation,
    };

    const BLOCK_HASH: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const PROXY: &str = "0x0000000000000000000000000000000000000010";
    const IMPLEMENTATION: &str = "0x0000000000000000000000000000000000000020";
    const BEACON: &str = "0x0000000000000000000000000000000000000030";
    const ADMIN: &str = "0x0000000000000000000000000000000000000040";
    const ZERO: &str = "0x0000000000000000000000000000000000000000";

    fn word(address: &str) -> String {
        format!("0x{:0>64}", address.trim_start_matches("0x"))
    }

    fn base_observation() -> DeployedContractObservation {
        DeployedContractObservation {
            chain_id: 1,
            address: PROXY.to_owned(),
            block: BlockReference {
                number: Some(100),
                hash: Some(BLOCK_HASH.to_owned()),
            },
            account: AccountObservation {
                address: PROXY.to_owned(),
                balance_wei: "0".to_owned(),
                nonce: 1,
                runtime_bytecode: "0x6000".to_owned(),
                runtime_bytecode_keccak256: None,
                code_exists: true,
                existence: AccountExistence::ConfirmedByObservedState,
                balance_rpc_method: "eth_getBalance".to_owned(),
                nonce_rpc_method: "eth_getTransactionCount".to_owned(),
                code_rpc_method: "eth_getCode".to_owned(),
            },
            storage: vec![
                slot_observation(
                    EIP1967_IMPLEMENTATION_SLOT,
                    &word(IMPLEMENTATION),
                    StorageObservationOrigin::Erc1967ImplementationSlot,
                ),
                slot_observation(
                    EIP1967_BEACON_SLOT,
                    &word(ZERO),
                    StorageObservationOrigin::Erc1967BeaconSlot,
                ),
                slot_observation(
                    EIP1967_ADMIN_SLOT,
                    &word(ADMIN),
                    StorageObservationOrigin::Erc1967AdminSlot,
                ),
            ],
        }
    }

    fn slot_observation(
        slot: &str,
        value: &str,
        origin: StorageObservationOrigin,
    ) -> StorageSlotObservation {
        StorageSlotObservation {
            slot: slot.to_owned(),
            value: value.to_owned(),
            origin,
            rpc_method: "eth_getStorageAt".to_owned(),
        }
    }

    fn target_observations(
        proxy: &DeployedContractObservation,
        addresses: &[(&str, bool)],
    ) -> Eip1967TargetObservations {
        Eip1967TargetObservations {
            chain_id: proxy.chain_id,
            block: proxy.block.clone(),
            address_code: addresses
                .iter()
                .map(|(address, code_exists)| AddressCodeObservation {
                    chain_id: proxy.chain_id,
                    address: (*address).to_owned(),
                    block: proxy.block.clone(),
                    runtime_bytecode: if *code_exists {
                        "0x6000".to_owned()
                    } else {
                        "0x".to_owned()
                    },
                    runtime_bytecode_keccak256: None,
                    code_exists: *code_exists,
                    rpc_method: "eth_getCode".to_owned(),
                })
                .collect(),
            beacon_implementation_calls: Vec::new(),
        }
    }

    fn beacon_call(
        proxy: &DeployedContractObservation,
        result: ReadOnlyCallResult,
    ) -> ReadOnlyCallObservation {
        ReadOnlyCallObservation {
            chain_id: proxy.chain_id,
            to: BEACON.to_owned(),
            block: proxy.block.clone(),
            input: "0x5c60da1b".to_owned(),
            result,
            rpc_method: "eth_call".to_owned(),
        }
    }

    fn relationship(analysis: &ProxyAnalysis, kind: ProxyRelationshipKind) -> &ProxyRelationship {
        analysis
            .relationships
            .iter()
            .find(|relationship| relationship.kind == kind)
            .expect("relationship")
    }

    #[test]
    fn decodes_canonical_storage_words_and_rejects_bad_encodings() {
        assert_eq!(
            decode_eip1967_address(&word(IMPLEMENTATION)).expect("decode"),
            IMPLEMENTATION
        );
        assert_eq!(decode_eip1967_address(&word(ZERO)).expect("zero"), ZERO);
        assert!(decode_eip1967_address("0x1234").is_err());
        assert!(
            decode_eip1967_address(
                "0x0100000000000000000000000000000000000000000000000000000000000001"
            )
            .is_err()
        );
    }

    #[test]
    fn zero_address_and_missing_slots_are_not_proxy_evidence() {
        let mut proxy = base_observation();
        proxy.storage[0].value = word(ZERO);
        let analysis = reconstruct_eip1967(&proxy, None);
        let implementation = relationship(&analysis, ProxyRelationshipKind::Implementation);
        assert_eq!(implementation.status, ProxyRelationshipStatus::NoEvidence);
        assert_eq!(
            implementation.validation_status,
            ValidationStatus::Inconclusive
        );
        proxy.storage[2].value = word(ZERO);
        let analysis = reconstruct_eip1967(&proxy, None);
        assert_eq!(
            analysis.coverage.status_for(Capability::ChainData),
            Some(CapabilityStatus::Available)
        );
        assert!(
            !eip1967_target_addresses(&proxy)
                .iter()
                .any(|target| target == ZERO)
        );

        proxy.storage.remove(0);
        let analysis = reconstruct_eip1967(&proxy, None);
        assert_eq!(
            relationship(&analysis, ProxyRelationshipKind::Implementation).status,
            ProxyRelationshipStatus::Unresolved
        );
        assert!(
            analysis
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == ProxyDiagnosticCode::MissingSlotObservation)
        );
    }

    #[test]
    fn nonzero_implementation_with_code_is_only_a_candidate() {
        let proxy = base_observation();
        let targets = target_observations(&proxy, &[(IMPLEMENTATION, true)]);
        let analysis = reconstruct_eip1967(&proxy, Some(&targets));
        let implementation = relationship(&analysis, ProxyRelationshipKind::Implementation);
        assert_eq!(
            implementation.target_address.as_deref(),
            Some(IMPLEMENTATION)
        );
        assert_eq!(implementation.status, ProxyRelationshipStatus::Candidate);
        assert_eq!(
            implementation.validation_status,
            ValidationStatus::PartiallyValidated
        );
        assert_eq!(implementation.confidence, Confidence::Medium);
        assert_eq!(implementation.chain_id, proxy.chain_id);
        assert_eq!(implementation.block, proxy.block);
        assert!(
            analysis
                .evidence
                .iter()
                .any(|item| implementation.evidence_refs.contains(&item.id))
        );
    }

    #[test]
    fn nonzero_implementation_without_code_is_unresolved() {
        let proxy = base_observation();
        let targets = target_observations(&proxy, &[(IMPLEMENTATION, false)]);
        let analysis = reconstruct_eip1967(&proxy, Some(&targets));
        let implementation = relationship(&analysis, ProxyRelationshipKind::Implementation);
        assert_eq!(implementation.status, ProxyRelationshipStatus::Unresolved);
        assert!(
            analysis
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == ProxyDiagnosticCode::TargetHasNoCode)
        );
    }

    #[test]
    fn conflicting_target_code_observations_are_not_selected() {
        let proxy = base_observation();
        let targets =
            target_observations(&proxy, &[(IMPLEMENTATION, true), (IMPLEMENTATION, false)]);
        let analysis = reconstruct_eip1967(&proxy, Some(&targets));
        assert_eq!(
            relationship(&analysis, ProxyRelationshipKind::Implementation).status,
            ProxyRelationshipStatus::Conflicting
        );
        assert!(analysis.diagnostics.iter().any(
            |diagnostic| diagnostic.code == ProxyDiagnosticCode::ConflictingTargetObservations
        ));
    }

    #[test]
    fn reconstructs_beacon_and_implementation_when_code_and_call_are_observed() {
        let mut proxy = base_observation();
        proxy.storage[0].value = word(ZERO);
        proxy.storage[1].value = word(BEACON);
        let mut targets = target_observations(&proxy, &[(BEACON, true), (IMPLEMENTATION, true)]);
        targets.beacon_implementation_calls.push(beacon_call(
            &proxy,
            ReadOnlyCallResult::Returned {
                return_data: word(IMPLEMENTATION),
            },
        ));
        let analysis = reconstruct_eip1967(&proxy, Some(&targets));
        assert_eq!(
            relationship(&analysis, ProxyRelationshipKind::Beacon).status,
            ProxyRelationshipStatus::Candidate
        );
        let implementation = relationship(&analysis, ProxyRelationshipKind::BeaconImplementation);
        assert_eq!(
            implementation.target_address.as_deref(),
            Some(IMPLEMENTATION)
        );
        assert_eq!(implementation.status, ProxyRelationshipStatus::Candidate);
        assert!(implementation.evidence_refs.len() >= 2);
    }

    #[test]
    fn beacon_failure_and_invalid_return_are_unresolved_with_diagnostics() {
        let mut proxy = base_observation();
        proxy.storage[0].value = word(ZERO);
        proxy.storage[1].value = word(BEACON);
        let mut targets = target_observations(&proxy, &[(BEACON, true)]);
        targets.beacon_implementation_calls.push(beacon_call(
            &proxy,
            ReadOnlyCallResult::Failed {
                reason: ReadOnlyCallFailure::RpcOrExecutionError,
            },
        ));
        let analysis = reconstruct_eip1967(&proxy, Some(&targets));
        assert_eq!(
            relationship(&analysis, ProxyRelationshipKind::BeaconImplementation).status,
            ProxyRelationshipStatus::Unresolved
        );
        assert_eq!(
            relationship(&analysis, ProxyRelationshipKind::BeaconImplementation)
                .evidence_refs
                .len(),
            1
        );
        assert!(
            analysis
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == ProxyDiagnosticCode::BeaconCallFailed)
        );

        targets.beacon_implementation_calls[0] = beacon_call(
            &proxy,
            ReadOnlyCallResult::Returned {
                return_data: "0x1234".to_owned(),
            },
        );
        let analysis = reconstruct_eip1967(&proxy, Some(&targets));
        assert!(
            analysis
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == ProxyDiagnosticCode::InvalidBeaconReturnData)
        );
    }

    #[test]
    fn conflicting_beacon_call_results_are_not_selected() {
        let mut proxy = base_observation();
        proxy.storage[0].value = word(ZERO);
        proxy.storage[1].value = word(BEACON);
        let mut targets = target_observations(&proxy, &[(BEACON, true)]);
        targets.beacon_implementation_calls.extend([
            beacon_call(
                &proxy,
                ReadOnlyCallResult::Returned {
                    return_data: word(IMPLEMENTATION),
                },
            ),
            beacon_call(
                &proxy,
                ReadOnlyCallResult::Returned {
                    return_data: word(ADMIN),
                },
            ),
        ]);
        let analysis = reconstruct_eip1967(&proxy, Some(&targets));
        assert_eq!(
            relationship(&analysis, ProxyRelationshipKind::BeaconImplementation).status,
            ProxyRelationshipStatus::Unresolved
        );
        assert_eq!(
            relationship(&analysis, ProxyRelationshipKind::BeaconImplementation)
                .evidence_refs
                .len(),
            2
        );
        assert!(
            analysis
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == ProxyDiagnosticCode::ConflictingBeaconCalls)
        );
    }

    #[test]
    fn beacon_without_code_cannot_establish_implementation_even_with_call_data() {
        let mut proxy = base_observation();
        proxy.storage[0].value = word(ZERO);
        proxy.storage[1].value = word(BEACON);
        let mut targets = target_observations(&proxy, &[(BEACON, false), (IMPLEMENTATION, true)]);
        targets.beacon_implementation_calls.push(beacon_call(
            &proxy,
            ReadOnlyCallResult::Returned {
                return_data: word(IMPLEMENTATION),
            },
        ));
        let analysis = reconstruct_eip1967(&proxy, Some(&targets));
        let implementation = relationship(&analysis, ProxyRelationshipKind::BeaconImplementation);
        assert_eq!(implementation.status, ProxyRelationshipStatus::Unresolved);
        assert_eq!(implementation.target_address, None);
        assert!(
            analysis
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == ProxyDiagnosticCode::BeaconHasNoCode)
        );
    }

    #[test]
    fn conflicting_storage_target_and_block_observations_are_not_selected() {
        let mut proxy = base_observation();
        proxy.storage.push(slot_observation(
            EIP1967_IMPLEMENTATION_SLOT,
            &word(BEACON),
            StorageObservationOrigin::Erc1967ImplementationSlot,
        ));
        let targets =
            target_observations(&proxy, &[(IMPLEMENTATION, true), (IMPLEMENTATION, false)]);
        let analysis = reconstruct_eip1967(&proxy, Some(&targets));
        assert_eq!(
            relationship(&analysis, ProxyRelationshipKind::Implementation).status,
            ProxyRelationshipStatus::Conflicting
        );
        assert!(
            analysis
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code
                    == ProxyDiagnosticCode::ConflictingSlotObservations)
        );

        let mut mismatched = target_observations(&base_observation(), &[(IMPLEMENTATION, true)]);
        mismatched.block.hash =
            Some("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned());
        let analysis = reconstruct_eip1967(&base_observation(), Some(&mismatched));
        assert_eq!(
            relationship(&analysis, ProxyRelationshipKind::Implementation).status,
            ProxyRelationshipStatus::Unresolved
        );
        assert!(analysis.diagnostics.iter().any(
            |diagnostic| diagnostic.code == ProxyDiagnosticCode::InconsistentTargetObservation
        ));
    }

    #[test]
    fn admin_slot_records_observation_without_claiming_authority() {
        let analysis = reconstruct_eip1967(&base_observation(), None);
        let admin = relationship(&analysis, ProxyRelationshipKind::Admin);
        assert_eq!(admin.target_address.as_deref(), Some(ADMIN));
        assert_eq!(admin.status, ProxyRelationshipStatus::Observed);
        assert_eq!(admin.validation_status, ValidationStatus::Unvalidated);
        assert!(
            admin
                .diagnostics
                .iter()
                .any(|message| message.contains("authority"))
        );
    }

    #[test]
    fn inconsistent_root_identity_does_not_report_admin_as_observed() {
        let mut proxy = base_observation();
        proxy.account.address = IMPLEMENTATION.to_owned();

        let analysis = reconstruct_eip1967(&proxy, None);
        let admin = relationship(&analysis, ProxyRelationshipKind::Admin);

        assert_eq!(admin.status, ProxyRelationshipStatus::Unresolved);
        assert_eq!(admin.validation_status, ValidationStatus::Inconclusive);
        assert!(
            admin
                .diagnostics
                .iter()
                .any(|message| message.contains("cannot be attributed"))
        );
    }

    #[test]
    fn simultaneous_nonzero_implementation_and_beacon_slots_are_conflicting() {
        let mut proxy = base_observation();
        proxy.storage[1].value = word(BEACON);
        let analysis = reconstruct_eip1967(&proxy, None);
        assert_eq!(
            relationship(&analysis, ProxyRelationshipKind::Implementation).status,
            ProxyRelationshipStatus::Conflicting
        );
        assert_eq!(
            relationship(&analysis, ProxyRelationshipKind::Beacon).status,
            ProxyRelationshipStatus::Conflicting
        );
    }
}
