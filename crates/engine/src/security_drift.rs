use evm_core::{AnalysisCoverage, ProtocolSnapshot};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    SnapshotChange, SnapshotChangeConfidence, SnapshotChangeKind, SnapshotChangeStatus,
    SnapshotDiffError, SnapshotStorageLayouts, StorageLayoutAssessment, StorageLayoutCompatibility,
    compare_snapshots,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityDriftKind {
    RuntimeCodeIdentity,
    ObservationCoverage,
    StorageValue,
    ImplementationTarget,
    BeaconConfiguration,
    ProxyAdminObservation,
    BeaconImplementationResult,
    DependencyTopology,
    AuthorityRelationship,
    BuildVerification,
    StorageLayout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityDriftStatus {
    Added,
    Removed,
    Changed,
    Unresolved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftConfidence {
    DirectObservation,
    StaticCandidate,
    ValidationOutput,
    Unresolved,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityDrift {
    pub kind: SecurityDriftKind,
    pub status: SecurityDriftStatus,
    pub subject: String,
    pub previous_state: Option<String>,
    pub current_state: Option<String>,
    pub change: String,
    pub evidence_refs: Vec<String>,
    pub confidence: DriftConfidence,
    pub why_it_matters: String,
    pub assumptions_at_risk: Vec<String>,
    pub additional_validation: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityDriftReport {
    pub chain_id: u64,
    pub previous_block_number: u64,
    pub previous_block_hash: String,
    pub current_block_number: u64,
    pub current_block_hash: String,
    pub previous_coverage: AnalysisCoverage,
    pub current_coverage: AnalysisCoverage,
    pub drifts: Vec<SecurityDrift>,
}

#[derive(Debug, Error)]
pub enum SecurityDriftError {
    #[error("snapshot comparison failed: {0}")]
    SnapshotDiff(#[from] SnapshotDiffError),
}

/// Compares pinned snapshots and explains which prior security assumptions
/// should be reassessed, without classifying changes as vulnerabilities.
pub fn analyze_security_drift(
    previous: &ProtocolSnapshot,
    current: &ProtocolSnapshot,
    layouts: &SnapshotStorageLayouts,
) -> Result<SecurityDriftReport, SecurityDriftError> {
    let diff = compare_snapshots(previous, current, layouts)?;
    let mut drifts = diff.changes.iter().map(map_change).collect::<Vec<_>>();
    for assessment in &diff.storage_layouts {
        if is_unchanged_layout(assessment) {
            continue;
        }
        drifts.push(map_storage_layout(assessment));
    }
    drifts.sort_by_key(|drift| {
        (
            drift.kind as u8,
            drift.subject.to_ascii_lowercase(),
            drift.status as u8,
            drift.previous_state.clone(),
            drift.current_state.clone(),
            drift.change.clone(),
        )
    });

    Ok(SecurityDriftReport {
        chain_id: diff.chain_id,
        previous_block_number: diff.previous_block_number,
        previous_block_hash: diff.previous_block_hash,
        current_block_number: diff.current_block_number,
        current_block_hash: diff.current_block_hash,
        previous_coverage: canonical_coverage(&previous.coverage),
        current_coverage: canonical_coverage(&current.coverage),
        drifts,
    })
}

fn canonical_coverage(coverage: &AnalysisCoverage) -> AnalysisCoverage {
    let mut entries = coverage.entries.clone();
    entries.sort_by_key(|entry| {
        (
            entry.capability as u8,
            entry.status as u8,
            entry.detail.clone(),
        )
    });
    AnalysisCoverage { entries }
}

fn map_change(change: &SnapshotChange) -> SecurityDrift {
    let (kind, why_it_matters, assumptions_at_risk, additional_validation) = match change.kind {
        SnapshotChangeKind::RuntimeBytecode => (
            SecurityDriftKind::RuntimeCodeIdentity,
            "A runtime identity change can alter contract behavior, but the bytecode difference alone does not identify a vulnerability.",
            vec!["The deployed runtime remains the previously reviewed code.".to_owned()],
            vec![
                "Compare the new runtime against the intended audited build.".to_owned(),
                "Re-run bytecode and reachable-path analysis for security-relevant behavior.".to_owned(),
            ],
        ),
        SnapshotChangeKind::ObservationCoverage => (
            SecurityDriftKind::ObservationCoverage,
            "A change in captured scope can hide or mimic state changes; it is not proof that protocol state changed.",
            vec!["Both snapshots cover the same addresses, slots, relationships, and verification records.".to_owned()],
            vec![
                "Collect snapshots with matching address and observation scope.".to_owned(),
                "Resolve any missing observation at a pinned block before drawing state conclusions.".to_owned(),
            ],
        ),
        SnapshotChangeKind::StorageSlot => (
            SecurityDriftKind::StorageValue,
            "A storage value changed; its security meaning depends on the slot's proven layout and how code consumes it.",
            vec!["The observed slot retains its previous value and meaning.".to_owned()],
            vec![
                "Map the slot to compiler storage layout or a bytecode-proven access.".to_owned(),
                "Assess the changed value's effect on authorization, configuration, and execution.".to_owned(),
            ],
        ),
        SnapshotChangeKind::Implementation => (
            SecurityDriftKind::ImplementationTarget,
            "An implementation-slot relationship changed; this does not prove that the proxy dispatches to the new target.",
            vec!["The proxy continues to use the previously observed implementation.".to_owned()],
            vec![
                "Correlate the slot read with a reachable DELEGATECALL path.".to_owned(),
                "Verify the target runtime, build identity, and storage-layout compatibility.".to_owned(),
            ],
        ),
        SnapshotChangeKind::Beacon => (
            SecurityDriftKind::BeaconConfiguration,
            "A beacon-slot relationship changed; slot contents alone do not prove active beacon dispatch.",
            vec!["The proxy's beacon configuration remains the previously observed value.".to_owned()],
            vec![
                "Correlate the beacon slot with proxy dispatch behavior.".to_owned(),
                "Inspect the beacon implementation result and target code at the same pinned block.".to_owned(),
            ],
        ),
        SnapshotChangeKind::ProxyAdmin => (
            SecurityDriftKind::ProxyAdminObservation,
            "An admin-slot value changed, but the slot alone does not establish effective upgrade authority.",
            vec!["The observed admin address and its effective control remain unchanged.".to_owned()],
            vec![
                "Reconstruct the proxy's actual upgrade authorization path.".to_owned(),
                "Validate the candidate administrator's effective permissions independently.".to_owned(),
            ],
        ),
        SnapshotChangeKind::BeaconImplementation => (
            SecurityDriftKind::BeaconImplementationResult,
            "A beacon implementation call result changed; the result alone does not prove that a proxy uses it.",
            vec!["The beacon returns the previously observed implementation.".to_owned()],
            vec![
                "Correlate the call result with the proxy's beacon dispatch path.".to_owned(),
                "Verify the returned target's runtime identity and storage compatibility.".to_owned(),
            ],
        ),
        SnapshotChangeKind::Dependency => (
            SecurityDriftKind::DependencyTopology,
            "A statically reconstructed call-target candidate changed; this does not establish runtime execution or criticality.",
            vec!["The set of security-relevant external call targets remains unchanged.".to_owned()],
            vec![
                "Validate reachability and target propagation through the relevant execution paths.".to_owned(),
                "Assess the target's role and trust assumptions in protocol context.".to_owned(),
            ],
        ),
        SnapshotChangeKind::Authority => (
            SecurityDriftKind::AuthorityRelationship,
            "An authority relationship changed, but the relationship evidence does not alone prove effective control.",
            vec!["The previously reconstructed authority relationships remain valid.".to_owned()],
            vec![
                "Trace the relevant privileged operation and its authorization checks.".to_owned(),
                "Validate role membership, delegation, and administrative paths with direct evidence.".to_owned(),
            ],
        ),
        SnapshotChangeKind::BuildVerification => (
            SecurityDriftKind::BuildVerification,
            "A recorded build-verification result changed; this does not authenticate audit provenance.",
            vec!["The deployed runtime still matches the previously recorded build assessment.".to_owned()],
            vec![
                "Re-run verification against the exact runtime and reproducible build inputs.".to_owned(),
                "Establish the provenance and audited status of the baseline independently.".to_owned(),
            ],
        ),
    };

    SecurityDrift {
        kind,
        status: match change.status {
            SnapshotChangeStatus::Added => SecurityDriftStatus::Added,
            SnapshotChangeStatus::Removed => SecurityDriftStatus::Removed,
            SnapshotChangeStatus::Changed => SecurityDriftStatus::Changed,
        },
        subject: change.subject.clone(),
        previous_state: change.previous.clone(),
        current_state: change.current.clone(),
        change: change.detail.clone(),
        evidence_refs: change.evidence_refs.clone(),
        confidence: match change.confidence {
            SnapshotChangeConfidence::DirectObservation => DriftConfidence::DirectObservation,
            SnapshotChangeConfidence::StaticCandidate => DriftConfidence::StaticCandidate,
            SnapshotChangeConfidence::ValidationOutput => DriftConfidence::ValidationOutput,
            SnapshotChangeConfidence::Unresolved => DriftConfidence::Unresolved,
        },
        why_it_matters: why_it_matters.to_owned(),
        assumptions_at_risk,
        additional_validation,
    }
}

fn is_unchanged_layout(assessment: &StorageLayoutAssessment) -> bool {
    assessment.compatibility == StorageLayoutCompatibility::Compatible
        && assessment.details.len() == 1
        && assessment.details[0] == "Storage layout is unchanged."
}

fn layout_state(
    assessment: &StorageLayoutAssessment,
    missing_layout_detail: &str,
) -> Option<String> {
    if assessment
        .details
        .iter()
        .any(|detail| detail == missing_layout_detail)
    {
        return None;
    }
    Some(
        if assessment.compatibility == StorageLayoutCompatibility::Inconclusive {
            "Compiler storage-layout input supplied; assessment is inconclusive."
        } else {
            "Compiler-evidenced storage layout supplied."
        }
        .to_owned(),
    )
}

fn map_storage_layout(assessment: &StorageLayoutAssessment) -> SecurityDrift {
    let is_inconclusive = assessment.compatibility == StorageLayoutCompatibility::Inconclusive;
    let incompatible = assessment.compatibility == StorageLayoutCompatibility::Incompatible;
    let mut evidence_refs = assessment
        .previous_evidence_refs
        .iter()
        .chain(&assessment.current_evidence_refs)
        .cloned()
        .collect::<Vec<_>>();
    evidence_refs.sort();
    evidence_refs.dedup();
    SecurityDrift {
        kind: SecurityDriftKind::StorageLayout,
        status: if is_inconclusive {
            SecurityDriftStatus::Unresolved
        } else {
            SecurityDriftStatus::Changed
        },
        subject: assessment.address.clone(),
        previous_state: layout_state(
            assessment,
            "Previous storage layout was not supplied.",
        ),
        current_state: layout_state(assessment, "Current storage layout was not supplied."),
        change: assessment.details.join(" "),
        evidence_refs,
        confidence: if is_inconclusive {
            DriftConfidence::Unresolved
        } else {
            DriftConfidence::ValidationOutput
        },
        why_it_matters: if incompatible {
            "A compiler-derived storage-layout incompatibility can cause upgraded code to interpret existing state differently."
        } else if is_inconclusive {
            "The supplied compiler layouts do not establish compatibility, so prior storage-safety assumptions remain unverified."
        } else {
            "A compatible layout change may still alter protocol behavior or invariants."
        }
        .to_owned(),
        assumptions_at_risk: vec![
            "The new implementation interprets previously stored values at compatible locations and types.".to_owned(),
        ],
        additional_validation: if is_inconclusive {
            vec![
                "Provide complete compiler storage layouts for both snapshots with compiler-artifact evidence.".to_owned(),
                "Review migration and upgrade behavior against the actual deployed implementation.".to_owned(),
            ]
        } else {
            vec![
                "Review semantic effects of the layout change; structural compatibility does not prove upgrade safety.".to_owned(),
                "Validate the upgrade and migration behavior against the deployed implementation.".to_owned(),
            ]
        },
    }
}

#[cfg(test)]
#[path = "security_drift/tests.rs"]
mod tests;
