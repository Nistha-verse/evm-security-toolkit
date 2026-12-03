use super::*;
use evm_core::{
    AccountExistence, AccountObservation, AddressCodeObservation, AnalysisCoverage, BlockReference,
    DeployedContractObservation, Evidence, PROTOCOL_SNAPSHOT_SCHEMA_VERSION,
    SnapshotVerificationStatus, StorageObservationOrigin, StorageSlotObservation,
};
use serde_json::json;

const ROOT: &str = "0x0000000000000000000000000000000000000001";
const RELATED: &str = "0x0000000000000000000000000000000000000002";

fn block(number: u64) -> BlockReference {
    BlockReference {
        number: Some(number),
        hash: Some(format!("0x{number:064x}")),
    }
}

fn code_hash(bytecode: &str) -> String {
    format!(
        "0x{}",
        encode_hex(&Keccak256::digest(decode_hex(bytecode).unwrap()))
    )
}

fn snapshot(number: u64, bytecode: &str) -> ProtocolSnapshot {
    let block = block(number);
    let hash = code_hash(bytecode);
    let contract = DeployedContractObservation {
        chain_id: 1,
        address: ROOT.to_owned(),
        block: block.clone(),
        account: AccountObservation {
            address: ROOT.to_owned(),
            balance_wei: "0".to_owned(),
            nonce: u64::from(!bytecode.is_empty()),
            runtime_bytecode: format!("0x{bytecode}"),
            runtime_bytecode_keccak256: (!bytecode.is_empty()).then_some(hash.clone()),
            code_exists: !bytecode.is_empty(),
            existence: AccountExistence::ConfirmedByObservedState,
            balance_rpc_method: "eth_getBalance".to_owned(),
            nonce_rpc_method: "eth_getTransactionCount".to_owned(),
            code_rpc_method: "eth_getCode".to_owned(),
        },
        storage: Vec::new(),
    };
    let mut snapshot = ProtocolSnapshot {
        schema_version: PROTOCOL_SNAPSHOT_SCHEMA_VERSION,
        chain_id: 1,
        block,
        contracts: vec![contract],
        related_contracts: Vec::new(),
        beacon_implementation_calls: Vec::new(),
        relationships: Vec::new(),
        evidence: Vec::new(),
        coverage: AnalysisCoverage::default(),
        build_verifications: Vec::new(),
    };
    add_account_and_code_evidence(&mut snapshot, ROOT, bytecode, &hash);
    snapshot
}

fn add_evidence(
    snapshot: &mut ProtocolSnapshot,
    id: &str,
    kind: EvidenceKind,
    origin: EvidenceOrigin,
    data: Option<String>,
) {
    snapshot.evidence.push(Evidence {
        id: id.to_owned(),
        kind,
        origin,
        summary: "Test evidence".to_owned(),
        location: None,
        data,
    });
}

fn add_account_and_code_evidence(
    snapshot: &mut ProtocolSnapshot,
    address: &str,
    bytecode: &str,
    hash: &str,
) {
    let block_hash = snapshot.block.hash.clone().unwrap();
    let chain_id = snapshot.chain_id;
    let normalized_address = address.to_ascii_lowercase();
    add_evidence(
        snapshot,
        &format!(
            "snapshot-account:{}:{}:{}",
            chain_id, block_hash, normalized_address
        ),
        EvidenceKind::ChainObservation,
        EvidenceOrigin::Chain,
        None,
    );
    if !bytecode.is_empty() {
        add_evidence(
            snapshot,
            &format!(
                "snapshot-code:{}:{}:{}:{hash}",
                chain_id, block_hash, normalized_address
            ),
            EvidenceKind::Bytecode,
            EvidenceOrigin::Chain,
            Some(format!("0x{bytecode}")),
        );
    }
}

fn add_storage(snapshot: &mut ProtocolSnapshot, value: &str) {
    let slot = format!("0x{}", "00".repeat(32));
    snapshot.contracts[0].storage.push(StorageSlotObservation {
        slot: slot.clone(),
        value: value.to_owned(),
        origin: StorageObservationOrigin::Requested,
        rpc_method: "eth_getStorageAt".to_owned(),
    });
    let id = format!(
        "snapshot-storage:{}:{}:{}:{}",
        snapshot.chain_id,
        snapshot.block.hash.as_deref().unwrap(),
        ROOT,
        slot
    );
    add_evidence(
        snapshot,
        &id,
        EvidenceKind::ChainObservation,
        EvidenceOrigin::Chain,
        Some(value.to_owned()),
    );
}

fn add_relationship(snapshot: &mut ProtocolSnapshot, target: &str, evidence_id: &str) {
    add_evidence(
        snapshot,
        evidence_id,
        EvidenceKind::ChainObservation,
        EvidenceOrigin::Chain,
        None,
    );
    snapshot.relationships.push(SnapshotRelationship {
        source_address: ROOT.to_owned(),
        target_address: Some(target.to_owned()),
        kind: SnapshotRelationshipKind::ImplementationSlot,
        status: SnapshotRelationshipStatus::Observed,
        evidence_refs: vec![evidence_id.to_owned()],
        detail: "Implementation slot value observed.".to_owned(),
    });
}

fn add_compiler_layout_evidence(snapshot: &mut ProtocolSnapshot, id: &str) {
    add_evidence(
        snapshot,
        id,
        EvidenceKind::CompilerArtifact,
        EvidenceOrigin::Compiler,
        None,
    );
}

fn layout_entry(label: &str, slot: &str, offset: u64, type_id: &str) -> serde_json::Value {
    json!({
        "label": label,
        "slot": slot,
        "offset": offset,
        "type": type_id,
        "astId": 1,
        "contract": "A.sol:A"
    })
}

fn layout(entries: Vec<serde_json::Value>, types: serde_json::Value) -> serde_json::Value {
    json!({"storage": entries, "types": types})
}

fn compiler_type(label: &str, size: &str) -> serde_json::Value {
    json!({
        "encoding": "inplace",
        "label": label,
        "numberOfBytes": size
    })
}

#[test]
fn detects_runtime_bytecode_changes_with_chain_evidence() {
    let previous = snapshot(10, "6000");
    let current = snapshot(11, "6001");
    let diff = compare_snapshots(&previous, &current, &SnapshotStorageLayouts::default())
        .expect("compare snapshots");
    let change = diff
        .changes
        .iter()
        .find(|change| change.kind == SnapshotChangeKind::RuntimeBytecode)
        .expect("runtime bytecode change");
    assert_eq!(change.status, SnapshotChangeStatus::Changed);
    assert_eq!(
        change.confidence,
        SnapshotChangeConfidence::DirectObservation
    );
    assert_eq!(change.impact, SnapshotChangeImpact::RuntimeCodeChanged);
    assert!(change.evidence_refs.len() >= 2);

    let mut previous_without_evidence = snapshot(10, "6000");
    let mut current_without_evidence = snapshot(11, "6001");
    previous_without_evidence.evidence.clear();
    current_without_evidence.evidence.clear();
    let diff = compare_snapshots(
        &previous_without_evidence,
        &current_without_evidence,
        &SnapshotStorageLayouts::default(),
    )
    .expect("compare snapshots without code evidence");
    let change = diff
        .changes
        .iter()
        .find(|change| change.kind == SnapshotChangeKind::RuntimeBytecode)
        .expect("runtime bytecode change");
    assert_eq!(change.confidence, SnapshotChangeConfidence::Unresolved);
}

#[test]
fn reports_missing_code_observations_as_unresolved_coverage_changes() {
    let mut previous = snapshot(10, "6000");
    previous.related_contracts.push(AddressCodeObservation {
        chain_id: 1,
        address: RELATED.to_owned(),
        block: previous.block.clone(),
        runtime_bytecode: "0x6000".to_owned(),
        runtime_bytecode_keccak256: Some(code_hash("6000")),
        code_exists: true,
        rpc_method: "eth_getCode".to_owned(),
    });
    add_account_and_code_evidence(&mut previous, RELATED, "6000", &code_hash("6000"));
    let current = snapshot(11, "6000");
    let diff = compare_snapshots(&previous, &current, &SnapshotStorageLayouts::default())
        .expect("compare snapshots");
    let change = diff
        .changes
        .iter()
        .find(|change| change.subject == RELATED)
        .expect("coverage change");
    assert_eq!(change.kind, SnapshotChangeKind::ObservationCoverage);
    assert_eq!(change.confidence, SnapshotChangeConfidence::Unresolved);
    assert!(change.detail.contains("cannot be inferred"));
}

#[test]
fn compares_observed_storage_values_but_not_missing_slots_as_cleared() {
    let mut previous = snapshot(10, "6000");
    let mut current = snapshot(11, "6000");
    add_storage(&mut previous, &format!("0x{}", "11".repeat(32)));
    add_storage(&mut current, &format!("0x{}", "22".repeat(32)));
    let diff = compare_snapshots(&previous, &current, &SnapshotStorageLayouts::default())
        .expect("compare storage values");
    let change = diff
        .changes
        .iter()
        .find(|change| change.kind == SnapshotChangeKind::StorageSlot)
        .expect("storage change");
    assert_eq!(
        change.confidence,
        SnapshotChangeConfidence::DirectObservation
    );
    assert_eq!(
        change.previous.as_deref(),
        Some(format!("0x{}", "11".repeat(32)).as_str())
    );
    assert_eq!(
        change.current.as_deref(),
        Some(format!("0x{}", "22".repeat(32)).as_str())
    );

    let mut evidence_disagrees = previous.clone();
    let storage_evidence = evidence_disagrees
        .evidence
        .iter_mut()
        .find(|evidence| evidence.id.starts_with("snapshot-storage:"))
        .expect("storage evidence");
    storage_evidence.data = Some(format!("0x{}", "33".repeat(32)));
    let diff = compare_snapshots(
        &evidence_disagrees,
        &current,
        &SnapshotStorageLayouts::default(),
    )
    .expect("compare mismatched evidence");
    let change = diff
        .changes
        .iter()
        .find(|change| change.kind == SnapshotChangeKind::StorageSlot)
        .expect("storage change");
    assert_eq!(change.confidence, SnapshotChangeConfidence::Unresolved);

    let current_without_slot = snapshot(11, "6000");
    let diff = compare_snapshots(
        &previous,
        &current_without_slot,
        &SnapshotStorageLayouts::default(),
    )
    .expect("compare missing slot observation");
    let change = diff
        .changes
        .iter()
        .find(|change| change.subject.ends_with(&format!("#{}", "00".repeat(32))))
        .expect("storage coverage change");
    assert_eq!(change.kind, SnapshotChangeKind::ObservationCoverage);
    assert_eq!(change.confidence, SnapshotChangeConfidence::Unresolved);
}

#[test]
fn detects_proxy_relationship_target_changes_without_claiming_exploitability() {
    let mut previous = snapshot(10, "6000");
    let mut current = snapshot(11, "6000");
    add_relationship(&mut previous, RELATED, "previous-implementation-slot");
    add_relationship(
        &mut current,
        "0x0000000000000000000000000000000000000003",
        "current-implementation-slot",
    );
    let diff = compare_snapshots(&previous, &current, &SnapshotStorageLayouts::default())
        .expect("compare relationships");
    let changes = diff
        .changes
        .iter()
        .filter(|change| change.kind == SnapshotChangeKind::Implementation)
        .collect::<Vec<_>>();
    assert_eq!(changes.len(), 2);
    assert!(changes.iter().all(|change| {
        change.confidence == SnapshotChangeConfidence::DirectObservation
            && change.impact == SnapshotChangeImpact::ProxyConfigurationChanged
            && change.detail.contains("not a vulnerability")
    }));
}

#[test]
fn reports_build_verification_status_changes_with_validation_provenance() {
    let mut previous = snapshot(10, "6000");
    let mut current = snapshot(11, "6000");
    let hash = code_hash("6000");
    for (snapshot, status, evidence_id) in [
        (
            &mut previous,
            SnapshotVerificationStatus::Match,
            "previous-build-assessment",
        ),
        (
            &mut current,
            SnapshotVerificationStatus::Mismatch,
            "current-build-assessment",
        ),
    ] {
        add_evidence(
            snapshot,
            evidence_id,
            EvidenceKind::ValidationResult,
            EvidenceOrigin::Validation,
            None,
        );
        snapshot.build_verifications.push(BuildVerificationRecord {
            address: ROOT.to_owned(),
            audited_build_id: "audit-1".to_owned(),
            observed_runtime_keccak256: Some(hash.clone()),
            status,
            evidence_refs: vec![evidence_id.to_owned()],
            limitations: Vec::new(),
        });
    }
    let diff = compare_snapshots(&previous, &current, &SnapshotStorageLayouts::default())
        .expect("compare build verification");
    let change = diff
        .changes
        .iter()
        .find(|change| change.kind == SnapshotChangeKind::BuildVerification)
        .expect("build verification change");
    assert_eq!(change.status, SnapshotChangeStatus::Changed);
    assert_eq!(
        change.confidence,
        SnapshotChangeConfidence::ValidationOutput
    );
    assert_eq!(
        change.impact,
        SnapshotChangeImpact::BuildVerificationChanged
    );
    assert!(change.detail.contains("does not authenticate"));
}

#[test]
fn assesses_storage_layout_append_and_rejects_reordering() {
    let mut previous = snapshot(10, "6000");
    let mut current = snapshot(11, "6000");
    add_compiler_layout_evidence(&mut previous, "previous-layout");
    add_compiler_layout_evidence(&mut current, "current-layout");
    let previous_layout = layout(
        vec![layout_entry("enabled", "0", 0, "t_bool")],
        json!({"t_bool": compiler_type("bool", "1")}),
    );
    let appended_layout = layout(
        vec![
            layout_entry("enabled", "0", 0, "t_bool"),
            layout_entry("count", "0", 1, "t_uint8"),
        ],
        json!({
            "t_bool": compiler_type("bool", "1"),
            "t_uint8": compiler_type("uint8", "1")
        }),
    );
    let inputs = SnapshotStorageLayouts {
        previous: vec![AddressStorageLayout {
            address: ROOT.to_owned(),
            layout: previous_layout.clone(),
            evidence_refs: vec!["previous-layout".to_owned()],
        }],
        current: vec![AddressStorageLayout {
            address: ROOT.to_owned(),
            layout: appended_layout,
            evidence_refs: vec!["current-layout".to_owned()],
        }],
    };
    let diff = compare_snapshots(&previous, &current, &inputs).expect("compare append");
    assert_eq!(
        diff.storage_layouts[0].compatibility,
        StorageLayoutCompatibility::Compatible
    );

    let mut renamed_input = inputs.clone();
    renamed_input.current[0].layout = layout(
        vec![layout_entry("active", "0", 0, "t_bool")],
        json!({"t_bool": compiler_type("bool", "1")}),
    );
    let diff = compare_snapshots(&previous, &current, &renamed_input)
        .expect("compare renamed storage entry");
    assert_eq!(
        diff.storage_layouts[0].compatibility,
        StorageLayoutCompatibility::Compatible
    );

    let previous_full_word = layout(
        vec![layout_entry("owner", "0", 0, "t_uint256")],
        json!({"t_uint256": compiler_type("uint256", "32")}),
    );
    let reordered_layout = layout(
        vec![
            layout_entry("added", "0", 0, "t_uint8"),
            layout_entry("owner", "1", 0, "t_uint256"),
        ],
        json!({
            "t_uint8": compiler_type("uint8", "1"),
            "t_uint256": compiler_type("uint256", "32")
        }),
    );
    let inputs = SnapshotStorageLayouts {
        previous: vec![AddressStorageLayout {
            address: ROOT.to_owned(),
            layout: previous_full_word,
            evidence_refs: vec!["previous-layout".to_owned()],
        }],
        current: vec![AddressStorageLayout {
            address: ROOT.to_owned(),
            layout: reordered_layout,
            evidence_refs: vec!["current-layout".to_owned()],
        }],
    };
    let diff = compare_snapshots(&previous, &current, &inputs).expect("compare reorder");
    assert_eq!(
        diff.storage_layouts[0].compatibility,
        StorageLayoutCompatibility::Incompatible
    );
}

#[test]
fn makes_malformed_or_unproven_storage_layouts_inconclusive() {
    let mut previous = snapshot(10, "6000");
    let mut current = snapshot(11, "6000");
    add_compiler_layout_evidence(&mut previous, "previous-layout");
    add_compiler_layout_evidence(&mut current, "current-layout");
    let malformed = layout(vec![layout_entry("value", "0", 0, "missing")], json!({}));
    let inputs = SnapshotStorageLayouts {
        previous: vec![AddressStorageLayout {
            address: ROOT.to_owned(),
            layout: malformed.clone(),
            evidence_refs: vec!["previous-layout".to_owned()],
        }],
        current: vec![AddressStorageLayout {
            address: ROOT.to_owned(),
            layout: malformed,
            evidence_refs: vec!["current-layout".to_owned()],
        }],
    };
    let diff = compare_snapshots(&previous, &current, &inputs).expect("compare malformed");
    assert_eq!(
        diff.storage_layouts[0].compatibility,
        StorageLayoutCompatibility::Inconclusive
    );

    let overlapping = layout(
        vec![
            layout_entry("full_word", "0", 0, "t_uint256"),
            layout_entry("overlap", "0", 1, "t_bool"),
        ],
        json!({
            "t_uint256": compiler_type("uint256", "32"),
            "t_bool": compiler_type("bool", "1")
        }),
    );
    let inputs = SnapshotStorageLayouts {
        previous: vec![AddressStorageLayout {
            address: ROOT.to_owned(),
            layout: overlapping.clone(),
            evidence_refs: vec!["previous-layout".to_owned()],
        }],
        current: vec![AddressStorageLayout {
            address: ROOT.to_owned(),
            layout: overlapping,
            evidence_refs: vec!["current-layout".to_owned()],
        }],
    };
    let diff = compare_snapshots(&previous, &current, &inputs)
        .expect("compare overlapping layout entries");
    assert_eq!(
        diff.storage_layouts[0].compatibility,
        StorageLayoutCompatibility::Inconclusive
    );

    let inputs = SnapshotStorageLayouts {
        previous: vec![AddressStorageLayout {
            address: ROOT.to_owned(),
            layout: json!({"storage": [], "types": {}}),
            evidence_refs: vec!["current-layout".to_owned()],
        }],
        current: vec![AddressStorageLayout {
            address: ROOT.to_owned(),
            layout: json!({"storage": [], "types": {}}),
            evidence_refs: vec!["current-layout".to_owned()],
        }],
    };
    let diff = compare_snapshots(&previous, &current, &inputs)
        .expect("compiler evidence must be snapshot-specific");
    assert_eq!(
        diff.storage_layouts[0].compatibility,
        StorageLayoutCompatibility::Inconclusive
    );
}

#[test]
fn rejects_invalid_and_duplicate_storage_layout_addresses() {
    let previous = snapshot(10, "6000");
    let current = snapshot(11, "6000");
    let invalid = SnapshotStorageLayouts {
        previous: vec![AddressStorageLayout {
            address: "invalid".to_owned(),
            layout: json!({"storage": [], "types": {}}),
            evidence_refs: Vec::new(),
        }],
        current: Vec::new(),
    };
    assert!(matches!(
        compare_snapshots(&previous, &current, &invalid),
        Err(SnapshotDiffError::InvalidStorageLayoutAddress { .. })
    ));

    let duplicate = SnapshotStorageLayouts {
        previous: vec![
            AddressStorageLayout {
                address: ROOT.to_owned(),
                layout: json!({"storage": [], "types": {}}),
                evidence_refs: Vec::new(),
            },
            AddressStorageLayout {
                address: ROOT.to_ascii_uppercase().replace("0X", "0x"),
                layout: json!({"storage": [], "types": {}}),
                evidence_refs: Vec::new(),
            },
        ],
        current: Vec::new(),
    };
    assert!(matches!(
        compare_snapshots(&previous, &current, &duplicate),
        Err(SnapshotDiffError::DuplicateStorageLayoutInput { .. })
    ));
}

#[test]
fn rejects_mixed_chain_and_non_increasing_snapshots() {
    let previous = snapshot(10, "6000");
    let current = snapshot(10, "6000");
    assert!(matches!(
        compare_snapshots(&previous, &current, &SnapshotStorageLayouts::default()),
        Err(SnapshotDiffError::NonIncreasingBlock)
    ));
    let mut same_hash = snapshot(11, "6000");
    same_hash.block.hash = previous.block.hash.clone();
    same_hash.contracts[0].block.hash = previous.block.hash.clone();
    assert!(matches!(
        compare_snapshots(&previous, &same_hash, &SnapshotStorageLayouts::default()),
        Err(SnapshotDiffError::SameBlockHash)
    ));
    let mut other_chain = snapshot(11, "6000");
    other_chain.chain_id = 2;
    other_chain.contracts[0].chain_id = 2;
    assert!(matches!(
        compare_snapshots(&previous, &other_chain, &SnapshotStorageLayouts::default()),
        Err(SnapshotDiffError::ChainMismatch)
    ));
}
