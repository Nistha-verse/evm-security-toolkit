use evm_core::{PROTOCOL_SNAPSHOT_SCHEMA_VERSION, ProtocolSnapshot};

use super::{
    BlockSelection, InspectionError, InspectionRequest, Inspector, MAX_SNAPSHOT_CONTRACTS,
    MAX_SNAPSHOT_STORAGE_READS, collect_storage_slots, same_pinned_block, snapshot_coverage,
    snapshot_evidence, snapshot_related_targets, snapshot_relationships,
    unique_validated_addresses,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRequest {
    pub addresses: Vec<String>,
    pub block: BlockSelection,
    pub storage_slots: Vec<String>,
}

impl SnapshotRequest {
    pub fn new(addresses: Vec<String>) -> Self {
        Self {
            addresses,
            block: BlockSelection::Latest,
            storage_slots: Vec::new(),
        }
    }
}

impl Inspector {
    pub async fn inspect_snapshot(
        &self,
        request: &SnapshotRequest,
    ) -> Result<ProtocolSnapshot, InspectionError> {
        let addresses = unique_validated_addresses(&request.addresses)?;
        if addresses.is_empty() {
            return Err(InspectionError::EmptySnapshot);
        }
        if addresses.len() > MAX_SNAPSHOT_CONTRACTS {
            return Err(InspectionError::TooManySnapshotContracts {
                requested: addresses.len(),
                maximum: MAX_SNAPSHOT_CONTRACTS,
            });
        }

        let mut slot_request = InspectionRequest::new(addresses[0].to_string());
        slot_request.storage_slots = request.storage_slots.clone();
        let storage_read_count = collect_storage_slots(&slot_request)?
            .len()
            .saturating_mul(addresses.len());
        if storage_read_count > MAX_SNAPSHOT_STORAGE_READS {
            return Err(InspectionError::TooManySnapshotStorageReads {
                requested: storage_read_count,
                maximum: MAX_SNAPSHOT_STORAGE_READS,
            });
        }

        let mut contracts = Vec::with_capacity(addresses.len());
        let mut selected_block = request.block.clone();
        let mut expected_block = None;
        let mut expected_chain_id = None;
        for address in addresses {
            let mut inspection = InspectionRequest::new(address.to_string());
            inspection.block = selected_block.clone();
            inspection.storage_slots = request.storage_slots.clone();
            let observation = self.inspect(&inspection).await?;
            if let Some(chain_id) = expected_chain_id
                && observation.chain_id != chain_id
            {
                return Err(InspectionError::ObservationChainMismatch {
                    observed: chain_id,
                    actual: observation.chain_id,
                });
            }
            if let Some(block) = &expected_block
                && !same_pinned_block(&observation.block, block)
            {
                return Err(InspectionError::ObservationBlockMismatch);
            }
            if expected_block.is_none() {
                let hash = observation
                    .block
                    .hash
                    .clone()
                    .ok_or(InspectionError::UnpinnedObservation)?;
                expected_block = Some(observation.block.clone());
                expected_chain_id = Some(observation.chain_id);
                selected_block = BlockSelection::Hash(hash);
            }
            contracts.push(observation);
        }

        let block = expected_block.ok_or(InspectionError::UnpinnedObservation)?;
        let block_hash = block
            .hash
            .as_deref()
            .ok_or(InspectionError::UnpinnedObservation)?
            .to_owned();
        let chain_id = expected_chain_id.ok_or(InspectionError::UnpinnedObservation)?;
        let mut related_contracts = Vec::new();
        let mut beacon_implementation_calls = Vec::new();
        for contract in &contracts {
            let (address_targets, beacon_targets) = snapshot_related_targets(contract);
            if address_targets.is_empty() {
                continue;
            }
            let targets = self
                .inspect_eip1967_targets(contract, &address_targets, &beacon_targets)
                .await?;
            related_contracts.extend(targets.address_code);
            beacon_implementation_calls.extend(targets.beacon_implementation_calls);
        }
        related_contracts.sort_by_key(|observation| {
            (
                observation.address.to_ascii_lowercase(),
                observation.runtime_bytecode_keccak256.clone(),
                observation.runtime_bytecode.to_ascii_lowercase(),
                observation.code_exists,
            )
        });
        related_contracts.dedup();
        beacon_implementation_calls.sort_by_key(|call| {
            (
                call.to.to_ascii_lowercase(),
                call.input.to_ascii_lowercase(),
                format!("{:?}", call.result),
            )
        });
        beacon_implementation_calls.dedup();

        let mut snapshot = ProtocolSnapshot {
            schema_version: PROTOCOL_SNAPSHOT_SCHEMA_VERSION,
            chain_id,
            block,
            relationships: snapshot_relationships(&contracts, &beacon_implementation_calls),
            evidence: snapshot_evidence(
                chain_id,
                &block_hash,
                &contracts,
                &related_contracts,
                &beacon_implementation_calls,
            ),
            contracts,
            related_contracts,
            beacon_implementation_calls,
            coverage: snapshot_coverage(matches!(
                &request.block,
                BlockSelection::Number(_) | BlockSelection::Hash(_)
            )),
            build_verifications: Vec::new(),
        };
        snapshot.canonicalize();
        snapshot.validate()?;
        Ok(snapshot)
    }
}
