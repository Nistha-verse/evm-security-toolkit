//! Read-only inspection of deployed EVM accounts through an explicit HTTP RPC.
//!
//! The inspector retrieves a block header first, then pins account and storage
//! reads to its canonical hash. It performs no signing, transaction, or state
//! modification operations.

use std::collections::BTreeMap;
use std::future::{Future, IntoFuture};
use std::str::FromStr;
use std::time::Duration;

use alloy::eips::{BlockId, BlockNumberOrTag};
use alloy::primitives::{Address, Bytes, U256, keccak256};
use alloy::providers::{Provider, ProviderBuilder};
use alloy::rpc::types::TransactionRequest;
use evm_core::{
    AccountExistence, AccountObservation, AddressCodeObservation, BlockReference,
    DeployedContractObservation, EIP1967_ADMIN_SLOT, EIP1967_BEACON_SLOT,
    EIP1967_IMPLEMENTATION_SLOT, Eip1967TargetObservations, ReadOnlyCallFailure,
    ReadOnlyCallObservation, ReadOnlyCallResult, StorageObservationOrigin, StorageSlotObservation,
};
use thiserror::Error;
use url::Url;

const MAX_STORAGE_SLOTS: usize = 128;
const MAX_PROXY_TARGETS: usize = 64;
const BEACON_IMPLEMENTATION_SELECTOR: [u8; 4] = [0x5c, 0x60, 0xda, 0x1b];

#[derive(Debug, Clone)]
pub struct InspectionConfig {
    /// HTTP(S) RPC URL. It is never copied into inspection results or errors.
    pub rpc_url: String,
    pub expected_chain_id: Option<u64>,
    pub request_timeout: Duration,
}

impl InspectionConfig {
    pub fn from_env(
        variable: &str,
        expected_chain_id: Option<u64>,
    ) -> Result<Self, InspectionError> {
        let rpc_url =
            std::env::var(variable).map_err(|_| InspectionError::MissingEnvironmentVariable {
                variable: variable.to_owned(),
            })?;
        Ok(Self {
            rpc_url,
            expected_chain_id,
            request_timeout: Duration::from_secs(15),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockSelection {
    Latest,
    Number(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectionRequest {
    pub address: String,
    pub block: BlockSelection,
    pub storage_slots: Vec<String>,
    pub include_erc1967_slots: bool,
}

impl InspectionRequest {
    pub fn new(address: impl Into<String>) -> Self {
        Self {
            address: address.into(),
            block: BlockSelection::Latest,
            storage_slots: Vec::new(),
            include_erc1967_slots: true,
        }
    }
}

#[derive(Debug, Error)]
pub enum InspectionError {
    #[error("RPC URL must be a valid http or https URL")]
    InvalidRpcUrl,
    #[error("RPC URL is missing its host")]
    RpcUrlMissingHost,
    #[error("environment variable {variable:?} is not set")]
    MissingEnvironmentVariable { variable: String },
    #[error("invalid EVM address")]
    InvalidAddress,
    #[error("invalid storage slot {slot:?}; expected at most 32 bytes of hex")]
    InvalidStorageSlot { slot: String },
    #[error("requested {requested} storage slots, exceeding the limit of {maximum}")]
    TooManyStorageSlots { requested: usize, maximum: usize },
    #[error("RPC request {method} timed out")]
    RequestTimeout { method: &'static str },
    #[error("RPC request {method} failed")]
    RpcRequestFailed { method: &'static str },
    #[error("RPC returned a chain ID different from the requested chain")]
    ChainIdMismatch { expected: u64, actual: u64 },
    #[error("requested block is unavailable")]
    BlockUnavailable,
    #[error("block response omitted its number or hash")]
    IncompleteBlockResponse,
    #[error("the inspection observation is not pinned to a block number and hash")]
    UnpinnedObservation,
    #[error("the supplied block number does not match the block hash")]
    ObservationBlockMismatch,
    #[error("the RPC chain ID does not match the supplied observation")]
    ObservationChainMismatch { observed: u64, actual: u64 },
    #[error("requested {requested} proxy targets, exceeding the limit of {maximum}")]
    TooManyProxyTargets { requested: usize, maximum: usize },
}

#[derive(Debug, Clone)]
pub struct Inspector {
    config: InspectionConfig,
}

impl Inspector {
    pub fn new(config: InspectionConfig) -> Self {
        Self { config }
    }

    pub async fn inspect(
        &self,
        request: &InspectionRequest,
    ) -> Result<DeployedContractObservation, InspectionError> {
        let url = Url::parse(&self.config.rpc_url).map_err(|_| InspectionError::InvalidRpcUrl)?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(InspectionError::InvalidRpcUrl);
        }
        if url.host_str().is_none() {
            return Err(InspectionError::RpcUrlMissingHost);
        }
        let address =
            Address::from_str(&request.address).map_err(|_| InspectionError::InvalidAddress)?;
        let slots = collect_storage_slots(request)?;

        let provider = ProviderBuilder::new()
            .disable_recommended_fillers()
            .connect_http(url);
        let chain_id = rpc(&self.config, "eth_chainId", provider.get_chain_id()).await?;
        if let Some(expected) = self.config.expected_chain_id
            && expected != chain_id
        {
            return Err(InspectionError::ChainIdMismatch {
                expected,
                actual: chain_id,
            });
        }
        let tag = match request.block {
            BlockSelection::Latest => BlockNumberOrTag::Latest,
            BlockSelection::Number(number) => BlockNumberOrTag::Number(number),
        };
        let block = rpc(
            &self.config,
            "eth_getBlockByNumber",
            provider.get_block_by_number(tag).into_future(),
        )
        .await?
        .ok_or(InspectionError::BlockUnavailable)?;
        let block_number = block.number();
        let block_hash = block.hash();
        let block_id = BlockId::hash_canonical(block_hash);
        let block_reference = BlockReference {
            number: Some(block_number),
            hash: Some(block_hash.to_string()),
        };

        let balance = rpc(
            &self.config,
            "eth_getBalance",
            provider
                .get_balance(address)
                .block_id(block_id)
                .into_future(),
        )
        .await?;
        let nonce = rpc(
            &self.config,
            "eth_getTransactionCount",
            provider
                .get_transaction_count(address)
                .block_id(block_id)
                .into_future(),
        )
        .await?;
        let code = rpc(
            &self.config,
            "eth_getCode",
            provider
                .get_code_at(address)
                .block_id(block_id)
                .into_future(),
        )
        .await?;
        let runtime_bytecode = format!("0x{}", hex::encode(&code));
        let code_exists = !code.is_empty();
        let runtime_bytecode_keccak256 = code_exists.then(|| format!("{:#x}", keccak256(&code)));
        let account = AccountObservation {
            address: address.to_string(),
            balance_wei: balance.to_string(),
            nonce,
            runtime_bytecode,
            runtime_bytecode_keccak256,
            code_exists,
            existence: if code_exists || !balance.is_zero() || nonce > 0 {
                AccountExistence::ConfirmedByObservedState
            } else {
                AccountExistence::UndeterminedWithoutProof
            },
            balance_rpc_method: "eth_getBalance".to_owned(),
            nonce_rpc_method: "eth_getTransactionCount".to_owned(),
            code_rpc_method: "eth_getCode".to_owned(),
        };

        let mut storage = Vec::with_capacity(slots.len());
        for (slot, key, origin) in slots {
            let value = rpc(
                &self.config,
                "eth_getStorageAt",
                provider
                    .get_storage_at(address, key)
                    .block_id(block_id)
                    .into_future(),
            )
            .await?;
            storage.push(StorageSlotObservation {
                slot,
                value: format!("{value:#066x}"),
                origin,
                rpc_method: "eth_getStorageAt".to_owned(),
            });
        }
        Ok(DeployedContractObservation {
            chain_id,
            address: address.to_string(),
            block: block_reference,
            account,
            storage,
        })
    }

    /// Acquires candidate-account code and beacon `implementation()` call
    /// observations at the block already recorded in `proxy`.
    pub async fn inspect_eip1967_targets(
        &self,
        proxy: &DeployedContractObservation,
        address_targets: &[String],
        beacon_targets: &[String],
    ) -> Result<Eip1967TargetObservations, InspectionError> {
        let block_number = proxy
            .block
            .number
            .ok_or(InspectionError::UnpinnedObservation)?;
        let block_hash = proxy
            .block
            .hash
            .as_deref()
            .ok_or(InspectionError::UnpinnedObservation)?;
        let block_hash = alloy::primitives::B256::from_str(block_hash)
            .map_err(|_| InspectionError::UnpinnedObservation)?;

        let mut requested_targets = address_targets.to_vec();
        requested_targets.extend_from_slice(beacon_targets);
        let address_targets = unique_validated_addresses(&requested_targets)?;
        if address_targets.len() > MAX_PROXY_TARGETS {
            return Err(InspectionError::TooManyProxyTargets {
                requested: address_targets.len(),
                maximum: MAX_PROXY_TARGETS,
            });
        }
        let beacon_targets = unique_validated_addresses(beacon_targets)?;

        let url = Url::parse(&self.config.rpc_url).map_err(|_| InspectionError::InvalidRpcUrl)?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(InspectionError::InvalidRpcUrl);
        }
        if url.host_str().is_none() {
            return Err(InspectionError::RpcUrlMissingHost);
        }
        let provider = ProviderBuilder::new()
            .disable_recommended_fillers()
            .connect_http(url);
        let actual_chain_id = rpc(&self.config, "eth_chainId", provider.get_chain_id()).await?;
        if let Some(expected) = self.config.expected_chain_id
            && expected != actual_chain_id
        {
            return Err(InspectionError::ChainIdMismatch {
                expected,
                actual: actual_chain_id,
            });
        }
        if proxy.chain_id != actual_chain_id {
            return Err(InspectionError::ObservationChainMismatch {
                observed: proxy.chain_id,
                actual: actual_chain_id,
            });
        }
        let observed_block = rpc(
            &self.config,
            "eth_getBlockByHash",
            provider.get_block_by_hash(block_hash).into_future(),
        )
        .await?
        .ok_or(InspectionError::BlockUnavailable)?;
        if observed_block.number() != block_number || observed_block.hash() != block_hash {
            return Err(InspectionError::ObservationBlockMismatch);
        }

        let block_reference = BlockReference {
            number: Some(block_number),
            hash: Some(block_hash.to_string()),
        };
        let block_id = BlockId::hash_canonical(block_hash);
        let mut address_code = Vec::with_capacity(address_targets.len());
        for address in address_targets {
            let code = rpc(
                &self.config,
                "eth_getCode",
                provider
                    .get_code_at(address)
                    .block_id(block_id)
                    .into_future(),
            )
            .await?;
            let code_exists = !code.is_empty();
            address_code.push(AddressCodeObservation {
                chain_id: actual_chain_id,
                address: address.to_string(),
                block: block_reference.clone(),
                runtime_bytecode: format!("0x{}", hex::encode(&code)),
                runtime_bytecode_keccak256: code_exists.then(|| format!("{:#x}", keccak256(&code))),
                code_exists,
                rpc_method: "eth_getCode".to_owned(),
            });
        }

        let mut beacon_implementation_calls = Vec::with_capacity(beacon_targets.len());
        for beacon in beacon_targets {
            let beacon_has_code = address_code.iter().any(|observation| {
                observation
                    .address
                    .eq_ignore_ascii_case(&beacon.to_string())
                    && observation.code_exists
            });
            if !beacon_has_code {
                continue;
            }
            let request = TransactionRequest::default()
                .to(beacon)
                .input(Bytes::from(BEACON_IMPLEMENTATION_SELECTOR.to_vec()).into());
            let result = match tokio::time::timeout(
                self.config.request_timeout,
                provider.call(request).block(block_id),
            )
            .await
            {
                Ok(Ok(return_data)) => ReadOnlyCallResult::Returned {
                    return_data: format!("0x{}", hex::encode(return_data)),
                },
                Ok(Err(_)) => ReadOnlyCallResult::Failed {
                    reason: ReadOnlyCallFailure::RpcOrExecutionError,
                },
                Err(_) => ReadOnlyCallResult::Failed {
                    reason: ReadOnlyCallFailure::TimedOut,
                },
            };
            beacon_implementation_calls.push(ReadOnlyCallObservation {
                chain_id: actual_chain_id,
                to: beacon.to_string(),
                block: block_reference.clone(),
                input: format!("0x{}", hex::encode(BEACON_IMPLEMENTATION_SELECTOR)),
                result,
                rpc_method: "eth_call".to_owned(),
            });
        }
        for call in &beacon_implementation_calls {
            let ReadOnlyCallResult::Returned { return_data } = &call.result else {
                continue;
            };
            let Some(address) = decode_canonical_nonzero_address(return_data) else {
                continue;
            };
            if address_code.iter().any(|observation| {
                observation
                    .address
                    .eq_ignore_ascii_case(&address.to_string())
            }) {
                continue;
            }
            let code = rpc(
                &self.config,
                "eth_getCode",
                provider
                    .get_code_at(address)
                    .block_id(block_id)
                    .into_future(),
            )
            .await?;
            let code_exists = !code.is_empty();
            address_code.push(AddressCodeObservation {
                chain_id: actual_chain_id,
                address: address.to_string(),
                block: block_reference.clone(),
                runtime_bytecode: format!("0x{}", hex::encode(&code)),
                runtime_bytecode_keccak256: code_exists.then(|| format!("{:#x}", keccak256(&code))),
                code_exists,
                rpc_method: "eth_getCode".to_owned(),
            });
        }
        Ok(Eip1967TargetObservations {
            chain_id: actual_chain_id,
            block: block_reference,
            address_code,
            beacon_implementation_calls,
        })
    }
}

fn unique_validated_addresses(addresses: &[String]) -> Result<Vec<Address>, InspectionError> {
    let mut parsed = addresses
        .iter()
        .map(|address| Address::from_str(address).map_err(|_| InspectionError::InvalidAddress))
        .collect::<Result<Vec<_>, _>>()?;
    parsed.sort_unstable();
    parsed.dedup();
    Ok(parsed)
}

fn decode_canonical_nonzero_address(word: &str) -> Option<Address> {
    let digits = word
        .strip_prefix("0x")
        .or_else(|| word.strip_prefix("0X"))?;
    if digits.len() != 64 || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    if digits[..24].bytes().any(|byte| byte != b'0') {
        return None;
    }
    let address = Address::from_str(&format!("0x{}", &digits[24..])).ok()?;
    (!address.is_zero()).then_some(address)
}

async fn rpc<T, E, F>(
    config: &InspectionConfig,
    method: &'static str,
    future: F,
) -> Result<T, InspectionError>
where
    F: Future<Output = Result<T, E>>,
{
    match tokio::time::timeout(config.request_timeout, future).await {
        Err(_) => Err(InspectionError::RequestTimeout { method }),
        Ok(Err(_)) => Err(InspectionError::RpcRequestFailed { method }),
        Ok(Ok(response)) => Ok(response),
    }
}

fn collect_storage_slots(
    request: &InspectionRequest,
) -> Result<Vec<(String, U256, StorageObservationOrigin)>, InspectionError> {
    let mut slots = BTreeMap::new();
    for slot in &request.storage_slots {
        let (normalized, key) = normalize_slot(slot)?;
        slots
            .entry(normalized)
            .or_insert((key, StorageObservationOrigin::Requested));
    }
    if request.include_erc1967_slots {
        for (slot, origin) in [
            (
                EIP1967_IMPLEMENTATION_SLOT,
                StorageObservationOrigin::Erc1967ImplementationSlot,
            ),
            (
                EIP1967_ADMIN_SLOT,
                StorageObservationOrigin::Erc1967AdminSlot,
            ),
            (
                EIP1967_BEACON_SLOT,
                StorageObservationOrigin::Erc1967BeaconSlot,
            ),
        ] {
            let (normalized, key) = normalize_slot(slot)?;
            slots.entry(normalized).or_insert((key, origin));
        }
    }
    if slots.len() > MAX_STORAGE_SLOTS {
        return Err(InspectionError::TooManyStorageSlots {
            requested: slots.len(),
            maximum: MAX_STORAGE_SLOTS,
        });
    }
    Ok(slots
        .into_iter()
        .map(|(slot, (key, origin))| (slot, key, origin))
        .collect())
}

fn normalize_slot(slot: &str) -> Result<(String, U256), InspectionError> {
    let digits = slot
        .strip_prefix("0x")
        .or_else(|| slot.strip_prefix("0X"))
        .unwrap_or(slot);
    if digits.is_empty()
        || digits.len() > 64
        || !digits.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(InspectionError::InvalidStorageSlot {
            slot: slot.to_owned(),
        });
    }
    let normalized_digits = format!("{:0>64}", digits.to_ascii_lowercase());
    let normalized = format!("0x{normalized_digits}");
    let bytes =
        hex::decode(normalized_digits).map_err(|_| InspectionError::InvalidStorageSlot {
            slot: slot.to_owned(),
        })?;
    let key = U256::from_be_slice(&bytes);
    Ok((normalized, key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_selected_and_known_slots_without_proxy_classification() {
        let request = InspectionRequest {
            address: "0x0000000000000000000000000000000000000001".to_owned(),
            block: BlockSelection::Latest,
            storage_slots: vec!["0x1".to_owned()],
            include_erc1967_slots: true,
        };
        let slots = collect_storage_slots(&request).expect("collect slots");
        assert_eq!(slots.len(), 4);
        assert!(slots.iter().any(|(slot, _, origin)| {
            slot == "0x0000000000000000000000000000000000000000000000000000000000000001"
                && *origin == StorageObservationOrigin::Requested
        }));
    }

    #[test]
    fn rejects_invalid_addresses_slots_urls_and_excessive_slots() {
        assert!(Address::from_str("not-an-address").is_err());
        assert!(matches!(
            normalize_slot("0xxyz"),
            Err(InspectionError::InvalidStorageSlot { .. })
        ));
        let request = InspectionRequest {
            address: "0x0000000000000000000000000000000000000001".to_owned(),
            block: BlockSelection::Latest,
            storage_slots: (0..=MAX_STORAGE_SLOTS)
                .map(|slot| format!("0x{slot:x}"))
                .collect(),
            include_erc1967_slots: false,
        };
        assert!(matches!(
            collect_storage_slots(&request),
            Err(InspectionError::TooManyStorageSlots { .. })
        ));
    }

    #[tokio::test]
    async fn uses_local_anvil_for_block_pinned_contract_and_storage_observation() {
        use alloy::primitives::{Address as AlloyAddress, B256, Bytes};
        use alloy::providers::ext::AnvilApi;

        let Ok(executable) = which_anvil() else {
            eprintln!("Skipping local EVM integration: anvil is unavailable.");
            return;
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve local rpc port");
        let port = listener.local_addr().expect("local address").port();
        drop(listener);
        let process = std::process::Command::new(executable)
            .args([
                "--host",
                "127.0.0.1",
                "--port",
                &port.to_string(),
                "--chain-id",
                "31337",
                "--silent",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("start local anvil");
        let _process = AnvilProcess(process);
        let url = format!("http://127.0.0.1:{port}");
        let config = InspectionConfig {
            rpc_url: url.clone(),
            expected_chain_id: Some(31337),
            request_timeout: Duration::from_secs(2),
        };
        let mut ready = false;
        for _ in 0..50 {
            if Inspector::new(config.clone())
                .inspect(&InspectionRequest::new(
                    "0x0000000000000000000000000000000000000001",
                ))
                .await
                .is_ok()
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(ready, "anvil did not become ready");
        let provider = ProviderBuilder::new()
            .disable_recommended_fillers()
            .connect_http(Url::parse(&url).expect("local URL"));
        let contract_address = AlloyAddress::from_str("0x0000000000000000000000000000000000001000")
            .expect("test contract address");
        let eoa_address = AlloyAddress::from_str("0x0000000000000000000000000000000000002000")
            .expect("test EOA address");
        let implementation_address =
            AlloyAddress::from_str("0x0000000000000000000000000000000000004000")
                .expect("test implementation address");
        let beacon_address = AlloyAddress::from_str("0x0000000000000000000000000000000000005000")
            .expect("test beacon address");
        let reverting_beacon = AlloyAddress::from_str("0x0000000000000000000000000000000000008000")
            .expect("test reverting beacon address");
        let malformed_beacon = AlloyAddress::from_str("0x0000000000000000000000000000000000009000")
            .expect("test malformed beacon address");
        let no_code_beacon = AlloyAddress::from_str("0x0000000000000000000000000000000000007000")
            .expect("test empty beacon address");
        provider
            .anvil_set_balance(eoa_address, U256::from(1))
            .await
            .expect("set local test EOA balance");
        provider
            .anvil_set_code(contract_address, Bytes::from(vec![0x60, 0x00]))
            .await
            .expect("set local test code");
        provider
            .anvil_set_balance(contract_address, U256::from(1234))
            .await
            .expect("set local test balance");
        provider
            .anvil_set_code(implementation_address, Bytes::from(vec![0x60, 0x00]))
            .await
            .expect("set local implementation code");
        let mut beacon_code = vec![0x7f];
        beacon_code.extend_from_slice(encode_storage_address(implementation_address).as_slice());
        beacon_code.extend_from_slice(&[0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
        provider
            .anvil_set_code(beacon_address, Bytes::from(beacon_code))
            .await
            .expect("set beacon implementation() code");
        provider
            .anvil_set_code(reverting_beacon, Bytes::from(vec![0xfe]))
            .await
            .expect("set reverting beacon code");
        provider
            .anvil_set_code(
                malformed_beacon,
                Bytes::from(vec![
                    0x60, 0x01, 0x60, 0x00, 0x53, 0x60, 0x01, 0x60, 0x00, 0xf3,
                ]),
            )
            .await
            .expect("set malformed beacon return code");
        provider
            .anvil_set_storage_at(contract_address, U256::from(1), B256::with_last_byte(0x2a))
            .await
            .expect("set local test storage");
        provider
            .anvil_set_storage_at(
                contract_address,
                storage_slot_key(EIP1967_BEACON_SLOT),
                encode_storage_address(beacon_address),
            )
            .await
            .expect("set EIP-1967 beacon slot");
        let inspector = Inspector::new(config);
        let mut request = InspectionRequest::new(contract_address.to_string());
        request.block = BlockSelection::Latest;
        request.storage_slots = vec!["0x1".to_owned()];
        let result = inspector
            .inspect(&request)
            .await
            .expect("inspect local RPC");
        assert_eq!(result.chain_id, 31337);
        assert!(result.block.number.is_some());
        assert!(result.block.hash.is_some());
        assert_eq!(result.account.balance_wei, "1234");
        assert_eq!(result.account.runtime_bytecode, "0x6000");
        assert_eq!(
            result.account.runtime_bytecode_keccak256.as_deref(),
            Some("0x07ad118d6cc8642c86c03827f276d8b791a65e5c99a3845faf186be720a1455d")
        );
        assert!(result.account.code_exists);
        assert_eq!(
            result.account.existence,
            AccountExistence::ConfirmedByObservedState
        );
        assert_eq!(result.storage.len(), 4);
        assert!(result.storage.iter().any(|slot| {
            slot.slot == "0x0000000000000000000000000000000000000000000000000000000000000001"
                && slot.value
                    == "0x000000000000000000000000000000000000000000000000000000000000002a"
        }));
        let related = inspector
            .inspect_eip1967_targets(
                &result,
                &[beacon_address.to_string()],
                &[beacon_address.to_string()],
            )
            .await
            .expect("inspect EIP-1967 target accounts at pinned block");
        assert_eq!(related.chain_id, result.chain_id);
        assert_eq!(related.block, result.block);
        assert!(related.address_code.iter().any(|observation| {
            observation.address == implementation_address.to_string()
                && observation.code_exists
                && observation.block == result.block
        }));
        assert!(related.beacon_implementation_calls.iter().any(|call| {
            call.to == beacon_address.to_string()
                && call.block == result.block
                && matches!(
                    &call.result,
                    ReadOnlyCallResult::Returned { return_data }
                        if return_data == &format!("0x{}", hex::encode(encode_storage_address(implementation_address)))
                )
        }));
        let reverting = inspector
            .inspect_eip1967_targets(
                &result,
                &[reverting_beacon.to_string()],
                &[reverting_beacon.to_string()],
            )
            .await
            .expect("observe reverting beacon call");
        assert!(matches!(
            reverting.beacon_implementation_calls[0].result,
            ReadOnlyCallResult::Failed {
                reason: ReadOnlyCallFailure::RpcOrExecutionError
            }
        ));
        let malformed = inspector
            .inspect_eip1967_targets(
                &result,
                &[malformed_beacon.to_string()],
                &[malformed_beacon.to_string()],
            )
            .await
            .expect("observe malformed beacon return");
        assert!(matches!(
                &malformed.beacon_implementation_calls[0].result,
                ReadOnlyCallResult::Returned { return_data } if return_data == "0x01"
        ));
        let empty_beacon = inspector
            .inspect_eip1967_targets(
                &result,
                &[no_code_beacon.to_string()],
                &[no_code_beacon.to_string()],
            )
            .await
            .expect("observe empty beacon without calling it");
        assert!(empty_beacon.beacon_implementation_calls.is_empty());
        let mut inconsistent_block = result.clone();
        inconsistent_block.block.number = inconsistent_block.block.number.map(|number| number + 1);
        assert!(matches!(
            inspector
                .inspect_eip1967_targets(
                    &inconsistent_block,
                    &[beacon_address.to_string()],
                    &[beacon_address.to_string()],
                )
                .await,
            Err(InspectionError::ObservationBlockMismatch)
        ));
        let eoa = inspector
            .inspect(&InspectionRequest::new(eoa_address.to_string()))
            .await
            .expect("inspect local EOA");
        assert!(!eoa.account.code_exists);
        assert_eq!(eoa.account.balance_wei, "1");
        assert_eq!(
            eoa.account.existence,
            AccountExistence::ConfirmedByObservedState
        );
        let mut explicit_block = request.clone();
        explicit_block.block =
            BlockSelection::Number(result.block.number.expect("resolved latest block number"));
        let pinned = inspector
            .inspect(&explicit_block)
            .await
            .expect("inspect explicit block");
        assert_eq!(pinned.block, result.block);
        assert_eq!(
            pinned.account.runtime_bytecode,
            result.account.runtime_bytecode
        );
        let nonexistent = inspector
            .inspect(&InspectionRequest::new(
                "0x0000000000000000000000000000000000009999",
            ))
            .await
            .expect("inspect nonexistent account");
        assert!(!nonexistent.account.code_exists);
        assert_eq!(
            nonexistent.account.existence,
            AccountExistence::UndeterminedWithoutProof
        );
        let unavailable = InspectionRequest {
            address: contract_address.to_string(),
            block: BlockSelection::Number(u64::MAX),
            storage_slots: Vec::new(),
            include_erc1967_slots: false,
        };
        assert!(matches!(
            inspector.inspect(&unavailable).await,
            Err(InspectionError::BlockUnavailable)
        ));
        let mismatch = Inspector::new(InspectionConfig {
            rpc_url: url,
            expected_chain_id: Some(1),
            request_timeout: Duration::from_secs(2),
        });
        assert!(matches!(
            mismatch
                .inspect(&InspectionRequest::new(
                    "0x0000000000000000000000000000000000000001"
                ))
                .await,
            Err(InspectionError::ChainIdMismatch { .. })
        ));
    }

    struct AnvilProcess(std::process::Child);

    impl Drop for AnvilProcess {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn which_anvil() -> Result<std::path::PathBuf, std::io::Error> {
        let path = std::env::var_os("PATH").unwrap_or_default();
        for directory in std::env::split_paths(&path) {
            let candidate = directory.join("anvil");
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "anvil not found",
        ))
    }

    fn storage_slot_key(slot: &str) -> U256 {
        let bytes = hex::decode(slot.trim_start_matches("0x")).expect("slot hex");
        U256::from_be_slice(&bytes)
    }

    fn encode_storage_address(address: alloy::primitives::Address) -> alloy::primitives::B256 {
        let mut word = [0; 32];
        word[12..].copy_from_slice(address.as_slice());
        alloy::primitives::B256::from(word)
    }

    #[tokio::test]
    async fn reports_rpc_transport_failures_timeouts_and_invalid_address() {
        let closed_listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("reserve local rpc port");
        let closed_port = closed_listener.local_addr().expect("local address").port();
        drop(closed_listener);
        let config = InspectionConfig {
            rpc_url: format!("http://127.0.0.1:{closed_port}"),
            expected_chain_id: None,
            request_timeout: Duration::from_millis(100),
        };
        assert!(matches!(
            Inspector::new(config.clone())
                .inspect(&InspectionRequest::new("invalid"))
                .await,
            Err(InspectionError::InvalidAddress)
        ));
        assert!(matches!(
            Inspector::new(config)
                .inspect(&InspectionRequest::new(
                    "0x0000000000000000000000000000000000000001"
                ))
                .await,
            Err(InspectionError::RpcRequestFailed {
                method: "eth_chainId"
            })
        ));

        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("bind stalled rpc listener");
        let address = listener.local_addr().expect("local address");
        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut request = [0; 1024];
                let _ = std::io::Read::read(&mut stream, &mut request);
                std::thread::sleep(Duration::from_millis(200));
            }
        });
        let config = InspectionConfig {
            rpc_url: format!("http://{address}"),
            expected_chain_id: None,
            request_timeout: Duration::from_millis(25),
        };
        assert!(matches!(
            Inspector::new(config)
                .inspect(&InspectionRequest::new(
                    "0x0000000000000000000000000000000000000001"
                ))
                .await,
            Err(InspectionError::RequestTimeout {
                method: "eth_chainId"
            })
        ));
        server.join().expect("join stalled RPC server");
    }
}
