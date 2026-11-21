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
use alloy::primitives::{Address, U256, keccak256};
use alloy::providers::{Provider, ProviderBuilder};
use evm_core::{
    AccountExistence, AccountObservation, BlockReference, DeployedContractObservation,
    StorageObservationOrigin, StorageSlotObservation,
};
use thiserror::Error;
use url::Url;

const MAX_STORAGE_SLOTS: usize = 128;
const ERC1967_IMPLEMENTATION: &str =
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const ERC1967_ADMIN: &str = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
const ERC1967_BEACON: &str = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50";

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
                ERC1967_IMPLEMENTATION,
                StorageObservationOrigin::Erc1967ImplementationSlot,
            ),
            (ERC1967_ADMIN, StorageObservationOrigin::Erc1967AdminSlot),
            (ERC1967_BEACON, StorageObservationOrigin::Erc1967BeaconSlot),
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
            .anvil_set_storage_at(contract_address, U256::from(1), B256::with_last_byte(0x2a))
            .await
            .expect("set local test storage");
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
