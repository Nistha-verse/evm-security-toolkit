use serde::{Deserialize, Serialize};

use crate::contract::BlockReference;

pub const EIP1967_IMPLEMENTATION_SLOT: &str =
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
pub const EIP1967_ADMIN_SLOT: &str =
    "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
pub const EIP1967_BEACON_SLOT: &str =
    "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountExistence {
    ConfirmedByObservedState,
    UndeterminedWithoutProof,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountObservation {
    pub address: String,
    /// Account balance represented as a base-10 wei string.
    pub balance_wei: String,
    pub nonce: u64,
    /// Runtime bytecode as lowercase hex with a `0x` prefix.
    pub runtime_bytecode: String,
    pub runtime_bytecode_keccak256: Option<String>,
    pub code_exists: bool,
    pub existence: AccountExistence,
    pub balance_rpc_method: String,
    pub nonce_rpc_method: String,
    pub code_rpc_method: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageObservationOrigin {
    Requested,
    Erc1967ImplementationSlot,
    Erc1967AdminSlot,
    Erc1967BeaconSlot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageSlotObservation {
    /// Normalized 32-byte slot key, lowercase hex with `0x` prefix.
    pub slot: String,
    /// Raw 32-byte storage value, lowercase hex with `0x` prefix.
    pub value: String,
    pub origin: StorageObservationOrigin,
    pub rpc_method: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeployedContractObservation {
    pub chain_id: u64,
    pub address: String,
    pub block: BlockReference,
    pub account: AccountObservation,
    pub storage: Vec<StorageSlotObservation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressCodeObservation {
    pub chain_id: u64,
    pub address: String,
    pub block: BlockReference,
    /// Runtime bytecode as lowercase hex with a `0x` prefix.
    pub runtime_bytecode: String,
    pub runtime_bytecode_keccak256: Option<String>,
    pub code_exists: bool,
    pub rpc_method: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ReadOnlyCallResult {
    Returned { return_data: String },
    Failed { reason: ReadOnlyCallFailure },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadOnlyCallFailure {
    RpcOrExecutionError,
    TimedOut,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadOnlyCallObservation {
    pub chain_id: u64,
    pub to: String,
    pub block: BlockReference,
    /// Call data as lowercase hex with a `0x` prefix.
    pub input: String,
    pub result: ReadOnlyCallResult,
    pub rpc_method: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Eip1967TargetObservations {
    pub chain_id: u64,
    pub block: BlockReference,
    pub address_code: Vec<AddressCodeObservation>,
    pub beacon_implementation_calls: Vec<ReadOnlyCallObservation>,
}
