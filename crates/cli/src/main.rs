use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use engine::EvmFork;

mod commands;

#[derive(Debug, Parser)]
#[command(
    name = "evm-toolkit",
    about = "Deterministic Solidity and deployed-EVM security analysis",
    version
)]
struct Cli {
    /// Output encoding for reports.
    #[arg(long, global = true, value_enum, default_value = "json")]
    format: OutputFormat,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Json,
    Markdown,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Discover a Solidity project, compile with the selected solc, and emit its contract inventory.
    Scan(ScanArgs),
    /// Read account code, balance and selected storage at a pinned block.
    Inspect(InspectArgs),
    /// Reconstruct EIP-1967 implementation, beacon, and admin candidates at a pinned block.
    Analyze(AnalyzeArgs),
    /// Collect a block-pinned, serializable protocol snapshot.
    Snapshot(SnapshotArgs),
    /// Decode bytecode into fork-aware EVM instructions.
    Decode(BytecodeArgs),
    /// Build a basic-block control-flow graph from bytecode.
    Cfg(BytecodeArgs),
    /// Analyze proxy dispatch using a saved snapshot and runtime bytecode.
    Proxy(ProxyArgs),
    /// Compare two saved protocol snapshots.
    Compare(SnapshotPairArgs),
    /// Explain security assumptions that need reassessment across snapshots.
    Drift(SnapshotPairArgs),
    /// Reconstruct the evidence-backed trust and authority graph in a snapshot.
    Authority(SnapshotFileArgs),
    /// Compare one deployed runtime with a compiler inventory artifact.
    VerifyRuntime(VerifyRuntimeArgs),
    /// Reproduce and assess an audited build, then save the validation to a new snapshot.
    VerifyBuild(VerifyBuildArgs),
}

#[derive(Debug, Args)]
struct ScanArgs {
    /// Solidity project root. Project scripts are never executed.
    project: PathBuf,
    /// Explicit solc executable path. No compiler is downloaded or substituted.
    #[arg(long)]
    solc: PathBuf,
    /// Optional semver requirement (for example `=0.8.24`).
    #[arg(long)]
    solc_version: Option<String>,
    /// Enable optimizer.
    #[arg(long)]
    optimizer: bool,
    /// Optimizer runs when enabled (default: 200).
    #[arg(long, default_value_t = 200)]
    optimizer_runs: u32,
    /// EVM target supported by the selected solc.
    #[arg(long)]
    evm_version: Option<String>,
    /// Save the raw contract inventory as JSON for verification workflows.
    #[arg(long)]
    inventory_output: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct InspectArgs {
    /// HTTP(S) JSON-RPC endpoint. Defaults to ETH_RPC_URL.
    #[arg(long)]
    rpc_url: Option<String>,
    /// Expected chain ID; inspection fails on mismatch.
    #[arg(long, required = true)]
    chain_id: u64,
    /// EVM account address.
    #[arg(long)]
    address: String,
    /// Block number to inspect. Defaults to latest.
    #[arg(long)]
    block: Option<u64>,
    /// Storage slot to read; may be supplied multiple times.
    #[arg(long = "storage-slot")]
    storage_slots: Vec<String>,
    /// Do not read the known ERC-1967 slots.
    #[arg(long)]
    no_erc1967_slots: bool,
}

#[derive(Debug, Args)]
struct AnalyzeArgs {
    /// HTTP(S) JSON-RPC endpoint. Defaults to ETH_RPC_URL.
    #[arg(long)]
    rpc_url: Option<String>,
    /// Expected chain ID; analysis fails on mismatch.
    #[arg(long, required = true)]
    chain_id: u64,
    /// EVM proxy candidate address.
    #[arg(long)]
    address: String,
    /// Block number to analyze. Defaults to latest.
    #[arg(long)]
    block: Option<u64>,
}

#[derive(Debug, Args)]
struct SnapshotArgs {
    /// HTTP(S) JSON-RPC endpoint. Defaults to ETH_RPC_URL.
    #[arg(long)]
    rpc_url: Option<String>,
    /// Expected chain ID; collection fails on mismatch.
    #[arg(long, required = true)]
    chain_id: u64,
    /// Contract address. May be supplied multiple times (maximum 64).
    #[arg(long, required = true, num_args = 1..)]
    addresses: Vec<String>,
    /// Block number to capture. Defaults to latest.
    #[arg(long, conflicts_with = "block_hash")]
    block: Option<u64>,
    /// Block hash to capture.
    #[arg(long, conflicts_with = "block")]
    block_hash: Option<String>,
    /// Storage slot to read for each address; may be supplied multiple times.
    #[arg(long = "storage-slot")]
    storage_slots: Vec<String>,
    /// Add conservative static call-target relationships.
    #[arg(long)]
    analyze_dependencies: bool,
    /// EVM fork used if static dependency analysis is enabled.
    #[arg(long, value_enum, default_value = "cancun")]
    fork: ForkArg,
    /// Save the captured snapshot as JSON.
    #[arg(long)]
    save_to: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct BytecodeArgs {
    /// Hexadecimal EVM bytecode, optionally prefixed with 0x.
    #[arg(long)]
    bytecode: String,
    /// Fork context for opcode availability and semantics.
    #[arg(long, value_enum, default_value = "cancun")]
    fork: ForkArg,
}

#[derive(Debug, Args)]
struct ProxyArgs {
    /// JSON file containing a validated protocol snapshot.
    #[arg(long)]
    snapshot: PathBuf,
    /// Root contract address captured in the snapshot.
    #[arg(long)]
    address: String,
    /// Fork context for bytecode and control-flow analysis.
    #[arg(long, value_enum, default_value = "cancun")]
    fork: ForkArg,
}

#[derive(Debug, Args)]
struct SnapshotPairArgs {
    /// Earlier protocol snapshot JSON.
    #[arg(long)]
    previous: PathBuf,
    /// Later protocol snapshot JSON.
    #[arg(long)]
    current: PathBuf,
    /// Optional JSON containing previous and current compiler layouts.
    #[arg(long)]
    storage_layouts: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct SnapshotFileArgs {
    /// JSON file containing a validated protocol snapshot.
    #[arg(long)]
    snapshot: PathBuf,
}

#[derive(Debug, Args)]
struct VerifyRuntimeArgs {
    /// JSON file containing a ContractInventory.
    #[arg(long)]
    inventory: PathBuf,
    /// JSON file containing the deployed account observation.
    #[arg(long)]
    snapshot: PathBuf,
    /// Deployed contract address in the snapshot.
    #[arg(long)]
    address: String,
    /// Project-relative source path used to identify the compiler contract.
    #[arg(long)]
    source_path: String,
    /// Contract name in the compiler inventory.
    #[arg(long)]
    contract: String,
}

#[derive(Debug, Args)]
struct VerifyBuildArgs {
    /// JSON file containing the original ContractInventory.
    #[arg(long)]
    inventory: PathBuf,
    /// Solidity project root used for reproducible compilation.
    #[arg(long)]
    project: PathBuf,
    /// Explicit solc executable path.
    #[arg(long)]
    solc: PathBuf,
    /// Optional semver requirement for the selected compiler.
    #[arg(long)]
    solc_version: Option<String>,
    /// JSON file containing the deployed protocol snapshot.
    #[arg(long)]
    snapshot: PathBuf,
    /// Deployed contract address in the snapshot.
    #[arg(long)]
    address: String,
    /// Project-relative source path used to identify the compiler contract.
    #[arg(long)]
    source_path: String,
    /// Contract name in the compiler inventory.
    #[arg(long)]
    contract: String,
    /// Output path for the snapshot with the validation record attached.
    #[arg(long)]
    output_snapshot: PathBuf,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ForkArg {
    Frontier,
    Homestead,
    Byzantium,
    Constantinople,
    Istanbul,
    Berlin,
    London,
    Paris,
    Shanghai,
    Cancun,
}

impl From<ForkArg> for EvmFork {
    fn from(fork: ForkArg) -> Self {
        match fork {
            ForkArg::Frontier => Self::Frontier,
            ForkArg::Homestead => Self::Homestead,
            ForkArg::Byzantium => Self::Byzantium,
            ForkArg::Constantinople => Self::Constantinople,
            ForkArg::Istanbul => Self::Istanbul,
            ForkArg::Berlin => Self::Berlin,
            ForkArg::London => Self::London,
            ForkArg::Paris => Self::Paris,
            ForkArg::Shanghai => Self::Shanghai,
            ForkArg::Cancun => Self::Cancun,
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match commands::run(Cli::parse()).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
