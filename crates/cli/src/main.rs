use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use compiler::{CompilationFailure, CompilationStatus, Solc, SolcConfig, build_inventory};
use evm::{BlockSelection, InspectionConfig, InspectionRequest, Inspector};
use evm_core::{ContractInventory, DeployedContractObservation};
use project::{Diagnostic, DiagnosticSeverity, discover_project};
use serde::Serialize;

#[derive(Debug, Parser)]
#[command(
    name = "evm-toolkit",
    about = "Deterministic Solidity compilation and read-only EVM inspection",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Discover a Solidity project, compile with the selected solc, and emit its contract inventory.
    Scan(ScanArgs),
    /// Read account code, balance and selected storage at a pinned block.
    Inspect(InspectArgs),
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

#[derive(Debug, Serialize)]
struct ScanReport<'a> {
    status: CompilationStatus,
    project_diagnostics: &'a [Diagnostic],
    compiler_version: &'a str,
    optimizer_enabled: bool,
    optimizer_runs: u32,
    evm_version: &'a Option<String>,
    failures: &'a [CompilationFailure],
    diagnostics: &'a [compiler::CompilerDiagnostic],
    inventory: Option<ContractInventory>,
}

async fn run(cli: Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    match cli.command {
        Command::Scan(args) => run_scan(args),
        Command::Inspect(args) => run_inspect(args).await,
    }
}

fn run_scan(args: ScanArgs) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let project = discover_project(&args.project)?;
    let discovery_failed = project
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error);
    let mut config = SolcConfig::new(args.solc);
    config.version_requirement = args.solc_version;
    config.optimizer_enabled = args.optimizer;
    config.optimizer_runs = args.optimizer_runs;
    config.evm_version = args.evm_version;
    let compilation = Solc::new(config).compile(&project)?;
    let inventory = if compilation.status == CompilationStatus::Success {
        Some(build_inventory(&project, &compilation)?)
    } else {
        None
    };
    let report = ScanReport {
        status: compilation.status,
        project_diagnostics: &project.diagnostics,
        compiler_version: &compilation.compiler_version.reported,
        optimizer_enabled: compilation.optimizer_enabled,
        optimizer_runs: compilation.optimizer_runs,
        evm_version: &compilation.evm_version,
        failures: &compilation.failures,
        diagnostics: &compilation.diagnostics,
        inventory,
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(
        if compilation.status == CompilationStatus::Success && !discovery_failed {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        },
    )
}

async fn run_inspect(args: InspectArgs) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let rpc_url = match args.rpc_url {
        Some(url) => url,
        None => std::env::var("ETH_RPC_URL").map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "provide --rpc-url or set ETH_RPC_URL",
            )
        })?,
    };
    let config = InspectionConfig {
        rpc_url,
        expected_chain_id: Some(args.chain_id),
        request_timeout: Duration::from_secs(15),
    };
    let mut request = InspectionRequest::new(args.address);
    request.block = args
        .block
        .map(BlockSelection::Number)
        .unwrap_or(BlockSelection::Latest);
    request.storage_slots = args.storage_slots;
    request.include_erc1967_slots = !args.no_erc1967_slots;
    let observation: DeployedContractObservation = Inspector::new(config).inspect(&request).await?;
    println!("{}", serde_json::to_string_pretty(&observation)?);
    Ok(ExitCode::SUCCESS)
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
