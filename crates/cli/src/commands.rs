use std::io::Read;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use compiler::{
    AuditedBuildAssessment, CompilationFailure, CompilationStatus, RuntimeBytecodeVerification,
    Solc, SolcConfig, assess_audited_build_equivalence, attach_build_verification, build_inventory,
    verify_runtime_bytecode,
};
use engine::{
    ProxyAnalysis, SecurityDriftReport, SnapshotDiff, SnapshotStorageLayouts, TrustAuthorityGraph,
    analyze_control_flow_hex_with_stack, analyze_proxy_execution, analyze_security_drift,
    compare_snapshots, decode_hex, eip1967_beacon_addresses, eip1967_target_addresses,
    enrich_snapshot_dependencies, reconstruct_eip1967, reconstruct_trust_authority,
};
use evm::{BlockSelection, InspectionConfig, InspectionRequest, Inspector, SnapshotRequest};
use evm_core::{
    ContractIdentity, ContractInventory, DeployedContractObservation, Eip1967TargetObservations,
    InventoryContract, ProtocolSnapshot,
};
use project::{Diagnostic, DiagnosticSeverity, Project, discover_project};
use serde::{Serialize, de::DeserializeOwned};

use super::{
    AnalyzeArgs, BytecodeArgs, Cli, Command, InspectArgs, OutputFormat, ProxyArgs, ScanArgs,
    SnapshotArgs, SnapshotFileArgs, SnapshotPairArgs, VerifyBuildArgs, VerifyRuntimeArgs,
};

const MAX_JSON_INPUT_BYTES: u64 = 128 * 1024 * 1024;

pub(super) async fn run(cli: Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let format = cli.format;
    match cli.command {
        Command::Scan(args) => run_scan(args, format),
        Command::Inspect(args) => run_inspect(args, format).await,
        Command::Analyze(args) => run_analyze(args, format).await,
        Command::Snapshot(args) => run_snapshot(args, format).await,
        Command::Decode(args) => run_decode(args, format),
        Command::Cfg(args) => run_cfg(args, format),
        Command::Proxy(args) => run_proxy(args, format),
        Command::Compare(args) => run_compare(args, format),
        Command::Drift(args) => run_drift(args, format),
        Command::Authority(args) => run_authority(args, format),
        Command::VerifyRuntime(args) => run_verify_runtime(args, format),
        Command::VerifyBuild(args) => run_verify_build(args, format),
    }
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

#[derive(Debug, Serialize)]
struct RuntimeVerificationReport<'a> {
    contract: &'a str,
    address: &'a str,
    verification: RuntimeBytecodeVerification,
}

#[derive(Debug, Serialize)]
struct BuildVerificationReport<'a> {
    contract: &'a str,
    address: &'a str,
    assessment: &'a AuditedBuildAssessment,
    updated_snapshot: &'a Path,
}

fn run_scan(args: ScanArgs, format: OutputFormat) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let project = discover_project(&args.project)?;
    let discovery_failed = has_discovery_errors(&project);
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
    if let (Some(path), Some(inventory)) = (&args.inventory_output, &inventory) {
        save_json(path, inventory)?;
    }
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
    emit(format, "Solidity project scan", &report)?;
    Ok(
        if compilation.status == CompilationStatus::Success && !discovery_failed {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        },
    )
}

async fn run_inspect(
    args: InspectArgs,
    format: OutputFormat,
) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let config = inspection_config(args.rpc_url, args.chain_id)?;
    let mut request = InspectionRequest::new(args.address);
    request.block = args
        .block
        .map(BlockSelection::Number)
        .unwrap_or(BlockSelection::Latest);
    request.storage_slots = args.storage_slots;
    request.include_erc1967_slots = !args.no_erc1967_slots;
    let observation: DeployedContractObservation = Inspector::new(config).inspect(&request).await?;
    emit(format, "Account inspection", &observation)?;
    Ok(ExitCode::SUCCESS)
}

async fn run_analyze(
    args: AnalyzeArgs,
    format: OutputFormat,
) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let config = inspection_config(args.rpc_url, args.chain_id)?;
    let mut request = InspectionRequest::new(args.address);
    request.block = args
        .block
        .map(BlockSelection::Number)
        .unwrap_or(BlockSelection::Latest);
    let inspector = Inspector::new(config);
    let proxy = inspector.inspect(&request).await?;
    let related_addresses = eip1967_target_addresses(&proxy);
    let beacons = eip1967_beacon_addresses(&proxy);
    let targets = inspector
        .inspect_eip1967_targets(&proxy, &related_addresses, &beacons)
        .await?;
    let analysis: ProxyAnalysis = reconstruct_eip1967(&proxy, Some(&targets));
    emit(format, "EIP-1967 observations", &analysis)?;
    Ok(ExitCode::SUCCESS)
}

async fn run_snapshot(
    args: SnapshotArgs,
    format: OutputFormat,
) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let config = inspection_config(args.rpc_url, args.chain_id)?;
    let mut request = SnapshotRequest::new(args.addresses);
    request.block = match (args.block, args.block_hash) {
        (Some(number), None) => BlockSelection::Number(number),
        (None, Some(hash)) => BlockSelection::Hash(hash),
        (None, None) => BlockSelection::Latest,
        (Some(_), Some(_)) => {
            return Err("--block and --block-hash cannot be used together".into());
        }
    };
    request.storage_slots = args.storage_slots;
    let inspector = Inspector::new(config);
    let mut snapshot = inspector.inspect_snapshot(&request).await?;
    if args.analyze_dependencies {
        enrich_snapshot_dependencies(&mut snapshot, args.fork.into())?;
    }
    if let Some(path) = &args.save_to {
        save_json(path, &snapshot)?;
    }
    emit(format, "Protocol snapshot", &snapshot)?;
    Ok(ExitCode::SUCCESS)
}

fn run_decode(
    args: BytecodeArgs,
    format: OutputFormat,
) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let instructions = decode_hex(&args.bytecode, args.fork.into())?;
    emit(format, "EVM bytecode instructions", &instructions)?;
    Ok(ExitCode::SUCCESS)
}

fn run_cfg(
    args: BytecodeArgs,
    format: OutputFormat,
) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let (graph, _) = analyze_control_flow_hex_with_stack(&args.bytecode, args.fork.into())?;
    emit(format, "EVM control-flow graph", &graph)?;
    Ok(ExitCode::SUCCESS)
}

fn run_proxy(
    args: ProxyArgs,
    format: OutputFormat,
) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let snapshot: ProtocolSnapshot = load_json(&args.snapshot)?;
    snapshot.validate()?;
    let contract = snapshot
        .contracts
        .iter()
        .find(|contract| same_address(&contract.address, &args.address))
        .ok_or_else(|| {
            format!(
                "address {} is not a root contract in the snapshot",
                args.address
            )
        })?;
    let targets = Eip1967TargetObservations {
        chain_id: snapshot.chain_id,
        block: snapshot.block.clone(),
        address_code: snapshot.related_contracts.clone(),
        beacon_implementation_calls: snapshot.beacon_implementation_calls.clone(),
    };
    let analysis = analyze_proxy_execution(contract, Some(&targets), args.fork.into())?;
    emit(format, "Proxy execution analysis", &analysis)?;
    Ok(ExitCode::SUCCESS)
}

fn run_compare(
    args: SnapshotPairArgs,
    format: OutputFormat,
) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let previous: ProtocolSnapshot = load_json(&args.previous)?;
    let current: ProtocolSnapshot = load_json(&args.current)?;
    let layouts = load_layouts(args.storage_layouts.as_deref())?;
    let diff: SnapshotDiff = compare_snapshots(&previous, &current, &layouts)?;
    emit(format, "Protocol snapshot comparison", &diff)?;
    Ok(ExitCode::SUCCESS)
}

fn run_drift(
    args: SnapshotPairArgs,
    format: OutputFormat,
) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let previous: ProtocolSnapshot = load_json(&args.previous)?;
    let current: ProtocolSnapshot = load_json(&args.current)?;
    let layouts = load_layouts(args.storage_layouts.as_deref())?;
    let report: SecurityDriftReport = analyze_security_drift(&previous, &current, &layouts)?;
    emit(format, "Security drift analysis", &report)?;
    Ok(ExitCode::SUCCESS)
}

fn run_authority(
    args: SnapshotFileArgs,
    format: OutputFormat,
) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let snapshot: ProtocolSnapshot = load_json(&args.snapshot)?;
    let graph: TrustAuthorityGraph = reconstruct_trust_authority(&snapshot)?;
    emit(format, "Trust and authority graph", &graph)?;
    Ok(ExitCode::SUCCESS)
}

fn run_verify_runtime(
    args: VerifyRuntimeArgs,
    format: OutputFormat,
) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let inventory: ContractInventory = load_json(&args.inventory)?;
    let snapshot: ProtocolSnapshot = load_json(&args.snapshot)?;
    snapshot.validate()?;
    let identity = ContractIdentity::new(args.source_path, args.contract);
    let contract = find_inventory_contract(&inventory, &identity)?;
    let runtime = contract
        .runtime_bytecode
        .as_ref()
        .ok_or_else(|| format!("{} has no runtime bytecode artifact", identity.id))?;
    let deployed = find_deployed_account(&snapshot, &args.address)?;
    let verification = verify_runtime_bytecode(runtime, &deployed.account)?;
    let report = RuntimeVerificationReport {
        contract: &identity.id,
        address: &deployed.address,
        verification,
    };
    emit(format, "Runtime bytecode verification", &report)?;
    Ok(ExitCode::SUCCESS)
}

fn run_verify_build(
    args: VerifyBuildArgs,
    format: OutputFormat,
) -> Result<ExitCode, Box<dyn std::error::Error>> {
    if args.snapshot == args.output_snapshot {
        return Err("output snapshot must differ from the input snapshot".into());
    }
    let audited: ContractInventory = load_json(&args.inventory)?;
    let mut snapshot: ProtocolSnapshot = load_json(&args.snapshot)?;
    snapshot.validate()?;
    let (deployed_address, deployed_account) = {
        let deployed = find_deployed_account(&snapshot, &args.address)?;
        (deployed.address.clone(), deployed.account.clone())
    };
    let project = discover_project(&args.project)?;
    if has_discovery_errors(&project) {
        return Err(
            "project discovery reported errors; reproducible build was not attempted".into(),
        );
    }
    let identity = ContractIdentity::new(args.source_path, args.contract);
    let mut config = SolcConfig::new(args.solc);
    config.version_requirement = args.solc_version;
    config.optimizer_enabled = audited.settings.optimizer_enabled;
    config.optimizer_runs = audited.settings.optimizer_runs;
    config.evm_version = audited.settings.evm_version.clone();
    let compiler = Solc::new(config);
    let assessment = assess_audited_build_equivalence(
        &compiler,
        &project,
        &audited,
        &identity,
        &deployed_account,
    )?;
    attach_build_verification(
        &mut snapshot,
        &deployed_address,
        &audited.compilation_unit.id,
        &assessment,
    )?;
    save_json(&args.output_snapshot, &snapshot)?;
    let report = BuildVerificationReport {
        contract: &identity.id,
        address: &deployed_address,
        assessment: &assessment,
        updated_snapshot: &args.output_snapshot,
    };
    emit(format, "Audited build assessment", &report)?;
    Ok(ExitCode::SUCCESS)
}

fn inspection_config(
    rpc_url: Option<String>,
    chain_id: u64,
) -> Result<InspectionConfig, std::io::Error> {
    let rpc_url = match rpc_url {
        Some(url) => url,
        None => std::env::var("ETH_RPC_URL").map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "provide --rpc-url or set ETH_RPC_URL",
            )
        })?,
    };
    Ok(InspectionConfig {
        rpc_url,
        expected_chain_id: Some(chain_id),
        request_timeout: Duration::from_secs(15),
    })
}

fn emit<T: Serialize>(
    format: OutputFormat,
    title: &str,
    report: &T,
) -> Result<(), report::ReportError> {
    let rendered = match format {
        OutputFormat::Json => report::render_json(report)?,
        OutputFormat::Markdown => report::render_markdown(title, report)?,
    };
    println!("{rendered}");
    Ok(())
}

fn load_json<T: DeserializeOwned>(path: &Path) -> Result<T, Box<dyn std::error::Error>> {
    let metadata = std::fs::metadata(path)?;
    if metadata.len() > MAX_JSON_INPUT_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("JSON input exceeds the {MAX_JSON_INPUT_BYTES}-byte limit."),
        )
        .into());
    }
    let file = std::fs::File::open(path)?;
    let mut contents = Vec::new();
    file.take(MAX_JSON_INPUT_BYTES.saturating_add(1))
        .read_to_end(&mut contents)?;
    if contents.len() as u64 > MAX_JSON_INPUT_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("JSON input exceeds the {MAX_JSON_INPUT_BYTES}-byte limit."),
        )
        .into());
    }
    Ok(serde_json::from_slice(&contents)?)
}

fn save_json<T: Serialize>(path: &Path, value: &T) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::write(path, serde_json::to_vec_pretty(value)?)?;
    Ok(())
}

fn load_layouts(path: Option<&Path>) -> Result<SnapshotStorageLayouts, Box<dyn std::error::Error>> {
    match path {
        Some(path) => Ok(load_json(path)?),
        None => Ok(SnapshotStorageLayouts::default()),
    }
}

fn find_inventory_contract<'a>(
    inventory: &'a ContractInventory,
    identity: &ContractIdentity,
) -> Result<&'a InventoryContract, Box<dyn std::error::Error>> {
    inventory
        .contracts
        .iter()
        .find(|contract| contract.identity == *identity)
        .ok_or_else(|| format!("contract {} is not present in the inventory", identity.id).into())
}

fn find_deployed_account<'a>(
    snapshot: &'a ProtocolSnapshot,
    address: &str,
) -> Result<&'a DeployedContractObservation, Box<dyn std::error::Error>> {
    snapshot
        .contracts
        .iter()
        .find(|contract| same_address(&contract.address, address))
        .ok_or_else(|| format!("address {address} is not a root contract in the snapshot").into())
}

fn same_address(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right)
}

fn has_discovery_errors(project: &Project) -> bool {
    project
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_input_over_the_size_limit_is_rejected_before_parsing() {
        let directory = tempfile::tempdir().expect("temporary input directory");
        let path = directory.path().join("oversized.json");
        std::fs::File::create(&path)
            .expect("create sparse input")
            .set_len(MAX_JSON_INPUT_BYTES + 1)
            .expect("extend sparse input");

        let error = load_json::<serde_json::Value>(&path).expect_err("oversized JSON input");

        assert!(error.to_string().contains("exceeds the"));
    }
}
