//! Safe adapter for invoking a specifically configured `solc` executable.
//!
//! The adapter consumes the owned, normalized sources from `project::Project`
//! and passes Standard JSON through stdin. It never searches for wrappers,
//! runs project scripts, or downloads compiler binaries.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use project::{Project, Remapping};
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;

pub mod inventory;
pub mod verification;

pub use inventory::{InventoryError, build_inventory, normalize_bytecode};
pub use verification::{
    AuditedBuildAssessment, AuditedBuildError, BuildMetadataComparison, ReproducibilityError,
    RuntimeBytecodeVerification, RuntimeVerificationError, SnapshotBuildVerificationError,
    VerificationStatus, assess_audited_build_equivalence, attach_build_verification,
    compare_build_metadata, verify_reproducible_compilation, verify_runtime_bytecode,
};

const MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;
const MAX_STDOUT_BYTES: usize = 128 * 1024 * 1024;
const MAX_STDERR_BYTES: usize = 4 * 1024 * 1024;
const MAX_VERSION_OUTPUT_BYTES: usize = 16 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Debug, Clone)]
pub struct SolcConfig {
    /// Explicit path to the executable; no fallback search is performed.
    pub executable: PathBuf,
    /// Optional semver requirement, such as `=0.8.24` or `^0.8.20`.
    pub version_requirement: Option<String>,
    pub timeout: Duration,
    pub optimizer_enabled: bool,
    pub optimizer_runs: u32,
    pub evm_version: Option<String>,
}

impl SolcConfig {
    pub fn new(executable: impl Into<PathBuf>) -> Self {
        Self {
            executable: executable.into(),
            version_requirement: None,
            timeout: Duration::from_secs(60),
            optimizer_enabled: false,
            optimizer_runs: 200,
            evm_version: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompilerVersion {
    pub version: Version,
    /// The complete version token reported by solc, including commit/platform.
    pub reported: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Error,
    Warning,
    Information,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLocation {
    pub file: Option<String>,
    pub start: Option<u64>,
    pub end: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompilerDiagnostic {
    pub severity: DiagnosticSeverity,
    pub error_code: Option<String>,
    pub error_type: Option<String>,
    pub component: Option<String>,
    pub message: String,
    pub formatted_message: Option<String>,
    pub source_location: Option<SourceLocation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompilationFailure {
    CompilerReportedErrors,
    NonZeroExit {
        code: Option<i32>,
    },
    MissingOutputField {
        field: String,
    },
    MissingSourceOutput {
        source: String,
    },
    MissingArtifact {
        source: String,
        contract: String,
        artifact: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompilationStatus {
    Success,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompiledSource {
    pub id: Option<u64>,
    pub ast: Option<Value>,
    pub raw: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompiledContract {
    pub abi: Option<Value>,
    pub metadata: Option<String>,
    pub storage_layout: Option<Value>,
    pub evm: Option<Value>,
    pub raw: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StandardJsonOutput {
    pub sources: BTreeMap<String, CompiledSource>,
    pub contracts: BTreeMap<String, BTreeMap<String, CompiledContract>>,
    /// Complete parsed compiler JSON, retained to avoid discarding fields that
    /// this adapter does not yet model.
    pub raw: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Compilation {
    pub status: CompilationStatus,
    pub failures: Vec<CompilationFailure>,
    pub compiler_version: CompilerVersion,
    pub optimizer_enabled: bool,
    pub optimizer_runs: u32,
    pub evm_version: Option<String>,
    pub diagnostics: Vec<CompilerDiagnostic>,
    pub output: StandardJsonOutput,
    pub process_stderr: String,
}

#[derive(Debug, Error)]
pub enum CompilerError {
    #[error("failed to start configured compiler {executable}: {source}")]
    Startup {
        executable: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("configured compiler timed out after {0:?}")]
    Timeout(Duration),
    #[error("compiler input exceeds the {limit}-byte limit")]
    InputTooLarge { limit: usize },
    #[error("compiler {stream} exceeds the {limit}-byte limit")]
    OutputTooLarge { stream: &'static str, limit: usize },
    #[error("failed while communicating with compiler: {0}")]
    ProcessIo(#[source] io::Error),
    #[error("configured compiler returned invalid UTF-8 for {0}")]
    InvalidUtf8(&'static str),
    #[error("configured compiler did not report a parseable version")]
    InvalidVersionOutput,
    #[error("invalid compiler version requirement {0:?}")]
    InvalidVersionRequirement(String),
    #[error("configured compiler version {actual} does not match requirement {requirement:?}")]
    VersionMismatch {
        actual: Version,
        requirement: String,
    },
    #[error("unsupported EVM version {0:?}")]
    UnsupportedEvmVersion(String),
    #[error("optimizer runs must be greater than zero")]
    InvalidOptimizerRuns,
    #[error("failed to serialize Standard JSON input: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("compiler returned malformed Standard JSON: {0}")]
    MalformedJson(#[source] serde_json::Error),
    #[error("compiler Standard JSON output is missing required field {0:?}")]
    MissingOutputField(&'static str),
}

/// Configured `solc` integration.
#[derive(Debug, Clone)]
pub struct Solc {
    config: SolcConfig,
}

impl Solc {
    pub fn new(config: SolcConfig) -> Self {
        Self { config }
    }

    pub fn version(&self) -> Result<CompilerVersion, CompilerError> {
        let output = run_process(
            &self.config.executable,
            &["--version"],
            &[],
            self.config.timeout,
            MAX_VERSION_OUTPUT_BYTES,
            MAX_STDERR_BYTES,
        )?;
        if !output.status.success() {
            return Err(CompilerError::InvalidVersionOutput);
        }
        let stdout = std::str::from_utf8(&output.stdout)
            .map_err(|_| CompilerError::InvalidUtf8("version output"))?;
        parse_version(stdout)
    }

    pub fn compile(&self, project: &Project) -> Result<Compilation, CompilerError> {
        validate_optimizer_runs(&self.config)?;
        let compiler_version = self.version()?;
        if let Some(requirement) = &self.config.version_requirement {
            let parsed = VersionReq::parse(requirement)
                .map_err(|_| CompilerError::InvalidVersionRequirement(requirement.clone()))?;
            if !parsed.matches(&compiler_version.version) {
                return Err(CompilerError::VersionMismatch {
                    actual: compiler_version.version,
                    requirement: requirement.clone(),
                });
            }
        }
        let (input, unsupported_outputs) =
            build_standard_json_input(project, &self.config, &compiler_version.version)?;
        let input = serde_json::to_vec(&input)?;
        if input.len() > MAX_INPUT_BYTES {
            return Err(CompilerError::InputTooLarge {
                limit: MAX_INPUT_BYTES,
            });
        }
        let output = run_process(
            &self.config.executable,
            &["--standard-json"],
            &input,
            self.config.timeout,
            MAX_STDOUT_BYTES,
            MAX_STDERR_BYTES,
        )?;
        let stdout = std::str::from_utf8(&output.stdout)
            .map_err(|_| CompilerError::InvalidUtf8("Standard JSON output"))?;
        let json_output = parse_standard_json_output(stdout)?;
        let mut diagnostics = parse_diagnostics(&json_output);
        for unsupported in &unsupported_outputs {
            diagnostics.push(CompilerDiagnostic {
                severity: DiagnosticSeverity::Information,
                error_code: None,
                error_type: Some("UnsupportedOutput".to_owned()),
                component: Some("toolkit".to_owned()),
                message: format!(
                    "The configured solc {} does not support requested output {unsupported}; it was omitted.",
                    compiler_version.version
                ),
                formatted_message: None,
                source_location: None,
            });
        }
        let parsed_output = parse_artifacts(json_output)?;
        let mut failures = Vec::new();
        if parsed_output.raw.get("sources").is_none() {
            failures.push(CompilationFailure::MissingOutputField {
                field: "sources".to_owned(),
            });
        }
        if parsed_output.raw.get("contracts").is_none() {
            failures.push(CompilationFailure::MissingOutputField {
                field: "contracts".to_owned(),
            });
        }
        if diagnostics
            .iter()
            .any(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
        {
            failures.push(CompilationFailure::CompilerReportedErrors);
        }
        if !output.status.success() {
            failures.push(CompilationFailure::NonZeroExit {
                code: output.status.code(),
            });
        }
        for source in &project.sources {
            match parsed_output.sources.get(&source.path) {
                None => failures.push(CompilationFailure::MissingSourceOutput {
                    source: source.path.clone(),
                }),
                Some(compiled) if compiled.id.is_none() || compiled.ast.is_none() => {
                    failures.push(CompilationFailure::MissingOutputField {
                        field: format!("sources.{}.id/ast", source.path),
                    });
                }
                Some(_) => {}
            }
        }
        for (source, contracts) in &parsed_output.contracts {
            for (contract, artifact) in contracts {
                for (field, present) in [
                    ("abi", artifact.abi.is_some()),
                    ("metadata", artifact.metadata.is_some()),
                    (
                        "evm.bytecode.object",
                        artifact
                            .evm
                            .as_ref()
                            .and_then(|evm| evm.get("bytecode"))
                            .and_then(|bytecode| bytecode.get("object"))
                            .is_some(),
                    ),
                    (
                        "evm.deployedBytecode.object",
                        artifact
                            .evm
                            .as_ref()
                            .and_then(|evm| evm.get("deployedBytecode"))
                            .and_then(|bytecode| bytecode.get("object"))
                            .is_some(),
                    ),
                ] {
                    if !present {
                        failures.push(CompilationFailure::MissingArtifact {
                            source: source.clone(),
                            contract: contract.clone(),
                            artifact: field.to_owned(),
                        });
                    }
                }
            }
        }
        Ok(Compilation {
            status: if failures.is_empty() {
                CompilationStatus::Success
            } else {
                CompilationStatus::Failed
            },
            failures,
            compiler_version,
            optimizer_enabled: self.config.optimizer_enabled,
            optimizer_runs: self.config.optimizer_runs,
            evm_version: self.config.evm_version.clone(),
            diagnostics,
            output: parsed_output,
            process_stderr: String::from_utf8(output.stderr)
                .map_err(|_| CompilerError::InvalidUtf8("stderr"))?,
        })
    }
}

pub fn build_standard_json_input(
    project: &Project,
    config: &SolcConfig,
    compiler_version: &Version,
) -> Result<(Value, Vec<String>), CompilerError> {
    validate_optimizer_runs(config)?;
    if let Some(evm_version) = &config.evm_version
        && !valid_evm_version(evm_version, compiler_version)
    {
        return Err(CompilerError::UnsupportedEvmVersion(evm_version.clone()));
    }
    let mut sources = Map::new();
    for source in &project.sources {
        sources.insert(source.path.clone(), json!({ "content": source.content }));
    }
    let mut output_fields = vec![
        "abi",
        "metadata",
        "evm.bytecode.object",
        "evm.bytecode.linkReferences",
        "evm.bytecode.sourceMap",
        "evm.deployedBytecode.object",
        "evm.deployedBytecode.linkReferences",
        "evm.deployedBytecode.sourceMap",
    ];
    let mut unsupported = Vec::new();
    if compiler_version >= &Version::new(0, 5, 13) {
        output_fields.push("storageLayout");
    } else {
        unsupported.push("storageLayout".to_owned());
    }
    if compiler_version >= &Version::new(0, 6, 5) {
        output_fields.push("evm.deployedBytecode.immutableReferences");
    } else {
        unsupported.push("evm.deployedBytecode.immutableReferences".to_owned());
    }
    let mut settings = Map::new();
    settings.insert(
        "optimizer".to_owned(),
        json!({
            "enabled": config.optimizer_enabled,
            "runs": config.optimizer_runs,
        }),
    );
    if let Some(evm_version) = &config.evm_version {
        settings.insert("evmVersion".to_owned(), json!(evm_version));
    }
    let remappings: Vec<String> = project
        .config
        .remappings
        .iter()
        .map(format_remapping)
        .collect();
    if !remappings.is_empty() {
        settings.insert("remappings".to_owned(), json!(remappings));
    }
    settings.insert(
        "outputSelection".to_owned(),
        json!({
            "*": {
                "": ["ast"],
                "*": output_fields,
            }
        }),
    );
    Ok((
        json!({
            "language": "Solidity",
            "sources": sources,
            "settings": settings,
        }),
        unsupported,
    ))
}

fn validate_optimizer_runs(config: &SolcConfig) -> Result<(), CompilerError> {
    if config.optimizer_runs == 0 {
        return Err(CompilerError::InvalidOptimizerRuns);
    }
    Ok(())
}

fn valid_evm_version(value: &str, version: &Version) -> bool {
    let (minimum, maximum) = match value {
        "homestead" => (Version::new(0, 4, 21), None),
        "tangerineWhistle" => (Version::new(0, 4, 22), None),
        "spuriousDragon" => (Version::new(0, 4, 22), None),
        "byzantium" => (Version::new(0, 4, 21), None),
        "constantinople" => (Version::new(0, 5, 5), None),
        "petersburg" => (Version::new(0, 5, 5), None),
        "istanbul" => (Version::new(0, 5, 14), None),
        "berlin" => (Version::new(0, 8, 5), None),
        "london" => (Version::new(0, 8, 7), None),
        "paris" => (Version::new(0, 8, 18), None),
        "shanghai" => (Version::new(0, 8, 20), None),
        "cancun" => (Version::new(0, 8, 24), None),
        "prague" => (Version::new(0, 8, 29), None),
        "osaka" => (Version::new(0, 8, 30), None),
        _ => return false,
    };
    version >= &minimum && maximum.is_none_or(|maximum| version <= &maximum)
}

fn format_remapping(remapping: &Remapping) -> String {
    let context = remapping
        .context
        .as_ref()
        .map(|context| format!("{context}:"))
        .unwrap_or_default();
    format!("{context}{}={}", remapping.prefix, remapping.target)
}

fn parse_version(stdout: &str) -> Result<CompilerVersion, CompilerError> {
    let reported = stdout
        .lines()
        .find_map(|line| line.trim().strip_prefix("Version:"))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or(CompilerError::InvalidVersionOutput)?;
    let semver_token = reported.split('+').next().unwrap_or(reported);
    let version = Version::parse(semver_token).map_err(|_| CompilerError::InvalidVersionOutput)?;
    Ok(CompilerVersion {
        version,
        reported: reported.to_owned(),
    })
}

fn parse_standard_json_output(stdout: &str) -> Result<Value, CompilerError> {
    let json_text = stdout
        .lines()
        .skip_while(|line| line.trim_start().starts_with(">>>"))
        .collect::<Vec<_>>()
        .join("\n");
    serde_json::from_str(&json_text).map_err(CompilerError::MalformedJson)
}

fn parse_diagnostics(output: &Value) -> Vec<CompilerDiagnostic> {
    output
        .get("errors")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|item| {
            let severity = match item.get("severity").and_then(Value::as_str) {
                Some("error") => DiagnosticSeverity::Error,
                Some("warning") => DiagnosticSeverity::Warning,
                Some("info") => DiagnosticSeverity::Information,
                _ => DiagnosticSeverity::Other,
            };
            let location = item.get("sourceLocation").map(|location| SourceLocation {
                file: location
                    .get("file")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                start: location.get("start").and_then(Value::as_u64),
                end: location.get("end").and_then(Value::as_u64),
            });
            CompilerDiagnostic {
                severity,
                error_code: item
                    .get("errorCode")
                    .and_then(value_to_string)
                    .or_else(|| item.get("code").and_then(value_to_string)),
                error_type: item.get("type").and_then(Value::as_str).map(str::to_owned),
                component: item
                    .get("component")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                message: item
                    .get("message")
                    .and_then(Value::as_str)
                    .or_else(|| item.get("formattedMessage").and_then(Value::as_str))
                    .unwrap_or("Compiler returned a diagnostic without a message.")
                    .to_owned(),
                formatted_message: item
                    .get("formattedMessage")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                source_location: location,
            }
        })
        .collect()
}

fn value_to_string(value: &Value) -> Option<String> {
    value
        .as_str()
        .map(str::to_owned)
        .or_else(|| value.as_u64().map(|number| number.to_string()))
}

fn parse_artifacts(output: Value) -> Result<StandardJsonOutput, CompilerError> {
    let has_errors = output
        .get("errors")
        .and_then(Value::as_array)
        .is_some_and(|errors| {
            errors
                .iter()
                .any(|error| error.get("severity").and_then(Value::as_str) == Some("error"))
        });
    let empty = Map::new();
    let sources_value = match output.get("sources").and_then(Value::as_object) {
        Some(sources) => sources,
        None if has_errors => &empty,
        None => return Err(CompilerError::MissingOutputField("sources")),
    };
    let sources = sources_value
        .iter()
        .map(|(path, raw)| {
            (
                path.clone(),
                CompiledSource {
                    id: raw.get("id").and_then(Value::as_u64),
                    ast: raw.get("ast").cloned(),
                    raw: raw.clone(),
                },
            )
        })
        .collect();
    let contracts_value = match output.get("contracts").and_then(Value::as_object) {
        Some(contracts) => contracts,
        None if has_errors => &empty,
        None => return Err(CompilerError::MissingOutputField("contracts")),
    };
    let contracts = contracts_value
        .iter()
        .map(|(source, values)| {
            let contracts = values
                .as_object()
                .into_iter()
                .flatten()
                .map(|(name, raw)| {
                    (
                        name.clone(),
                        CompiledContract {
                            abi: raw.get("abi").cloned(),
                            metadata: raw
                                .get("metadata")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                            storage_layout: raw.get("storageLayout").cloned(),
                            evm: raw.get("evm").cloned(),
                            raw: raw.clone(),
                        },
                    )
                })
                .collect();
            (source.clone(), contracts)
        })
        .collect();
    Ok(StandardJsonOutput {
        sources,
        contracts,
        raw: output,
    })
}

struct ProcessOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn run_process(
    executable: &Path,
    arguments: &[&str],
    input: &[u8],
    timeout: Duration,
    stdout_limit: usize,
    stderr_limit: usize,
) -> Result<ProcessOutput, CompilerError> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(CompilerError::InputTooLarge {
            limit: MAX_INPUT_BYTES,
        });
    }
    let mut child = Command::new(executable)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|source| CompilerError::Startup {
            executable: executable.to_path_buf(),
            source,
        })?;
    let stdin = child.stdin.take().ok_or_else(|| {
        CompilerError::ProcessIo(io::Error::other("compiler stdin pipe unavailable"))
    })?;
    let stdout = child.stdout.take().ok_or_else(|| {
        CompilerError::ProcessIo(io::Error::other("compiler stdout pipe unavailable"))
    })?;
    let stderr = child.stderr.take().ok_or_else(|| {
        CompilerError::ProcessIo(io::Error::other("compiler stderr pipe unavailable"))
    })?;
    let input_bytes = input.to_vec();
    let writer = thread::spawn(move || {
        let mut stdin = stdin;
        stdin.write_all(&input_bytes)
    });
    let stdout_reader = thread::spawn(move || read_limited(stdout, stdout_limit));
    let stderr_reader = thread::spawn(move || read_limited(stderr, stderr_limit));
    let status = wait_with_timeout(&mut child, timeout)?;
    let stdout = stdout_reader
        .join()
        .map_err(|_| CompilerError::ProcessIo(io::Error::other("stdout reader panicked")))?
        .map_err(CompilerError::ProcessIo)?;
    let stderr = stderr_reader
        .join()
        .map_err(|_| CompilerError::ProcessIo(io::Error::other("stderr reader panicked")))?
        .map_err(CompilerError::ProcessIo)?;
    let write_result = writer
        .join()
        .map_err(|_| CompilerError::ProcessIo(io::Error::other("stdin writer panicked")))?;
    if stdout.len() > stdout_limit {
        return Err(CompilerError::OutputTooLarge {
            stream: "stdout",
            limit: stdout_limit,
        });
    }
    if stderr.len() > stderr_limit {
        return Err(CompilerError::OutputTooLarge {
            stream: "stderr",
            limit: stderr_limit,
        });
    }
    write_result.map_err(CompilerError::ProcessIo)?;
    Ok(ProcessOutput {
        status,
        stdout,
        stderr,
    })
}

fn read_limited(reader: impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut reader = reader;
    let mut overflow = false;
    let mut buffer = [0; 8192];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        let remaining = limit.saturating_add(1).saturating_sub(output.len());
        output.extend_from_slice(&buffer[..count.min(remaining)]);
        overflow |= count > remaining;
    }
    if overflow && output.len() <= limit {
        output.push(0);
    }
    Ok(output)
}

fn wait_with_timeout(child: &mut Child, timeout: Duration) -> Result<ExitStatus, CompilerError> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().map_err(CompilerError::ProcessIo)? {
            return Ok(status);
        }
        if start.elapsed() >= timeout {
            child.kill().map_err(CompilerError::ProcessIo)?;
            let _ = child.wait();
            return Err(CompilerError::Timeout(timeout));
        }
        thread::sleep(POLL_INTERVAL);
    }
}

#[cfg(test)]
mod tests;
