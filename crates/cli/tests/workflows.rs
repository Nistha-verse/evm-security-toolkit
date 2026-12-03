use std::process::{Command, Output};

use evm_core::{
    AccountExistence, AccountObservation, AnalysisCoverage, BlockReference,
    DeployedContractObservation, PROTOCOL_SNAPSHOT_SCHEMA_VERSION, ProtocolSnapshot,
};
use serde_json::Value;

const ROOT: &str = "0x0000000000000000000000000000000000000001";

fn invoke(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_evm-toolkit"))
        .args(arguments)
        .output()
        .expect("run CLI")
}

fn snapshot(number: u64, bytecode: &str) -> ProtocolSnapshot {
    let block = BlockReference {
        number: Some(number),
        hash: Some(format!("0x{number:064x}")),
    };
    ProtocolSnapshot {
        schema_version: PROTOCOL_SNAPSHOT_SCHEMA_VERSION,
        chain_id: 1,
        block: block.clone(),
        contracts: vec![DeployedContractObservation {
            chain_id: 1,
            address: ROOT.to_owned(),
            block,
            account: AccountObservation {
                address: ROOT.to_owned(),
                balance_wei: "0".to_owned(),
                nonce: 1,
                runtime_bytecode: format!("0x{bytecode}"),
                runtime_bytecode_keccak256: None,
                code_exists: true,
                existence: AccountExistence::ConfirmedByObservedState,
                balance_rpc_method: "eth_getBalance".to_owned(),
                nonce_rpc_method: "eth_getTransactionCount".to_owned(),
                code_rpc_method: "eth_getCode".to_owned(),
            },
            storage: Vec::new(),
        }],
        related_contracts: Vec::new(),
        beacon_implementation_calls: Vec::new(),
        relationships: Vec::new(),
        evidence: Vec::new(),
        coverage: AnalysisCoverage::default(),
        build_verifications: Vec::new(),
    }
}

#[test]
fn decode_command_emits_structured_json() {
    let output = invoke(&["decode", "--bytecode", "600000"]);
    assert!(output.status.success());
    let instructions: Value =
        serde_json::from_slice(&output.stdout).expect("JSON instruction output");

    assert_eq!(instructions[0]["pc"], 0);
    assert_eq!(instructions[0]["opcode"]["metadata"]["mnemonic"], "PUSH1");
    assert_eq!(instructions[1]["opcode"]["metadata"]["mnemonic"], "STOP");
}

#[test]
fn markdown_output_uses_the_report_renderer() {
    let output = invoke(&["decode", "--bytecode", "600000", "--format", "markdown"]);
    assert!(output.status.success());
    let markdown = String::from_utf8(output.stdout).expect("UTF-8 Markdown");

    assert!(markdown.starts_with("# EVM bytecode instructions"));
    assert!(markdown.contains("PUSH1"));
    assert!(markdown.contains("STOP"));
}

#[test]
fn drift_command_compares_saved_snapshots_and_preserves_uncertainty() {
    let directory = tempfile::tempdir().expect("temporary snapshot directory");
    let previous_path = directory.path().join("previous.json");
    let current_path = directory.path().join("current.json");
    std::fs::write(
        &previous_path,
        serde_json::to_vec(&snapshot(10, "6000")).expect("serialize previous snapshot"),
    )
    .expect("write previous snapshot");
    std::fs::write(
        &current_path,
        serde_json::to_vec(&snapshot(11, "6001")).expect("serialize current snapshot"),
    )
    .expect("write current snapshot");

    let output = invoke(&[
        "drift",
        "--previous",
        previous_path.to_str().expect("UTF-8 path"),
        "--current",
        current_path.to_str().expect("UTF-8 path"),
    ]);
    assert!(output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).expect("JSON drift report");

    assert_eq!(report["chain_id"], 1);
    assert_eq!(report["previous_block_number"], 10);
    assert_eq!(report["current_block_number"], 11);
    assert_eq!(report["drifts"][0]["kind"], "runtime_code_identity");
    assert_eq!(report["drifts"][0]["confidence"], "unresolved");
    assert!(
        report["drifts"][0]["why_it_matters"]
            .as_str()
            .expect("drift context")
            .contains("does not identify a vulnerability")
    );
}

#[test]
fn invalid_snapshot_input_fails_without_emitting_a_success_report() {
    let directory = tempfile::tempdir().expect("temporary snapshot directory");
    let missing_path = directory.path().join("missing.json");
    let output = invoke(&[
        "authority",
        "--snapshot",
        missing_path.to_str().expect("UTF-8 path"),
    ]);

    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("error:"));
}
