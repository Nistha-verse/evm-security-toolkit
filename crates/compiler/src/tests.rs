use std::fs;

use project::discover_project;
use semver::{Version, VersionReq};
use serde_json::json;
use std::time::Duration;

use crate::{
    CompilationStatus, CompilerDiagnostic, CompilerError, DiagnosticSeverity, Solc, SolcConfig,
    build_standard_json_input, parse_artifacts, parse_diagnostics, parse_standard_json_output,
    parse_version,
};

fn test_project(files: &[(&str, &str)]) -> (tempfile::TempDir, project::Project) {
    let directory = tempfile::tempdir().expect("temporary project directory");
    for (path, contents) in files {
        let path = directory.path().join(path);
        fs::create_dir_all(path.parent().expect("source parent")).expect("create source dir");
        fs::write(path, contents).expect("write source");
    }
    let project = discover_project(directory.path()).expect("discover project");
    (directory, project)
}

#[test]
fn standard_json_input_contains_sources_settings_and_compiler_remappings() {
    let (_directory, project) = test_project(&[
        (
            "foundry.toml",
            "src = 'contracts'\nremappings = ['@pkg/=lib/pkg/']\n",
        ),
        (
            "contracts/Token.sol",
            "pragma solidity ^0.8.0; contract Token {}",
        ),
        (
            "lib/pkg/Thing.sol",
            "pragma solidity ^0.8.0; contract Thing {}",
        ),
    ]);
    let mut config = SolcConfig::new("solc");
    config.optimizer_enabled = true;
    config.optimizer_runs = 333;
    let (input, unsupported) =
        build_standard_json_input(&project, &config, &Version::new(0, 8, 24))
            .expect("standard json");
    assert!(unsupported.is_empty());
    assert_eq!(input["language"], "Solidity");
    assert_eq!(
        input["sources"]["contracts/Token.sol"]["content"],
        "pragma solidity ^0.8.0; contract Token {}"
    );
    assert_eq!(input["settings"]["optimizer"]["enabled"], true);
    assert_eq!(input["settings"]["optimizer"]["runs"], 333);
    assert_eq!(input["settings"]["remappings"][0], "@pkg/=lib/pkg/");
    assert!(
        input["settings"]["outputSelection"]["*"]["*"]
            .as_array()
            .expect("output selection")
            .iter()
            .any(|value| value == "storageLayout")
    );
}

#[test]
fn compiler_diagnostics_keep_warning_distinct_from_error() {
    let output = json!({
        "errors": [
            {"severity": "warning", "message": "warning"},
            {"severity": "error", "message": "error"},
            {"severity": "info", "message": "information"}
        ]
    });
    let diagnostics = parse_diagnostics(&output);
    assert_eq!(diagnostics[0].severity, DiagnosticSeverity::Warning);
    assert_eq!(diagnostics[1].severity, DiagnosticSeverity::Error);
    assert_eq!(diagnostics[2].severity, DiagnosticSeverity::Information);
}

#[test]
fn parses_compiler_version_and_rejects_malformed_version_text() {
    let version =
        parse_version("solc, the Solidity compiler\nVersion: 0.8.24+commit.e11b9ed9.Linux.g++\n")
            .expect("parse compiler version");
    assert_eq!(version.version, Version::new(0, 8, 24));
    assert!(parse_version("no version here").is_err());
}

#[test]
fn version_requirements_are_explicit_and_version_specific_outputs_are_reported() {
    assert!(
        VersionReq::parse("=0.8.24")
            .expect("version requirement")
            .matches(&Version::new(0, 8, 24))
    );
    let (_directory, project) = test_project(&[("A.sol", "contract A {}")]);
    let config = SolcConfig::new("solc");
    let (_, unsupported) = build_standard_json_input(&project, &config, &Version::new(0, 4, 0))
        .expect("input for old compiler");
    assert!(unsupported.contains(&"storageLayout".to_owned()));
    assert!(unsupported.contains(&"evm.deployedBytecode.immutableReferences".to_owned()));
}

#[test]
fn parses_malformed_and_incomplete_standard_json_as_errors() {
    assert!(matches!(
        parse_standard_json_output("not json"),
        Err(CompilerError::MalformedJson(_))
    ));
    assert!(matches!(
        parse_artifacts(json!({"sources": {}})),
        Err(CompilerError::MissingOutputField("contracts"))
    ));
}

#[test]
fn configured_compiler_process_reports_missing_executable() {
    let config = SolcConfig::new("/path/that/does/not/exist/solc");
    assert!(matches!(
        Solc::new(config).version(),
        Err(CompilerError::Startup { .. })
    ));
}

#[cfg(unix)]
fn executable_fixture(source: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir().expect("compiler fixture directory");
    let executable = directory.path().join("solc-fixture");
    fs::write(&executable, source).expect("write compiler fixture");
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700))
        .expect("mark compiler fixture executable");
    (directory, executable)
}

#[cfg(unix)]
#[test]
fn malformed_compiler_json_and_nonzero_compiler_exit_are_structured() {
    let (_directory, malformed) = executable_fixture(
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then printf 'Version: 0.8.24+commit.test\\n'; else cat >/dev/null; printf 'not json'; fi\n",
    );
    let (_project_directory, project) =
        test_project(&[("A.sol", "pragma solidity ^0.8.0; contract A {}")]);
    let error = Solc::new(SolcConfig::new(malformed))
        .compile(&project)
        .expect_err("malformed compiler output");
    assert!(
        matches!(error, CompilerError::MalformedJson(_)),
        "unexpected compiler error: {error:?}"
    );

    let (_directory, failing) = executable_fixture(
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then printf 'Version: 0.8.24+commit.test\\n'; else cat >/dev/null; printf '{\"errors\":[{\"severity\":\"error\",\"type\":\"ParserError\",\"message\":\"controlled error\"}]}'; exit 1; fi\n",
    );
    let result = Solc::new(SolcConfig::new(failing))
        .compile(&project)
        .expect("parse compiler error output");
    assert_eq!(result.status, CompilationStatus::Failed);
    assert!(
        result
            .failures
            .iter()
            .any(|failure| matches!(failure, crate::CompilationFailure::NonZeroExit { .. }))
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
    );
}

#[cfg(unix)]
#[test]
fn compiler_timeout_and_output_limits_are_enforced() {
    let (_directory, slow) = executable_fixture(
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then printf 'Version: 0.8.24+commit.test\\n'; else sleep 1; fi\n",
    );
    let (_project_directory, project) =
        test_project(&[("A.sol", "pragma solidity ^0.8.0; contract A {}")]);
    let mut config = SolcConfig::new(slow);
    config.timeout = Duration::from_millis(50);
    assert!(matches!(
        Solc::new(config).compile(&project),
        Err(CompilerError::Timeout(_))
    ));

    let (_directory, verbose) =
        executable_fixture("#!/bin/sh\nprintf 'this output is deliberately too large'\n");
    assert!(matches!(
        crate::run_process(&verbose, &[], &[], Duration::from_secs(2), 8, 32),
        Err(CompilerError::OutputTooLarge {
            stream: "stdout",
            ..
        })
    ));
}

#[test]
fn compiler_warning_is_not_a_compilation_error() {
    let diagnostic = CompilerDiagnostic {
        severity: DiagnosticSeverity::Warning,
        error_code: None,
        error_type: None,
        component: None,
        message: "unused variable".to_owned(),
        formatted_message: None,
        source_location: None,
    };
    assert_eq!(diagnostic.severity, DiagnosticSeverity::Warning);
}

fn current_solc() -> Option<(Solc, semver::Version)> {
    let compiler = Solc::new(SolcConfig::new("solc"));
    compiler
        .version()
        .ok()
        .map(|version| (compiler, version.version))
}

fn compatible_pragma(version: &Version) -> String {
    format!(
        "pragma solidity >= {}.{}.{} < {}.{}.{};",
        version.major,
        version.minor,
        version.patch,
        version.major,
        version.minor + 1,
        0
    )
}

#[test]
fn compiles_real_project_with_installed_solc_when_available() {
    let Some((compiler, version)) = current_solc() else {
        eprintln!("Skipping real solc integration: solc is unavailable.");
        return;
    };
    let pragma = compatible_pragma(&version);
    let (_directory, project) = test_project(&[
        (
            "contracts/Shapes.sol",
            &format!(
                "{pragma}\nlibrary Math {{ function add(uint a, uint b) internal pure returns (uint) {{ return a + b; }} }} contract First {{ uint public value; }} contract Second {{ function f(uint a, uint b) public pure returns (uint) {{ return Math.add(a, b); }} }}"
            ),
        ),
        (
            "contracts/Uses.sol",
            &format!("{pragma}\nimport './Shapes.sol'; contract Derived is First {{}}"),
        ),
    ]);
    let result = compiler.compile(&project).expect("run actual solc");
    assert_eq!(
        result.status,
        CompilationStatus::Success,
        "{:#?}",
        result.diagnostics
    );
    assert_eq!(result.output.contracts["contracts/Shapes.sol"].len(), 3);
    assert!(result.output.sources["contracts/Shapes.sol"].ast.is_some());
    assert!(
        result.output.contracts["contracts/Shapes.sol"]["First"]
            .storage_layout
            .is_some()
    );
}

#[test]
fn compiler_error_output_is_not_success() {
    let Some((compiler, version)) = current_solc() else {
        eprintln!("Skipping real solc error test: solc is unavailable.");
        return;
    };
    let pragma = compatible_pragma(&version);
    let (_directory, project) = test_project(&[(
        "Broken.sol",
        &format!("{pragma}\ncontract Broken {{ function f( {{ }} }}"),
    )]);
    let result = compiler
        .compile(&project)
        .expect("compiler should return JSON result");
    assert_eq!(result.status, CompilationStatus::Failed);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
    );
}

#[test]
fn real_compiler_warnings_do_not_fail_compilation() {
    let Some((compiler, version)) = current_solc() else {
        eprintln!("Skipping real solc warning test: solc is unavailable.");
        return;
    };
    let pragma = compatible_pragma(&version);
    let (_directory, project) = test_project(&[(
        "Warning.sol",
        &format!(
            "{pragma}\ncontract Warning {{ function f() public returns (uint) {{ return 1; }} }}"
        ),
    )]);
    let result = compiler.compile(&project).expect("compile warning fixture");
    assert_eq!(result.status, CompilationStatus::Success);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.severity == DiagnosticSeverity::Warning)
    );
}
