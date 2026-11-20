use std::fs;

use project::{ImportResolution, ProjectKind, discover_project};

#[test]
fn discovers_and_resolves_using_only_the_public_api() {
    let root = tempfile::tempdir().expect("temporary directory");
    fs::create_dir_all(root.path().join("src")).expect("create source directory");
    fs::write(root.path().join("src/Main.sol"), "import './Library.sol';")
        .expect("write main source");
    fs::write(
        root.path().join("src/Library.sol"),
        "pragma solidity ^0.8.0;",
    )
    .expect("write imported source");

    let project = discover_project(root.path()).expect("discover through public API");
    assert_eq!(project.config.kind, ProjectKind::GenericSolidity);
    let main = project
        .sources
        .iter()
        .find(|source| source.path == "src/Main.sol")
        .expect("main source");
    assert_eq!(
        main.imports[0].resolution,
        ImportResolution::Resolved {
            target: "src/Library.sol".to_owned()
        }
    );
}
