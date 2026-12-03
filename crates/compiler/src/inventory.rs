use std::collections::{BTreeMap, BTreeSet, HashMap};

use evm_core::{
    BytecodeArtifact, CompilationUnit, ContractIdentity, ContractInventory, ContractSourceLocation,
    InventoryContract, InventoryEntity, InventoryRelationship, InventorySettings, InventorySource,
    RelationshipEvidence, RelationshipKind, RelationshipStatus,
};
use project::Project;
use serde_json::Value;
use sha3::{Digest, Keccak256};
use thiserror::Error;

use crate::{Compilation, CompilationStatus};

#[derive(Debug, Error)]
pub enum InventoryError {
    #[error("cannot create an inventory from a failed compilation")]
    CompilationFailed,
    #[error("compiler output for {source_path}:{contract} is missing required artifact {artifact}")]
    MissingArtifact {
        source_path: String,
        contract: String,
        artifact: &'static str,
    },
}

/// Normalize bytecode into lowercase hex without a `0x` prefix and hash only
/// complete bytecode. Link placeholders are preserved but are not hashed.
pub fn normalize_bytecode(object: &str) -> (String, Option<String>) {
    let normalized = object
        .strip_prefix("0x")
        .or_else(|| object.strip_prefix("0X"))
        .unwrap_or(object)
        .to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() & 1 == 1
        || !normalized.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return (normalized, None);
    }
    let Ok(bytes) = hex::decode(&normalized) else {
        return (normalized, None);
    };
    let digest = Keccak256::digest(bytes);
    (normalized, Some(format!("0x{}", hex::encode(digest))))
}

pub fn build_inventory(
    project: &Project,
    compilation: &Compilation,
) -> Result<ContractInventory, InventoryError> {
    if compilation.status != CompilationStatus::Success {
        return Err(InventoryError::CompilationFailed);
    }

    let mut source_paths: Vec<String> = project
        .sources
        .iter()
        .map(|source| source.path.clone())
        .collect();
    source_paths.sort();
    source_paths.dedup();
    let source_hashes: BTreeMap<String, String> = project
        .sources
        .iter()
        .map(|source| {
            (
                source.path.clone(),
                format!(
                    "0x{}",
                    hex::encode(Keccak256::digest(source.content.as_bytes()))
                ),
            )
        })
        .collect();
    let remappings: Vec<String> = project
        .config
        .remappings
        .iter()
        .map(|remapping| {
            let context = remapping
                .context
                .as_ref()
                .map(|context| format!("{context}:"))
                .unwrap_or_default();
            format!("{context}{}={}", remapping.prefix, remapping.target)
        })
        .collect();
    let unit_id = deterministic_unit_id(
        &source_paths,
        &compilation.compiler_version.reported,
        compilation.optimizer_enabled,
        compilation.optimizer_runs,
        compilation.evm_version.as_deref(),
        &remappings,
        &source_hashes,
    );
    let compilation_unit = CompilationUnit {
        id: unit_id.clone(),
        source_paths: source_paths.clone(),
    };

    let sources: Vec<InventorySource> = source_paths
        .iter()
        .map(|path| {
            let compiled = compilation.output.sources.get(path);
            InventorySource {
                path: path.clone(),
                content_keccak256: source_hashes.get(path).cloned(),
                source_id: compiled.and_then(|source| source.id),
                ast: compiled.and_then(|source| source.ast.clone()),
            }
        })
        .collect();

    let mut contracts = Vec::new();
    for (source_path, compiled_contracts) in &compilation.output.contracts {
        for (name, compiled) in compiled_contracts {
            let identity = ContractIdentity::new(source_path.clone(), name.clone());
            let abi = compiled
                .abi
                .clone()
                .ok_or_else(|| InventoryError::MissingArtifact {
                    source_path: source_path.clone(),
                    contract: name.clone(),
                    artifact: "abi",
                })?;
            let evm = compiled.evm.as_ref();
            let creation_bytecode = evm
                .and_then(|evm| evm.get("bytecode"))
                .map(|value| bytecode_artifact(value, false));
            let runtime_bytecode = evm
                .and_then(|evm| evm.get("deployedBytecode"))
                .map(|value| bytecode_artifact(value, true));
            if creation_bytecode.is_none() {
                return Err(InventoryError::MissingArtifact {
                    source_path: source_path.clone(),
                    contract: name.clone(),
                    artifact: "evm.bytecode",
                });
            }
            if runtime_bytecode.is_none() {
                return Err(InventoryError::MissingArtifact {
                    source_path: source_path.clone(),
                    contract: name.clone(),
                    artifact: "evm.deployedBytecode",
                });
            }
            let source_output = compilation.output.sources.get(source_path);
            contracts.push(InventoryContract {
                identity,
                source_id: source_output.and_then(|source| source.id),
                compiler_version: compilation.compiler_version.reported.clone(),
                abi,
                creation_bytecode,
                runtime_bytecode,
                metadata: compiled.metadata.clone(),
                storage_layout: compiled.storage_layout.clone(),
                source_location: find_contract_location(
                    source_output.and_then(|source| source.ast.as_ref()),
                    name,
                    source_output.and_then(|source| source.id),
                ),
            });
        }
    }
    contracts.sort_by(|left, right| left.identity.id.cmp(&right.identity.id));

    let mut relationships = Vec::new();
    let unit_entity = InventoryEntity::CompilationUnit {
        id: unit_id.clone(),
    };
    for source in &sources {
        let source_entity = InventoryEntity::SourceFile {
            path: source.path.clone(),
        };
        relationships.push(InventoryRelationship {
            from: unit_entity.clone(),
            to: Some(source_entity.clone()),
            kind: RelationshipKind::CompilationUnitContainsSource,
            evidence: RelationshipEvidence::CompilationInput,
            status: RelationshipStatus::Established,
            unresolved_target: None,
        });
    }
    for contract in &contracts {
        let contract_entity = InventoryEntity::Contract {
            identity: contract.identity.clone(),
        };
        relationships.push(InventoryRelationship {
            from: InventoryEntity::SourceFile {
                path: contract.identity.source_path.clone(),
            },
            to: Some(contract_entity.clone()),
            kind: RelationshipKind::SourceDeclaresContract,
            evidence: RelationshipEvidence::CompilerDerived,
            status: RelationshipStatus::Established,
            unresolved_target: None,
        });
        relationships.push(InventoryRelationship {
            from: contract_entity.clone(),
            to: Some(unit_entity.clone()),
            kind: RelationshipKind::ContractPartOfCompilationUnit,
            evidence: RelationshipEvidence::CompilerDerived,
            status: RelationshipStatus::Established,
            unresolved_target: None,
        });
    }
    add_declared_import_relationships(project, &mut relationships);
    add_inheritance_relationships(&sources, &contracts, &mut relationships);
    add_library_relationships(&sources, &contracts, &mut relationships);
    relationships.sort_by_key(relationship_sort_key);

    Ok(ContractInventory {
        compiler_version: compilation.compiler_version.reported.clone(),
        settings: InventorySettings {
            optimizer_enabled: compilation.optimizer_enabled,
            optimizer_runs: compilation.optimizer_runs,
            evm_version: compilation.evm_version.clone(),
            remappings,
        },
        compilation_unit,
        sources,
        contracts,
        relationships,
    })
}

fn deterministic_unit_id(
    source_paths: &[String],
    compiler_version: &str,
    optimizer_enabled: bool,
    optimizer_runs: u32,
    evm_version: Option<&str>,
    remappings: &[String],
    source_hashes: &BTreeMap<String, String>,
) -> String {
    let mut input = compiler_version.as_bytes().to_vec();
    input.push(0);
    input.extend_from_slice(optimizer_enabled.to_string().as_bytes());
    input.push(0);
    input.extend_from_slice(optimizer_runs.to_string().as_bytes());
    input.push(0);
    if let Some(evm_version) = evm_version {
        input.extend_from_slice(evm_version.as_bytes());
    }
    input.push(0);
    for source in source_paths {
        input.extend_from_slice(source.as_bytes());
        input.push(0);
        if let Some(content_hash) = source_hashes.get(source) {
            input.extend_from_slice(content_hash.as_bytes());
        }
        input.push(0);
    }
    for remapping in remappings {
        input.extend_from_slice(remapping.as_bytes());
        input.push(0);
    }
    format!("0x{}", hex::encode(Keccak256::digest(input)))
}

fn bytecode_artifact(value: &Value, deployed: bool) -> BytecodeArtifact {
    let (object, keccak256) = normalize_bytecode(
        value
            .get("object")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    );
    BytecodeArtifact {
        object,
        keccak256,
        source_map: value
            .get("sourceMap")
            .and_then(Value::as_str)
            .map(str::to_owned),
        link_references: value
            .get("linkReferences")
            .cloned()
            .unwrap_or_else(|| Value::Object(Default::default())),
        immutable_references: if deployed {
            value
                .get("immutableReferences")
                .cloned()
                .unwrap_or_else(|| Value::Object(Default::default()))
        } else {
            Value::Object(Default::default())
        },
    }
}

fn find_contract_location(
    ast: Option<&Value>,
    name: &str,
    source_id: Option<u64>,
) -> Option<ContractSourceLocation> {
    let nodes = ast?.get("nodes")?.as_array()?;
    let contract = nodes.iter().find(|node| {
        node.get("nodeType").and_then(Value::as_str) == Some("ContractDefinition")
            && node.get("name").and_then(Value::as_str) == Some(name)
    })?;
    let source = contract.get("src")?.as_str()?;
    let mut pieces = source.split(':');
    let start = pieces.next()?.parse().ok()?;
    let length = pieces.next()?.parse().ok()?;
    let source_id = pieces
        .next()
        .and_then(|value| value.parse().ok())
        .or(source_id);
    Some(ContractSourceLocation {
        start,
        length,
        source_id,
    })
}

fn add_declared_import_relationships(
    project: &Project,
    relationships: &mut Vec<InventoryRelationship>,
) {
    for edge in &project.graph.edges {
        relationships.push(InventoryRelationship {
            from: InventoryEntity::SourceFile {
                path: edge.from.clone(),
            },
            to: Some(InventoryEntity::SourceFile {
                path: edge.to.clone(),
            }),
            kind: RelationshipKind::SourceImports,
            evidence: RelationshipEvidence::DeclaredSource,
            status: RelationshipStatus::Established,
            unresolved_target: None,
        });
    }
}

fn add_inheritance_relationships(
    sources: &[InventorySource],
    contracts: &[InventoryContract],
    relationships: &mut Vec<InventoryRelationship>,
) {
    let mut declarations = HashMap::<i64, ContractIdentity>::new();
    for source in sources {
        let Some(nodes) = source
            .ast
            .as_ref()
            .and_then(|ast| ast.get("nodes"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        for node in nodes {
            if node.get("nodeType").and_then(Value::as_str) != Some("ContractDefinition") {
                continue;
            }
            let (Some(declaration_id), Some(name)) = (
                node.get("id").and_then(Value::as_i64),
                node.get("name").and_then(Value::as_str),
            ) else {
                continue;
            };
            if let Some(contract) = contracts.iter().find(|contract| {
                contract.identity.source_path == source.path && contract.identity.name == name
            }) {
                declarations.insert(declaration_id, contract.identity.clone());
            }
        }
    }

    for source in sources {
        let Some(nodes) = source
            .ast
            .as_ref()
            .and_then(|ast| ast.get("nodes"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        for node in nodes {
            if node.get("nodeType").and_then(Value::as_str) != Some("ContractDefinition") {
                continue;
            }
            let Some(name) = node.get("name").and_then(Value::as_str) else {
                continue;
            };
            let Some(contract) = contracts.iter().find(|contract| {
                contract.identity.source_path == source.path && contract.identity.name == name
            }) else {
                continue;
            };
            let bases = node
                .get("baseContracts")
                .and_then(Value::as_array)
                .into_iter()
                .flatten();
            for base in bases {
                let base_name = base.get("baseName");
                let referenced = base_name
                    .and_then(|name| name.get("referencedDeclaration"))
                    .and_then(Value::as_i64);
                let target = referenced.and_then(|id| declarations.get(&id));
                relationships.push(InventoryRelationship {
                    from: InventoryEntity::Contract {
                        identity: contract.identity.clone(),
                    },
                    to: target
                        .cloned()
                        .map(|identity| InventoryEntity::Contract { identity }),
                    kind: RelationshipKind::ContractInherits,
                    evidence: RelationshipEvidence::CompilerDerived,
                    status: if target.is_some() {
                        RelationshipStatus::Established
                    } else {
                        RelationshipStatus::NotEstablished
                    },
                    unresolved_target: target.is_none().then(|| {
                        base_name
                            .and_then(|name| name.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or("compiler base declaration")
                            .to_owned()
                    }),
                });
            }
        }
    }
}

fn add_library_relationships(
    sources: &[InventorySource],
    contracts: &[InventoryContract],
    relationships: &mut Vec<InventoryRelationship>,
) {
    let mut seen = BTreeSet::new();
    let mut library_functions = HashMap::<i64, ContractIdentity>::new();
    for source in sources {
        let Some(nodes) = source
            .ast
            .as_ref()
            .and_then(|ast| ast.get("nodes"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        for node in nodes {
            if node.get("nodeType").and_then(Value::as_str) != Some("ContractDefinition")
                || node.get("contractKind").and_then(Value::as_str) != Some("library")
            {
                continue;
            }
            let Some(name) = node.get("name").and_then(Value::as_str) else {
                continue;
            };
            let Some(library) = contracts.iter().find(|contract| {
                contract.identity.source_path == source.path && contract.identity.name == name
            }) else {
                continue;
            };
            for declaration in node
                .get("nodes")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if declaration.get("nodeType").and_then(Value::as_str) == Some("FunctionDefinition")
                    && let Some(id) = declaration.get("id").and_then(Value::as_i64)
                {
                    library_functions.insert(id, library.identity.clone());
                }
            }
        }
    }

    for source in sources {
        let Some(nodes) = source
            .ast
            .as_ref()
            .and_then(|ast| ast.get("nodes"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        for node in nodes {
            if node.get("nodeType").and_then(Value::as_str) != Some("ContractDefinition") {
                continue;
            }
            let Some(name) = node.get("name").and_then(Value::as_str) else {
                continue;
            };
            let Some(owner) = contracts.iter().find(|contract| {
                contract.identity.source_path == source.path && contract.identity.name == name
            }) else {
                continue;
            };
            let mut referenced = Vec::new();
            collect_referenced_declarations(node, &mut referenced);
            for declaration in referenced {
                let Some(library) = library_functions.get(&declaration) else {
                    continue;
                };
                if library.id == owner.identity.id
                    || !seen.insert((owner.identity.id.clone(), library.id.clone()))
                {
                    continue;
                }
                relationships.push(InventoryRelationship {
                    from: InventoryEntity::Contract {
                        identity: owner.identity.clone(),
                    },
                    to: Some(InventoryEntity::Contract {
                        identity: library.clone(),
                    }),
                    kind: RelationshipKind::ContractReferencesLibrary,
                    evidence: RelationshipEvidence::CompilerDerived,
                    status: RelationshipStatus::Established,
                    unresolved_target: None,
                });
            }
        }
    }

    for contract in contracts {
        let mut references = Vec::new();
        if let Some(bytecode) = &contract.creation_bytecode {
            references.push(&bytecode.link_references);
        }
        if let Some(bytecode) = &contract.runtime_bytecode {
            references.push(&bytecode.link_references);
        }
        for references in references {
            let Some(files) = references.as_object() else {
                continue;
            };
            for (source, libraries) in files {
                let Some(libraries) = libraries.as_object() else {
                    continue;
                };
                for name in libraries.keys() {
                    let target = contracts.iter().find(|target| {
                        target.identity.source_path == *source && target.identity.name == *name
                    });
                    let target_key = target
                        .map(|target| target.identity.id.clone())
                        .unwrap_or_else(|| format!("{source}:{name}"));
                    if !seen.insert((contract.identity.id.clone(), target_key)) {
                        continue;
                    }
                    relationships.push(InventoryRelationship {
                        from: InventoryEntity::Contract {
                            identity: contract.identity.clone(),
                        },
                        to: target.map(|target| InventoryEntity::Contract {
                            identity: target.identity.clone(),
                        }),
                        kind: RelationshipKind::ContractReferencesLibrary,
                        evidence: RelationshipEvidence::CompilerDerived,
                        status: if target.is_some() {
                            RelationshipStatus::Established
                        } else {
                            RelationshipStatus::NotEstablished
                        },
                        unresolved_target: target.is_none().then(|| format!("{source}:{name}")),
                    });
                }
            }
        }
    }
}

fn collect_referenced_declarations(value: &Value, declarations: &mut Vec<i64>) {
    match value {
        Value::Array(values) => {
            for value in values {
                collect_referenced_declarations(value, declarations);
            }
        }
        Value::Object(object) => {
            if let Some(id) = object.get("referencedDeclaration").and_then(Value::as_i64) {
                declarations.push(id);
            }
            for value in object.values() {
                collect_referenced_declarations(value, declarations);
            }
        }
        _ => {}
    }
}

fn relationship_sort_key(relationship: &InventoryRelationship) -> (String, String, String) {
    let from = entity_sort_key(&relationship.from);
    let to = relationship
        .to
        .as_ref()
        .map(entity_sort_key)
        .or_else(|| relationship.unresolved_target.clone())
        .unwrap_or_default();
    (from, format!("{:?}", relationship.kind), to)
}

fn entity_sort_key(entity: &InventoryEntity) -> String {
    match entity {
        InventoryEntity::SourceFile { path } => format!("source:{path}"),
        InventoryEntity::Contract { identity } => format!("contract:{}", identity.id),
        InventoryEntity::CompilationUnit { id } => format!("unit:{id}"),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use project::discover_project;

    use super::*;
    use crate::{CompilationStatus, Solc, SolcConfig};

    #[test]
    fn bytecode_normalization_hashes_only_complete_hex() {
        let (bytecode, hash) = normalize_bytecode("0xABcd");
        assert_eq!(bytecode, "abcd");
        assert_eq!(
            hash.as_deref(),
            Some("0xdbe576b4818846aa77e82f4ed5fa78f92766b141f282d36703886d196df39322")
        );
        assert_eq!(
            normalize_bytecode("__$1234567890123456789012345678901234$__"),
            ("__$1234567890123456789012345678901234$__".to_owned(), None)
        );
    }

    #[test]
    fn compilation_unit_identity_includes_source_content_hashes() {
        let paths = vec!["src/A.sol".to_owned()];
        let source_a = BTreeMap::from([("src/A.sol".to_owned(), format!("0x{}", "11".repeat(32)))]);
        let source_b = BTreeMap::from([("src/A.sol".to_owned(), format!("0x{}", "22".repeat(32)))]);
        let unit_id = |source_hashes: &BTreeMap<String, String>| {
            deterministic_unit_id(
                &paths,
                "0.8.24+commit.example",
                false,
                200,
                Some("cancun"),
                &[],
                source_hashes,
            )
        };
        assert_ne!(unit_id(&source_a), unit_id(&source_b));
    }

    fn compile_inventory(files: &[(&str, &str)]) -> Option<(tempfile::TempDir, ContractInventory)> {
        let compiler = Solc::new(SolcConfig::new("solc"));
        let version = compiler.version().ok()?;
        let directory = tempfile::tempdir().expect("project root");
        for (path, contents) in files {
            let path = directory.path().join(path);
            fs::create_dir_all(path.parent().expect("source parent")).expect("create source dir");
            fs::write(
                path,
                contents.replace(
                    "SOLC_VERSION",
                    &format!(
                        "{}.{}.{}",
                        version.version.major, version.version.minor, version.version.patch
                    ),
                ),
            )
            .expect("write fixture");
        }
        let project = discover_project(directory.path()).expect("discover project");
        let compilation = compiler.compile(&project).expect("compile project");
        assert_eq!(compilation.status, CompilationStatus::Success);
        let inventory = build_inventory(&project, &compilation).expect("build inventory");
        Some((directory, inventory))
    }

    #[test]
    fn builds_deterministic_inventory_with_provenance_relationships_and_serialization() {
        let Some((_, inventory)) = compile_inventory(&[
            (
                "Math.sol",
                "pragma solidity SOLC_VERSION; library Math { function add(uint a, uint b) public pure returns (uint) { return a + b; } }",
            ),
            (
                "One.sol",
                "pragma solidity SOLC_VERSION; import './Math.sol'; contract Same { function f() public pure returns (uint) { return Math.add(1, 2); } }",
            ),
            (
                "two/Two.sol",
                "pragma solidity SOLC_VERSION; import '../One.sol'; contract Derived is Same { }",
            ),
            (
                "other/Twin.sol",
                "pragma solidity SOLC_VERSION; contract Same { }",
            ),
        ]) else {
            eprintln!("Skipping inventory integration: solc is unavailable.");
            return;
        };
        assert!(
            inventory
                .sources
                .iter()
                .all(|source| source.content_keccak256.is_some())
        );
        assert_eq!(inventory.contracts.len(), 4);
        let same_contracts: Vec<_> = inventory
            .contracts
            .iter()
            .filter(|contract| contract.identity.name == "Same")
            .collect();
        assert_eq!(same_contracts.len(), 2);
        assert_ne!(same_contracts[0].identity.id, same_contracts[1].identity.id);
        assert!(
            same_contracts
                .iter()
                .all(|contract| contract.source_id.is_some())
        );
        assert!(
            same_contracts
                .iter()
                .all(|contract| contract.source_location.is_some())
        );
        assert!(
            same_contracts
                .iter()
                .all(|contract| contract.abi.is_array())
        );
        assert!(
            same_contracts
                .iter()
                .all(|contract| contract.storage_layout.is_some())
        );
        assert!(inventory.relationships.iter().any(|relationship| {
            relationship.kind == RelationshipKind::SourceImports
                && relationship.evidence == RelationshipEvidence::DeclaredSource
        }));
        assert!(inventory.relationships.iter().any(|relationship| {
            relationship.kind == RelationshipKind::ContractInherits
                && relationship.status == RelationshipStatus::Established
        }));
        assert!(inventory.relationships.iter().any(|relationship| {
            relationship.kind == RelationshipKind::ContractReferencesLibrary
                && relationship.status == RelationshipStatus::Established
        }));
        let serialized = serde_json::to_string(&inventory).expect("serialize inventory");
        let restored: ContractInventory =
            serde_json::from_str(&serialized).expect("deserialize inventory");
        assert_eq!(restored, inventory);
    }

    #[test]
    fn rejects_failed_compilation_inventory() {
        let compiler = Solc::new(SolcConfig::new("solc"));
        let Ok(_version) = compiler.version() else {
            eprintln!("Skipping failed compilation inventory check: solc is unavailable.");
            return;
        };
        let directory = tempfile::tempdir().expect("project root");
        fs::write(directory.path().join("Bad.sol"), "contract {").expect("write invalid source");
        let project = discover_project(directory.path()).expect("discover project");
        let compilation = compiler.compile(&project).expect("compiler result");
        assert_eq!(compilation.status, CompilationStatus::Failed);
        assert!(matches!(
            build_inventory(&project, &compilation),
            Err(InventoryError::CompilationFailed)
        ));
    }
}
