use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::{ProjectConfig, detect_config, validated_relative_root};
use crate::diagnostics::{Diagnostic, DiagnosticCode, DiagnosticSeverity};
use crate::imports::parse_imports;

const MAX_DIRECTORY_DEPTH: usize = 128;
const MAX_DISCOVERED_FILES: usize = 100_000;
const MAX_TRAVERSED_ENTRIES: usize = 1_000_000;
const MAX_SOURCE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TOTAL_SOURCE_BYTES: u64 = 64 * 1024 * 1024;

enum SourceReadError {
    LimitExceeded,
    Io(io::Error),
}

#[derive(Default)]
struct SourceBudget {
    file_count: usize,
    bytes: u64,
    size_limit_reached: bool,
}

fn read_source_file(path: &Path, max_bytes: u64) -> Result<String, SourceReadError> {
    let file = std::fs::File::open(path).map_err(SourceReadError::Io)?;
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(SourceReadError::Io)?;
    if bytes.len() as u64 > max_bytes {
        return Err(SourceReadError::LimitExceeded);
    }
    String::from_utf8(bytes)
        .map_err(|error| SourceReadError::Io(io::Error::new(io::ErrorKind::InvalidData, error)))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceFile {
    /// Path relative to `Project::root`, normalized with `/` separators.
    pub path: String,
    /// Owned UTF-8 source text for a future compiler adapter.
    pub content: String,
    pub imports: Vec<ImportDeclaration>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportDeclaration {
    /// As written in the Solidity source (with string escapes decoded).
    pub import_path: String,
    pub resolution: ImportResolution,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ImportResolution {
    Resolved { target: String },
    Unresolved { reason: UnresolvedImportReason },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnresolvedImportReason {
    Missing,
    OutsideAllowedRoot,
    UnsupportedPath,
    FileTooLarge,
    AggregateSourceSizeLimitReached,
    SourceCountLimitReached,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyEdge {
    /// Project-relative source paths, normalized with `/` separators.
    pub from: String,
    pub to: String,
    pub import_index: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyGraph {
    /// Project-relative source paths, normalized with `/` separators.
    pub nodes: Vec<String>,
    pub edges: Vec<DependencyEdge>,
    /// Each cycle is a closed path: the first node is repeated at the end.
    pub cycles: Vec<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Project {
    /// Canonical absolute root directory.
    pub root: PathBuf,
    pub config: ProjectConfig,
    pub sources: Vec<SourceFile>,
    pub graph: DependencyGraph,
    pub diagnostics: Vec<Diagnostic>,
}

pub fn discover_project(root: impl AsRef<Path>) -> io::Result<Project> {
    let root = std::fs::canonicalize(root)?;
    if !root.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "project root is not a directory",
        ));
    }

    let detected = detect_config(&root);
    let mut config = detected.config;
    let mut diagnostics = detected.diagnostics;
    let mut source_roots = validate_roots(&root, &config.source_roots, &mut diagnostics);
    let library_roots = validate_roots(&root, &config.library_roots, &mut diagnostics);

    let remapping_roots: Vec<String> = config
        .remappings
        .iter()
        .map(|remapping| remapping.target.clone())
        .collect();
    let remapping_roots = validate_roots(&root, &remapping_roots, &mut diagnostics);
    source_roots.extend(library_roots.iter().cloned());
    source_roots.extend(remapping_roots);
    source_roots.sort();
    source_roots.dedup();
    config.source_roots = config
        .source_roots
        .iter()
        .filter_map(|path| validated_relative_root(path))
        .map(|path| path.to_string_lossy().replace('\\', "/"))
        .collect();
    config.library_roots = library_roots
        .iter()
        .map(|path| path.to_string_lossy().replace('\\', "/"))
        .collect();

    let mut contents = BTreeMap::new();
    let mut scanned = HashSet::new();
    let mut source_budget = SourceBudget::default();
    for relative_root in source_roots {
        scan_root(
            &root,
            &relative_root,
            &mut scanned,
            &mut contents,
            &mut diagnostics,
            &mut source_budget,
        );
        if source_budget.file_count > MAX_DISCOVERED_FILES || source_budget.size_limit_reached {
            break;
        }
    }

    let mut canonical_to_relative: HashMap<PathBuf, String> = contents
        .keys()
        .filter_map(|relative| {
            std::fs::canonicalize(root.join(relative))
                .ok()
                .map(|canonical| (canonical, relative.clone()))
        })
        .collect();
    let mut sources = Vec::with_capacity(contents.len());
    for (path, content) in contents {
        let (parsed, errors) = parse_imports(&content);
        for error in errors {
            diagnostics.push(Diagnostic::new(
                DiagnosticSeverity::Warning,
                DiagnosticCode::MalformedImport,
                Some(path.clone()),
                error,
            ));
        }
        let imports = parsed
            .into_iter()
            .map(|import| ImportDeclaration {
                import_path: import.path,
                resolution: ImportResolution::Unresolved {
                    reason: UnresolvedImportReason::Missing,
                },
            })
            .collect();
        sources.push(SourceFile {
            path,
            content,
            imports,
        });
    }
    resolve_imports(
        &root,
        &config,
        &mut canonical_to_relative,
        &mut sources,
        &mut diagnostics,
        &mut source_budget,
    );
    sources.sort_by(|left, right| left.path.cmp(&right.path));
    let graph = build_graph(&sources);

    Ok(Project {
        root,
        config,
        sources,
        graph,
        diagnostics,
    })
}

fn validate_roots(
    root: &Path,
    roots: &[String],
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<PathBuf> {
    let mut valid = Vec::new();
    for relative in roots {
        let Some(path) = validated_relative_root(relative) else {
            diagnostics.push(Diagnostic::new(
                DiagnosticSeverity::Error,
                DiagnosticCode::InvalidConfiguredPath,
                None,
                format!("Configured path {relative:?} is absolute or escapes the project root."),
            ));
            continue;
        };
        let absolute = root.join(&path);
        if let Ok(canonical) = std::fs::canonicalize(&absolute)
            && !canonical.starts_with(root)
        {
            diagnostics.push(Diagnostic::new(
                DiagnosticSeverity::Error,
                DiagnosticCode::PathOutsideRoot,
                Some(relative.clone()),
                "Configured directory resolves outside the project root.",
            ));
            continue;
        }
        valid.push(path);
    }
    valid.sort();
    valid.dedup();
    valid
}

fn scan_root(
    root: &Path,
    relative_root: &Path,
    visited: &mut HashSet<PathBuf>,
    contents: &mut BTreeMap<String, String>,
    diagnostics: &mut Vec<Diagnostic>,
    source_budget: &mut SourceBudget,
) {
    if source_budget.size_limit_reached || source_budget.file_count > MAX_DISCOVERED_FILES {
        return;
    }
    let absolute = root.join(relative_root);
    if !absolute.exists() {
        diagnostics.push(Diagnostic::new(
            DiagnosticSeverity::Warning,
            DiagnosticCode::UnreadableDirectory,
            Some(path_string(relative_root)),
            "Configured source directory does not exist.",
        ));
        return;
    }
    let mut pending = vec![(absolute, 0usize)];
    let mut entry_count = 0usize;
    while let Some((directory, depth)) = pending.pop() {
        if depth > MAX_DIRECTORY_DEPTH {
            diagnostics.push(Diagnostic::new(
                DiagnosticSeverity::Error,
                DiagnosticCode::TraversalLimitReached,
                relative_path(root, &directory),
                format!("Directory depth exceeds the limit of {MAX_DIRECTORY_DEPTH}."),
            ));
            continue;
        }
        let canonical = match std::fs::canonicalize(&directory) {
            Ok(path) => path,
            Err(error) => {
                diagnostics.push(Diagnostic::new(
                    DiagnosticSeverity::Error,
                    DiagnosticCode::UnreadableDirectory,
                    relative_path(root, &directory),
                    format!("Could not resolve directory: {error}"),
                ));
                continue;
            }
        };
        if !canonical.starts_with(root) {
            diagnostics.push(Diagnostic::new(
                DiagnosticSeverity::Error,
                DiagnosticCode::PathOutsideRoot,
                relative_path(root, &directory),
                "Directory resolves outside the project root.",
            ));
            continue;
        }
        if !visited.insert(canonical) {
            continue;
        }
        let entries = match std::fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) => {
                diagnostics.push(Diagnostic::new(
                    DiagnosticSeverity::Error,
                    DiagnosticCode::UnreadableDirectory,
                    relative_path(root, &directory),
                    format!("Could not read directory: {error}"),
                ));
                continue;
            }
        };
        let mut children = Vec::new();
        for entry in entries {
            entry_count += 1;
            if entry_count > MAX_TRAVERSED_ENTRIES {
                diagnostics.push(Diagnostic::new(
                    DiagnosticSeverity::Error,
                    DiagnosticCode::TraversalLimitReached,
                    relative_path(root, &directory),
                    format!("Directory entry count exceeds the limit of {MAX_TRAVERSED_ENTRIES}."),
                ));
                return;
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    diagnostics.push(Diagnostic::new(
                        DiagnosticSeverity::Error,
                        DiagnosticCode::UnreadableDirectory,
                        relative_path(root, &directory),
                        format!("Could not read directory entry: {error}"),
                    ));
                    continue;
                }
            };
            let path = entry.path();
            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(error) => {
                    diagnostics.push(Diagnostic::new(
                        DiagnosticSeverity::Error,
                        DiagnosticCode::UnreadableFile,
                        relative_path(root, &path),
                        format!("Could not inspect directory entry: {error}"),
                    ));
                    continue;
                }
            };
            if file_type.is_symlink() {
                diagnostics.push(Diagnostic::new(
                    DiagnosticSeverity::Warning,
                    DiagnosticCode::SymlinkSkipped,
                    relative_path(root, &path),
                    "Symlink was not followed during source discovery.",
                ));
                continue;
            }
            if file_type.is_dir() {
                children.push(path);
                continue;
            }
            if !file_type.is_file()
                || path.extension().and_then(|extension| extension.to_str()) != Some("sol")
            {
                continue;
            }
            source_budget.file_count += 1;
            if source_budget.file_count > MAX_DISCOVERED_FILES {
                diagnostics.push(Diagnostic::new(
                    DiagnosticSeverity::Error,
                    DiagnosticCode::SourceCountLimitReached,
                    relative_path(root, &path),
                    format!("Source file count exceeds the limit of {MAX_DISCOVERED_FILES}."),
                ));
                return;
            }
            let normalized = match path.strip_prefix(root) {
                Ok(path) => path_string(path),
                Err(_) => {
                    diagnostics.push(Diagnostic::new(
                        DiagnosticSeverity::Error,
                        DiagnosticCode::PathOutsideRoot,
                        None,
                        "Discovered path is outside the project root.",
                    ));
                    continue;
                }
            };
            let metadata = match std::fs::metadata(&path) {
                Ok(metadata) => metadata,
                Err(error) => {
                    diagnostics.push(Diagnostic::new(
                        DiagnosticSeverity::Error,
                        DiagnosticCode::UnreadableFile,
                        Some(normalized),
                        format!("Could not inspect Solidity source: {error}"),
                    ));
                    continue;
                }
            };
            if metadata.len() > MAX_SOURCE_BYTES {
                diagnostics.push(Diagnostic::new(
                    DiagnosticSeverity::Error,
                    DiagnosticCode::FileTooLarge,
                    Some(normalized),
                    format!("Solidity source exceeds the {MAX_SOURCE_BYTES}-byte limit."),
                ));
                continue;
            }
            let remaining_bytes = MAX_TOTAL_SOURCE_BYTES.saturating_sub(source_budget.bytes);
            if metadata.len() > remaining_bytes {
                diagnostics.push(Diagnostic::new(
                    DiagnosticSeverity::Error,
                    DiagnosticCode::AggregateSourceSizeLimitReached,
                    Some(normalized),
                    format!(
                        "Discovered Solidity sources exceed the {MAX_TOTAL_SOURCE_BYTES}-byte aggregate limit."
                    ),
                ));
                source_budget.size_limit_reached = true;
                return;
            }
            match read_source_file(&path, MAX_SOURCE_BYTES.min(remaining_bytes)) {
                Ok(content) => {
                    source_budget.bytes += content.len() as u64;
                    contents.entry(normalized).or_insert(content);
                }
                Err(SourceReadError::LimitExceeded) => {
                    if remaining_bytes < MAX_SOURCE_BYTES {
                        diagnostics.push(Diagnostic::new(
                            DiagnosticSeverity::Error,
                            DiagnosticCode::AggregateSourceSizeLimitReached,
                            Some(normalized),
                            format!(
                                "Discovered Solidity sources exceed the {MAX_TOTAL_SOURCE_BYTES}-byte aggregate limit."
                            ),
                        ));
                        source_budget.size_limit_reached = true;
                        return;
                    }
                    diagnostics.push(Diagnostic::new(
                        DiagnosticSeverity::Error,
                        DiagnosticCode::FileTooLarge,
                        Some(normalized),
                        format!("Solidity source exceeds the {MAX_SOURCE_BYTES}-byte limit."),
                    ));
                }
                Err(SourceReadError::Io(error)) => diagnostics.push(Diagnostic::new(
                    DiagnosticSeverity::Error,
                    DiagnosticCode::UnreadableFile,
                    Some(path_string(path.strip_prefix(root).unwrap_or(&path))),
                    format!("Could not read Solidity source: {error}"),
                )),
            }
        }
        children.sort();
        pending.extend(children.into_iter().rev().map(|path| (path, depth + 1)));
    }
}

fn resolve_imports(
    root: &Path,
    config: &ProjectConfig,
    canonical_to_relative: &mut HashMap<PathBuf, String>,
    sources: &mut Vec<SourceFile>,
    diagnostics: &mut Vec<Diagnostic>,
    source_budget: &mut SourceBudget,
) {
    let library_roots: Vec<PathBuf> = config.library_roots.iter().map(PathBuf::from).collect();
    let mut source_index = 0;
    while source_index < sources.len() {
        let mut import_index = 0;
        while import_index < sources[source_index].imports.len() {
            let importer = sources[source_index].path.clone();
            let import_path = sources[source_index].imports[import_index]
                .import_path
                .clone();
            let resolution = resolve_one(
                root,
                config,
                &library_roots,
                canonical_to_relative,
                &importer,
                &import_path,
            );
            match resolution {
                Ok(target) => {
                    if !sources.iter().any(|source| source.path == target) {
                        if source_budget.size_limit_reached {
                            sources[source_index].imports[import_index].resolution =
                                ImportResolution::Unresolved {
                                    reason: UnresolvedImportReason::AggregateSourceSizeLimitReached,
                                };
                            import_index += 1;
                            continue;
                        }
                        if source_budget.file_count >= MAX_DISCOVERED_FILES {
                            if source_budget.file_count == MAX_DISCOVERED_FILES {
                                diagnostics.push(Diagnostic::new(
                                    DiagnosticSeverity::Error,
                                    DiagnosticCode::SourceCountLimitReached,
                                    Some(target.clone()),
                                    format!(
                                        "Discovered and imported Solidity sources exceed the {MAX_DISCOVERED_FILES}-file limit."
                                    ),
                                ));
                                source_budget.file_count += 1;
                            }
                            sources[source_index].imports[import_index].resolution =
                                ImportResolution::Unresolved {
                                    reason: UnresolvedImportReason::SourceCountLimitReached,
                                };
                            import_index += 1;
                            continue;
                        }
                        let target_path = root.join(&target);
                        let target_metadata = std::fs::metadata(&target_path);
                        let remaining_bytes =
                            MAX_TOTAL_SOURCE_BYTES.saturating_sub(source_budget.bytes);
                        let read_result = match target_metadata {
                            Ok(metadata) if metadata.len() > MAX_SOURCE_BYTES => {
                                diagnostics.push(Diagnostic::new(
                                    DiagnosticSeverity::Error,
                                    DiagnosticCode::FileTooLarge,
                                    Some(target.clone()),
                                    format!(
                                        "Imported Solidity source exceeds the {MAX_SOURCE_BYTES}-byte limit."
                                    ),
                                ));
                                Err(UnresolvedImportReason::FileTooLarge)
                            }
                            Ok(metadata) if metadata.len() > remaining_bytes => {
                                diagnostics.push(Diagnostic::new(
                                    DiagnosticSeverity::Error,
                                    DiagnosticCode::AggregateSourceSizeLimitReached,
                                    Some(target.clone()),
                                    format!(
                                        "Discovered Solidity sources exceed the {MAX_TOTAL_SOURCE_BYTES}-byte aggregate limit."
                                    ),
                                ));
                                source_budget.size_limit_reached = true;
                                Err(UnresolvedImportReason::AggregateSourceSizeLimitReached)
                            }
                            Ok(_) => match read_source_file(
                                &target_path,
                                MAX_SOURCE_BYTES.min(remaining_bytes),
                            ) {
                                Ok(content) => Ok(content),
                                Err(SourceReadError::LimitExceeded)
                                    if remaining_bytes < MAX_SOURCE_BYTES =>
                                {
                                    diagnostics.push(Diagnostic::new(
                                        DiagnosticSeverity::Error,
                                        DiagnosticCode::AggregateSourceSizeLimitReached,
                                        Some(target.clone()),
                                        format!(
                                            "Discovered Solidity sources exceed the {MAX_TOTAL_SOURCE_BYTES}-byte aggregate limit."
                                        ),
                                    ));
                                    source_budget.size_limit_reached = true;
                                    Err(UnresolvedImportReason::AggregateSourceSizeLimitReached)
                                }
                                Err(SourceReadError::LimitExceeded) => {
                                    diagnostics.push(Diagnostic::new(
                                        DiagnosticSeverity::Error,
                                        DiagnosticCode::FileTooLarge,
                                        Some(target.clone()),
                                        format!(
                                            "Imported Solidity source exceeds the {MAX_SOURCE_BYTES}-byte limit."
                                        ),
                                    ));
                                    Err(UnresolvedImportReason::FileTooLarge)
                                }
                                Err(SourceReadError::Io(error)) => {
                                    diagnostics.push(Diagnostic::new(
                                        DiagnosticSeverity::Error,
                                        DiagnosticCode::UnreadableFile,
                                        Some(target.clone()),
                                        format!("Could not read imported Solidity source: {error}"),
                                    ));
                                    Err(UnresolvedImportReason::Missing)
                                }
                            },
                            Err(error) => {
                                diagnostics.push(Diagnostic::new(
                                    DiagnosticSeverity::Error,
                                    DiagnosticCode::UnreadableFile,
                                    Some(target.clone()),
                                    format!("Could not read imported Solidity source: {error}"),
                                ));
                                Err(UnresolvedImportReason::Missing)
                            }
                        };
                        match read_result {
                            Err(reason) => {
                                sources[source_index].imports[import_index].resolution =
                                    ImportResolution::Unresolved { reason };
                                import_index += 1;
                                continue;
                            }
                            Ok(content) => {
                                source_budget.bytes += content.len() as u64;
                                source_budget.file_count += 1;
                                let (parsed, errors) = parse_imports(&content);
                                for error in errors {
                                    diagnostics.push(Diagnostic::new(
                                        DiagnosticSeverity::Warning,
                                        DiagnosticCode::MalformedImport,
                                        Some(target.clone()),
                                        error,
                                    ));
                                }
                                sources.push(SourceFile {
                                    path: target.clone(),
                                    content,
                                    imports: parsed
                                        .into_iter()
                                        .map(|import| ImportDeclaration {
                                            import_path: import.path,
                                            resolution: ImportResolution::Unresolved {
                                                reason: UnresolvedImportReason::Missing,
                                            },
                                        })
                                        .collect(),
                                });
                            }
                        }
                    }

                    sources[source_index].imports[import_index].resolution =
                        ImportResolution::Resolved { target };
                }
                Err(UnresolvedImportReason::OutsideAllowedRoot) => {
                    diagnostics.push(Diagnostic::new(
                        DiagnosticSeverity::Error,
                        DiagnosticCode::PathOutsideRoot,
                        Some(importer),
                        format!(
                            "Import {import_path:?} resolves outside the project root and was not read."
                        ),
                    ));
                    sources[source_index].imports[import_index].resolution =
                        ImportResolution::Unresolved {
                            reason: UnresolvedImportReason::OutsideAllowedRoot,
                        };
                }
                Err(reason) => {
                    let code = if reason == UnresolvedImportReason::UnsupportedPath {
                        DiagnosticCode::UnsupportedImportPath
                    } else {
                        DiagnosticCode::MissingImport
                    };
                    diagnostics.push(Diagnostic::new(
                        DiagnosticSeverity::Warning,
                        code,
                        Some(importer),
                        format!("Could not resolve import {import_path:?}."),
                    ));
                    sources[source_index].imports[import_index].resolution =
                        ImportResolution::Unresolved { reason };
                }
            }
            import_index += 1;
        }
        source_index += 1;
    }
}

fn resolve_one(
    root: &Path,
    config: &ProjectConfig,
    library_roots: &[PathBuf],
    canonical_to_relative: &mut HashMap<PathBuf, String>,
    importer: &str,
    import_path: &str,
) -> Result<String, UnresolvedImportReason> {
    let requested = Path::new(import_path);
    if requested.is_absolute() || import_path.contains('\0') {
        return Err(UnresolvedImportReason::UnsupportedPath);
    }
    if requested
        .extension()
        .and_then(|extension| extension.to_str())
        != Some("sol")
    {
        return Err(UnresolvedImportReason::UnsupportedPath);
    }
    let importer_path = Path::new(importer);
    let mut candidates = Vec::new();
    if import_path.starts_with("./") || import_path.starts_with("../") {
        candidates.push(
            importer_path
                .parent()
                .unwrap_or_else(|| Path::new(""))
                .join(requested),
        );
    } else {
        let applicable_remappings = config
            .remappings
            .iter()
            .filter(|remapping| {
                import_path.starts_with(&remapping.prefix)
                    && remapping
                        .context
                        .as_ref()
                        .is_none_or(|context| importer.starts_with(context.trim_end_matches('/')))
            })
            .collect::<Vec<_>>();
        let longest_prefix = applicable_remappings
            .iter()
            .map(|remapping| remapping.prefix.len())
            .max();
        for remapping in applicable_remappings
            .into_iter()
            .filter(|remapping| Some(remapping.prefix.len()) == longest_prefix)
        {
            let suffix = &import_path[remapping.prefix.len()..];
            candidates.push(PathBuf::from(&remapping.target).join(suffix));
        }
        for library in library_roots {
            candidates.push(library.join(requested));
        }
    }

    let mut outside_root = false;
    for candidate in candidates {
        let normalized = match normalize_joined(&candidate) {
            Some(path) => path,
            None => {
                outside_root = true;
                continue;
            }
        };
        let absolute = root.join(normalized);
        let canonical = match std::fs::canonicalize(&absolute) {
            Ok(path) => path,
            Err(_) => continue,
        };
        if !canonical.starts_with(root) {
            outside_root = true;
            continue;
        }
        if !canonical.is_file() {
            continue;
        }
        if let Some(target) = canonical_to_relative.get(&canonical) {
            return Ok(target.clone());
        }
        let relative = canonical
            .strip_prefix(root)
            .map_err(|_| UnresolvedImportReason::OutsideAllowedRoot)?;
        let target = path_string(relative);
        canonical_to_relative.insert(canonical, target.clone());
        return Ok(target);
    }
    if outside_root {
        Err(UnresolvedImportReason::OutsideAllowedRoot)
    } else {
        Err(UnresolvedImportReason::Missing)
    }
}

fn normalize_joined(path: &Path) -> Option<PathBuf> {
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => components.push(part.to_owned()),
            Component::ParentDir => {
                components.pop()?;
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(components.into_iter().collect())
}

fn build_graph(sources: &[SourceFile]) -> DependencyGraph {
    let mut graph = DependencyGraph {
        nodes: sources.iter().map(|source| source.path.clone()).collect(),
        edges: Vec::new(),
        cycles: Vec::new(),
    };
    for source in sources {
        for (import_index, import) in source.imports.iter().enumerate() {
            if let ImportResolution::Resolved { target } = &import.resolution {
                graph.edges.push(DependencyEdge {
                    from: source.path.clone(),
                    to: target.clone(),
                    import_index,
                });
            }
        }
    }
    graph.edges.sort_by(|left, right| {
        (&left.from, left.import_index, &left.to).cmp(&(&right.from, right.import_index, &right.to))
    });
    graph.cycles = find_cycles(&graph);
    graph
}

fn find_cycles(graph: &DependencyGraph) -> Vec<Vec<String>> {
    let mut adjacency: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for node in &graph.nodes {
        adjacency.entry(node).or_default();
    }
    for edge in &graph.edges {
        adjacency.entry(&edge.from).or_default().push(&edge.to);
    }
    for targets in adjacency.values_mut() {
        targets.sort_unstable();
        targets.dedup();
    }

    let mut colors: HashMap<&str, u8> = HashMap::new();
    let mut stack = Vec::<(&str, usize)>::new();
    let mut active_positions = HashMap::<&str, usize>::new();
    let mut seen = BTreeSet::<Vec<&str>>::new();
    let mut cycles = Vec::new();
    for node in adjacency.keys().copied() {
        if colors.get(node).copied().unwrap_or(0) != 0 {
            continue;
        }
        colors.insert(node, 1);
        active_positions.insert(node, stack.len());
        stack.push((node, 0));
        while let Some((current, next_index)) = stack.last_mut() {
            let neighbors = adjacency.get(current).map(Vec::as_slice).unwrap_or(&[]);
            if *next_index == neighbors.len() {
                colors.insert(current, 2);
                active_positions.remove(current);
                stack.pop();
                continue;
            }
            let next = neighbors[*next_index];
            *next_index += 1;
            match colors.get(next).copied().unwrap_or(0) {
                0 => {
                    colors.insert(next, 1);
                    active_positions.insert(next, stack.len());
                    stack.push((next, 0));
                }
                1 => {
                    if let Some(start) = active_positions.get(next).copied() {
                        let mut cycle: Vec<&str> =
                            stack[start..].iter().map(|(path, _)| *path).collect();
                        cycle.push(next);
                        let mut key = cycle[..cycle.len() - 1].to_vec();
                        key.sort_unstable();
                        key.dedup();
                        if seen.insert(key) {
                            cycles.push(cycle.into_iter().map(str::to_owned).collect());
                        }
                    }
                }
                _ => {}
            }
        }
    }
    cycles.sort();
    cycles
}

fn relative_path(root: &Path, path: &Path) -> Option<String> {
    path.strip_prefix(root).ok().map(path_string)
}

fn path_string(path: &Path) -> String {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            Component::CurDir => None,
            _ => Some(component.as_os_str().to_string_lossy().into_owned()),
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::{DiagnosticCode, ProjectKind};

    fn project(files: &[(&str, &str)]) -> (tempfile::TempDir, Project) {
        let directory = tempfile::tempdir().expect("temporary directory");
        for (path, content) in files {
            let file_path = directory.path().join(path);
            fs::create_dir_all(file_path.parent().expect("file parent")).expect("create dirs");
            fs::write(file_path, content).expect("write fixture");
        }
        let discovered = discover_project(directory.path()).expect("discover project");
        (directory, discovered)
    }

    fn source<'a>(project: &'a Project, path: &str) -> &'a SourceFile {
        project
            .sources
            .iter()
            .find(|source| source.path == path)
            .expect("source exists")
    }

    fn resolved<'a>(project: &'a Project, from: &str, index: usize) -> &'a str {
        match &source(project, from).imports[index].resolution {
            ImportResolution::Resolved { target } => target,
            resolution => panic!(
                "expected resolved import {from}[{index}] ({:?}), got {resolution:?}",
                source(project, from).imports[index].import_path
            ),
        }
    }

    #[test]
    fn discovers_generic_solidity_recursively_and_deduplicates_roots() {
        let (_, project) = project(&[
            ("A.sol", "pragma solidity ^0.8.0;"),
            ("nested/B.sol", "pragma solidity ^0.8.0;"),
        ]);
        assert_eq!(project.config.kind, ProjectKind::GenericSolidity);
        assert_eq!(project.sources.len(), 2);
        assert!(project.sources.iter().any(|source| source.path == "A.sol"));
    }

    #[test]
    fn foundry_configuration_sets_roots_and_remappings() {
        let (_, project) = project(&[
            (
                "foundry.toml",
                "[profile.default]\nsrc = 'contracts-src'\nlibs = ['vendor']\nremappings = ['@oz/=vendor/openzeppelin/']\n",
            ),
            ("contracts-src/A.sol", "import '@oz/Token.sol';"),
            ("vendor/openzeppelin/Token.sol", "pragma solidity ^0.8.0;"),
        ]);
        assert_eq!(project.config.kind, ProjectKind::Foundry);
        assert_eq!(project.config.source_roots, vec!["contracts-src"]);
        assert_eq!(
            resolved(&project, "contracts-src/A.sol", 0),
            "vendor/openzeppelin/Token.sol"
        );
    }

    #[test]
    fn foundry_defaults_apply_and_hardhat_truffle_use_contracts() {
        let (_, foundry) = project(&[
            ("foundry.toml", "[profile.default]\n"),
            ("src/A.sol", "pragma solidity ^0.8.0;"),
            ("lib/pkg/B.sol", "pragma solidity ^0.8.0;"),
            ("contracts/C.sol", "pragma solidity ^0.8.0;"),
        ]);
        assert_eq!(foundry.config.source_roots, vec!["src"]);
        assert!(
            foundry
                .sources
                .iter()
                .any(|source| source.path == "lib/pkg/B.sol")
        );

        let (_, hardhat) = project(&[
            ("hardhat.config.ts", "export default {};"),
            ("contracts/A.sol", "pragma solidity ^0.8.0;"),
            ("other/B.sol", "pragma solidity ^0.8.0;"),
        ]);
        assert_eq!(hardhat.config.kind, ProjectKind::Hardhat);
        assert_eq!(hardhat.sources.len(), 1);
        assert!(
            hardhat
                .diagnostics
                .iter()
                .any(|diagnostic| { diagnostic.code == DiagnosticCode::UnsupportedConfiguration })
        );

        let (_, truffle) = project(&[
            ("truffle-config.js", "module.exports = {};"),
            ("contracts/A.sol", "pragma solidity ^0.8.0;"),
        ]);
        assert_eq!(truffle.config.kind, ProjectKind::Truffle);
        assert_eq!(truffle.sources.len(), 1);
    }

    #[test]
    fn resolves_relative_named_wildcard_and_package_imports() {
        let (_, project) = project(&[
            ("foundry.toml", "src = 'src'\nlibs = ['lib']\n"),
            (
                "src/A.sol",
                "import '../interfaces/I.sol';\nimport {X} from 'pkg/X.sol';\nimport * as M from './M.sol';",
            ),
            ("interfaces/I.sol", "pragma solidity ^0.8.0;"),
            ("src/M.sol", "pragma solidity ^0.8.0;"),
            ("lib/pkg/X.sol", "pragma solidity ^0.8.0;"),
        ]);
        assert_eq!(resolved(&project, "src/A.sol", 0), "interfaces/I.sol");
        assert_eq!(resolved(&project, "src/A.sol", 1), "lib/pkg/X.sol");
        assert_eq!(resolved(&project, "src/A.sol", 2), "src/M.sol");
    }

    #[test]
    fn longest_prefix_remapping_wins() {
        let (_, project) = project(&[
            (
                "foundry.toml",
                "src = 'src'\nlibs = ['lib']\nremappings = ['@oz/=lib/general/', '@oz/token/=lib/specific/']\n",
            ),
            ("src/A.sol", "import '@oz/token/Token.sol';"),
            ("lib/general/token/Token.sol", "pragma solidity ^0.8.0;"),
            ("lib/specific/Token.sol", "pragma solidity ^0.8.0;"),
        ]);
        assert_eq!(resolved(&project, "src/A.sol", 0), "lib/specific/Token.sol");
    }

    #[test]
    fn reports_missing_import_and_detects_cycles() {
        let (_, project) = project(&[
            ("A.sol", "import './B.sol';\nimport './Missing.sol';"),
            ("B.sol", "import './A.sol';"),
        ]);
        assert!(matches!(
            source(&project, "A.sol").imports[1].resolution,
            ImportResolution::Unresolved {
                reason: UnresolvedImportReason::Missing
            }
        ));
        assert!(
            project
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == DiagnosticCode::MissingImport)
        );
        assert_eq!(project.graph.cycles.len(), 1);
        assert_eq!(project.graph.cycles[0], ["A.sol", "B.sol", "A.sol"]);
    }

    #[test]
    fn ignores_fake_imports_in_comments_and_string_literals() {
        let (_, project) = project(&[
            (
                "A.sol",
                r#"// import "./Comment.sol";
/* import "./Block.sol"; */
string constant S = "import './String.sol';";
import "./Real.sol";"#,
            ),
            ("Real.sol", "pragma solidity ^0.8.0;"),
        ]);
        assert_eq!(source(&project, "A.sol").imports.len(), 1);
        assert_eq!(
            source(&project, "A.sol").imports[0].import_path,
            "./Real.sol"
        );
    }

    #[test]
    fn parses_whitespace_multiline_and_escaped_paths() {
        let (_, project) = project(&[
            (
                "A.sol",
                "import\n{\n X\n}\nfrom\n\"./Quoted\\\\Name.sol\"\n;",
            ),
            ("Quoted\\Name.sol", "pragma solidity ^0.8.0;"),
        ]);
        assert_eq!(
            source(&project, "A.sol").imports[0].import_path,
            "./Quoted\\Name.sol"
        );
    }

    #[test]
    fn malformed_solidity_and_configuration_produce_diagnostics() {
        let (_, project) = project(&[
            ("foundry.toml", "src = [not valid"),
            ("src/A.sol", "import { Broken"),
        ]);
        assert!(
            project
                .diagnostics
                .iter()
                .any(|diagnostic| { diagnostic.code == DiagnosticCode::MalformedConfiguration })
        );
        assert!(
            project
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == DiagnosticCode::MalformedImport)
        );
    }

    #[test]
    fn rejects_import_traversal_outside_root() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let outside = tempfile::tempdir().expect("outside directory");
        fs::write(outside.path().join("Secret.sol"), "pragma solidity ^0.8.0;")
            .expect("write outside fixture");
        fs::write(directory.path().join("A.sol"), "import '../../Secret.sol';")
            .expect("write source");
        let project = discover_project(directory.path()).expect("discover project");
        assert!(matches!(
            source(&project, "A.sol").imports[0].resolution,
            ImportResolution::Unresolved {
                reason: UnresolvedImportReason::OutsideAllowedRoot
            }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn skips_symlink_escape_and_rejects_import_through_it() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().expect("temporary directory");
        let outside = tempfile::tempdir().expect("outside directory");
        fs::write(outside.path().join("Secret.sol"), "pragma solidity ^0.8.0;")
            .expect("write outside fixture");
        fs::write(
            directory.path().join("A.sol"),
            "import './escape/Secret.sol';",
        )
        .expect("write source");
        symlink(outside.path(), directory.path().join("escape")).expect("create symlink");
        let project = discover_project(directory.path()).expect("discover project");
        assert!(
            project
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == DiagnosticCode::SymlinkSkipped)
        );
        assert!(matches!(
            source(&project, "A.sol").imports[0].resolution,
            ImportResolution::Unresolved {
                reason: UnresolvedImportReason::OutsideAllowedRoot
            }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn does_not_follow_external_foundry_configuration_symlink() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().expect("temporary directory");
        let outside = tempfile::tempdir().expect("outside directory");
        fs::write(outside.path().join("foundry.toml"), "src = '.'\n")
            .expect("write outside configuration");
        symlink(
            outside.path().join("foundry.toml"),
            directory.path().join("foundry.toml"),
        )
        .expect("create configuration symlink");

        let project = discover_project(directory.path()).expect("discover project");
        assert!(
            project
                .diagnostics
                .iter()
                .any(|diagnostic| { diagnostic.code == DiagnosticCode::ConfigurationUnreadable })
        );
        assert_eq!(project.config.source_roots, vec!["src"]);
    }

    #[test]
    fn handles_empty_project_and_duplicate_discovery_roots() {
        let (_, empty) = project(&[]);
        assert!(empty.sources.is_empty());
        let (_, duplicated) = project(&[
            ("foundry.toml", "src = '.'\nlibs = ['.']\n"),
            ("A.sol", "pragma solidity ^0.8.0;"),
        ]);
        assert_eq!(
            duplicated
                .sources
                .iter()
                .filter(|source| source.path == "A.sol")
                .count(),
            1
        );
    }

    #[test]
    fn reports_source_files_over_the_size_limit() {
        let directory = tempfile::tempdir().expect("temporary directory");
        fs::write(
            directory.path().join("Large.sol"),
            vec![b'x'; MAX_SOURCE_BYTES as usize + 1],
        )
        .expect("write oversized source");

        let project = discover_project(directory.path()).expect("discover project");
        assert!(project.sources.is_empty());
        assert!(
            project
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == DiagnosticCode::FileTooLarge)
        );
    }

    #[test]
    fn aggregate_source_limit_includes_imported_sources() {
        let directory = tempfile::tempdir().expect("temporary directory");
        fs::create_dir_all(directory.path().join("src")).expect("create source directory");
        fs::create_dir_all(directory.path().join("vendor")).expect("create vendor directory");
        fs::write(
            directory.path().join("foundry.toml"),
            "src = 'src'\nlibs = []\n",
        )
        .expect("write project configuration");
        let mut main = String::new();
        for index in 0..5 {
            main.push_str(&format!("import '../vendor/{index}.sol';\n"));
            fs::write(
                directory.path().join(format!("vendor/{index}.sol")),
                vec![b'x'; MAX_SOURCE_BYTES as usize],
            )
            .expect("write imported source");
        }
        fs::write(directory.path().join("src/Main.sol"), main).expect("write root source");

        let project = discover_project(directory.path()).expect("discover project");

        assert_eq!(project.sources.len(), 4);
        assert!(matches!(
            source(&project, "src/Main.sol").imports[3].resolution,
            ImportResolution::Unresolved {
                reason: UnresolvedImportReason::AggregateSourceSizeLimitReached
            }
        ));
        assert!(matches!(
            source(&project, "src/Main.sol").imports[4].resolution,
            ImportResolution::Unresolved {
                reason: UnresolvedImportReason::AggregateSourceSizeLimitReached
            }
        ));
        assert!(project.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == DiagnosticCode::AggregateSourceSizeLimitReached
        }));
        assert!(
            project
                .sources
                .iter()
                .map(|source| source.content.len() as u64)
                .sum::<u64>()
                <= MAX_TOTAL_SOURCE_BYTES
        );
    }
}
