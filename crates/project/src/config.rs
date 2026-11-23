use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use toml::Value;

use crate::diagnostics::{Diagnostic, DiagnosticCode, DiagnosticSeverity};

const MAX_CONFIG_BYTES: u64 = 1_048_576;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectKind {
    GenericSolidity,
    Foundry,
    Hardhat,
    Truffle,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Remapping {
    pub context: Option<String>,
    pub prefix: String,
    /// Project-relative directory, normalized with `/` separators.
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectConfig {
    pub kind: ProjectKind,
    /// Project-relative paths normalized with `/` separators.
    pub source_roots: Vec<String>,
    /// Project-relative paths normalized with `/` separators.
    pub library_roots: Vec<String>,
    pub remappings: Vec<Remapping>,
    pub configuration_files: Vec<String>,
}

pub(crate) struct DetectedConfig {
    pub config: ProjectConfig,
    pub diagnostics: Vec<Diagnostic>,
}

pub(crate) fn detect_config(root: &Path) -> DetectedConfig {
    if path_entry_exists(&root.join("foundry.toml")) {
        return foundry_config(root);
    }
    let hardhat = [
        "hardhat.config.js",
        "hardhat.config.ts",
        "hardhat.config.cjs",
        "hardhat.config.mjs",
    ]
    .into_iter()
    .find(|name| path_entry_exists(&root.join(name)));
    if let Some(name) = hardhat {
        return javascript_config(ProjectKind::Hardhat, name);
    }
    let truffle = ["truffle-config.js", "truffle-config.ts"]
        .into_iter()
        .find(|name| path_entry_exists(&root.join(name)));
    if let Some(name) = truffle {
        return javascript_config(ProjectKind::Truffle, name);
    }
    DetectedConfig {
        config: ProjectConfig {
            kind: ProjectKind::GenericSolidity,
            source_roots: vec![".".to_owned()],
            library_roots: Vec::new(),
            remappings: Vec::new(),
            configuration_files: Vec::new(),
        },
        diagnostics: Vec::new(),
    }
}

fn path_entry_exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

fn foundry_config(root: &Path) -> DetectedConfig {
    let path = "foundry.toml";
    let mut diagnostics = Vec::new();
    let config_path = root.join(path);
    let contents = match std::fs::symlink_metadata(&config_path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            diagnostics.push(Diagnostic::new(
                DiagnosticSeverity::Error,
                DiagnosticCode::ConfigurationUnreadable,
                Some(path.to_owned()),
                "Foundry configuration is a symlink and was not followed.",
            ));
            String::new()
        }
        Ok(metadata) if metadata.len() > MAX_CONFIG_BYTES => {
            diagnostics.push(Diagnostic::new(
                DiagnosticSeverity::Error,
                DiagnosticCode::FileTooLarge,
                Some(path.to_owned()),
                format!("Foundry configuration exceeds the {MAX_CONFIG_BYTES}-byte limit."),
            ));
            String::new()
        }
        Ok(_) => match std::fs::read_to_string(&config_path) {
            Ok(contents) => contents,
            Err(error) => {
                diagnostics.push(Diagnostic::new(
                    DiagnosticSeverity::Error,
                    DiagnosticCode::ConfigurationUnreadable,
                    Some(path.to_owned()),
                    format!("Could not read Foundry configuration: {error}"),
                ));
                String::new()
            }
        },
        Err(error) => {
            diagnostics.push(Diagnostic::new(
                DiagnosticSeverity::Error,
                DiagnosticCode::ConfigurationUnreadable,
                Some(path.to_owned()),
                format!("Could not inspect Foundry configuration: {error}"),
            ));
            String::new()
        }
    };

    let parsed = if contents.is_empty() {
        None
    } else {
        match contents.parse::<Value>() {
            Ok(value) => Some(value),
            Err(error) => {
                diagnostics.push(Diagnostic::new(
                    DiagnosticSeverity::Error,
                    DiagnosticCode::MalformedConfiguration,
                    Some(path.to_owned()),
                    format!("Could not parse Foundry TOML: {error}"),
                ));
                None
            }
        }
    };
    let profile = parsed
        .as_ref()
        .and_then(|value| value.get("profile"))
        .and_then(|value| value.get("default"))
        .or(parsed.as_ref());

    let source_roots = profile
        .and_then(|table| read_string(table.get("src"), "src", path, &mut diagnostics))
        .map(|value| vec![value])
        .unwrap_or_else(|| vec!["src".to_owned()]);
    let library_roots = profile
        .and_then(|table| read_strings(table.get("libs"), "libs", path, &mut diagnostics))
        .unwrap_or_else(|| vec!["lib".to_owned()]);
    let mut remappings = Vec::new();
    if let Some(value) = profile.and_then(|table| table.get("remappings")) {
        match string_array(value, "remappings", path, &mut diagnostics) {
            Some(values) => {
                for value in values {
                    if let Some(remapping) = parse_remapping(&value) {
                        remappings.push(remapping);
                    } else {
                        diagnostics.push(Diagnostic::new(
                            DiagnosticSeverity::Error,
                            DiagnosticCode::MalformedConfiguration,
                            Some(path.to_owned()),
                            format!("Ignoring invalid Foundry remapping {value:?}."),
                        ));
                    }
                }
            }
            None => diagnostics.push(Diagnostic::new(
                DiagnosticSeverity::Error,
                DiagnosticCode::MalformedConfiguration,
                Some(path.to_owned()),
                "Foundry remappings must be an array of strings.",
            )),
        }
    }
    DetectedConfig {
        config: ProjectConfig {
            kind: ProjectKind::Foundry,
            source_roots,
            library_roots,
            remappings,
            configuration_files: vec![path.to_owned()],
        },
        diagnostics,
    }
}

fn read_string(
    value: Option<&Value>,
    name: &str,
    path: &str,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<String> {
    let value = value?;
    match value.as_str() {
        Some(value) => Some(value.to_owned()),
        None => {
            diagnostics.push(Diagnostic::new(
                DiagnosticSeverity::Error,
                DiagnosticCode::MalformedConfiguration,
                Some(path.to_owned()),
                format!("Foundry {name} must be a string; using its default."),
            ));
            None
        }
    }
}

fn read_strings(
    value: Option<&Value>,
    name: &str,
    path: &str,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<Vec<String>> {
    let value = value?;
    string_array(value, name, path, diagnostics)
}

fn string_array(
    value: &Value,
    name: &str,
    path: &str,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<Vec<String>> {
    let Some(values) = value.as_array() else {
        diagnostics.push(Diagnostic::new(
            DiagnosticSeverity::Error,
            DiagnosticCode::MalformedConfiguration,
            Some(path.to_owned()),
            format!("Foundry {name} must be an array of strings; using its default."),
        ));
        return None;
    };
    let mut output = Vec::new();
    for value in values {
        if let Some(value) = value.as_str() {
            output.push(value.to_owned());
        } else {
            diagnostics.push(Diagnostic::new(
                DiagnosticSeverity::Error,
                DiagnosticCode::MalformedConfiguration,
                Some(path.to_owned()),
                format!("Ignoring non-string entry in Foundry {name}."),
            ));
        }
    }
    Some(output)
}

fn parse_remapping(value: &str) -> Option<Remapping> {
    let (left, target) = value.split_once('=')?;
    let (context, prefix) = match left.rsplit_once(':') {
        Some((context, prefix)) => (Some(context.to_owned()), prefix),
        None => (None, left),
    };
    if prefix.is_empty() || target.is_empty() {
        return None;
    }
    let mut normalized_target = normalize_config_path(target)?;
    if target.ends_with('/') && !normalized_target.ends_with('/') {
        normalized_target.push('/');
    }
    Some(Remapping {
        context,
        prefix: prefix.to_owned(),
        target: normalized_target,
    })
}

fn normalize_config_path(value: &str) -> Option<String> {
    let path = Path::new(value);
    if path.is_absolute() {
        return None;
    }
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => parts.push(part.to_string_lossy().into_owned()),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(if parts.is_empty() {
        ".".to_owned()
    } else {
        parts.join("/")
    })
}

fn javascript_config(kind: ProjectKind, path: &str) -> DetectedConfig {
    DetectedConfig {
        config: ProjectConfig {
            kind,
            source_roots: vec!["contracts".to_owned()],
            library_roots: Vec::new(),
            remappings: Vec::new(),
            configuration_files: vec![path.to_owned()],
        },
        diagnostics: vec![Diagnostic::new(
            DiagnosticSeverity::Warning,
            DiagnosticCode::UnsupportedConfiguration,
            Some(path.to_owned()),
            "JavaScript/TypeScript configuration was not executed or interpreted; using the conventional contracts/ source directory and no custom remappings.",
        )],
    }
}

pub(crate) fn validated_relative_root(value: &str) -> Option<PathBuf> {
    normalize_config_path(value).map(PathBuf::from)
}
