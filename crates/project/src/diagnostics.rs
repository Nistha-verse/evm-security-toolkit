use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticCode {
    ConfigurationUnreadable,
    MalformedConfiguration,
    UnsupportedConfiguration,
    InvalidConfiguredPath,
    UnreadableDirectory,
    UnreadableFile,
    FileTooLarge,
    AggregateSourceSizeLimitReached,
    SourceCountLimitReached,
    SymlinkSkipped,
    PathOutsideRoot,
    TraversalLimitReached,
    MalformedImport,
    MissingImport,
    UnsupportedImportPath,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub severity: DiagnosticSeverity,
    pub code: DiagnosticCode,
    /// Project-relative path with `/` separators when available.
    pub path: Option<String>,
    pub message: String,
}

impl Diagnostic {
    pub(crate) fn new(
        severity: DiagnosticSeverity,
        code: DiagnosticCode,
        path: Option<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            severity,
            code,
            path,
            message: message.into(),
        }
    }
}
