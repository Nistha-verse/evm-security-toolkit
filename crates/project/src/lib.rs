mod config;
mod diagnostics;
mod discovery;
mod imports;

pub use config::{ProjectConfig, ProjectKind, Remapping};
pub use diagnostics::{Diagnostic, DiagnosticCode, DiagnosticSeverity};
pub use discovery::{
    DependencyEdge, DependencyGraph, ImportDeclaration, ImportResolution, Project, SourceFile,
    UnresolvedImportReason, discover_project,
};
