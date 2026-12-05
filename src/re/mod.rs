//! Core Reverse Engineering engine: native zero-dependency triage,
//! isolated copy sandbox manager, and cross-platform tool discovery.

pub mod sandbox;
pub mod tools;
pub mod triage;

pub use sandbox::{SandboxManager, StagedTarget};
pub use tools::{EnvironmentProbe, PackageManager, ToolCatalogEntry, ToolProbeStatus};
pub use triage::{
    SectionInfo, StringHit, TriageReport, extract_strings, hexdump_slice, triage_file,
};
