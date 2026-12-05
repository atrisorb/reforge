//! Core Reverse Engineering engine: native zero-dependency triage,
//! isolated copy sandbox manager, cross-platform disk volume inspector,
//! and deep tool/version/path discovery.

pub mod disk;
pub mod sandbox;
pub mod tools;
pub mod triage;

pub use disk::{DiskVolume, StorageSnapshot, format_mb};
pub use sandbox::{SandboxManager, StagedTarget};
pub use tools::{
    EnvironmentProbe, PackageManager, ToolCatalogEntry, ToolProbeStatus, semver_ge,
};
pub use triage::{
    SectionInfo, StringHit, TriageReport, extract_strings, hexdump_slice, triage_file,
};
