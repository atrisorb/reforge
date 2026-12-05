//! Native first-class integrations tailored for Reverse Engineering workflows:
//! - **Context7** (`context7.com/mcp`): live version-aware library documentation
//!   with local disk caching for RE comprehension & clean-room rebuilds.
//! - **Driftwatch** (`atrisorb/driftwatch`): bidirectional sync & MCP bridge with
//!   local `driftwatch` plus a pure-Rust multi-registry drift auditor for
//!   reverse-engineered binaries, ASAR bundles, and workspaces.

pub mod context7;
pub mod driftwatch;

pub use context7::{Context7Client, Context7LibraryMatch, Context7QueryResult};
pub use driftwatch::{
    DiscoveredDependency, DriftAuditReport, DriftEntry, DriftSeverity, DriftwatchBridge,
    DriftwatchPlatform, extract_dependencies_from_path,
};
