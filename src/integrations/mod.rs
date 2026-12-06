//! Native first-class integrations tailored for Reverse Engineering & `storytold` ecosystems:
//!
//! - **Context7** (`context7.com/mcp`): live version-aware library documentation
//!   with local disk caching for RE comprehension & clean-room rebuilds.
//! - **Driftwatch** (`atrisorb/driftwatch`): bidirectional sync & MCP bridge with
//!   local `driftwatch` plus a pure-Rust multi-registry drift auditor.
//! - **Craft App Suite Collection** (`craft_suite`): `artcraft`, `craft-launcher`,
//!   all 16 canonical pure-Rust Craft creative apps, and `craft-extensions` (`craft-ext-core`
//!   hostile-input bounds & `theme.json` WCAG 2.1 validation).
//! - **Standalone `storytold` tools** (strictly separated from the Craft App Suite):
//!   - `craft_anything` (`storytold/craft-anything`): MCP 2.0 stdio bridge + `web-pixels-compare`.
//!   - `tokencraft` (`storytold/tokencraft`): multi-modal AI gateway (`/ready`, `/v1/catalog/models`, `/v1/quotes`, `/v1/requests`).
//!   - `indd` (`storytold/indd-utils`): pure-Rust INDD/XMP inspector + `indd` CLI sandbox IDML bridge.
//!   - `autocraft` (`storytold/autocraft` + `storytold/craft-repo-status-app`): opt-in GitHub
//!     backlog harness, read-only `mirror.db` inspection, and single-gate packet export.

pub mod autocraft;
pub mod context7;
pub mod craft_anything;
pub mod craft_suite;
pub mod driftwatch;
pub mod indd;
pub mod tokencraft;

pub use autocraft::{
    AutoCraftBridge, AutoCraftHandoffInput, AutoCraftItemState, AutoCraftMirrorSummary,
};
pub use context7::{Context7Client, Context7LibraryMatch, Context7QueryResult};
pub use craft_anything::{CraftAnythingBridge, PixelCompareReport};
pub use craft_suite::{
    CRAFT_SUITE_APPS, CraftAppSpec, CraftAppStatus, CraftFileRoute, CraftSuiteBridge,
    CraftThemeReport, ValidatedCraftExtension, validate_and_inspect_craft_theme,
    validate_craft_extension_manifest,
};
pub use driftwatch::{
    DiscoveredDependency, DriftAuditReport, DriftEntry, DriftSeverity, DriftwatchBridge,
    DriftwatchPlatform, extract_dependencies_from_path,
};
pub use indd::{INDD_MAGIC, InddCliBridge, InddNativeReport, inspect_indd_native};
pub use tokencraft::{TokenCraftCatalogEntry, TokenCraftClient, TokenCraftHealth};
