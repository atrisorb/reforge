//! Built-in native RE & workspace tools plus dynamic Connector CLI/MCP tools.

use crate::agent::defense::is_sensitive_host_path;
use crate::agent::security::{ActionRisk, classify_shell_command};
use crate::config::{AppConfig, SecurityProfile};
use crate::connectors::{ConnectorRegistry, mcp};
use crate::error::{ReforgeError, Result};
use crate::integrations::{
    AutoCraftBridge, Context7Client, CraftAnythingBridge, CraftSuiteBridge, DriftwatchBridge,
    InddCliBridge, TokenCraftClient, inspect_indd_native, validate_and_inspect_craft_theme,
    validate_craft_extension_manifest,
};
use crate::llm::ToolDefinition;
use crate::re::{
    EnvironmentProbe, SandboxManager, StorageSnapshot, extract_strings, format_mb, hexdump_slice,
    triage_file,
};
use crate::web::{parse_har_summary, playwright_capture, unpack_sourcemap, web_static_recon};
use regex::Regex;
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::process::Command;
use walkdir::WalkDir;

/// Execution context passed to every tool invocation.
#[derive(Debug, Clone)]
pub struct ToolContext {
    /// Current working directory.
    pub cwd: PathBuf,
    /// Host environment probe (for preferred shell).
    pub env: EnvironmentProbe,
    /// Isolated RE sandbox manager.
    pub sandbox: SandboxManager,
    /// Maximum output bytes returned directly to LLM (token-saving cap).
    pub max_output_bytes: usize,
    /// Default triage preview item cap.
    pub max_preview_items: usize,
    /// Default min string length.
    pub min_string_len: usize,
}

/// Build the full list of `ToolDefinition`s available for the current turn,
/// combining built-in tools + declarative CLI tools + live MCP tools from
/// currently enabled Connectors.
pub async fn collect_tool_definitions(
    registry: &ConnectorRegistry,
    enabled_connectors: &std::collections::BTreeSet<String>,
) -> Vec<ToolDefinition> {
    collect_tool_definitions_for_profile(registry, enabled_connectors, SecurityProfile::Assisted)
        .await
}

/// Capability-aware, cache-stable `ToolDefinition` collector.
///
/// - In `SecurityProfile::ReadOnly`, hides write-only mutating tools (`write_file`,
///   `re_sandbox_copy`, `re_unpack_sourcemap`, non-read-only connector CLI tools),
///   saving schema tokens and preventing wasted denied calls.
/// - Deterministically sorts tool definitions by `name` so the tool schema block
///   stays byte-for-byte identical across turns for optimal prompt-cache hits.
pub async fn collect_tool_definitions_for_profile(
    registry: &ConnectorRegistry,
    enabled_connectors: &std::collections::BTreeSet<String>,
    profile: SecurityProfile,
) -> Vec<ToolDefinition> {
    let mut defs: Vec<ToolDefinition> = builtin_tool_definitions()
        .into_iter()
        .filter(|d| {
            if profile == SecurityProfile::ReadOnly {
                !matches!(
                    d.name.as_str(),
                    "write_file"
                        | "re_sandbox_copy"
                        | "re_unpack_sourcemap"
                        | "git_stage"
                        | "git_commit"
                        | "git_checkpoint"
                        | "git_apply_patch"
                )
            } else {
                true
            }
        })
        .collect();

    for conn in registry.active_for_session(enabled_connectors) {
        for cli_tool in &conn.cli_tools {
            if profile == SecurityProfile::ReadOnly && !cli_tool.read_only {
                continue;
            }
            defs.push(ToolDefinition {
                name: format!("conn__{}__{}", conn.id.replace('-', "_"), cli_tool.name),
                description: format!("[Connector: {}] {}", conn.id, cli_tool.description),
                parameters: cli_tool.parameters.clone(),
            });
        }
        if let Some(ref bridge) = conn.mcp_bridge
            && let Ok(mcp_tools) = mcp::list_mcp_tools(&conn.id, bridge).await
        {
            defs.extend(mcp_tools);
        }
    }

    defs.sort_by(|a, b| a.name.cmp(&b.name));
    defs
}

/// Determine the security risk and reusable approval pattern key for a tool call.
#[must_use]
pub fn classify_tool_call(
    tool_name: &str,
    args: &Value,
    ctx: &ToolContext,
    registry: &ConnectorRegistry,
) -> (ActionRisk, String) {
    match tool_name {
        "env_inspect" | "re_triage" | "re_strings" | "re_hexdump" | "re_parse_har"
        | "list_dir" | "git_status" | "git_diff" | "git_log" | "git_blame" | "git_show"
        | "diff_compare" | "craft_suite_inspect" | "autocraft_inspect" => {
            (ActionRisk::ReadOnly, tool_name.to_owned())
        }
        "re_indd_inspect" => {
            if args["convert_idml"].as_bool().unwrap_or(false) {
                (ActionRisk::SandboxWrite, "re_indd_inspect:convert".to_owned())
            } else {
                (ActionRisk::ReadOnly, "re_indd_inspect".to_owned())
            }
        }
        "craft_anything_inspect" => {
            if args["action"].as_str() == Some("compare") {
                (ActionRisk::SandboxWrite, "craft_anything_inspect:compare".to_owned())
            } else {
                (ActionRisk::ReadOnly, "craft_anything_inspect".to_owned())
            }
        }
        "git_stage" | "git_commit" | "git_checkpoint" | "git_apply_patch" => {
            (ActionRisk::WorkspaceWrite, tool_name.to_owned())
        }
        "read_slice" | "search_files" => {
            if let Some(raw) = args["path"].as_str() {
                let resolved = resolve_path(raw, &ctx.cwd);
                if is_sensitive_host_path(&resolved, &ctx.cwd, ctx.sandbox.root()).is_some() {
                    return (
                        ActionRisk::InstallOrDestructive,
                        format!("{tool_name}:sensitive-host-path"),
                    );
                }
            }
            (ActionRisk::ReadOnly, tool_name.to_owned())
        }
        "re_sandbox_copy" | "re_unpack_sourcemap" => {
            (ActionRisk::SandboxWrite, tool_name.to_owned())
        }
        "web_static_recon" | "web_playwright_capture" | "context7_lookup" | "drift_target_audit"
        | "tokencraft_inspect" => {
            (ActionRisk::Network, tool_name.to_owned())
        }
        "write_file" => {
            let path = args["path"].as_str().unwrap_or("");
            let sandbox_str = ctx.sandbox.root().to_string_lossy();
            if !sandbox_str.is_empty() && path.contains(sandbox_str.as_ref()) {
                (ActionRisk::SandboxWrite, "write_file:sandbox".to_owned())
            } else {
                (ActionRisk::WorkspaceWrite, "write_file".to_owned())
            }
        }
        "shell_exec" => {
            let cmd = args["command"].as_str().unwrap_or("");
            let sandbox_str = ctx.sandbox.root().to_string_lossy();
            classify_shell_command(cmd, &sandbox_str)
        }
        other if other.starts_with("conn__") => {
            if let Some((conn_slug, inner)) = parse_connector_tool_name(other)
                && let Some(conn) = registry
                    .all()
                    .into_iter()
                    .find(|c| c.id.replace('-', "_") == conn_slug)
            {
                if let Some(cli) = conn.cli_tools.iter().find(|t| t.name == inner) {
                    let risk = if cli.read_only {
                        ActionRisk::ReadOnly
                    } else {
                        ActionRisk::WorkspaceWrite
                    };
                    return (risk, other.to_owned());
                }
                if conn.mcp_bridge.is_some() {
                    return (ActionRisk::Network, format!("mcp:{conn_slug}"));
                }
            }
            (ActionRisk::WorkspaceWrite, other.to_owned())
        }
        other => (ActionRisk::WorkspaceWrite, other.to_owned()),
    }
}

/// Execute a tool call and return a token-capped string output.
///
/// # Errors
/// Returns `ReforgeError::ToolExecution` on invalid arguments or execution failures.
pub async fn execute_tool(
    tool_name: &str,
    args: &Value,
    ctx: &ToolContext,
    registry: &ConnectorRegistry,
) -> Result<String> {
    let raw_output = match tool_name {
        "env_inspect" => tool_env_inspect(args, ctx),
        "re_triage" => tool_re_triage(args, ctx)?,
        "re_strings" => tool_re_strings(args, ctx)?,
        "re_hexdump" => tool_re_hexdump(args, ctx)?,
        "re_sandbox_copy" => tool_re_sandbox_copy(args, ctx)?,
        "re_parse_har" => tool_re_parse_har(args, ctx)?,
        "re_unpack_sourcemap" => tool_re_unpack_sourcemap(args, ctx)?,
        "web_static_recon" => tool_web_static_recon(args).await?,
        "web_playwright_capture" => tool_web_playwright_capture(args, ctx).await?,
        "context7_lookup" => tool_context7_lookup(args, ctx).await?,
        "drift_target_audit" => tool_drift_target_audit(args, ctx).await?,
        "craft_suite_inspect" => tool_craft_suite_inspect(args, ctx)?,
        "re_indd_inspect" => tool_re_indd_inspect(args, ctx).await?,
        "craft_anything_inspect" => tool_craft_anything_inspect(args, ctx).await?,
        "tokencraft_inspect" => tool_tokencraft_inspect(args).await?,
        "autocraft_inspect" => tool_autocraft_inspect(args).await?,
        "read_slice" => tool_read_slice(args, ctx)?,
        "search_files" => tool_search_files(args, ctx)?,
        "list_dir" => tool_list_dir(args, ctx)?,
        "write_file" => tool_write_file(args, ctx)?,
        "git_status" => tool_git_status(args, ctx),
        "git_diff" => tool_git_diff(args, ctx)?,
        "git_log" => tool_git_log(args, ctx)?,
        "git_blame" => tool_git_blame(args, ctx)?,
        "git_show" => tool_git_show(args, ctx)?,
        "diff_compare" => tool_diff_compare(args, ctx)?,
        "git_stage" => tool_git_stage(args, ctx)?,
        "git_commit" => tool_git_commit(args, ctx)?,
        "git_checkpoint" => tool_git_checkpoint(args, ctx)?,
        "git_apply_patch" => tool_git_apply_patch(args, ctx)?,
        "shell_exec" => tool_shell_exec(args, ctx).await?,
        other if other.starts_with("conn__") => {
            execute_connector_tool(other, args, ctx, registry).await?
        }
        other => {
            return Err(ReforgeError::ToolExecution {
                tool: other.to_owned(),
                message: "unknown tool name".to_owned(),
            });
        }
    };

    Ok(cap_output(tool_name, raw_output, ctx))
}

fn builtin_tool_definitions() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "env_inspect".to_owned(),
            description: "Live host & environment introspection (0 mutation): query resolved paths & versions of installed/missing RE tools, live mounted disk free space, staged sandbox artifacts, active REFORGE_PIPELINE.md status, and git branch.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "topic": {
                        "type": "string",
                        "description": "Optional focus: 'all' (default), 'tools', 'disks', 'sandbox', 'pipeline', 'git'"
                    },
                    "tool_filter": {
                        "type": "string",
                        "description": "Optional substring filter on tool IDs/categories (e.g. 'android', 'unity', 'radare2')"
                    }
                },
                "required": []
            }),
        },
        ToolDefinition {
            name: "re_triage".to_owned(),
            description: "Instant zero-dependency native RE triage: magic bytes, format routing, PE/ELF/Mach-O/WASM/APK/ASAR/SQLite/PCAP detection, arch, entry point, section entropy, imports, exports, Rust/Go/.NET/Flutter/Hermes markers, and SHA-256.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to target file" }
                },
                "required": ["path"]
            }),
        },
        ToolDefinition {
            name: "re_strings".to_owned(),
            description: "Pure-Rust bounded printable string extractor (ASCII + optional UTF-16LE) with hex offsets and optional regex filter.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Target file path" },
                    "min_len": { "type": "integer", "description": "Minimum string length (default 6)" },
                    "pattern": { "type": "string", "description": "Optional regex filter" },
                    "max_results": { "type": "integer", "description": "Max hits to return (default 120)" },
                    "include_utf16": { "type": "boolean", "description": "Also scan UTF-16LE strings (useful for Windows PE)" }
                },
                "required": ["path"]
            }),
        },
        ToolDefinition {
            name: "re_hexdump".to_owned(),
            description: "Canonical hex + ASCII slice at a specific file offset (max 4096 bytes).".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Target file path" },
                    "offset": { "type": "integer", "description": "Start byte offset (default 0)" },
                    "length": { "type": "integer", "description": "Number of bytes to inspect (default 256, max 4096)" }
                },
                "required": ["path"]
            }),
        },
        ToolDefinition {
            name: "re_sandbox_copy".to_owned(),
            description: "Stage an isolated copy of a target artifact under the RE sandbox directory (reuses existing matching copy). Always use before extracting archives or mutating copies.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Original target file path" }
                },
                "required": ["path"]
            }),
        },
        ToolDefinition {
            name: "read_slice".to_owned(),
            description: "Read a bounded line range of a text/source/disassembly file (never dumps entire giant files).".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "File path" },
                    "start_line": { "type": "integer", "description": "1-based start line (default 1)" },
                    "end_line": { "type": "integer", "description": "1-based inclusive end line (default start_line + 150)" }
                },
                "required": ["path"]
            }),
        },
        ToolDefinition {
            name: "search_files".to_owned(),
            description: "Fast pure-Rust recursive regex search across a file or directory (includes hidden dirs like .webpack/.vite by default, skips node_modules and .git). Returns bounded line slices.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "File or directory to search" },
                    "pattern": { "type": "string", "description": "Regex pattern" },
                    "include_hidden": { "type": "boolean", "description": "Search hidden dirs like .webpack/.vite (default true)" },
                    "max_matches": { "type": "integer", "description": "Max match lines to return (default 60)" }
                },
                "required": ["path", "pattern"]
            }),
        },
        ToolDefinition {
            name: "list_dir".to_owned(),
            description: "Compact directory tree listing with file sizes and counts.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Directory path (default '.')" },
                    "max_depth": { "type": "integer", "description": "Maximum recursion depth (default 3)" },
                    "max_entries": { "type": "integer", "description": "Max entries to list (default 120)" }
                },
                "required": []
            }),
        },
        ToolDefinition {
            name: "write_file".to_owned(),
            description: "Write a report, clean-room script, or parser file to the sandbox or workspace.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Destination file path" },
                    "content": { "type": "string", "description": "Full text content to write" }
                },
                "required": ["path", "content"]
            }),
        },
        ToolDefinition {
            name: "shell_exec".to_owned(),
            description: "Execute a local CLI command using the host shell (only invoke tools confirmed installed in the Environment Manifest; batch independent read-only probes with clear markers and cap outputs).".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "command": { "type": "string", "description": "Shell command line to run" },
                    "cwd": { "type": "string", "description": "Optional working directory" },
                    "timeout_secs": { "type": "integer", "description": "Timeout in seconds (default 60, max 300)" }
                },
                "required": ["command"]
            }),
        },
        ToolDefinition {
            name: "web_static_recon".to_owned(),
            description: "Fast zero-browser HTTP web RE recon: headers, framework stack (Next/Nuxt/Vite/React), scripts, hydration JSON markers, and API/GraphQL hints.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "Target HTTP/HTTPS URL" }
                },
                "required": ["url"]
            }),
        },
        ToolDefinition {
            name: "web_playwright_capture".to_owned(),
            description: "Run native headless Playwright capture in isolated sandbox: rendered DOM, XHR/Fetch/GraphQL/WebSocket network log, JS bundles, storage keys (redacted), and desktop/mobile screenshots.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "Target HTTP/HTTPS URL" },
                    "screenshots": { "type": "boolean", "description": "Capture desktop 1440px and mobile 390px screenshots (default true)" },
                    "wait_ms": { "type": "integer", "description": "Post-load settle delay in ms (default 1500)" }
                },
                "required": ["url"]
            }),
        },
        ToolDefinition {
            name: "re_parse_har".to_owned(),
            description: "Pure-Rust HAR distiller: turns huge .har captures into a compact deduplicated API endpoint inventory (0 token waste).".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to .har file" },
                    "max_endpoints": { "type": "integer", "description": "Max unique endpoints (default 80)" }
                },
                "required": ["path"]
            }),
        },
        ToolDefinition {
            name: "re_unpack_sourcemap".to_owned(),
            description: "Pure-Rust path-safe JavaScript SourceMap (.js.map) unpacker extracting original sourcesContent into the RE sandbox.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to .js.map file" }
                },
                "required": ["path"]
            }),
        },
        ToolDefinition {
            name: "context7_lookup".to_owned(),
            description: "Version-aware Context7 live documentation lookup (with local disk cache) for any library/framework/crate discovered during RE or clean-room rebuild.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "library": { "type": "string", "description": "Library/framework name (optionally version-tagged, e.g. 'tokio', 'electron', 'next.js')" },
                    "concept": { "type": "string", "description": "Single focused concept or API question" }
                },
                "required": ["library", "concept"]
            }),
        },
        ToolDefinition {
            name: "drift_target_audit".to_owned(),
            description: "Reforge x atrisorb/driftwatch target auditor: extracts dependencies from a workspace OR compiled binary and builds a severity-ranked upstream Version Drift Matrix (npm, crates.io, PyPI, GitHub).".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Target directory, manifest, or compiled binary" },
                    "max_deps": { "type": "integer", "description": "Maximum dependencies to audit (default 15)" }
                },
                "required": ["path"]
            }),
        },
        ToolDefinition {
            name: "git_status".to_owned(),
            description: "Structured read-only Git repository status: branch, HEAD SHA, upstream ahead/behind, staged/unstaged/untracked/conflicted files, and per-file +/- line stats.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "cwd": { "type": "string", "description": "Optional repository path (defaults to workspace CWD)" }
                },
                "required": []
            }),
        },
        ToolDefinition {
            name: "git_diff".to_owned(),
            description: "Token-hygienic unified Git diff with per-file +/- summary and automatic lockfile/minified noise collapsing. Supports staged diff, commit ranges (ref_a/ref_b), single file path filter, and stat_only.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "staged": { "type": "boolean", "description": "Inspect staged (--cached) changes (default false)" },
                    "ref_a": { "type": "string", "description": "Optional base revision or range (e.g. 'HEAD~1', 'main..HEAD')" },
                    "ref_b": { "type": "string", "description": "Optional target revision" },
                    "path": { "type": "string", "description": "Optional single file or directory path filter" },
                    "stat_only": { "type": "boolean", "description": "Return only --stat overview (default false)" },
                    "context_lines": { "type": "integer", "description": "Unified diff context lines (default 3)" },
                    "filter_noise": { "type": "boolean", "description": "Collapse lockfiles & minified assets (default true)" }
                },
                "required": []
            }),
        },
        ToolDefinition {
            name: "git_log".to_owned(),
            description: "Compact Git commit history with short hash, author, relative date, refs, and subject (supports path filter, grep, and ref_range).".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "description": "Max commits to return (default 15, max 100)" },
                    "path": { "type": "string", "description": "Optional file/dir path filter" },
                    "grep": { "type": "string", "description": "Optional case-insensitive commit message search" },
                    "ref_range": { "type": "string", "description": "Optional revision range (e.g. 'main..HEAD')" }
                },
                "required": []
            }),
        },
        ToolDefinition {
            name: "git_blame".to_owned(),
            description: "Bounded line-range `git blame` for commit provenance of specific lines without dumping whole files.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "File path inside the Git repository" },
                    "start_line": { "type": "integer", "description": "1-based start line (default 1)" },
                    "end_line": { "type": "integer", "description": "1-based inclusive end line (default start_line + 80)" }
                },
                "required": ["path"]
            }),
        },
        ToolDefinition {
            name: "git_show".to_owned(),
            description: "Inspect a specific commit (metadata, --stat, and bounded unified diff).".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "rev": { "type": "string", "description": "Commit hash, tag, or ref (e.g. 'HEAD', 'abc1234')" },
                    "path": { "type": "string", "description": "Optional path filter" },
                    "stat_only": { "type": "boolean", "description": "Show metadata and --stat only (default false)" }
                },
                "required": ["rev"]
            }),
        },
        ToolDefinition {
            name: "diff_compare".to_owned(),
            description: "Universal pure-Rust file & RE binary diff (works inside OR outside Git): automatically emits unified text diff for text files OR full RE Structural Binary Diff (size/entropy/sections/imports/exports/strings/byte-offset deltas) for binaries.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path_a": { "type": "string", "description": "First (baseline/old) file or binary artifact path" },
                    "path_b": { "type": "string", "description": "Second (target/new) file or binary artifact path" },
                    "force_binary": { "type": "boolean", "description": "Force RE Structural Binary Diff mode (default false)" },
                    "context_lines": { "type": "integer", "description": "Context lines for text unified diff (default 3)" }
                },
                "required": ["path_a", "path_b"]
            }),
        },
        ToolDefinition {
            name: "git_stage".to_owned(),
            description: "Stage (`git add --`) or unstage (`git reset HEAD --`) workspace files safely.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "paths": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "File paths to stage/unstage (or `[\".\"]` / `all: true` for all)"
                    },
                    "unstage": { "type": "boolean", "description": "Unstage instead of stage (default false)" },
                    "all": { "type": "boolean", "description": "Stage all changes (`git add -A`) when true" }
                },
                "required": []
            }),
        },
        ToolDefinition {
            name: "git_commit".to_owned(),
            description: "Create a Git commit with mandatory pre-commit Secret-DLP & Trojan-Source BiDi security scanning on staged additions.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "message": { "type": "string", "description": "Commit message" }
                },
                "required": ["message"]
            }),
        },
        ToolDefinition {
            name: "git_checkpoint".to_owned(),
            description: "Create a safe, non-destructive Git checkpoint snapshot (`refs/reforge/checkpoints/...`) without modifying working tree or index.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "label": { "type": "string", "description": "Short label for this checkpoint (e.g. 'before-refactor')" }
                },
                "required": []
            }),
        },
        ToolDefinition {
            name: "git_apply_patch".to_owned(),
            description: "Verify (`git apply --check`) and apply a unified diff patch cleanly to the workspace.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "patch": { "type": "string", "description": "Unified diff patch text" },
                    "check_only": { "type": "boolean", "description": "Dry-run verify without applying (default false)" }
                },
                "required": ["patch"]
            }),
        },
        ToolDefinition {
            name: "craft_suite_inspect".to_owned(),
            description: "Inspect the ArtCraft / Craft App Suite collection: discover `craft-launcher` and all 16 pure-Rust Craft Apps, route a file to its Craft app, or validate a Craft `theme.json`/`material.json`/`craft-extension.toml` under `craft-ext-core` hostile-input bounds.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "description": "'status' (default), 'route', 'theme', or 'extension'" },
                    "path": { "type": "string", "description": "Target file path (required for 'route', 'theme', or 'extension')" }
                },
                "required": []
            }),
        },
        ToolDefinition {
            name: "re_indd_inspect".to_owned(),
            description: "Standalone `storytold/indd-utils` Adobe InDesign (`.indd`/`.indt`) inspector: pure-Rust header + embedded XMP metadata extraction (0 external deps) plus optional `indd` CLI (`info`, `uids`, `xmp`, `audit`) or sandbox-isolated `convert_idml`.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to `.indd` or `.indt` file" },
                    "cli_mode": { "type": "string", "description": "Optional `indd` CLI subcommand when installed: 'info', 'uids', 'xmp', 'audit'" },
                    "convert_idml": { "type": "boolean", "description": "Convert `.indd` -> `.idml` strictly inside the isolated RE sandbox (default false)" }
                },
                "required": ["path"]
            }),
        },
        ToolDefinition {
            name: "craft_anything_inspect".to_owned(),
            description: "Standalone `storytold/craft-anything` bridge (zero duplication): check `craft-anything-cli` MCP/CLI status, run `doctor` or `commands`, or execute Stage 6 visual parity via `--clean-room web-pixels-compare`.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "description": "'status' (default), 'doctor', 'commands', or 'compare'" },
                    "before_png": { "type": "string", "description": "Reference PNG path (required when action='compare')" },
                    "after_png": { "type": "string", "description": "Rebuilt PNG path (required when action='compare')" }
                },
                "required": []
            }),
        },
        ToolDefinition {
            name: "tokencraft_inspect".to_owned(),
            description: "Standalone `storytold/tokencraft` AI Gateway client: probe `GET /ready`, list `GET /v1/catalog/models` (LLM/image/video/audio/3D), request `POST /v1/quotes`, or inspect `GET /v1/requests/{id}`.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "description": "'ready' (default), 'catalog', 'quote', or 'request'" },
                    "base_url": { "type": "string", "description": "Optional TokenCraft root URL override (default http://127.0.0.1:4000)" },
                    "model": { "type": "string", "description": "Model ID (for action='quote')" },
                    "modality": { "type": "string", "description": "Modality: 'llm', 'image', 'video', 'audio', '3d' (default 'llm')" },
                    "input_units": { "type": "integer", "description": "Estimated units/tokens for quote (default 1000)" },
                    "request_id": { "type": "string", "description": "Async request ID (for action='request')" }
                },
                "required": []
            }),
        },
        ToolDefinition {
            name: "autocraft_inspect".to_owned(),
            description: "Standalone `storytold/autocraft` & `storytold/craft-repo-status-app` inspector (independent of ArtCraft): check binaries, inspect local SQLite `mirror.db` strictly read-only, and check status.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "description": "'status' (default) or 'mirror'" },
                    "mirror_path": { "type": "string", "description": "Optional explicit path to AutoCraft `mirror.db` (read-only)" }
                },
                "required": []
            }),
        },
    ]
}

fn tool_craft_suite_inspect(args: &Value, ctx: &ToolContext) -> Result<String> {
    let action = args["action"].as_str().unwrap_or("status");
    let bridge = CraftSuiteBridge::discover();
    match action {
        "route" => {
            let raw = required_str(args, "path", "craft_suite_inspect")?;
            let path = resolve_path(raw, &ctx.cwd);
            if let Some(route) = bridge.route_file(&path) {
                Ok(serde_json::to_string_pretty(&route)?)
            } else {
                Ok(format!(
                    "No canonical Craft App Suite mapping for `{}`.",
                    path.display()
                ))
            }
        }
        "theme" => {
            let raw = required_str(args, "path", "craft_suite_inspect")?;
            let path = resolve_path(raw, &ctx.cwd);
            let rep = validate_and_inspect_craft_theme(&path)?;
            Ok(serde_json::to_string_pretty(&rep)?)
        }
        "extension" => {
            let raw = required_str(args, "path", "craft_suite_inspect")?;
            let path = resolve_path(raw, &ctx.cwd);
            let content = std::fs::read_to_string(&path)?;
            let ext = validate_craft_extension_manifest(&content)?;
            Ok(serde_json::to_string_pretty(&ext)?)
        }
        _ => Ok(bridge.to_markdown()),
    }
}

async fn tool_re_indd_inspect(args: &Value, ctx: &ToolContext) -> Result<String> {
    let raw = required_str(args, "path", "re_indd_inspect")?;
    let path = resolve_path(raw, &ctx.cwd);
    let native = inspect_indd_native(&path)?;
    let mut out = native.to_markdown();

    let cli = InddCliBridge::discover();
    if let Some(mode) = args["cli_mode"].as_str()
        && cli.binary_path.is_some()
    {
        let cli_out = match mode {
            "info" => cli.run_info(&path).await,
            "uids" => cli.run_uids(&path).await,
            "xmp" => cli.run_xmp(&path).await,
            "audit" => cli.run_audit(&path).await,
            other => Err(ReforgeError::ToolExecution {
                tool: "re_indd_inspect".to_owned(),
                message: format!("unsupported cli_mode '{other}' (use info|uids|xmp|audit)"),
            }),
        }?;
        let _ = writeln!(out, "\n#### `indd {mode}`\n```text\n{cli_out}\n```");
    }

    if args["convert_idml"].as_bool().unwrap_or(false) {
        let idml_path = cli.convert_to_idml_in_sandbox(&path, &ctx.sandbox).await?;
        let _ = writeln!(
            out,
            "\n- **Converted IDML (isolated sandbox)**: `{}`",
            idml_path.display()
        );
    }

    Ok(out)
}

async fn tool_craft_anything_inspect(args: &Value, ctx: &ToolContext) -> Result<String> {
    let action = args["action"].as_str().unwrap_or("status");
    let bridge = CraftAnythingBridge::discover();
    match action {
        "doctor" => bridge.doctor().await,
        "commands" => bridge.commands().await,
        "compare" => {
            let before = resolve_path(
                required_str(args, "before_png", "craft_anything_inspect")?,
                &ctx.cwd,
            );
            let after = resolve_path(
                required_str(args, "after_png", "craft_anything_inspect")?,
                &ctx.cwd,
            );
            let work_dir = ctx.sandbox.root().join("craft-anything-compare");
            let rep = bridge.compare_web_pixels(&before, &after, &work_dir).await?;
            Ok(serde_json::to_string_pretty(&rep)?)
        }
        _ => Ok(bridge.to_markdown()),
    }
}

async fn tool_tokencraft_inspect(args: &Value) -> Result<String> {
    let action = args["action"].as_str().unwrap_or("ready");
    let mut cfg = AppConfig::default();
    if let Some(url) = args["base_url"].as_str()
        && let Some(p) = cfg.providers.get_mut("tokencraft")
    {
        p.base_url = url.to_owned();
    }
    let client = TokenCraftClient::from_config(&cfg);
    match action {
        "catalog" => {
            let entries = client.fetch_catalog().await?;
            Ok(serde_json::to_string_pretty(&entries)?)
        }
        "quote" => {
            let model = required_str(args, "model", "tokencraft_inspect")?;
            let modality = args["modality"].as_str().unwrap_or("llm");
            let units = args["input_units"].as_u64().unwrap_or(1000);
            let quote = client.request_quote(model, modality, units).await?;
            Ok(serde_json::to_string_pretty(&quote)?)
        }
        "request" => {
            let req_id = required_str(args, "request_id", "tokencraft_inspect")?;
            let val = client.inspect_request(req_id).await?;
            Ok(serde_json::to_string_pretty(&val)?)
        }
        _ => {
            let health = client.check_ready().await;
            Ok(serde_json::to_string_pretty(&health)?)
        }
    }
}

async fn tool_autocraft_inspect(args: &Value) -> Result<String> {
    let action = args["action"].as_str().unwrap_or("status");
    let bridge = AutoCraftBridge::discover();
    match action {
        "mirror" => {
            let summary = if let Some(p) = args["mirror_path"].as_str() {
                AutoCraftBridge::inspect_mirror_summary_at(Path::new(p)).await?
            } else {
                bridge.inspect_mirror_summary().await?
            };
            Ok(serde_json::to_string_pretty(&summary)?)
        }
        _ => Ok(bridge.to_markdown()),
    }
}

fn resolve_path(raw: &str, cwd: &Path) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() { p } else { cwd.join(p) }
}

fn tool_re_triage(args: &Value, ctx: &ToolContext) -> Result<String> {
    let raw = required_str(args, "path", "re_triage")?;
    let path = resolve_path(raw, &ctx.cwd);
    let report = triage_file(&path, ctx.max_preview_items)?;
    Ok(report.to_compact_markdown())
}

fn tool_re_strings(args: &Value, ctx: &ToolContext) -> Result<String> {
    let raw = required_str(args, "path", "re_strings")?;
    let path = resolve_path(raw, &ctx.cwd);
    let min_len = args["min_len"]
        .as_u64()
        .map_or(ctx.min_string_len, |n| n as usize);
    let pattern = args["pattern"].as_str();
    let max_results = args["max_results"]
        .as_u64()
        .map_or(ctx.max_preview_items, |n| n as usize);
    let include_utf16 = args["include_utf16"].as_bool().unwrap_or(false);

    let hits = extract_strings(&path, min_len, pattern, max_results, include_utf16)?;
    let mut out = format!("Found {} string hit(s) in `{}`:\n", hits.len(), path.display());
    for h in hits {
        let _ = writeln!(out, "0x{:08x} [{}] {}", h.offset, h.encoding, h.value);
    }
    Ok(out)
}

fn tool_re_hexdump(args: &Value, ctx: &ToolContext) -> Result<String> {
    let raw = required_str(args, "path", "re_hexdump")?;
    let path = resolve_path(raw, &ctx.cwd);
    let offset = args["offset"].as_u64().unwrap_or(0);
    let length = args["length"].as_u64().unwrap_or(256) as usize;
    let dump = hexdump_slice(&path, offset, length)?;
    Ok(format!(
        "Hexdump of `{}` @ 0x{offset:x} ({length} bytes max):\n{dump}",
        path.display()
    ))
}

fn tool_re_sandbox_copy(args: &Value, ctx: &ToolContext) -> Result<String> {
    let raw = required_str(args, "path", "re_sandbox_copy")?;
    let path = resolve_path(raw, &ctx.cwd);
    let staged = ctx.sandbox.stage_copy(&path)?;
    Ok(format!(
        "Staged target ({}):\n- work_dir: `{}`\n- copy_path: `{}`\n- short_sha256: `{}`",
        if staged.reused {
            "reused existing extraction"
        } else {
            "fresh isolated copy"
        },
        staged.work_dir.display(),
        staged.copy_path.display(),
        staged.short_hash
    ))
}

fn tool_re_parse_har(args: &Value, ctx: &ToolContext) -> Result<String> {
    let raw = required_str(args, "path", "re_parse_har")?;
    let path = resolve_path(raw, &ctx.cwd);
    let max_endpoints = args["max_endpoints"].as_u64().unwrap_or(80) as usize;
    parse_har_summary(&path, max_endpoints)
}

fn tool_re_unpack_sourcemap(args: &Value, ctx: &ToolContext) -> Result<String> {
    let raw = required_str(args, "path", "re_unpack_sourcemap")?;
    let path = resolve_path(raw, &ctx.cwd);
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("sourcemap");
    let out_dir = ctx.sandbox.root().join("sourcemaps").join(stem);
    unpack_sourcemap(&path, &out_dir)
}

async fn tool_web_static_recon(args: &Value) -> Result<String> {
    let url = required_str(args, "url", "web_static_recon")?;
    let report = web_static_recon(url).await?;
    Ok(report.to_markdown())
}

async fn tool_web_playwright_capture(args: &Value, ctx: &ToolContext) -> Result<String> {
    let url = required_str(args, "url", "web_playwright_capture")?;
    let screenshots = args["screenshots"].as_bool().unwrap_or(true);
    let wait_ms = args["wait_ms"].as_u64().unwrap_or(1500);
    let ts = jiff::Timestamp::now().strftime("%Y%m%d-%H%M%S");
    let out_dir = ctx.sandbox.root().join("playwright").join(ts.to_string());
    let report = playwright_capture(url, &out_dir, screenshots, wait_ms).await?;
    Ok(report.to_markdown())
}

async fn tool_context7_lookup(args: &Value, ctx: &ToolContext) -> Result<String> {
    let library = required_str(args, "library", "context7_lookup")?;
    let concept = required_str(args, "concept", "context7_lookup")?;
    let c7 = Context7Client::new(None, ctx.sandbox.root());
    let res = c7
        .resolve_and_query_re(library, concept, ctx.max_output_bytes.min(10_000))
        .await?;
    Ok(format!(
        "### Context7 Docs (`{}`{})\nQuery: `{}`\n\n{}",
        res.library_id,
        if res.from_cache { " — cached" } else { "" },
        res.query,
        res.content
    ))
}

async fn tool_drift_target_audit(args: &Value, ctx: &ToolContext) -> Result<String> {
    let raw = required_str(args, "path", "drift_target_audit")?;
    let path = resolve_path(raw, &ctx.cwd);
    let max_deps = args["max_deps"].as_u64().unwrap_or(15) as usize;
    let dw = DriftwatchBridge::discover();
    let report = dw.audit_target(&path, max_deps).await?;
    Ok(report.to_markdown())
}

fn tool_read_slice(args: &Value, ctx: &ToolContext) -> Result<String> {
    let raw = required_str(args, "path", "read_slice")?;
    let path = resolve_path(raw, &ctx.cwd);
    let start_line = args["start_line"].as_u64().unwrap_or(1).max(1) as usize;
    let end_line = args["end_line"]
        .as_u64()
        .map_or(start_line + 150, |e| e as usize)
        .min(start_line + 400);

    let content = std::fs::read_to_string(&path)?;
    let lines: Vec<&str> = content.lines().collect();
    let total = lines.len();
    let mut out = format!(
        "File `{}` (lines {start_line}..={} of {total}):\n",
        end_line.min(total),
        path.display()
    );
    for (idx, line) in lines
        .iter()
        .enumerate()
        .skip(start_line.saturating_sub(1))
        .take(end_line.saturating_sub(start_line).saturating_add(1))
    {
        // Cap minified single lines to prevent token bombs.
        let clipped: String = if line.len() > 400 {
            let cut = floor_char_boundary_compat(line, 400);
            format!("{} ...[+{} chars clipped]", &line[..cut], line.len() - cut)
        } else {
            (*line).to_owned()
        };
        let _ = writeln!(out, "{:>5} | {clipped}", idx + 1);
    }
    Ok(out)
}

fn tool_search_files(args: &Value, ctx: &ToolContext) -> Result<String> {
    let raw = required_str(args, "path", "search_files")?;
    let pat = required_str(args, "pattern", "search_files")?;
    let path = resolve_path(raw, &ctx.cwd);
    let include_hidden = args["include_hidden"].as_bool().unwrap_or(true);
    let max_matches = args["max_matches"].as_u64().unwrap_or(60).clamp(1, 300) as usize;

    let re = Regex::new(pat).map_err(|e| ReforgeError::ToolExecution {
        tool: "search_files".to_owned(),
        message: format!("invalid regex: {e}"),
    })?;

    let mut out = String::new();
    let mut count = 0usize;

    let walker = WalkDir::new(&path).into_iter().filter_entry(|e| {
        let name = e.file_name().to_string_lossy();
        if name == "node_modules" || name == ".git" || name == "target" {
            return false;
        }
        if !include_hidden && name.starts_with('.') && e.depth() > 0 {
            return false;
        }
        true
    });

    for entry in walker.flatten() {
        if count >= max_matches {
            break;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        if entry.metadata().is_ok_and(|m| m.len() > 20 * 1024 * 1024) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        for (line_no, line) in text.lines().enumerate() {
            if let Some(m) = re.find(line) {
                // Slice +/- 140 chars around match so minified bundles stay compact!
                let s = floor_char_boundary_compat(line, m.start().saturating_sub(140));
                let e = ceil_char_boundary_compat(line, (m.end() + 140).min(line.len()));
                let _ = writeln!(
                    out,
                    "{}:{}: {}",
                    entry.path().display(),
                    line_no + 1,
                    &line[s..e]
                );
                count += 1;
                if count >= max_matches {
                    break;
                }
            }
        }
    }

    if count == 0 {
        Ok(format!("No matches for `{pat}` under `{}`.", path.display()))
    } else {
        Ok(format!("Found {count} match(es) (cap {max_matches}):\n{out}"))
    }
}

fn tool_list_dir(args: &Value, ctx: &ToolContext) -> Result<String> {
    let raw = args["path"].as_str().unwrap_or(".");
    let path = resolve_path(raw, &ctx.cwd);
    let max_depth = args["max_depth"].as_u64().unwrap_or(3).clamp(1, 8) as usize;
    let max_entries = args["max_entries"].as_u64().unwrap_or(120).clamp(1, 500) as usize;

    let mut out = format!("Directory listing for `{}`:\n", path.display());
    let mut count = 0usize;
    for entry in WalkDir::new(&path)
        .max_depth(max_depth)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            n != ".git" && n != "node_modules" && n != "target"
        })
        .flatten()
    {
        if entry.depth() == 0 {
            continue;
        }
        if count >= max_entries {
            let _ = writeln!(out, "... (truncated at {max_entries} entries)");
            break;
        }
        let indent = "  ".repeat(entry.depth().saturating_sub(1));
        let name = entry.file_name().to_string_lossy();
        if entry.file_type().is_dir() {
            let _ = writeln!(out, "{indent}{name}/");
        } else {
            let size = entry.metadata().map_or(0, |m| m.len());
            let _ = writeln!(out, "{indent}{name} ({size} B)");
        }
        count += 1;
    }
    Ok(out)
}

fn tool_write_file(args: &Value, ctx: &ToolContext) -> Result<String> {
    let raw = required_str(args, "path", "write_file")?;
    let content = required_str(args, "content", "write_file")?;
    let path = resolve_path(raw, &ctx.cwd);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, content)?;
    Ok(format!(
        "Wrote {} bytes to `{}`.",
        content.len(),
        path.display()
    ))
}

async fn tool_shell_exec(args: &Value, ctx: &ToolContext) -> Result<String> {
    let cmd_str = required_str(args, "command", "shell_exec")?;
    let cwd = args["cwd"]
        .as_str()
        .map_or_else(|| ctx.cwd.clone(), |c| resolve_path(c, &ctx.cwd));
    let timeout_secs = args["timeout_secs"].as_u64().unwrap_or(60).clamp(1, 300);

    let mut command = if cfg!(windows) {
        if ctx.env.shell.eq_ignore_ascii_case("cmd") {
            let mut c = Command::new("cmd");
            c.args(["/C", cmd_str]);
            c
        } else {
            let mut c = Command::new(&ctx.env.shell);
            c.args(["-NoProfile", "-NonInteractive", "-Command", cmd_str]);
            c
        }
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", cmd_str]);
        c
    };

    command.current_dir(&cwd).kill_on_drop(true);

    let output = tokio::time::timeout(Duration::from_secs(timeout_secs), command.output())
        .await
        .map_err(|_| ReforgeError::ToolExecution {
            tool: "shell_exec".to_owned(),
            message: format!("command timed out after {timeout_secs}s"),
        })??;

    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    let mut combined = format!("Exit code: {code}\n");
    if !stdout.is_empty() {
        let _ = writeln!(combined, "--- stdout ---\n{stdout}");
    }
    if !stderr.is_empty() {
        let _ = writeln!(combined, "--- stderr ---\n{stderr}");
    }
    Ok(combined)
}

async fn execute_connector_tool(
    full_name: &str,
    args: &Value,
    ctx: &ToolContext,
    registry: &ConnectorRegistry,
) -> Result<String> {
    let (conn_slug, inner_name) =
        parse_connector_tool_name(full_name).ok_or_else(|| ReforgeError::ToolExecution {
            tool: full_name.to_owned(),
            message: "malformed connector tool name".to_owned(),
        })?;

    let conn = registry
        .all()
        .into_iter()
        .find(|c| c.id.replace('-', "_") == conn_slug)
        .ok_or_else(|| ReforgeError::ToolExecution {
            tool: full_name.to_owned(),
            message: format!("connector '{conn_slug}' not found"),
        })?;

    if let Some(cli) = conn.cli_tools.iter().find(|t| t.name == inner_name) {
        let mut rendered = cli.command_template.clone();
        if let Some(map) = args.as_object() {
            for (k, v) in map {
                let val_str = v
                    .as_str()
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| v.to_string());
                let safe_val = sanitize_connector_cli_arg(&val_str, full_name)?;
                rendered = rendered.replace(&format!("{{{{{k}}}}}"), &safe_val);
            }
        }
        return tool_shell_exec(&json!({ "command": rendered }), ctx).await;
    }

    if let Some(ref bridge) = conn.mcp_bridge {
        return mcp::call_mcp_tool(bridge, inner_name, args.clone()).await;
    }

    Err(ReforgeError::ToolExecution {
        tool: full_name.to_owned(),
        message: "connector does not expose this tool".to_owned(),
    })
}

fn parse_connector_tool_name(name: &str) -> Option<(&str, &str)> {
    let rest = name.strip_prefix("conn__")?;
    rest.split_once("__")
}

/// Reject shell command-chaining / substitution metacharacters in declarative
/// Connector CLI template arguments so indirect prompt injection cannot hijack
/// a connector command.
fn sanitize_connector_cli_arg(val: &str, tool_name: &str) -> Result<String> {
    let forbidden = ['\n', '\r', ';', '|', '&', '`', '>', '<', '\0'];
    if val.chars().any(|c| forbidden.contains(&c)) || val.contains("$(") {
        return Err(ReforgeError::ToolExecution {
            tool: tool_name.to_owned(),
            message: "argument rejected by shell-injection guard (contains shell metacharacters)"
                .to_owned(),
        });
    }
    Ok(val.to_owned())
}

/// Live host & environment introspection tool for deep LLM-environment symbiosis.
fn tool_env_inspect(args: &Value, ctx: &ToolContext) -> String {
    let topic = args["topic"]
        .as_str()
        .unwrap_or("all")
        .to_ascii_lowercase();
    let filter = args["tool_filter"]
        .as_str()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    let mut out = String::with_capacity(1536);
    let _ = writeln!(
        out,
        "### Live Environment Snapshot (`{}` {} | Shell: `{}`)",
        ctx.env.os, ctx.env.arch, ctx.env.shell
    );
    let _ = writeln!(out, "- CWD: `{}`", ctx.cwd.display());
    let _ = writeln!(out, "- RE Sandbox Root: `{}`", ctx.sandbox.root().display());

    if topic == "all" || topic == "disks" {
        let storage = StorageSnapshot::scan_live();
        out.push_str("\n#### Mounted Storage (Live)\n");
        for v in &storage.volumes {
            let _ = writeln!(
                out,
                "- `{}` ({}): {} free / {} total",
                v.mount_point.display(),
                v.file_system,
                format_mb(v.available_mb),
                format_mb(v.total_mb)
            );
        }
    }

    if topic == "all" || topic == "tools" {
        out.push_str("\n#### Toolchain Inventory (Resolved Paths & Versions)\n");
        let mut shown = 0usize;
        for t in &ctx.env.tools {
            if !filter.is_empty()
                && !t.id.to_ascii_lowercase().contains(&filter)
                && !t.category.to_ascii_lowercase().contains(&filter)
                && !t.name.to_ascii_lowercase().contains(&filter)
            {
                continue;
            }
            if t.is_installed() {
                let ver = t
                    .installed_version
                    .as_deref()
                    .map(|v| format!(" v{v}"))
                    .unwrap_or_default();
                let path = t
                    .installed_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                let _ = writeln!(out, "- [OK] `{}`{ver} ({}) -> `{path}`", t.id, t.category);
            } else {
                let _ = writeln!(
                    out,
                    "- [MISSING] `{}` ({}) — fallback: {}",
                    t.id, t.category, t.fallback
                );
            }
            shown += 1;
            if filter.is_empty() && shown >= 50 {
                break;
            }
        }
        if shown == 0 {
            let _ = writeln!(out, "- No tools matched filter `{filter}`.");
        }
    }

    if topic == "all" || topic == "sandbox" {
        let staged = ctx.sandbox.list_staged_dirs();
        out.push_str("\n#### Staged Sandbox Directories\n");
        if staged.is_empty() {
            out.push_str("- (none yet)\n");
        } else {
            for d in staged.iter().take(20) {
                let _ = writeln!(out, "- `{}`", d.display());
            }
        }
    }

    if topic == "all" || topic == "pipeline" {
        out.push_str("\n#### Active Pipeline Handbook\n");
        if let Some((path, body)) = crate::awareness::load_active_pipeline_handbook(&ctx.cwd) {
            let _ = writeln!(
                out,
                "- Active: `{}` ({} bytes, auto-injected into system prompt)",
                path.display(),
                body.len()
            );
        } else {
            out.push_str("- None active (run `reforge pipeline run <target>` or `/pipeline <target>` to generate `REFORGE_PIPELINE.md`).\n");
        }
    }

    if topic == "all" || topic == "git" {
        out.push_str("\n#### Git Repository State\n");
        let snap = crate::git::inspect_repo(&ctx.cwd);
        if snap.is_repo {
            out.push_str(&snap.format_status_report());
        } else {
            out.push_str("- Not inside a Git repository.\n");
        }
    }

    out
}

fn tool_git_status(args: &Value, ctx: &ToolContext) -> String {
    let dir = args["cwd"]
        .as_str()
        .map(|s| resolve_path(s, &ctx.cwd))
        .unwrap_or_else(|| ctx.cwd.clone());
    let snap = crate::git::inspect_repo(&dir);
    snap.format_status_report()
}

fn tool_git_diff(args: &Value, ctx: &ToolContext) -> Result<String> {
    let opts = crate::git::GitDiffOptions {
        staged: args["staged"].as_bool().unwrap_or(false),
        ref_a: args["ref_a"].as_str().map(str::to_owned),
        ref_b: args["ref_b"].as_str().map(str::to_owned),
        path: args["path"].as_str().map(str::to_owned),
        stat_only: args["stat_only"].as_bool().unwrap_or(false),
        context_lines: args["context_lines"].as_u64().map(|n| n as usize),
    };
    let filter_noise = args["filter_noise"].as_bool().unwrap_or(true);
    let raw = crate::git::git_diff(&ctx.cwd, &opts)?;
    if opts.stat_only {
        return Ok(if raw.trim().is_empty() {
            "(no diff changes)".to_owned()
        } else {
            raw
        });
    }
    let distilled =
        crate::git::distill_diff_for_llm(&raw, ctx.max_output_bytes.max(4096), filter_noise);
    Ok(distilled.rendered)
}

fn tool_git_log(args: &Value, ctx: &ToolContext) -> Result<String> {
    let limit = args["limit"].as_u64().unwrap_or(15).clamp(1, 100) as usize;
    let path = args["path"].as_str();
    let grep = args["grep"].as_str();
    let range = args["ref_range"].as_str();
    let commits = crate::git::git_log(&ctx.cwd, limit, path, grep, range)?;
    if commits.is_empty() {
        return Ok("(no matching commits)".to_owned());
    }
    let mut out = format!("Git Log ({} commit(s)):\n", commits.len());
    for c in commits {
        let refs = if c.refs.is_empty() {
            String::new()
        } else {
            format!(" ({})", c.refs)
        };
        let _ = writeln!(
            out,
            "  {} | {:14} | {:14} | {}{refs}",
            c.short_hash,
            c.relative_date,
            c.author.chars().take(14).collect::<String>(),
            c.subject
        );
    }
    Ok(out)
}

fn tool_git_blame(args: &Value, ctx: &ToolContext) -> Result<String> {
    let path = required_str(args, "path", "git_blame")?;
    let start = args["start_line"].as_u64().map(|n| n as usize);
    let end = args["end_line"].as_u64().map(|n| n as usize);
    crate::git::git_blame(&ctx.cwd, path, start, end)
}

fn tool_git_show(args: &Value, ctx: &ToolContext) -> Result<String> {
    let rev = required_str(args, "rev", "git_show")?;
    let path = args["path"].as_str();
    let stat_only = args["stat_only"].as_bool().unwrap_or(false);
    let raw = crate::git::git_show(&ctx.cwd, rev, path, stat_only)?;
    if stat_only {
        return Ok(raw);
    }
    let distilled = crate::git::distill_diff_for_llm(&raw, ctx.max_output_bytes.max(4096), true);
    // Preserve commit header lines above the first `diff --git`
    let header_end = raw.find("\ndiff --git ").unwrap_or(0);
    if header_end > 0 {
        Ok(format!("{}\n\n{}", &raw[..header_end], distilled.rendered))
    } else {
        Ok(distilled.rendered)
    }
}

fn tool_diff_compare(args: &Value, ctx: &ToolContext) -> Result<String> {
    let raw_a = required_str(args, "path_a", "diff_compare")?;
    let raw_b = required_str(args, "path_b", "diff_compare")?;
    let path_a = resolve_path(raw_a, &ctx.cwd);
    let path_b = resolve_path(raw_b, &ctx.cwd);
    let force_binary = args["force_binary"].as_bool().unwrap_or(false);
    let context_lines = args["context_lines"].as_u64().unwrap_or(3) as usize;

    match crate::git::diff_files_auto(&path_a, &path_b, force_binary, context_lines)? {
        crate::git::UniversalDiffOutput::Text {
            path_a,
            path_b,
            identical,
            additions,
            deletions,
            unified,
        } => {
            if identical {
                Ok(format!(
                    "Text Diff [SEEN]: `{path_a}` and `{path_b}` are identical (0 changes)."
                ))
            } else {
                Ok(format!(
                    "Text Diff [SEEN]: `{path_a}` vs `{path_b}` (+{additions} / -{deletions})\n```diff\n{unified}```"
                ))
            }
        }
        crate::git::UniversalDiffOutput::Binary(rep) => Ok(rep.format_markdown()),
    }
}

fn tool_git_stage(args: &Value, ctx: &ToolContext) -> Result<String> {
    let unstage = args["unstage"].as_bool().unwrap_or(false);
    let all = args["all"].as_bool().unwrap_or(false);
    if all && !unstage {
        return crate::git::git_stage_all(&ctx.cwd);
    }
    let paths: Vec<String> = args["paths"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if unstage {
        crate::git::git_unstage(&ctx.cwd, &paths)
    } else {
        crate::git::git_stage(&ctx.cwd, &paths)
    }
}

fn tool_git_commit(args: &Value, ctx: &ToolContext) -> Result<String> {
    let message = required_str(args, "message", "git_commit")?;
    let cfg = crate::config::AppConfig::default();
    let res = crate::git::git_commit(&ctx.cwd, message, false, &cfg)?;
    Ok(format!(
        "Committed `{}` cleanly (pre-commit DLP/Trojan-Source audit: CLEAN).\n{}",
        res.commit_hash, res.summary
    ))
}

fn tool_git_checkpoint(args: &Value, ctx: &ToolContext) -> Result<String> {
    let label = args["label"].as_str();
    let ck = crate::git::git_checkpoint(&ctx.cwd, label)?;
    Ok(format!(
        "Created non-destructive Git checkpoint `{}` -> `{}` (dirty_snapshot={}). Working tree untouched.",
        ck.ref_name, ck.commit_hash, ck.dirty_snapshot
    ))
}

fn tool_git_apply_patch(args: &Value, ctx: &ToolContext) -> Result<String> {
    let patch = required_str(args, "patch", "git_apply_patch")?;
    let check_only = args["check_only"].as_bool().unwrap_or(false);
    crate::git::git_apply_patch(&ctx.cwd, patch, check_only)
}

fn required_str<'a>(args: &'a Value, key: &str, tool: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ReforgeError::ToolExecution {
            tool: tool.to_owned(),
            message: format!("missing required string parameter '{key}'"),
        })
}

/// Token-saving output cap: preserves head + tail and writes full overflow to sandbox.
fn cap_output(tool_name: &str, output: String, ctx: &ToolContext) -> String {
    let limit = ctx.max_output_bytes.max(1024);
    if output.len() <= limit {
        return output;
    }
    let head_len = (limit * 2) / 3;
    let tail_len = limit / 4;
    let head_end = floor_char_boundary_compat(&output, head_len);
    let tail_start = ceil_char_boundary_compat(&output, output.len().saturating_sub(tail_len));

    let saved_note = match ctx.sandbox.save_overflow_output(tool_name, &output) {
        Ok(p) => format!(
            "\n\n... [OUTPUT TRUNCATED: {} bytes total; full output saved to `{}` — use `read_slice` or `search_files` to inspect] ...\n\n",
            output.len(),
            p.display()
        ),
        Err(_) => format!(
            "\n\n... [OUTPUT TRUNCATED: {} bytes total] ...\n\n",
            output.len()
        ),
    };

    format!("{}{saved_note}{}", &output[..head_end], &output[tail_start..])
}

fn floor_char_boundary_compat(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary_compat(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}
