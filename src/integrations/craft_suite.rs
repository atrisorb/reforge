//! Collection integration for the **ArtCraft / Craft App Suite** (`storytold`).
//!
//! Strictly scoped to the actual Creative & Productivity Suite managed by
//! `storytold/craft-launcher` (16 canonical pure-Rust Craft Apps, core `artcraft`
//! engine, `craft-launcher` catalog, `craft-libs`, and `craft-extensions` on-disk
//! themes/extensions store).
//!
//! Standalone `storytold` projects (`craft-anything`, `indd-utils`) live in their
//! own independent modules.

use crate::connectors::mcp::{call_mcp_tool, list_mcp_tools};
use crate::connectors::schema::{McpBridgeConfig, McpTransport};
use crate::error::{ReforgeError, Result};
use crate::llm::ToolDefinition;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::process::Command;

/// Hostile-input size cap for `craft-extension.toml` / `extension.toml` manifests (64 KiB).
pub const MAX_CRAFT_EXTENSION_MANIFEST_BYTES: usize = 65_536;

/// Hostile-input size cap for Craft `theme.json` / `material.json` files (256 KiB).
pub const MAX_CRAFT_THEME_BYTES: usize = 262_144;

/// Static specification of an application in the canonical Craft App Suite.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct CraftAppSpec {
    /// Canonical lowercase slug (matches `storytold/<slug>` repo).
    pub slug: &'static str,
    /// Human-readable application name.
    pub name: &'static str,
    /// Upstream GitHub repository (`storytold/<slug>`).
    pub repo: &'static str,
    /// Candidate GUI executable binary names on Windows/macOS/Linux.
    pub binaries: &'static [&'static str],
    /// Companion headless CLI & MCP server executable names (`<slug>-cli`).
    pub cli_binaries: &'static [&'static str],
    /// Creative/productivity domain role.
    pub role: &'static str,
    /// Primary lowercase file extensions handled by this app.
    pub extensions: &'static [&'static str],
    /// Reforge pipeline slugs where this Craft Suite app provides inspection/conversion/authoring synergy.
    pub pipelines: &'static [&'static str],
}

/// Complete catalog of the 16 canonical Craft App Suite applications managed by `craft-launcher`.
pub const CRAFT_SUITE_APPS: &[CraftAppSpec] = &[
    CraftAppSpec {
        slug: "photocraft",
        name: "PhotoCraft",
        repo: "storytold/photocraft",
        binaries: &["photocraft", "PhotoCraft"],
        cli_binaries: &["photocraft-cli"],
        role: "Raster photo & layered image editor",
        extensions: &["psd", "psb", "png", "webp", "tiff", "tif"],
        pipelines: &[
            "craft-creative-format",
            "web-application",
            "electron-desktop",
            "android-mobile",
            "ios-mobile",
            "unity-game",
            "godot-game",
            "unreal-game",
            "game-emulator-3d",
        ],
    },
    CraftAppSpec {
        slug: "vectorcraft",
        name: "VectorCraft",
        repo: "storytold/vectorcraft",
        binaries: &["vectorcraft", "VectorCraft"],
        cli_binaries: &["vectorcraft-cli"],
        role: "Vector illustration & SVG editor",
        extensions: &["svg", "eps", "ai"],
        pipelines: &[
            "craft-creative-format",
            "web-application",
            "electron-desktop",
            "android-mobile",
            "ios-mobile",
            "godot-game",
        ],
    },
    CraftAppSpec {
        slug: "filmcraft",
        name: "FilmCraft",
        repo: "storytold/filmcraft",
        binaries: &["filmcraft", "FilmCraft"],
        cli_binaries: &["filmcraft-cli"],
        role: "Non-linear video editor",
        extensions: &["mp4", "mov", "mkv", "webm"],
        pipelines: &[
            "craft-creative-format",
            "unity-game",
            "godot-game",
            "unreal-game",
            "game-emulator-3d",
        ],
    },
    CraftAppSpec {
        slug: "lightcraft",
        name: "LightCraft",
        repo: "storytold/lightcraft",
        binaries: &["lightcraft", "LightCraft"],
        cli_binaries: &["lightcraft-cli"],
        role: "Non-destructive RAW developer & photo library",
        extensions: &["dng", "cr2", "cr3", "nef", "arw", "raf"],
        pipelines: &["craft-creative-format"],
    },
    CraftAppSpec {
        slug: "pdfcraft",
        name: "PdfCraft",
        repo: "storytold/pdfcraft",
        binaries: &["pdfcraft", "PdfCraft"],
        cli_binaries: &["pdfcraft-cli"],
        role: "PDF reader, inspector & editor workbench",
        extensions: &["pdf"],
        pipelines: &[
            "craft-creative-format",
            "data-network-forensics",
            "web-application",
        ],
    },
    CraftAppSpec {
        slug: "effectcraft",
        name: "EffectCraft",
        repo: "storytold/effectcraft",
        binaries: &["effectcraft", "EffectCraft"],
        cli_binaries: &["effectcraft-cli"],
        role: "Motion graphics & VFX compositing",
        extensions: &["aep", "ecproj"],
        pipelines: &[
            "craft-creative-format",
            "unity-game",
            "unreal-game",
            "game-emulator-3d",
        ],
    },
    CraftAppSpec {
        slug: "designcraft",
        name: "DesignCraft",
        repo: "storytold/designcraft",
        binaries: &["designcraft", "DesignCraft"],
        cli_binaries: &["designcraft-cli"],
        role: "Desktop publishing & page layout (interoperates with `storytold/indd-utils`)",
        extensions: &["idml", "indd", "indt"],
        pipelines: &["craft-creative-format"],
    },
    CraftAppSpec {
        slug: "wordcraft",
        name: "WordCraft",
        repo: "storytold/wordcraft",
        binaries: &["wordcraft", "WordCraft"],
        cli_binaries: &["wordcraft-cli"],
        role: "Clean-room word processor",
        extensions: &["docx", "odt", "rtf"],
        pipelines: &["craft-creative-format", "data-network-forensics"],
    },
    CraftAppSpec {
        slug: "deckcraft",
        name: "DeckCraft",
        repo: "storytold/deckcraft",
        binaries: &["deckcraft", "DeckCraft"],
        cli_binaries: &["deckcraft-cli"],
        role: "Presentation & slideshow application",
        extensions: &["pptx", "odp"],
        pipelines: &["craft-creative-format", "data-network-forensics"],
    },
    CraftAppSpec {
        slug: "gridcraft",
        name: "GridCraft",
        repo: "storytold/gridcraft",
        binaries: &["gridcraft", "GridCraft"],
        cli_binaries: &["gridcraft-cli"],
        role: "Spreadsheet & tabular workbench",
        extensions: &["xlsx", "ods", "csv", "parquet"],
        pipelines: &["craft-creative-format", "data-network-forensics"],
    },
    CraftAppSpec {
        slug: "cadcraft",
        name: "CADCraft",
        repo: "storytold/cadcraft",
        binaries: &["cadcraft", "CADCraft"],
        cli_binaries: &["cadcraft-cli"],
        role: "2D/3D CAD drafting (powered by external pure-Rust crate `hakanaktt/acadrust`)",
        extensions: &["dwg", "dxf"],
        pipelines: &["craft-creative-format", "game-emulator-3d"],
    },
    CraftAppSpec {
        slug: "soundcraft",
        name: "SoundCraft",
        repo: "storytold/soundcraft",
        binaries: &["soundcraft", "SoundCraft"],
        cli_binaries: &["soundcraft-cli"],
        role: "Digital Audio Workstation (DAW) & audio editor",
        extensions: &["wav", "flac", "ogg", "mp3", "mid", "midi"],
        pipelines: &[
            "craft-creative-format",
            "unity-game",
            "godot-game",
            "unreal-game",
            "game-emulator-3d",
        ],
    },
    CraftAppSpec {
        slug: "figcraft",
        name: "FigCraft",
        repo: "storytold/figcraft",
        binaries: &["figcraft", "FigCraft"],
        cli_binaries: &["figcraft-cli"],
        role: "UI/UX interface design & prototyping",
        extensions: &["fig"],
        pipelines: &[
            "craft-creative-format",
            "web-application",
            "electron-desktop",
            "android-mobile",
            "ios-mobile",
        ],
    },
    CraftAppSpec {
        slug: "texturecraft",
        name: "TextureCraft",
        repo: "storytold/texturecraft",
        binaries: &["texturecraft", "TextureCraft"],
        cli_binaries: &["texturecraft-cli"],
        role: "3D texture painting",
        extensions: &["ktx2", "dds", "tga", "exr"],
        pipelines: &[
            "craft-creative-format",
            "unity-game",
            "godot-game",
            "unreal-game",
            "game-emulator-3d",
        ],
    },
    CraftAppSpec {
        slug: "materialcraft",
        name: "MaterialCraft",
        repo: "storytold/materialcraft",
        binaries: &["materialcraft", "MaterialCraft"],
        cli_binaries: &["materialcraft-cli"],
        role: "Procedural PBR material authoring (`material.json`)",
        extensions: &["mtlx"],
        pipelines: &[
            "craft-creative-format",
            "unity-game",
            "godot-game",
            "unreal-game",
            "game-emulator-3d",
        ],
    },
    CraftAppSpec {
        slug: "anicraft",
        name: "AniCraft",
        repo: "storytold/anicraft",
        binaries: &["anicraft", "AniCraft"],
        cli_binaries: &["anicraft-cli"],
        role: "2D frame & rig animation",
        extensions: &["anicraft"],
        pipelines: &[
            "craft-creative-format",
            "unity-game",
            "godot-game",
            "game-emulator-3d",
        ],
    },
];

/// Installed status of one Craft App Suite application.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CraftAppStatus {
    pub slug: String,
    pub name: String,
    pub repo: String,
    pub role: String,
    pub extensions: Vec<String>,
    pub pipelines: Vec<String>,
    pub installed: bool,
    pub path: Option<PathBuf>,
    pub cli_installed: bool,
    pub cli_path: Option<PathBuf>,
}

/// Host discovery snapshot for the ArtCraft / Craft App Suite collection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CraftSuiteBridge {
    /// Resolved `artcraft-launcher` / `craft-launcher` binary path, if installed.
    pub launcher_path: Option<PathBuf>,
    /// Resolved core `artcraft` engine binary path, if installed.
    pub artcraft_core_path: Option<PathBuf>,
    /// Shared on-disk Craft config & `craft-extensions` store root, if present.
    pub extensions_store_dir: Option<PathBuf>,
    /// Discovered `catalog.toml` path from `craft-launcher`, if present.
    pub catalog_toml_path: Option<PathBuf>,
    /// Discovered `theme.json` or `material.json` files inside the local Craft store.
    pub discovered_themes: Vec<PathBuf>,
    /// Status of all 16 canonical Craft App Suite applications.
    pub apps: Vec<CraftAppStatus>,
}

/// Result of routing a target file to its matching Craft Suite app.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CraftFileRoute {
    pub target: PathBuf,
    pub extension: String,
    pub app_slug: String,
    pub app_name: String,
    pub repo: String,
    pub role: String,
    pub installed_path: Option<PathBuf>,
    pub cli_path: Option<PathBuf>,
    pub mcp_ready: bool,
    pub note: String,
}

/// Validated `craft-extensions` manifest enforcing `craft-ext-core` hostile-input bounds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatedCraftExtension {
    pub id: String,
    pub name: String,
    pub version: String,
    pub kind: String,
    pub description: String,
    pub permissions: Vec<String>,
    pub declared_paths: Vec<String>,
    pub sha256: Option<String>,
}

/// Validation report for a Craft `theme.json` or `material.json` palette file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CraftThemeReport {
    pub path: PathBuf,
    pub name: String,
    pub format: String,
    pub code_free: bool,
    pub fg_hex: Option<String>,
    pub bg_hex: Option<String>,
    pub contrast_ratio: Option<f64>,
    pub wcag_grade: String,
    pub color_tokens_found: usize,
}

impl CraftSuiteBridge {
    /// Discover `craft-launcher`, `artcraft` core, `craft-extensions` store, and all 16 Craft apps.
    #[must_use]
    pub fn discover() -> Self {
        let search_dirs = craft_search_dirs();
        let launcher_path =
            find_craft_binary(&["artcraft-launcher", "craft-launcher"], &search_dirs);
        let artcraft_core_path = find_craft_binary(&["artcraft", "ArtCraft"], &search_dirs);

        let extensions_store_dir = discover_craft_store_dir();
        let catalog_toml_path =
            discover_catalog_toml(extensions_store_dir.as_deref(), &search_dirs);
        let discovered_themes = extensions_store_dir
            .as_deref()
            .map(discover_craft_themes)
            .unwrap_or_default();

        let apps = CRAFT_SUITE_APPS
            .iter()
            .map(|spec| {
                let path = find_craft_binary(spec.binaries, &search_dirs);
                let cli_path = find_craft_binary(spec.cli_binaries, &search_dirs);
                let cli_installed = cli_path.is_some();
                CraftAppStatus {
                    slug: spec.slug.to_owned(),
                    name: spec.name.to_owned(),
                    repo: spec.repo.to_owned(),
                    role: spec.role.to_owned(),
                    extensions: spec.extensions.iter().map(|e| (*e).to_owned()).collect(),
                    pipelines: spec.pipelines.iter().map(|p| (*p).to_owned()).collect(),
                    installed: path.is_some() || cli_installed,
                    path,
                    cli_installed,
                    cli_path,
                }
            })
            .collect();

        Self {
            launcher_path,
            artcraft_core_path,
            extensions_store_dir,
            catalog_toml_path,
            discovered_themes,
            apps,
        }
    }

    /// Count how many of the 16 canonical Craft Suite apps are installed on this machine (GUI or CLI).
    #[must_use]
    pub fn installed_app_count(&self) -> usize {
        self.apps.iter().filter(|a| a.installed).count()
    }

    /// Count how many companion `<slug>-cli` binaries (headless CLI + MCP) are installed locally.
    #[must_use]
    pub fn installed_cli_count(&self) -> usize {
        self.apps.iter().filter(|a| a.cli_installed).count()
    }

    /// Resolve a `CraftAppSpec` by slug, display name, or `<slug>-cli` binary name (case-insensitive).
    #[must_use]
    pub fn find_spec(app_slug: &str) -> Option<&'static CraftAppSpec> {
        let norm = app_slug.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return None;
        }
        let stripped = norm.strip_suffix("-cli").unwrap_or(&norm);
        CRAFT_SUITE_APPS.iter().find(|spec| {
            spec.slug == stripped
                || spec.name.eq_ignore_ascii_case(&norm)
                || spec
                    .cli_binaries
                    .iter()
                    .any(|b| b.eq_ignore_ascii_case(&norm))
        })
    }

    /// Return every Craft App Suite entry mapped to `pipeline_slug`.
    #[must_use]
    pub fn apps_for_pipeline(&self, pipeline_slug: &str) -> Vec<&CraftAppStatus> {
        let norm = pipeline_slug.trim().to_ascii_lowercase();
        self.apps
            .iter()
            .filter(|a| a.pipelines.iter().any(|p| p == &norm))
            .collect()
    }

    /// Build a sandboxed MCP 2.0 stdio bridge configuration for `<app>-cli mcp`, strictly confining
    /// file access to `--automation-read-root` and `--automation-write-root`.
    ///
    /// # Errors
    /// Returns `ReforgeError::ReEngine` if `app_slug` does not match any canonical Craft Suite app.
    pub fn app_mcp_bridge_config(
        &self,
        app_slug: &str,
        read_root: &Path,
        write_root: &Path,
    ) -> Result<McpBridgeConfig> {
        let spec = Self::find_spec(app_slug).ok_or_else(|| {
            ReforgeError::ReEngine(format!(
                "Unknown Craft App Suite slug `{app_slug}` (expected one of: {})",
                CRAFT_SUITE_APPS
                    .iter()
                    .map(|s| s.slug)
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        })?;
        let command = self
            .apps
            .iter()
            .find(|a| a.slug == spec.slug)
            .and_then(|a| a.cli_path.as_ref().map(|p| p.display().to_string()))
            .unwrap_or_else(|| spec.cli_binaries[0].to_owned());

        Ok(McpBridgeConfig {
            transport: McpTransport::Stdio,
            command: Some(command),
            args: vec![
                "mcp".to_owned(),
                "--automation-read-root".to_owned(),
                read_root.display().to_string(),
                "--automation-write-root".to_owned(),
                write_root.display().to_string(),
            ],
            url: None,
            env: BTreeMap::new(),
            headers: BTreeMap::new(),
        })
    }

    /// Execute a one-shot headless `<slug>-cli` invocation inside a bounded timeout.
    ///
    /// # Errors
    /// Returns `ReforgeError::ReEngine` if the app is unknown, its `<slug>-cli` binary is missing,
    /// invalid arguments are passed, or execution times out / fails.
    pub async fn run_app_cli(
        &self,
        app_slug: &str,
        cli_args: &[String],
        read_root: &Path,
        write_root: &Path,
    ) -> Result<String> {
        let spec = Self::find_spec(app_slug).ok_or_else(|| {
            ReforgeError::ReEngine(format!("Unknown Craft App Suite slug `{app_slug}`"))
        })?;
        let cli_bin = self
            .apps
            .iter()
            .find(|a| a.slug == spec.slug)
            .and_then(|a| a.cli_path.as_deref())
            .ok_or_else(|| {
                ReforgeError::ReEngine(format!(
                    "`{}` is not installed locally; install {} via `craft-launcher` or `cargo install --git https://github.com/{} --locked`",
                    spec.cli_binaries[0], spec.name, spec.repo
                ))
            })?;

        if cli_args.iter().any(|a| a.contains('\0')) {
            return Err(ReforgeError::ReEngine(
                "Invalid NUL byte in Craft CLI arguments".to_owned(),
            ));
        }
        if cli_args
            .first()
            .is_some_and(|a| a.eq_ignore_ascii_case("mcp"))
        {
            return Err(ReforgeError::ReEngine(
                "Do not invoke long-running `mcp` via action='cli'; use action='mcp_list' or action='mcp_call' instead."
                    .to_owned(),
            ));
        }

        std::fs::create_dir_all(write_root)?;

        let mut cmd = Command::new(cli_bin);
        cmd.args(cli_args).current_dir(read_root);
        let is_info_flag = cli_args.len() == 1
            && matches!(cli_args[0].as_str(), "--help" | "-h" | "--version" | "-V");
        if !is_info_flag {
            cmd.env("CRAFT_AUTOMATION_READ_ROOT", read_root)
                .env("CRAFT_AUTOMATION_WRITE_ROOT", write_root);
        }

        let output = tokio::time::timeout(Duration::from_secs(60), cmd.output())
            .await
            .map_err(|_| {
                ReforgeError::ReEngine(format!("`{}` timed out after 60s", spec.cli_binaries[0]))
            })??;

        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        if !output.status.success() {
            return Err(ReforgeError::ReEngine(format!(
                "`{}` exited with {:?}: {}",
                spec.cli_binaries[0],
                output.status.code(),
                if stderr.trim().is_empty() {
                    stdout.trim()
                } else {
                    stderr.trim()
                }
            )));
        }
        Ok(if stderr.trim().is_empty() {
            stdout
        } else if stdout.trim().is_empty() {
            stderr
        } else {
            format!("{stdout}\n{stderr}")
        })
    }

    /// Discover live MCP tools exposed by `<app>-cli mcp` under sandboxed read/write roots.
    ///
    /// # Errors
    /// Returns an error if the app is unknown, `<app>-cli` is missing, or the MCP probe fails.
    pub async fn list_app_mcp_tools(
        &self,
        app_slug: &str,
        read_root: &Path,
        write_root: &Path,
    ) -> Result<Vec<ToolDefinition>> {
        let spec = Self::find_spec(app_slug).ok_or_else(|| {
            ReforgeError::ReEngine(format!("Unknown Craft App Suite slug `{app_slug}`"))
        })?;
        std::fs::create_dir_all(write_root)?;
        let bridge = self.app_mcp_bridge_config(spec.slug, read_root, write_root)?;
        list_mcp_tools(&format!("craft-{}", spec.slug), &bridge).await
    }

    /// Invoke a live MCP tool on `<app>-cli mcp` strictly confined to `read_root` & `write_root`.
    ///
    /// # Errors
    /// Returns an error if the app is unknown, `<app>-cli` is missing, or the MCP call fails.
    pub async fn call_app_mcp_tool(
        &self,
        app_slug: &str,
        mcp_tool: &str,
        arguments: Value,
        read_root: &Path,
        write_root: &Path,
    ) -> Result<String> {
        let spec = Self::find_spec(app_slug).ok_or_else(|| {
            ReforgeError::ReEngine(format!("Unknown Craft App Suite slug `{app_slug}`"))
        })?;
        std::fs::create_dir_all(write_root)?;
        let bridge = self.app_mcp_bridge_config(spec.slug, read_root, write_root)?;
        call_mcp_tool(&bridge, mcp_tool, arguments).await
    }

    /// Look up the canonical Craft Suite app for a file extension (case-insensitive, with or without leading `.`).
    #[must_use]
    pub fn app_for_extension(ext: &str) -> Option<&'static CraftAppSpec> {
        let norm = ext.trim().trim_start_matches('.').to_ascii_lowercase();
        if norm.is_empty() {
            return None;
        }
        CRAFT_SUITE_APPS
            .iter()
            .find(|spec| spec.extensions.contains(&norm.as_str()))
    }

    /// Route any local file path (by extension or basename like `material.json`) to its Craft Suite app.
    #[must_use]
    pub fn route_file(&self, path: &Path) -> Option<CraftFileRoute> {
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();

        let spec = if fname == "material.json" {
            CRAFT_SUITE_APPS.iter().find(|s| s.slug == "materialcraft")
        } else {
            Self::app_for_extension(&ext)
        }?;

        let matched_app = self.apps.iter().find(|a| a.slug == spec.slug);
        let installed_path = matched_app.and_then(|a| a.path.clone());
        let cli_path = matched_app.and_then(|a| a.cli_path.clone());
        let mcp_ready = cli_path.is_some();

        let note = match spec.slug {
            "cadcraft" => "CAD DWG/DXF: CADCraft uses external pure-Rust crate `hakanaktt/acadrust` for deterministic entity/layer parsing.".to_owned(),
            "designcraft" => "InDesign/IDML: use built-in `re_indd_inspect` or standalone `indd` CLI (`storytold/indd-utils`) to inspect/convert INDD -> IDML before editing in DesignCraft.".to_owned(),
            _ if mcp_ready => format!("{} CLI/MCP (`{}`) is installed locally and ready for `craft_suite_inspect` `mcp_list`/`mcp_call`/`cli`.", spec.name, spec.cli_binaries[0]),
            _ if installed_path.is_some() => format!("{} GUI is installed locally; install `{}` for headless CLI & MCP automation.", spec.name, spec.cli_binaries[0]),
            _ => format!("{} is not installed locally; install via `craft-launcher` ({}).", spec.name, spec.repo),
        };

        Some(CraftFileRoute {
            target: path.to_path_buf(),
            extension: if ext.is_empty() { fname } else { ext },
            app_slug: spec.slug.to_owned(),
            app_name: spec.name.to_owned(),
            repo: spec.repo.to_owned(),
            role: spec.role.to_owned(),
            installed_path,
            cli_path,
            mcp_ready,
            note,
        })
    }

    /// Format a compact, human-readable Markdown summary for CLI/agent output.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = String::with_capacity(1536);
        let _ = writeln!(out, "### Craft App Suite (ArtCraft Collection)");
        let _ = writeln!(
            out,
            "- **Craft Launcher**: {}",
            self.launcher_path
                .as_ref()
                .map_or_else(|| "not installed".to_owned(), |p| p.display().to_string())
        );
        let _ = writeln!(
            out,
            "- **ArtCraft Core Engine**: {}",
            self.artcraft_core_path
                .as_ref()
                .map_or_else(|| "not installed".to_owned(), |p| p.display().to_string())
        );
        let _ = writeln!(
            out,
            "- **Installed Suite Apps**: {}/{} (Headless CLI/MCP ready: {}/{})",
            self.installed_app_count(),
            self.apps.len(),
            self.installed_cli_count(),
            self.apps.len()
        );
        let _ = writeln!(
            out,
            "- **craft-extensions Store**: {}",
            self.extensions_store_dir
                .as_ref()
                .map_or_else(|| "not found".to_owned(), |p| p.display().to_string())
        );
        if let Some(ref cat) = self.catalog_toml_path {
            let _ = writeln!(out, "- **Launcher `catalog.toml`**: `{}`", cat.display());
        }
        if !self.discovered_themes.is_empty() {
            let _ = writeln!(
                out,
                "- **Discovered Themes/Materials**: {}",
                self.discovered_themes.len()
            );
        }
        out.push_str(
            "\n| App | Repo | Formats | GUI / CLI-MCP Status |\n| --- | --- | --- | --- |\n",
        );
        for app in &self.apps {
            let gui = app.path.as_ref().map_or_else(
                || "gui:missing".to_owned(),
                |p| format!("gui:`{}`", p.display()),
            );
            let cli = app.cli_path.as_ref().map_or_else(
                || "cli/mcp:missing".to_owned(),
                |p| format!("cli/mcp:`{}`", p.display()),
            );
            let status = if !app.installed {
                "available via craft-launcher".to_owned()
            } else {
                format!("{gui} | {cli}")
            };
            let _ = writeln!(
                out,
                "| **{}** (`{}`) | `{}` | `{}` | {} |",
                app.name,
                app.slug,
                app.repo,
                app.extensions.join(", "),
                status
            );
        }
        out
    }
}

/// Deterministically validate an ArtCraft / Craft Suite `craft-extension.toml` or `extension.toml`
/// manifest under strict `craft-ext-core` hostile-input rules:
///
/// 1. Size bounded to `<= 64 KiB`.
/// 2. **No self-declared trust tier**: rejects `trust`, `trust_tier`, or `trusted` fields
///    (trust is strictly host-assigned in `craft-ext-core`).
/// 3. **Code-free themes**: rejects executable entry fields (`entry`, `binary`, `command`, `wasm`)
///    when `kind == "theme"`.
/// 4. **Path traversal rejection**: every declared relative path is checked against `..`,
///    leading `/`/`\`, Windows drive prefixes (`:`), and NUL bytes.
///
/// # Errors
/// Returns `ReforgeError::Connector` if any hostile-input or schema invariant is violated.
pub fn validate_craft_extension_manifest(raw: &str) -> Result<ValidatedCraftExtension> {
    if raw.len() > MAX_CRAFT_EXTENSION_MANIFEST_BYTES {
        return Err(ReforgeError::Connector(format!(
            "craft-extension manifest exceeds {} byte hostile-input bound",
            MAX_CRAFT_EXTENSION_MANIFEST_BYTES
        )));
    }
    if raw.bytes().any(|b| b == 0) {
        return Err(ReforgeError::Connector(
            "craft-extension manifest contains NUL bytes".to_owned(),
        ));
    }

    let val: toml::Value = toml::from_str(raw)?;
    let table = val.as_table().ok_or_else(|| {
        ReforgeError::Connector("craft-extension manifest root must be a TOML table".to_owned())
    })?;

    // Rule: packages MUST NEVER declare their own trust tier (host-assigned only).
    for forbidden in ["trust", "trust_tier", "trusted", "trust_level"] {
        if table.contains_key(forbidden) {
            return Err(ReforgeError::Connector(format!(
                "craft-ext-core policy violation: manifest must not self-declare `{forbidden}` (trust tier is strictly host-assigned)"
            )));
        }
    }
    if let Some(pkg) = table.get("package").and_then(toml::Value::as_table) {
        for forbidden in ["trust", "trust_tier", "trusted", "trust_level"] {
            if pkg.contains_key(forbidden) {
                return Err(ReforgeError::Connector(format!(
                    "craft-ext-core policy violation: [package] must not self-declare `{forbidden}`"
                )));
            }
        }
    }

    let get_str = |key: &str| -> Option<&str> {
        table
            .get(key)
            .or_else(|| table.get("package").and_then(|p| p.get(key)))
            .and_then(toml::Value::as_str)
    };

    let id = get_str("id")
        .or_else(|| get_str("name"))
        .unwrap_or("craft-extension")
        .trim()
        .to_owned();
    let name = get_str("name").unwrap_or(&id).trim().to_owned();
    let version = get_str("version").unwrap_or("1.0.0").trim().to_owned();
    let description = get_str("description")
        .unwrap_or("Converted Craft App Suite extension package")
        .trim()
        .to_owned();
    let kind = get_str("kind")
        .unwrap_or("extension")
        .trim()
        .to_ascii_lowercase();

    // Rule: themes carry zero executable code.
    if kind == "theme" {
        for exec_key in ["entry", "binary", "command", "wasm", "script", "dylib"] {
            if get_str(exec_key).is_some_and(|v| !v.trim().is_empty()) {
                return Err(ReforgeError::Connector(format!(
                    "craft-ext-core policy violation: theme extension must be code-free (forbidden key `{exec_key}`)"
                )));
            }
        }
    }

    // Rule: validate all declared local paths against traversal / escape.
    let mut declared_paths = Vec::new();
    for path_key in ["entry", "theme_file", "icon", "stylesheet"] {
        if let Some(p) = get_str(path_key) {
            validate_bounded_rel_path(path_key, p)?;
            declared_paths.push(p.to_owned());
        }
    }
    for arr_key in ["resources", "files", "assets"] {
        if let Some(arr) = table.get(arr_key).and_then(toml::Value::as_array) {
            for item in arr {
                if let Some(p) = item.as_str() {
                    validate_bounded_rel_path(arr_key, p)?;
                    declared_paths.push(p.to_owned());
                }
            }
        }
    }

    let permissions: Vec<String> = table
        .get("permissions")
        .and_then(toml::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(toml::Value::as_str)
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let sha256 = get_str("sha256")
        .or_else(|| get_str("digest"))
        .map(|s| s.trim().to_owned());

    Ok(ValidatedCraftExtension {
        id,
        name,
        version,
        kind,
        description,
        permissions,
        declared_paths,
        sha256,
    })
}

/// Validate and inspect a Craft Suite `theme.json` or `material.json` palette file,
/// enforcing code-free policy and computing WCAG 2.1 foreground/background contrast.
///
/// # Errors
/// Returns `ReforgeError::Connector` if file size exceeds bounds, JSON is invalid,
/// or executable keys are present.
pub fn validate_and_inspect_craft_theme(path: &Path) -> Result<CraftThemeReport> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > MAX_CRAFT_THEME_BYTES as u64 {
        return Err(ReforgeError::Connector(format!(
            "Craft theme/material file exceeds {} byte bound",
            MAX_CRAFT_THEME_BYTES
        )));
    }
    let raw = std::fs::read_to_string(path)?;
    let val: Value = serde_json::from_str(&raw)?;
    let obj = val.as_object().ok_or_else(|| {
        ReforgeError::Connector("Craft theme/material JSON root must be an object".to_owned())
    })?;

    let mut code_free = true;
    for forbidden in ["script", "command", "exec", "wasm", "dylib", "eval"] {
        if obj.contains_key(forbidden) {
            code_free = false;
        }
    }
    if !code_free {
        return Err(ReforgeError::Connector(
            "Craft theme.json violates code-free policy (executable key detected)".to_owned(),
        ));
    }

    let name = obj
        .get("name")
        .or_else(|| obj.get("id"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            path.file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("craft-theme")
                .to_owned()
        });

    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let format = if fname.contains("material") {
        "material.json".to_owned()
    } else {
        "theme.json".to_owned()
    };

    let mut tokens: BTreeMap<String, String> = BTreeMap::new();
    collect_hex_tokens(&val, "", &mut tokens);

    let fg_hex = find_token(
        &tokens,
        &["fg", "foreground", "text", "text_primary", "on_surface"],
    );
    let bg_hex = find_token(
        &tokens,
        &["bg", "background", "surface", "canvas", "window"],
    );

    let contrast_ratio = match (
        fg_hex.as_deref().and_then(parse_hex_rgb),
        bg_hex.as_deref().and_then(parse_hex_rgb),
    ) {
        (Some(fg), Some(bg)) => Some(wcag_contrast(fg, bg)),
        _ => None,
    };
    let wcag_grade = match contrast_ratio {
        Some(r) if r >= 7.0 => "WCAG AAA".to_owned(),
        Some(r) if r >= 4.5 => "WCAG AA".to_owned(),
        Some(_) => "Low Contrast".to_owned(),
        None => "Unverified (no fg/bg hex pair)".to_owned(),
    };

    Ok(CraftThemeReport {
        path: path.to_path_buf(),
        name,
        format,
        code_free,
        fg_hex,
        bg_hex,
        contrast_ratio,
        wcag_grade,
        color_tokens_found: tokens.len(),
    })
}

fn validate_bounded_rel_path(field: &str, raw: &str) -> Result<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.bytes().any(|b| b == 0) {
        return Err(ReforgeError::Connector(format!(
            "craft-extension `{field}` path contains NUL byte"
        )));
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') || trimmed.contains(':') {
        return Err(ReforgeError::Connector(format!(
            "craft-extension `{field}` path '{trimmed}' must be relative (no absolute path or drive prefix)"
        )));
    }
    for seg in trimmed.split(['/', '\\']) {
        if seg == ".." {
            return Err(ReforgeError::Connector(format!(
                "craft-extension `{field}` path '{trimmed}' rejected: path traversal (`..`) forbidden"
            )));
        }
    }
    Ok(())
}

fn collect_hex_tokens(val: &Value, prefix: &str, out: &mut BTreeMap<String, String>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let key = if prefix.is_empty() {
                    k.to_ascii_lowercase()
                } else {
                    format!("{prefix}.{}", k.to_ascii_lowercase())
                };
                collect_hex_tokens(v, &key, out);
            }
        }
        Value::String(s) if parse_hex_rgb(s).is_some() => {
            out.insert(prefix.to_owned(), s.trim().to_owned());
        }
        _ => {}
    }
}

fn find_token(tokens: &BTreeMap<String, String>, candidates: &[&str]) -> Option<String> {
    for c in candidates {
        if let Some((_, v)) = tokens
            .iter()
            .find(|(k, _)| k.as_str() == *c || k.ends_with(&format!(".{c}")))
        {
            return Some(v.clone());
        }
    }
    None
}

fn parse_hex_rgb(s: &str) -> Option<(u8, u8, u8)> {
    let hex = s.trim().strip_prefix('#')?;
    if hex.len() == 6 || hex.len() == 8 {
        let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
        let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
        let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
        Some((r, g, b))
    } else {
        None
    }
}

fn wcag_contrast(a: (u8, u8, u8), b: (u8, u8, u8)) -> f64 {
    let lum = |(r, g, b): (u8, u8, u8)| -> f64 {
        let lin = |ch: u8| {
            let v = f64::from(ch) / 255.0;
            if v <= 0.03928 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
    };
    let l1 = lum(a);
    let l2 = lum(b);
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

fn craft_search_dirs() -> Vec<PathBuf> {
    let mut dirs_list = Vec::new();
    if let Some(custom) = std::env::var_os("REFORGE_CRAFT_HOME") {
        dirs_list.push(PathBuf::from(custom));
    }
    if let Some(home) = dirs::home_dir() {
        dirs_list.push(home.join(".cargo").join("bin"));
        dirs_list.push(home.join(".local").join("bin"));
        dirs_list.push(home.join(".local").join("share").join("craft"));
    }
    if cfg!(windows) {
        if let Some(la) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            dirs_list.push(la.join("ArtCraft"));
            dirs_list.push(la.join("Programs").join("Craft"));
            dirs_list.push(la.join("Programs").join("ArtCraft"));
            dirs_list.push(la.join("craft-launcher"));
        }
        dirs_list.push(PathBuf::from(r"C:\Program Files\ArtCraft"));
        dirs_list.push(PathBuf::from(r"C:\Program Files\Craft"));
    } else if cfg!(target_os = "macos") {
        dirs_list.push(PathBuf::from("/Applications"));
        if let Some(home) = dirs::home_dir() {
            dirs_list.push(home.join("Applications"));
        }
    }
    dirs_list
}

fn find_craft_binary(binaries: &[&str], search_dirs: &[PathBuf]) -> Option<PathBuf> {
    if let Some(p) = binaries
        .iter()
        .find_map(|b| crate::re::tools::find_on_path(b))
    {
        return Some(p);
    }
    for dir in search_dirs {
        for bin in binaries {
            let direct = if cfg!(windows) {
                dir.join(format!("{bin}.exe"))
            } else {
                dir.join(bin)
            };
            if direct.is_file() {
                return Some(direct);
            }
            let nested = if cfg!(windows) {
                dir.join(bin).join(format!("{bin}.exe"))
            } else {
                dir.join(bin).join(bin)
            };
            if nested.is_file() {
                return Some(nested);
            }
            if cfg!(target_os = "macos") {
                let app_bundle = dir.join(format!("{bin}.app"));
                if app_bundle.is_dir() {
                    return Some(app_bundle);
                }
            }
        }
    }
    None
}

fn discover_craft_store_dir() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(custom) = std::env::var_os("REFORGE_CRAFT_HOME") {
        candidates.push(PathBuf::from(custom));
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        candidates.push(PathBuf::from(xdg).join("craft"));
    }
    if let Some(cfg_dir) = dirs::config_dir() {
        candidates.push(cfg_dir.join("craft"));
        candidates.push(cfg_dir.join("artcraft"));
    }
    if let Some(data_dir) = dirs::data_local_dir() {
        candidates.push(data_dir.join("craft"));
        candidates.push(data_dir.join("artcraft"));
    }
    candidates.into_iter().find(|p| p.is_dir())
}

fn discover_catalog_toml(store_dir: Option<&Path>, search_dirs: &[PathBuf]) -> Option<PathBuf> {
    if let Some(sd) = store_dir {
        let p = sd.join("catalog.toml");
        if p.is_file() {
            return Some(p);
        }
    }
    for d in search_dirs {
        let p = d.join("catalog.toml");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn discover_craft_themes(store_dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for name in ["theme.json", "material.json"] {
        let p = store_dir.join(name);
        if p.is_file() {
            found.push(p);
        }
    }
    for sub in ["themes", "extensions", "materials"] {
        let sub_dir = store_dir.join(sub);
        if let Ok(rd) = std::fs::read_dir(&sub_dir) {
            for entry in rd.flatten().take(32) {
                let p = entry.path();
                if p.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                {
                    found.push(p);
                } else if p.is_dir() {
                    for name in ["theme.json", "material.json"] {
                        let nested = p.join(name);
                        if nested.is_file() {
                            found.push(nested);
                        }
                    }
                }
            }
        }
    }
    found.sort();
    found
}
