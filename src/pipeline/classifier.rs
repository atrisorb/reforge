//! Agnostic Deterministic Pipeline Classifier (14 domain archetypes) + LLM Ambiguity Fallback.
//!
//! Deterministically inspects any target (file, directory, or URL) via magic bytes,
//! extensions, binary imports/markers, and directory tree fingerprints to select
//! the exact optimal RE pipeline blueprint. When classification is ambiguous,
//! returns `ClassificationConfidence::Ambiguous` so Reforge can ask the user
//! whether to delegate pipeline selection to the environment-aware LLM or choose manually.

use crate::config::AppConfig;
use crate::error::{ReforgeError, Result};
use crate::llm::{LlmClient, LlmRequest};
use crate::re::{EnvironmentProbe, StorageSnapshot, triage_file};
use crate::session::ChatMessage;
use serde::{Deserialize, Serialize};
use std::path::Path;
use tokio_util::sync::CancellationToken;
use walkdir::WalkDir;

/// All 14 domain-specialized RE pipeline archetypes supported natively by Reforge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum PipelineKind {
    AndroidMobile,
    IosMobile,
    UnityGame,
    GodotGame,
    UnrealGame,
    GenericGameAnd3D,
    ElectronDesktop,
    WebApplication,
    #[default]
    NativeBinary,
    DotNetApplication,
    WebAssemblyModule,
    FirmwareEmbedded,
    DataNetworkForensics,
    #[serde(rename = "craft-creative-format", alias = "artcraft-creative-format")]
    CreativeDocumentFormat,
}

impl PipelineKind {
    /// Complete ordered list of all 14 archetypes.
    pub const ALL: &'static [Self] = &[
        Self::AndroidMobile,
        Self::IosMobile,
        Self::UnityGame,
        Self::GodotGame,
        Self::UnrealGame,
        Self::GenericGameAnd3D,
        Self::ElectronDesktop,
        Self::WebApplication,
        Self::NativeBinary,
        Self::DotNetApplication,
        Self::WebAssemblyModule,
        Self::FirmwareEmbedded,
        Self::DataNetworkForensics,
        Self::CreativeDocumentFormat,
    ];

    /// Parse a slug string into a `PipelineKind` (preserving legacy `artcraft-creative-format` alias).
    #[must_use]
    pub fn from_slug(s: &str) -> Option<Self> {
        let norm = s.trim().to_ascii_lowercase().replace('_', "-");
        if matches!(
            norm.as_str(),
            "craft-creative-format" | "artcraft-creative-format" | "creative-document-format"
        ) {
            return Some(Self::CreativeDocumentFormat);
        }
        Self::ALL
            .iter()
            .copied()
            .find(|k| k.blueprint().slug == norm)
    }

    /// Return the static `PipelineBlueprint` for this archetype.
    #[must_use]
    pub const fn blueprint(self) -> PipelineBlueprint {
        match self {
            Self::AndroidMobile => PipelineBlueprint {
                kind: self,
                slug: "android-mobile",
                display_name: "Android Mobile App (APK / AAB / Flutter / Hermes)",
                summary: "Static DEX/manifest decompilation, Flutter/Hermes/IL2CPP sub-routing, optional emulator/adb/mitmproxy/Frida dynamic inspection & clean-room rebuild.",
                required_tools: &["jadx", "apktool"],
                optional_tools: &[
                    "adb",
                    "android-emulator",
                    "scrcpy",
                    "mitmproxy",
                    "frida",
                    "hermes-dec",
                    "rg",
                ],
                recommended_connectors: &[
                    "leanrea-core",
                    "mobile-apk-re",
                    "craft-app-suite",
                    "context7-docs",
                    "driftwatch-re",
                ],
                default_stack: "kotlin",
            },
            Self::IosMobile => PipelineBlueprint {
                kind: self,
                slug: "ios-mobile",
                display_name: "iOS / Apple Mobile App (IPA / Mach-O / IPSW)",
                summary: "Mach-O/Fat triage, Info.plist & entitlements, ObjC/Swift metadata via ipsw, optional mitmproxy/Frida/radare2 analysis & clean-room spec.",
                required_tools: &["ipsw"],
                optional_tools: &[
                    "radare2",
                    "llvm-objdump",
                    "mitmproxy",
                    "frida",
                    "ghidra",
                    "rg",
                ],
                recommended_connectors: &[
                    "leanrea-core",
                    "native-binary-re",
                    "ios-mobile-re",
                    "craft-app-suite",
                    "context7-docs",
                    "driftwatch-re",
                ],
                default_stack: "swift",
            },
            Self::UnityGame => PipelineBlueprint {
                kind: self,
                slug: "unity-game",
                display_name: "Unity Game (IL2CPP / Mono / AssetBundles)",
                summary: "Unity Mono (`ilspycmd`) or IL2CPP (`Il2CppDumper`) script recovery, `AssetRipper` asset/scene extraction, optional Unity Editor, Blender 3D & RenderDoc GPU verification.",
                required_tools: &["ilspycmd"],
                optional_tools: &[
                    "assetripper",
                    "il2cppdumper",
                    "unity",
                    "blender",
                    "renderdoc",
                    "ffmpeg",
                    "radare2",
                    "rg",
                ],
                recommended_connectors: &[
                    "leanrea-core",
                    "game-engines-re",
                    "craft-app-suite",
                    "context7-docs",
                    "driftwatch-re",
                ],
                default_stack: "csharp",
            },
            Self::GodotGame => PipelineBlueprint {
                kind: self,
                slug: "godot-game",
                display_name: "Godot Game (.pck / GDPC / GDScript)",
                summary: "Deterministic `.pck` / `.tscn` / GDScript recovery via `gdre_tools`, optional Godot Engine headless/visual validation, Blender 3D & FFmpeg media inspection.",
                required_tools: &["gdre-tools"],
                optional_tools: &["godot", "blender", "renderdoc", "ffmpeg", "rg"],
                recommended_connectors: &[
                    "leanrea-core",
                    "game-engines-re",
                    "craft-app-suite",
                    "context7-docs",
                    "driftwatch-re",
                ],
                default_stack: "gdscript",
            },
            Self::UnrealGame => PipelineBlueprint {
                kind: self,
                slug: "unreal-game",
                display_name: "Unreal Engine Game (.pak / .utoc / .ucas / Native)",
                summary: "Unreal binary & `.pak`/IoStore structural inventory, native symbol/string mapping, Blender 3D asset validation, RenderDoc GPU pipeline & clean-room spec.",
                required_tools: &["radare2"],
                optional_tools: &[
                    "llvm-objdump",
                    "ghidra",
                    "blender",
                    "renderdoc",
                    "ffmpeg",
                    "python",
                    "rg",
                ],
                recommended_connectors: &[
                    "leanrea-core",
                    "game-engines-re",
                    "native-binary-re",
                    "craft-app-suite",
                    "context7-docs",
                ],
                default_stack: "rust",
            },
            Self::GenericGameAnd3D => PipelineBlueprint {
                kind: self,
                slug: "game-emulator-3d",
                display_name: "Game / Console ROM / Emulator / 3D Asset Pipeline",
                summary: "Game archive/ROM/3D scene inspection with Blender headless CLI, FFmpeg media analysis, RenderDoc & emulators (RetroArch/Dolphin/QEMU) for behavioral parity.",
                required_tools: &["ffmpeg"],
                optional_tools: &[
                    "blender",
                    "retroarch",
                    "dolphin",
                    "qemu",
                    "renderdoc",
                    "radare2",
                    "python",
                    "rg",
                ],
                recommended_connectors: &[
                    "leanrea-core",
                    "game-engines-re",
                    "craft-app-suite",
                    "context7-docs",
                ],
                default_stack: "rust",
            },
            Self::ElectronDesktop => PipelineBlueprint {
                kind: self,
                slug: "electron-desktop",
                display_name: "Electron / JS Desktop App (app.asar / IPC / Fuses)",
                summary: "ASAR extraction, package.json & native `.node` mapping, IPC/contextBridge surface audit, Driftwatch npm audit, Context7 Electron docs & clean-room rebuild.",
                required_tools: &["node"],
                optional_tools: &["asar", "rg", "jq", "playwright", "driftwatch"],
                recommended_connectors: &[
                    "leanrea-core",
                    "electron-web-re",
                    "craft-app-suite",
                    "context7-docs",
                    "driftwatch-re",
                ],
                default_stack: "typescript",
            },
            Self::WebApplication => PipelineBlueprint {
                kind: self,
                slug: "web-application",
                display_name: "Web App / Website / API (Playwright + HAR + SourceMaps)",
                summary: "Zero-browser HTTP recon, native headless Playwright DOM/XHR/GraphQL/WebSocket capture & multi-viewport screenshots, SourceMap/HAR distillation & clean-room build.",
                required_tools: &["node"],
                optional_tools: &["playwright", "jq", "mitmproxy", "rg", "driftwatch"],
                recommended_connectors: &[
                    "leanrea-core",
                    "web-playwright-re",
                    "craft-app-suite",
                    "context7-docs",
                    "driftwatch-re",
                ],
                default_stack: "typescript",
            },
            Self::NativeBinary => PipelineBlueprint {
                kind: self,
                slug: "native-binary",
                display_name: "Native Executable / Library (PE / ELF / Mach-O / Rust / Go)",
                summary: "Pure-Rust triage + entropy + imports/exports, Go/Rust metadata extraction, targeted disassembly (`llvm-objdump`/`radare2`), Driftwatch crate audit & clean-room rebuild.",
                required_tools: &[],
                optional_tools: &[
                    "llvm-objdump",
                    "radare2",
                    "ghidra",
                    "cargo",
                    "cargo-audit",
                    "go",
                    "qemu",
                    "rg",
                ],
                recommended_connectors: &[
                    "leanrea-core",
                    "native-binary-re",
                    "context7-docs",
                    "driftwatch-re",
                ],
                default_stack: "rust",
            },
            Self::DotNetApplication => PipelineBlueprint {
                kind: self,
                slug: "dotnet-app",
                display_name: ".NET / Mono CLR Application",
                summary: "CLR detection, full C# project decompilation via `ilspycmd`, P/Invoke boundary audit, Context7 .NET docs & clean-room reimplementation.",
                required_tools: &["ilspycmd"],
                optional_tools: &["rg", "jq", "radare2"],
                recommended_connectors: &[
                    "leanrea-core",
                    "native-binary-re",
                    "context7-docs",
                    "driftwatch-re",
                ],
                default_stack: "csharp",
            },
            Self::WebAssemblyModule => PipelineBlueprint {
                kind: self,
                slug: "wasm-module",
                display_name: "WebAssembly Module (.wasm)",
                summary: "WASM section/import/export inspection (`wasm-objdump`), WAT/pseudocode (`wasm-decompile`), and clean-room Rust/WASM reimplementation.",
                required_tools: &["wabt"],
                optional_tools: &["cargo", "node", "rg"],
                recommended_connectors: &["leanrea-core", "wasm-firmware-re", "context7-docs"],
                default_stack: "rust",
            },
            Self::FirmwareEmbedded => PipelineBlueprint {
                kind: self,
                slug: "firmware-embedded",
                display_name: "Embedded Firmware / IoT Image (SquashFS / Binwalk / QEMU)",
                summary: "Entropy/magic scan, sandbox extraction via `binwalk`, recursive ELF/script triage, and optional QEMU cross-arch user/system emulation.",
                required_tools: &["binwalk"],
                optional_tools: &["qemu", "radare2", "llvm-objdump", "ghidra", "rg", "python"],
                recommended_connectors: &["leanrea-core", "wasm-firmware-re", "native-binary-re"],
                default_stack: "rust",
            },
            Self::DataNetworkForensics => PipelineBlueprint {
                kind: self,
                slug: "data-network-forensics",
                display_name: "Data & Network Forensics (SQLite / PCAP / HAR / Plist)",
                summary: "Read-only SQLite schema/table inspection, PCAP/PCAPNG flow dissection via `tshark`, HAR API distillation & protocol specification.",
                required_tools: &["sqlite3"],
                optional_tools: &["tshark", "mitmproxy", "jq", "python"],
                recommended_connectors: &["leanrea-core", "data-net-re", "craft-app-suite"],
                default_stack: "python",
            },
            Self::CreativeDocumentFormat => PipelineBlueprint {
                kind: self,
                slug: "craft-creative-format",
                display_name: "Creative & Document Format (DWG/DXF/INDD/IDML/PSD/PDF/SVG/FIG)",
                summary: "Format triage routed across the Craft App Suite (CADCraft via `hakanaktt/acadrust`, DesignCraft + standalone `indd-utils`, PhotoCraft, PdfCraft, VectorCraft, FigCraft) & clean-room parser build.",
                required_tools: &[],
                optional_tools: &[
                    "indd-utils",
                    "craft-launcher",
                    "craft-anything",
                    "cargo",
                    "python",
                    "rg",
                ],
                recommended_connectors: &["leanrea-core", "craft-app-suite", "context7-docs"],
                default_stack: "rust",
            },
        }
    }
}

/// Static declaration of a pipeline archetype's required/optional toolchain and defaults.
#[derive(Debug, Clone, Copy)]
pub struct PipelineBlueprint {
    pub kind: PipelineKind,
    pub slug: &'static str,
    pub display_name: &'static str,
    pub summary: &'static str,
    /// Fundamental tools — locked (cannot be unchecked) in preflight!
    pub required_tools: &'static [&'static str],
    /// Optional enhancers — multi-select checkboxes in preflight.
    pub optional_tools: &'static [&'static str],
    /// Connectors automatically enabled when running this pipeline.
    pub recommended_connectors: &'static [&'static str],
    /// Default clean-room rebuild stack.
    pub default_stack: &'static str,
}

/// Confidence tier of deterministic target classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClassificationConfidence {
    /// Unambiguous magic bytes, URL scheme, or engine/platform directory fingerprint.
    High,
    /// Strong heuristic match (e.g. generic directory or container).
    Medium,
    /// Ambiguous / unrecognized target — ask user whether to let the LLM choose or pick manually.
    Ambiguous,
}

/// Outcome of deterministic agnostic pipeline classification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassificationResult {
    pub kind: PipelineKind,
    pub confidence: ClassificationConfidence,
    pub evidence: Vec<String>,
    pub alternatives: Vec<PipelineKind>,
}

/// Deterministically classify ANY target (URL, file, or directory) into the optimal
/// `PipelineKind`, returning `Ambiguous` whenever certainty is insufficient.
#[must_use]
pub fn classify_target_deterministic(target: &str, cwd: &Path) -> ClassificationResult {
    let trimmed = target.trim();
    let lower = trimmed.to_ascii_lowercase();

    // 1. URL -> Web Application
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return ClassificationResult {
            kind: PipelineKind::WebApplication,
            confidence: ClassificationConfidence::High,
            evidence: vec![format!("URL scheme detected: {trimmed}")],
            alternatives: vec![PipelineKind::DataNetworkForensics],
        };
    }

    let path = if Path::new(trimmed).is_absolute() {
        Path::new(trimmed).to_path_buf()
    } else {
        cwd.join(trimmed)
    };

    if path.is_dir() {
        return classify_directory(&path);
    }

    if path.is_file() {
        return classify_file(&path);
    }

    ClassificationResult {
        kind: PipelineKind::NativeBinary,
        confidence: ClassificationConfidence::Ambiguous,
        evidence: vec![format!(
            "Target path '{}' does not exist locally and is not an HTTP(S) URL",
            path.display()
        )],
        alternatives: vec![
            PipelineKind::WebApplication,
            PipelineKind::AndroidMobile,
            PipelineKind::UnityGame,
        ],
    }
}

fn classify_file(path: &Path) -> ClassificationResult {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    // High-confidence filename & extension routing
    if matches!(ext.as_str(), "apk" | "aab" | "xapk" | "dex") {
        return hi(
            PipelineKind::AndroidMobile,
            format!("Android package/bytecode extension `.{ext}`"),
        );
    }
    if matches!(ext.as_str(), "ipa" | "ipsw") {
        return hi(
            PipelineKind::IosMobile,
            format!("iOS archive extension `.{ext}`"),
        );
    }
    if fname == "global-metadata.dat"
        || fname == "gameassembly.dll"
        || fname == "unityplayer.dll"
        || fname == "libil2cpp.so"
        || matches!(ext.as_str(), "unity3d" | "assets" | "bundle")
    {
        return hi(
            PipelineKind::UnityGame,
            format!("Unity engine artifact `{fname}`"),
        );
    }
    if ext == "pck" || fname == "project.godot" {
        return hi(
            PipelineKind::GodotGame,
            format!("Godot package/project `{fname}`"),
        );
    }
    if matches!(ext.as_str(), "pak" | "utoc" | "ucas" | "uasset") {
        return hi(
            PipelineKind::UnrealGame,
            format!("Unreal Engine archive `.{ext}`"),
        );
    }
    if matches!(
        ext.as_str(),
        "blend"
            | "glb"
            | "gltf"
            | "fbx"
            | "swf"
            | "nes"
            | "sfc"
            | "gba"
            | "nds"
            | "gcm"
            | "wbfs"
            | "nsp"
            | "xci"
            | "wad"
            | "vpk"
            | "rpgmvp"
    ) {
        return hi(
            PipelineKind::GenericGameAnd3D,
            format!("Game ROM / 3D / Flash asset `.{ext}`"),
        );
    }
    if ext == "asar" {
        return hi(
            PipelineKind::ElectronDesktop,
            "Electron `.asar` archive".to_owned(),
        );
    }
    if matches!(ext.as_str(), "har" | "map" | "html" | "htm") {
        return hi(
            PipelineKind::WebApplication,
            format!("Web artifact `.{ext}`"),
        );
    }
    if ext == "wasm" {
        return hi(
            PipelineKind::WebAssemblyModule,
            "WebAssembly `.wasm` extension".to_owned(),
        );
    }
    if matches!(
        ext.as_str(),
        "sqlite" | "sqlite3" | "db" | "pcap" | "pcapng" | "plist"
    ) {
        return hi(
            PipelineKind::DataNetworkForensics,
            format!("Data/network artifact `.{ext}`"),
        );
    }
    if matches!(
        ext.as_str(),
        "dwg"
            | "dxf"
            | "indd"
            | "indt"
            | "idml"
            | "psd"
            | "psb"
            | "pdf"
            | "svg"
            | "eps"
            | "ai"
            | "fig"
            | "dng"
            | "cr2"
            | "cr3"
            | "nef"
            | "arw"
            | "raf"
            | "docx"
            | "odt"
            | "rtf"
            | "pptx"
            | "odp"
            | "xlsx"
            | "ods"
            | "mtlx"
            | "anicraft"
            | "aep"
            | "ecproj"
    ) {
        return hi(
            PipelineKind::CreativeDocumentFormat,
            format!("Creative/document format `.{ext}`"),
        );
    }
    if matches!(ext.as_str(), "fw" | "squashfs" | "trx") {
        return hi(
            PipelineKind::FirmwareEmbedded,
            format!("Firmware extension `.{ext}`"),
        );
    }

    // Magic-byte & structural triage via pure-Rust `re_triage`
    if let Ok(rep) = triage_file(path, 32) {
        let fmt = &rep.detected_format;
        if fmt.contains("Godot") {
            return hi(PipelineKind::GodotGame, format!("Magic bytes: {fmt}"));
        }
        if fmt.contains("Unity") {
            return hi(PipelineKind::UnityGame, format!("Magic bytes: {fmt}"));
        }
        if fmt.contains("Blender") || fmt.contains("glTF") || fmt.contains("Flash") {
            return hi(
                PipelineKind::GenericGameAnd3D,
                format!("Magic bytes: {fmt}"),
            );
        }
        if fmt.contains("Android") {
            return hi(PipelineKind::AndroidMobile, format!("Magic bytes: {fmt}"));
        }
        if fmt.contains("iOS") {
            return hi(PipelineKind::IosMobile, format!("Magic bytes: {fmt}"));
        }
        if fmt.contains("WebAssembly") {
            return hi(
                PipelineKind::WebAssemblyModule,
                format!("Magic bytes: {fmt}"),
            );
        }
        if fmt.contains("Electron") {
            return hi(PipelineKind::ElectronDesktop, format!("Magic bytes: {fmt}"));
        }
        if fmt.contains("SQLite") || fmt.contains("PCAP") || fmt.contains("Property List") {
            return hi(
                PipelineKind::DataNetworkForensics,
                format!("Magic bytes: {fmt}"),
            );
        }
        if fmt.contains("SquashFS") {
            return hi(
                PipelineKind::FirmwareEmbedded,
                format!("Magic bytes: {fmt}"),
            );
        }
        if fmt.contains("CAD Drawing")
            || fmt.contains("InDesign")
            || fmt.contains("Photoshop")
            || fmt.contains("PDF")
            || fmt.contains("Scalable Vector")
            || fmt.contains("UI Design")
            || fmt.contains("Camera RAW")
        {
            return hi(
                PipelineKind::CreativeDocumentFormat,
                format!("Magic bytes: {fmt}"),
            );
        }
        if rep.markers.iter().any(|m| m.contains(".NET CLR")) {
            return hi(
                PipelineKind::DotNetApplication,
                ".NET CLR `mscoree.dll` import detected".to_owned(),
            );
        }
        if fmt.contains("PE/COFF") || fmt.contains("ELF") || fmt.contains("Mach-O") {
            return ClassificationResult {
                kind: PipelineKind::NativeBinary,
                confidence: ClassificationConfidence::High,
                evidence: vec![format!(
                    "Native binary header: {fmt} ({})",
                    rep.architecture.unwrap_or_default()
                )],
                alternatives: vec![PipelineKind::UnityGame, PipelineKind::FirmwareEmbedded],
            };
        }
        if rep.overall_entropy >= 7.3 && matches!(ext.as_str(), "bin" | "img" | "rom") {
            return ClassificationResult {
                kind: PipelineKind::FirmwareEmbedded,
                confidence: ClassificationConfidence::Medium,
                evidence: vec![format!(
                    "High-entropy ({:.2}) `.{ext}` blob",
                    rep.overall_entropy
                )],
                alternatives: vec![PipelineKind::GenericGameAnd3D, PipelineKind::NativeBinary],
            };
        }
    }

    // Truly ambiguous file (e.g. raw `.dat`, `.bin`, `.pak`-less unknown format)
    ClassificationResult {
        kind: PipelineKind::NativeBinary,
        confidence: ClassificationConfidence::Ambiguous,
        evidence: vec![format!(
            "Unrecognized or generic file `{}` (ext: `{ext}`) — could be firmware, game archive, custom binary, or data blob",
            path.display()
        )],
        alternatives: vec![
            PipelineKind::FirmwareEmbedded,
            PipelineKind::GenericGameAnd3D,
            PipelineKind::DataNetworkForensics,
            PipelineKind::NativeBinary,
        ],
    }
}

fn classify_directory(dir: &Path) -> ClassificationResult {
    let mut hits: Vec<String> = Vec::new();
    let mut has_unity = false;
    let mut has_godot = false;
    let mut has_unreal = false;
    let mut has_electron = false;
    let mut has_android = false;
    let mut has_ios = false;
    let mut has_web = false;
    let mut has_rust_or_go = false;

    for entry in WalkDir::new(dir).max_depth(3).into_iter().flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "unityplayer.dll" | "gameassembly.dll" | "global-metadata.dat" | "assembly-csharp.dll"
        ) {
            has_unity = true;
            hits.push(format!("found `{name}`"));
        } else if name == "project.godot" || name.ends_with(".pck") {
            has_godot = true;
            hits.push(format!("found `{name}`"));
        } else if name.ends_with(".utoc")
            || name.ends_with(".ucas")
            || name.ends_with(".uproject")
            || name == "unrealengine"
        {
            has_unreal = true;
            hits.push(format!("found `{name}`"));
        } else if name == "app.asar" {
            has_electron = true;
            hits.push("found `app.asar`".to_owned());
        } else if name == "androidmanifest.xml" || name.ends_with(".apk") {
            has_android = true;
            hits.push(format!("found `{name}`"));
        } else if name == "info.plist" || name.ends_with(".ipa") {
            has_ios = true;
            hits.push(format!("found `{name}`"));
        } else if matches!(
            name.as_str(),
            "next.config.js"
                | "next.config.mjs"
                | "next.config.ts"
                | "nuxt.config.ts"
                | "nuxt.config.js"
                | "svelte.config.js"
                | "astro.config.mjs"
                | "astro.config.ts"
                | "vite.config.ts"
                | "vite.config.mts"
                | "vite.config.js"
                | "vite.config.mjs"
                | "angular.json"
                | "index.html"
        ) {
            has_web = true;
            hits.push(format!("found `{name}`"));
        } else if matches!(name.as_str(), "cargo.toml" | "go.mod") {
            has_rust_or_go = true;
            hits.push(format!("found `{name}`"));
        }
    }

    // Count distinct strong domain signals to spot mixed/ambiguous directories
    let matched_domains: Vec<PipelineKind> = [
        has_unity.then_some(PipelineKind::UnityGame),
        has_godot.then_some(PipelineKind::GodotGame),
        has_unreal.then_some(PipelineKind::UnrealGame),
        has_electron.then_some(PipelineKind::ElectronDesktop),
        has_android.then_some(PipelineKind::AndroidMobile),
        has_ios.then_some(PipelineKind::IosMobile),
        has_web.then_some(PipelineKind::WebApplication),
        has_rust_or_go.then_some(PipelineKind::NativeBinary),
    ]
    .into_iter()
    .flatten()
    .collect();

    if matched_domains.len() == 1 {
        return ClassificationResult {
            kind: matched_domains[0],
            confidence: ClassificationConfidence::High,
            evidence: hits,
            alternatives: Vec::new(),
        };
    }

    if matched_domains.len() > 1 {
        return ClassificationResult {
            kind: matched_domains[0],
            confidence: ClassificationConfidence::Ambiguous,
            evidence: vec![format!(
                "Mixed multi-domain directory signals detected: {}",
                hits.join(", ")
            )],
            alternatives: matched_domains,
        };
    }

    ClassificationResult {
        kind: PipelineKind::NativeBinary,
        confidence: ClassificationConfidence::Ambiguous,
        evidence: vec![format!(
            "Generic directory `{}` without a single unmistakable platform/engine signature",
            dir.display()
        )],
        alternatives: vec![
            PipelineKind::NativeBinary,
            PipelineKind::GenericGameAnd3D,
            PipelineKind::WebApplication,
            PipelineKind::FirmwareEmbedded,
        ],
    }
}

fn hi(kind: PipelineKind, evidence: String) -> ClassificationResult {
    ClassificationResult {
        kind,
        confidence: ClassificationConfidence::High,
        evidence: vec![evidence],
        alternatives: Vec::new(),
    }
}

/// Ask the environment-aware LLM to choose the best pipeline when deterministic
/// classification is `Ambiguous` (only called after explicit user confirmation!).
///
/// # Errors
/// Returns `ReforgeError::Llm` or `ReforgeError::Config` if no LLM provider is ready.
pub async fn ask_llm_to_choose_pipeline(
    target: &str,
    goal: &str,
    classification: &ClassificationResult,
    cfg: &AppConfig,
    env: &EnvironmentProbe,
    storage: &StorageSnapshot,
) -> Result<(PipelineKind, String)> {
    let provider = cfg
        .current_provider()
        .ok_or_else(|| ReforgeError::Config("no active LLM provider configured".to_owned()))?;

    let mut catalog_lines = String::new();
    for k in PipelineKind::ALL {
        let bp = k.blueprint();
        catalog_lines.push_str(&format!(
            "- `{}` ({}): {} [req: {:?}, opt: {:?}]\n",
            bp.slug, bp.display_name, bp.summary, bp.required_tools, bp.optional_tools
        ));
    }

    let disks_summary: Vec<String> = storage
        .volumes
        .iter()
        .map(|v| format!("{} ({})", v.name, v.display_space()))
        .collect();

    let system_prompt = format!(
        "You are Reforge's Pipeline Router. Deterministic classification was ambiguous.\n\
         Host Environment:\n\
         - OS: {} ({}) | Shell: {}\n\
         - Installed Tools ({}/{}): {}\n\
         - Disks: {}\n\n\
         Available Pipelines:\n{}\n\
         Reply with STRICT JSON ONLY: {{\"pipeline\":\"<slug>\",\"reason\":\"<concise explanation>\"}}",
        env.os,
        env.arch,
        env.shell,
        env.installed_count(),
        env.tools.len(),
        env.installed_names().join(", "),
        disks_summary.join(" ; "),
        catalog_lines
    );

    let user_msg = format!(
        "Target: `{target}`\nGoal: {goal}\nObserved evidence: {}\nCandidate alternatives: {:?}",
        classification.evidence.join(" | "),
        classification
            .alternatives
            .iter()
            .map(|k| k.blueprint().slug)
            .collect::<Vec<_>>()
    );

    let req = LlmRequest {
        model: cfg.current_model(),
        system_prompt,
        system_static_prefix: None,
        system_env_block: None,
        cache_key: None,
        messages: vec![ChatMessage::user(user_msg)],
        tools: Vec::new(),
        temperature: 0.1,
        max_tokens: 400,
        reasoning_effort: cfg.agent.reasoning_effort,
        enable_prompt_caching: false,
    };

    let client = LlmClient::new();
    let resp = client
        .complete(provider, &req, None, CancellationToken::new())
        .await?;

    // Parse JSON block or fallback to slug substring match
    let raw = resp.content.trim();
    if let Some(start) = raw.find('{')
        && let Some(end) = raw.rfind('}')
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw[start..=end])
        && let Some(slug) = val["pipeline"].as_str()
        && let Some(kind) = PipelineKind::from_slug(slug)
    {
        let reason = val["reason"]
            .as_str()
            .unwrap_or("Selected by environment-aware LLM")
            .to_owned();
        return Ok((kind, reason));
    }

    for k in PipelineKind::ALL {
        if raw.contains(k.blueprint().slug) {
            return Ok((*k, "Matched pipeline slug in LLM reply".to_owned()));
        }
    }

    Ok((
        classification.kind,
        "LLM response did not specify a known slug; retained default heuristic".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn deterministically_routes_mobile_games_web_and_flags_ambiguous() -> Result<()> {
        let dir = tempdir()?;
        assert_eq!(
            classify_target_deterministic("https://example.com", dir.path()).kind,
            PipelineKind::WebApplication
        );

        let pck = dir.path().join("game.pck");
        std::fs::write(&pck, b"GDPC\x02\x00\x00\x00")?;
        let r_godot = classify_target_deterministic(&pck.display().to_string(), dir.path());
        assert_eq!(r_godot.kind, PipelineKind::GodotGame);
        assert_eq!(r_godot.confidence, ClassificationConfidence::High);

        let apk = dir.path().join("app.apk");
        std::fs::write(&apk, b"PK\x03\x04dummy")?;
        assert_eq!(
            classify_target_deterministic(&apk.display().to_string(), dir.path()).kind,
            PipelineKind::AndroidMobile
        );

        let unity_dir = dir.path().join("my_unity_game");
        std::fs::create_dir_all(&unity_dir)?;
        std::fs::write(unity_dir.join("GameAssembly.dll"), b"MZ")?;
        assert_eq!(
            classify_target_deterministic(&unity_dir.display().to_string(), dir.path()).kind,
            PipelineKind::UnityGame
        );

        let unknown = dir.path().join("mystery.dat");
        std::fs::write(&unknown, b"unknown_custom_format_0123")?;
        let r_unk = classify_target_deterministic(&unknown.display().to_string(), dir.path());
        assert_eq!(r_unk.confidence, ClassificationConfidence::Ambiguous);
        Ok(())
    }
}
