//! Cross-platform RE toolchain catalog covering Core CLI, Native Binaries,
//! Mobile (Android & iOS), Emulators, Game Engines & 3D/Asset Tools (Unity,
//! Godot, Unreal, Blender, RenderDoc, FFmpeg), Web/Playwright, Craft App Suite,
//! standalone RE/AI/Document/GitHub tools (`craft-anything`, `tokencraft`,
//! `indd-utils`, `autocraft`, `craft-repo-status`), and Driftwatch — with deep
//! non-PATH resolution, semver >= minimum checks, and realistic disk-footprint
//! estimates for preflight storage gating.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};

/// Detected system or language package manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PackageManager {
    Winget,
    Scoop,
    Choco,
    Brew,
    Apt,
    Dnf,
    Pacman,
    Cargo,
    Pnpm,
    Npm,
    Dotnet,
    Uv,
    Pip,
}

impl PackageManager {
    /// Binary command name.
    #[must_use]
    pub const fn binary(self) -> &'static str {
        match self {
            Self::Winget => "winget",
            Self::Scoop => "scoop",
            Self::Choco => "choco",
            Self::Brew => "brew",
            Self::Apt => "apt-get",
            Self::Dnf => "dnf",
            Self::Pacman => "pacman",
            Self::Cargo => "cargo",
            Self::Pnpm => "pnpm",
            Self::Npm => "npm",
            Self::Dotnet => "dotnet",
            Self::Uv => "uv",
            Self::Pip => "pip",
        }
    }
}

/// Curated optional/required RE tool metadata with disk estimate, minimum semver,
/// GUI/CLI classification, and cross-platform install recipes.
#[derive(Debug, Clone)]
pub struct ToolCatalogEntry {
    /// Stable ID.
    pub id: &'static str,
    /// Display name.
    pub name: &'static str,
    /// Category label.
    pub category: &'static str,
    /// Candidate executable names to probe in `PATH` and OS-standard folders.
    pub binaries: &'static [&'static str],
    /// Short explanation of what RE workflows this tool unlocks.
    pub purpose: &'static str,
    /// Native fallback available if user skips installing this tool.
    pub fallback: &'static str,
    /// Whether recommended for general RE users.
    pub recommended: bool,
    /// Estimated disk space needed to install (in MiB).
    pub estimated_disk_mb: u64,
    /// Minimum required semantic version (if already `>= min_version`, never reinstall!).
    pub min_version: Option<&'static str>,
    /// True if the tool is a visual/GUI application (e.g. Unity, Godot, Blender, RenderDoc, Emulator).
    pub is_visual: bool,
    /// Safe CLI arguments to query version without launching a GUI window (empty = skip exec).
    pub version_args: &'static [&'static str],
}

/// Runtime probe status for a catalog tool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolProbeStatus {
    /// Tool ID.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Category.
    pub category: String,
    /// Purpose.
    pub purpose: String,
    /// Fallback when missing.
    pub fallback: String,
    /// Whether recommended.
    pub recommended: bool,
    /// Estimated disk space to install (MiB).
    pub estimated_disk_mb: u64,
    /// Visual/GUI vs pure CLI flag.
    pub is_visual: bool,
    /// Minimum required version if any.
    pub min_version: Option<String>,
    /// Resolved executable path if installed (including non-PATH OS locations!).
    pub installed_path: Option<PathBuf>,
    /// Detected semantic version string (e.g. `1.99.1`, `4.3.0`).
    pub installed_version: Option<String>,
    /// True when installed AND (`min_version` is None OR `installed_version >= min_version`).
    pub version_satisfied: bool,
    /// Best OS-specific install command for this machine (if resolvable).
    pub install_command: Option<String>,
}

impl ToolProbeStatus {
    /// Returns true if the tool binary was found AND satisfies any minimum version.
    #[must_use]
    pub fn is_installed(&self) -> bool {
        self.installed_path.is_some() && self.version_satisfied
    }

    /// Returns true if installed but older than `min_version`.
    #[must_use]
    pub fn needs_upgrade(&self) -> bool {
        self.installed_path.is_some() && !self.version_satisfied
    }

    /// Formatted version/path badge for UI & handbook.
    #[must_use]
    pub fn version_badge(&self) -> String {
        match (&self.installed_version, &self.min_version) {
            (Some(v), Some(min)) if !self.version_satisfied => format!("v{v} (< min v{min})"),
            (Some(v), _) => format!("v{v}"),
            (None, _) if self.installed_path.is_some() => "installed".to_owned(),
            _ => "missing".to_owned(),
        }
    }
}

/// Complete snapshot of the local host environment and RE tool inventory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvironmentProbe {
    /// Operating system (`windows`, `macos`, `linux`, etc.).
    pub os: String,
    /// CPU architecture (`x86_64`, `aarch64`, etc.).
    pub arch: String,
    /// Preferred local shell executable.
    pub shell: String,
    /// Current working directory.
    pub cwd: PathBuf,
    /// Detected package managers available on this host.
    pub package_managers: Vec<PackageManager>,
    /// Probe status of every cataloged RE tool.
    pub tools: Vec<ToolProbeStatus>,
}

impl EnvironmentProbe {
    /// Scan the current host environment and all cataloged RE tools (fast PATH + OS path lookup).
    #[must_use]
    pub fn scan(cwd: PathBuf) -> Self {
        Self::scan_with_options(cwd, false)
    }

    /// Full deep scan that also invokes `--version` on installed CLI binaries to verify
    /// `installed_version >= min_version` (used during Preflight & `doctor`).
    #[must_use]
    pub fn scan_deep(cwd: PathBuf) -> Self {
        Self::scan_with_options(cwd, true)
    }

    fn scan_with_options(cwd: PathBuf, probe_versions: bool) -> Self {
        let os = std::env::consts::OS.to_owned();
        let arch = std::env::consts::ARCH.to_owned();
        let shell = detect_default_shell();
        let package_managers = detect_package_managers();
        let dw_local = crate::integrations::DriftwatchBridge::discover().server_js_path;

        let tools = tool_catalog()
            .iter()
            .map(|entry| {
                probe_entry(entry, dw_local.as_deref(), probe_versions, &os, &package_managers)
            })
            .collect();

        Self {
            os,
            arch,
            shell,
            cwd,
            package_managers,
            tools,
        }
    }

    /// Probe one tool again from scratch (fresh registry / PATH snapshot, version check
    /// included). Used to verify an install instead of trusting the installer's exit code.
    #[must_use]
    pub fn reprobe_tool(&self, id: &str) -> Option<ToolProbeStatus> {
        invalidate_detection_cache();
        let dw_local = crate::integrations::DriftwatchBridge::discover().server_js_path;
        tool_catalog()
            .iter()
            .find(|e| e.id == id)
            .map(|e| probe_entry(e, dw_local.as_deref(), true, &self.os, &self.package_managers))
    }

    /// Look up a single tool probe status by ID.
    #[must_use]
    pub fn tool(&self, id: &str) -> Option<&ToolProbeStatus> {
        self.tools.iter().find(|t| t.id == id)
    }

    /// Count installed and version-satisfied catalog tools.
    #[must_use]
    pub fn installed_count(&self) -> usize {
        self.tools.iter().filter(|t| t.is_installed()).count()
    }

    /// List installed tool IDs.
    #[must_use]
    pub fn installed_names(&self) -> Vec<&str> {
        self.tools
            .iter()
            .filter(|t| t.is_installed())
            .map(|t| t.id.as_str())
            .collect()
    }

    /// List missing or below-min-version tools.
    #[must_use]
    pub fn missing_tools(&self) -> Vec<&ToolProbeStatus> {
        self.tools.iter().filter(|t| !t.is_installed()).collect()
    }
}

/// Curated cross-platform catalog of RE, Mobile (Android/iOS), Emulator,
/// Game Engine (Unity/Godot/Unreal/Blender/RenderDoc), Web, and ArtCraft tools.
#[must_use]
pub const fn tool_catalog() -> &'static [ToolCatalogEntry] {
    &[
        // --- Core Fast Search & Inspection ---
        ToolCatalogEntry {
            id: "rg",
            name: "ripgrep (rg)",
            category: "Core Search",
            binaries: &["rg"],
            purpose: "Ultra-fast regex search across extracted bundles (`rg -uu`) and disassembly dumps",
            fallback: "Built-in pure-Rust `search_files` tool",
            recommended: true,
            estimated_disk_mb: 12,
            min_version: Some("13.0.0"),
            is_visual: false,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "jq",
            name: "jq",
            category: "Core Search",
            binaries: &["jq"],
            purpose: "Fast JSON/source-map/package.json/HAR slicing and inspection",
            fallback: "Built-in `read_slice` / `re_parse_har`",
            recommended: true,
            estimated_disk_mb: 8,
            min_version: Some("1.6.0"),
            is_visual: false,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "fd",
            name: "fd (fd-find)",
            category: "Core Search",
            binaries: &["fd", "fdfind"],
            purpose: "Fast file inventory inside unpacked archives, APKs, games, and firmware trees",
            fallback: "Built-in `list_dir` tool",
            recommended: true,
            estimated_disk_mb: 10,
            min_version: Some("8.0.0"),
            is_visual: false,
            version_args: &["--version"],
        },
        // --- Toolchains & Languages ---
        ToolCatalogEntry {
            id: "cargo",
            name: "Rust / Cargo",
            category: "Toolchain",
            binaries: &["cargo"],
            purpose: "Inspect Rust binaries, build clean-room Rust projects, install Rust RE tools",
            fallback: "Built-in native binary triage (`re_triage`)",
            recommended: true,
            estimated_disk_mb: 850,
            min_version: Some("1.85.0"),
            is_visual: false,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "cargo-audit",
            name: "cargo-audit",
            category: "Rust RE",
            binaries: &["cargo-audit"],
            purpose: "Extract crate dependency graphs from Rust binaries (`cargo audit bin <target>`)",
            fallback: "Built-in `/rustc/` + `drift_target_audit` crate extractor",
            recommended: false,
            estimated_disk_mb: 25,
            min_version: None,
            is_visual: false,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "go",
            name: "Go Toolchain",
            category: "Go RE",
            binaries: &["go"],
            purpose: "Instant Go binary module/dependency & symbol extraction (`go version -m`, `go tool nm`)",
            fallback: "Built-in `re_strings` + `re_triage` Go buildinfo marker",
            recommended: false,
            estimated_disk_mb: 480,
            min_version: Some("1.22.0"),
            is_visual: false,
            version_args: &["version"],
        },
        ToolCatalogEntry {
            id: "node",
            name: "Node.js / npx",
            category: "Electron / JS",
            binaries: &["node"],
            purpose: "Run Playwright, `@electron/asar`, `@electron/fuses`, `prettier`, and `driftwatch`",
            fallback: "Built-in `re_triage` + `web_static_recon`",
            recommended: true,
            estimated_disk_mb: 140,
            min_version: Some("20.0.0"),
            is_visual: false,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "asar",
            name: "@electron/asar",
            category: "Electron / JS",
            binaries: &["asar"],
            purpose: "Extract Electron `app.asar` archives directly without npx download delay",
            fallback: "`npx -y @electron/asar` when Node.js is installed",
            recommended: false,
            estimated_disk_mb: 15,
            min_version: None,
            is_visual: false,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "python",
            name: "Python 3",
            category: "Scripting",
            binaries: &["python3", "python"],
            purpose: "Run format parsers, Blender headless scripts, `hermes-dec`, `frida`, `mitmproxy`",
            fallback: "Built-in native Rust tools",
            recommended: true,
            estimated_disk_mb: 180,
            min_version: Some("3.11.0"),
            is_visual: false,
            version_args: &["--version"],
        },
        // --- Native Binary / Disassembly / Decompilation ---
        ToolCatalogEntry {
            id: "radare2",
            name: "radare2 (r2)",
            category: "Native Binary",
            binaries: &["r2", "radare2"],
            purpose: "Scriptable cross-platform disassembler, cross-references, and pseudocode (`r2 -qc`)",
            fallback: "Built-in `re_triage` + `re_hexdump` + `llvm-objdump`",
            recommended: true,
            estimated_disk_mb: 85,
            min_version: Some("5.8.0"),
            is_visual: false,
            version_args: &["-v"],
        },
        ToolCatalogEntry {
            id: "rizin",
            name: "Rizin (rz-bin / rizin)",
            category: "Native Binary",
            binaries: &["rizin", "rz-bin"],
            purpose: "Modern fork of radare2 for headless binary disassembly and control-flow analysis",
            fallback: "radare2 or `llvm-objdump`",
            recommended: false,
            estimated_disk_mb: 90,
            min_version: None,
            is_visual: false,
            version_args: &["-v"],
        },
        ToolCatalogEntry {
            id: "llvm-objdump",
            name: "LLVM Binutils (llvm-objdump)",
            category: "Native Binary",
            binaries: &["llvm-objdump", "objdump"],
            purpose: "Cross-platform PE/ELF/Mach-O disassembly (`--no-show-raw-insn -C`)",
            fallback: "Built-in `re_triage` structural analysis + `radare2`",
            recommended: true,
            estimated_disk_mb: 650,
            min_version: None,
            is_visual: false,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "ilspycmd",
            name: "ILSpy CLI (ilspycmd)",
            category: ".NET / Unity Mono",
            binaries: &["ilspycmd"],
            purpose: "Decompile .NET & Unity Mono `Assembly-CSharp.dll` into clean C# source trees",
            fallback: "Built-in `re_triage` CLR detection + `re_strings`",
            recommended: false,
            estimated_disk_mb: 45,
            min_version: None,
            is_visual: false,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "ghidra",
            name: "Ghidra (analyzeHeadless)",
            category: "Decompiler",
            binaries: &["analyzeHeadless", "ghidraRun"],
            purpose: "Full-scale headless & visual native decompilation to C pseudocode",
            fallback: "`llvm-objdump` / `radare2`",
            recommended: false,
            estimated_disk_mb: 950,
            min_version: None,
            is_visual: true,
            version_args: &[],
        },
        // --- Mobile: Android & iOS ---
        ToolCatalogEntry {
            id: "jadx",
            name: "JADX",
            category: "Mobile Android",
            binaries: &["jadx"],
            purpose: "Decompile Android APKs/DEX bytecode into clean searchable Java/Kotlin source",
            fallback: "`unzip -l` + `re_strings`",
            recommended: false,
            estimated_disk_mb: 95,
            min_version: Some("1.4.0"),
            is_visual: false,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "apktool",
            name: "apktool",
            category: "Mobile Android",
            binaries: &["apktool"],
            purpose: "Decode AndroidManifest.xml, smali, and binary APK resources cleanly",
            fallback: "`jadx` or `unzip`",
            recommended: false,
            estimated_disk_mb: 40,
            min_version: None,
            is_visual: false,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "adb",
            name: "Android Platform Tools (adb)",
            category: "Mobile Android",
            binaries: &["adb"],
            purpose: "Inspect running Android apps/emulators, pull APKs, read `logcat` & app sandboxes",
            fallback: "Static APK analysis with `jadx` + `apktool`",
            recommended: false,
            estimated_disk_mb: 45,
            min_version: None,
            is_visual: false,
            version_args: &["version"],
        },
        ToolCatalogEntry {
            id: "android-emulator",
            name: "Android Emulator (AVD)",
            category: "Emulators",
            binaries: &["emulator"],
            purpose: "Boot virtual Android devices for dynamic runtime inspection and clean-room parity tests",
            fallback: "Physical device via `adb` or static analysis",
            recommended: false,
            estimated_disk_mb: 3500,
            min_version: None,
            is_visual: true,
            version_args: &["-version"],
        },
        ToolCatalogEntry {
            id: "scrcpy",
            name: "scrcpy (Android Visual Mirror)",
            category: "Mobile Android",
            binaries: &["scrcpy"],
            purpose: "Low-latency visual mirroring & UI control of Android devices/emulators",
            fallback: "`adb exec-out screencap -p`",
            recommended: false,
            estimated_disk_mb: 25,
            min_version: None,
            is_visual: true,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "ipsw",
            name: "ipsw (Apple/iOS Swiss-Army CLI)",
            category: "Mobile iOS",
            binaries: &["ipsw"],
            purpose: "Cross-platform iOS IPA, Mach-O, ObjC/Swift class-dump, plist & dyld shared cache analyzer",
            fallback: "Built-in `re_triage` Mach-O parser + `otool`/`plutil` on macOS",
            recommended: false,
            estimated_disk_mb: 55,
            min_version: None,
            is_visual: false,
            version_args: &["version"],
        },
        ToolCatalogEntry {
            id: "frida",
            name: "Frida Tools",
            category: "Mobile Runtime",
            binaries: &["frida", "frida-ps"],
            purpose: "Dynamic runtime instrumentation, API call tracing, and protocol logging on Android/iOS/Desktop",
            fallback: "Static analysis + `adb logcat` / `mitmproxy`",
            recommended: false,
            estimated_disk_mb: 65,
            min_version: None,
            is_visual: false,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "mitmproxy",
            name: "mitmproxy / mitmdump",
            category: "Mobile / Network",
            binaries: &["mitmdump", "mitmproxy"],
            purpose: "Scriptable HTTP/HTTPS/WebSocket API capture & HAR export for mobile apps and games",
            fallback: "`tshark` + `re_parse_har`",
            recommended: false,
            estimated_disk_mb: 95,
            min_version: None,
            is_visual: false,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "hermes-dec",
            name: "hermes-dec (React Native HBC)",
            category: "Mobile Runtime",
            binaries: &["hbc-decompiler", "hbc-disassembler"],
            purpose: "Disassemble & decompile React Native Hermes bytecode (`index.android.bundle`)",
            fallback: "Built-in `re_triage` Hermes detection + `re_strings`",
            recommended: false,
            estimated_disk_mb: 25,
            min_version: None,
            is_visual: false,
            version_args: &[],
        },
        // --- Game Engines, 3D Assets, Graphics & Media ---
        ToolCatalogEntry {
            id: "unity",
            name: "Unity Hub / Unity Editor",
            category: "Game Engines",
            binaries: &["unity-hub", "unityhub", "Unity Hub", "Unity"],
            purpose: "Visual Unity project inspection, scene/prefab verification, and clean-room rebuild validation",
            fallback: "`assetripper` + `il2cppdumper` / `ilspycmd` CLI inspection",
            recommended: false,
            estimated_disk_mb: 4500,
            min_version: None,
            is_visual: true,
            version_args: &[],
        },
        ToolCatalogEntry {
            id: "assetripper",
            name: "AssetRipper (Unity Assets)",
            category: "Game RE",
            binaries: &["AssetRipper", "assetripper"],
            purpose: "Extract Unity `.assets`, `.bundle`, scenes, shaders, audio, and prefabs into readable projects",
            fallback: "Built-in `re_triage` + `re_strings`",
            recommended: false,
            estimated_disk_mb: 180,
            min_version: None,
            is_visual: true,
            version_args: &[],
        },
        ToolCatalogEntry {
            id: "il2cppdumper",
            name: "Il2CppDumper (Unity IL2CPP)",
            category: "Game RE",
            binaries: &["Il2CppDumper", "il2cppdumper"],
            purpose: "Recover C# type layouts, method RVAs & script metadata from `libil2cpp.so`/`GameAssembly.dll` + `global-metadata.dat`",
            fallback: "Built-in `re_triage` + `re_strings` + `radare2`",
            recommended: false,
            estimated_disk_mb: 35,
            min_version: None,
            is_visual: false,
            version_args: &[],
        },
        ToolCatalogEntry {
            id: "godot",
            name: "Godot Engine",
            category: "Game Engines",
            binaries: &["godot", "godot4", "Godot"],
            purpose: "Visual & headless CLI (`--headless`) Godot engine for inspecting/running clean-room game builds",
            fallback: "`gdre-tools` CLI extraction",
            recommended: false,
            estimated_disk_mb: 165,
            min_version: Some("4.0.0"),
            is_visual: true,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "gdre-tools",
            name: "Godot RE Tools (gdre_tools)",
            category: "Game RE",
            binaries: &["gdre_tools"],
            purpose: "Extract Godot `.pck`/embedded executables, recover GDScript & `.tscn`/`.tres` scenes deterministically",
            fallback: "Built-in `re_triage` GDPC detection + `re_strings`",
            recommended: false,
            estimated_disk_mb: 70,
            min_version: None,
            is_visual: false,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "blender",
            name: "Blender (3D Visual & Headless CLI)",
            category: "Game / 3D Assets",
            binaries: &["blender"],
            purpose: "Inspect, convert, and validate 3D meshes/rigs/scenes (`.blend`, `.glb`, `.fbx`, `.usd`) via GUI or `--background --python`",
            fallback: "Built-in `re_triage` glTF/Blend header & JSON inspection",
            recommended: false,
            estimated_disk_mb: 1100,
            min_version: Some("4.0.0"),
            is_visual: true,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "renderdoc",
            name: "RenderDoc (GPU Frame Inspector)",
            category: "Game / Graphics",
            binaries: &["renderdoccmd", "qrenderdoc"],
            purpose: "Inspect Vulkan/DirectX/OpenGL draw calls, vertex buffers, textures, and shaders",
            fallback: "Static asset/shader string analysis",
            recommended: false,
            estimated_disk_mb: 260,
            min_version: None,
            is_visual: true,
            version_args: &["version"],
        },
        ToolCatalogEntry {
            id: "ffmpeg",
            name: "FFmpeg / FFprobe",
            category: "Game / Media",
            binaries: &["ffmpeg", "ffprobe"],
            purpose: "Inspect and decode audio/video codecs, containers, and game media streams",
            fallback: "Built-in `re_triage` + `re_hexdump`",
            recommended: false,
            estimated_disk_mb: 140,
            min_version: None,
            is_visual: false,
            version_args: &["-version"],
        },
        // --- Emulators (Console / Cross-Arch / Firmware) ---
        ToolCatalogEntry {
            id: "qemu",
            name: "QEMU (Cross-Arch Emulator)",
            category: "Emulators",
            binaries: &["qemu-system-x86_64", "qemu-aarch64", "qemu-arm"],
            purpose: "Run ARM/RISC-V/MIPS/x86 firmware and cross-architecture Linux binaries safely",
            fallback: "Static ELF/firmware analysis via `binwalk` + `radare2`",
            recommended: false,
            estimated_disk_mb: 420,
            min_version: None,
            is_visual: true,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "retroarch",
            name: "RetroArch (Multi-System Emulator)",
            category: "Emulators",
            binaries: &["retroarch"],
            purpose: "Multi-console emulator frontend for ROM comprehension, memory inspection, and clean-room parity",
            fallback: "Static ROM header & disassembly analysis",
            recommended: false,
            estimated_disk_mb: 350,
            min_version: None,
            is_visual: true,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "dolphin",
            name: "Dolphin Emulator (GC / Wii)",
            category: "Emulators",
            binaries: &["Dolphin", "dolphin-emu"],
            purpose: "GameCube/Wii title analysis, debugging, and clean-room behavioral verification",
            fallback: "Static ISO/DOL inspection",
            recommended: false,
            estimated_disk_mb: 120,
            min_version: None,
            is_visual: true,
            version_args: &[],
        },
        // --- WASM / DB / Network / Firmware / Web / ArtCraft / Drift ---
        ToolCatalogEntry {
            id: "wabt",
            name: "WABT (wasm-objdump / wasm2wat)",
            category: "WASM RE",
            binaries: &["wasm-objdump", "wasm2wat", "wasm-decompile"],
            purpose: "Inspect, disassemble, and decompile WebAssembly (`.wasm`) modules",
            fallback: "Built-in `re_triage` WASM magic detection + `re_strings`",
            recommended: false,
            estimated_disk_mb: 25,
            min_version: None,
            is_visual: false,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "sqlite3",
            name: "SQLite CLI (sqlite3)",
            category: "Data / DB",
            binaries: &["sqlite3"],
            purpose: "Read-only schema and table inspection of SQLite databases (`?mode=ro`)",
            fallback: "Python `sqlite3` module or `re_strings`",
            recommended: true,
            estimated_disk_mb: 10,
            min_version: None,
            is_visual: false,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "tshark",
            name: "Wireshark CLI (tshark)",
            category: "Network / PCAP",
            binaries: &["tshark"],
            purpose: "Command-line PCAP/PCAPNG protocol dissection, DNS/SNI/HTTP extraction",
            fallback: "Built-in `re_triage` PCAP detection + `re_strings`",
            recommended: false,
            estimated_disk_mb: 220,
            min_version: None,
            is_visual: false,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "binwalk",
            name: "binwalk",
            category: "Firmware RE",
            binaries: &["binwalk"],
            purpose: "Scan and extract embedded filesystems and compressed blobs from firmware images",
            fallback: "Built-in `re_triage` entropy & magic scanner",
            recommended: false,
            estimated_disk_mb: 35,
            min_version: None,
            is_visual: false,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "playwright",
            name: "Playwright CLI",
            category: "Web / Runtime RE",
            binaries: &["playwright"],
            purpose: "Headless browser DOM, XHR/Fetch/GraphQL network capture & desktop/mobile visual parity checks",
            fallback: "Built-in pure-Rust `web_static_recon` + `re_parse_har`",
            recommended: true,
            estimated_disk_mb: 550,
            min_version: None,
            is_visual: false,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "driftwatch",
            name: "Driftwatch (atrisorb/driftwatch)",
            category: "Platform Drift",
            binaries: &["driftwatch"],
            purpose: "Stateful upstream changelog/breaking-change tracking and codebase impact assessment",
            fallback: "Built-in pure-Rust `drift_target_audit` (npm/crates.io/PyPI/GitHub)",
            recommended: true,
            estimated_disk_mb: 40,
            min_version: None,
            is_visual: false,
            version_args: &[],
        },
        // --- Craft App Suite Collection (Creative & Productivity) ---
        ToolCatalogEntry {
            id: "craft-launcher",
            name: "Craft App Launcher (ArtCraft Suite)",
            category: "Craft App Suite",
            binaries: &["artcraft-launcher", "craft-launcher"],
            purpose: "Official launcher & SHA-256 updater for the 16 pure-Rust Craft Suite creative apps",
            fallback: "Built-in `craft_suite_inspect` format router & `craft-extensions` validator",
            recommended: false,
            estimated_disk_mb: 65,
            min_version: None,
            is_visual: true,
            version_args: &["--version"],
        },
        // --- Standalone `storytold` Tools (Separated by Domain) ---
        ToolCatalogEntry {
            id: "craft-anything",
            name: "Craft Anything Engine",
            category: "RE Deep Engine",
            binaries: &["craft-anything-cli", "craft-anything"],
            purpose: "Standalone pure-Rust deep RE inspection MCP server (`craft-anything-cli mcp`) & pixel-parity verifier",
            fallback: "Built-in Reforge `re_triage` / `re_strings` / `re_hexdump` + Playwright",
            recommended: false,
            estimated_disk_mb: 140,
            min_version: None,
            is_visual: false,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "indd-utils",
            name: "indd-utils (`indd` CLI)",
            category: "Document RE",
            binaries: &["indd"],
            purpose: "Standalone pure-Rust Adobe InDesign (.indd/.indt) inspector, XMP extractor & IDML converter",
            fallback: "Built-in pure-Rust `re_indd_inspect` header & XMP scanner",
            recommended: false,
            estimated_disk_mb: 35,
            min_version: None,
            is_visual: false,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "tokencraft",
            name: "TokenCraft AI Gateway",
            category: "AI Gateway",
            binaries: &["tokencraft"],
            purpose: "Standalone multi-provider, multi-modal AI gateway (`/ready`, `/v1/catalog/models`, `/v1/quotes`)",
            fallback: "Direct built-in OpenAI/Anthropic/Gemini/Ollama providers",
            recommended: false,
            estimated_disk_mb: 85,
            min_version: None,
            is_visual: false,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "autocraft",
            name: "AutoCraft GitHub Harness",
            category: "GitHub Automation",
            binaries: &["autocraft", "autocraft-server"],
            purpose: "Standalone TypeScript/pnpm/SQLite GitHub issue & PR backlog harness with single-gate merge",
            fallback: "Built-in opt-in AutoCraft packet exporter (`reforge autocraft handoff`)",
            recommended: false,
            estimated_disk_mb: 110,
            min_version: None,
            is_visual: false,
            version_args: &[],
        },
        ToolCatalogEntry {
            id: "craft-repo-status",
            name: "Craft Repo Status",
            category: "GitHub Automation",
            binaries: &["craft-repo-status", "craft-status"],
            purpose: "Standalone local GitHub CI build & open PR status tray monitor",
            fallback: "Built-in `reforge git status` / `F6` Git Workbench",
            recommended: false,
            estimated_disk_mb: 55,
            min_version: None,
            is_visual: true,
            version_args: &["--version"],
        },
    ]
}

fn probe_entry(
    entry: &ToolCatalogEntry,
    dw_local: Option<&Path>,
    probe_versions: bool,
    os: &str,
    package_managers: &[PackageManager],
) -> ToolProbeStatus {
    let installed_path = resolve_tool_path(entry, dw_local);
    let installed_version = if probe_versions {
        installed_path
            .as_deref()
            .and_then(|p| probe_tool_version(p, entry.version_args))
    } else {
        None
    };
    let version_satisfied = match (&installed_path, entry.min_version, &installed_version) {
        (None, _, _) => false,
        // Found on disk; don't force a reinstall when the version cannot be parsed.
        (Some(_), None, _) | (Some(_), Some(_), None) => true,
        (Some(_), Some(min), Some(found)) => semver_ge(found, min),
    };
    ToolProbeStatus {
        id: entry.id.to_owned(),
        name: entry.name.to_owned(),
        category: entry.category.to_owned(),
        purpose: entry.purpose.to_owned(),
        fallback: entry.fallback.to_owned(),
        recommended: entry.recommended,
        estimated_disk_mb: entry.estimated_disk_mb,
        is_visual: entry.is_visual,
        min_version: entry.min_version.map(ToOwned::to_owned),
        installed_path,
        installed_version,
        version_satisfied,
        install_command: resolve_install_command(entry.id, os, package_managers),
    }
}

/// True for a regular file and, on Windows, for an MSIX *app execution alias* (a
/// reparse point under `WindowsApps` that `Path::is_file` refuses to follow).
fn is_launchable_file(p: &Path) -> bool {
    p.is_file() || (cfg!(windows) && std::fs::symlink_metadata(p).is_ok_and(|m| !m.is_dir()))
}

/// Deep cross-platform path resolution: checks `PATH` first, then OS-standard
/// application/SDK install paths (Android SDK, Blender, Unity Hub/Editor, Godot,
/// Ghidra, RenderDoc, LLVM, Wireshark, radare2/rizin, Homebrew, Cargo, Scoop,
/// .NET tools, uv/npm global bins, local Driftwatch).
fn resolve_tool_path(entry: &ToolCatalogEntry, dw_local: Option<&Path>) -> Option<PathBuf> {
    if let Some(found) = entry.binaries.iter().find_map(|b| which::which(b).ok()) {
        return Some(found);
    }

    if entry.id == "driftwatch"
        && let Some(p) = dw_local
    {
        return Some(p.to_path_buf());
    }

    let mut extra_paths: Vec<PathBuf> = Vec::new();
    let home = dirs::home_dir();

    // Cross-platform SDK environment variables (`ANDROID_HOME`, `ANDROID_SDK_ROOT`, `GHIDRA_INSTALL_DIR`).
    match entry.id {
        "adb" | "android-emulator" => {
            let bin_rel = if entry.id == "adb" {
                if cfg!(windows) {
                    r"platform-tools\adb.exe"
                } else {
                    "platform-tools/adb"
                }
            } else if cfg!(windows) {
                r"emulator\emulator.exe"
            } else {
                "emulator/emulator"
            };
            for var in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
                if let Some(sdk) = std::env::var_os(var) {
                    extra_paths.push(PathBuf::from(sdk).join(bin_rel));
                }
            }
        }
        "ghidra" => {
            if let Some(dir) = std::env::var_os("GHIDRA_INSTALL_DIR") {
                let root = PathBuf::from(dir);
                if cfg!(windows) {
                    extra_paths.push(root.join(r"support\analyzeHeadless.bat"));
                    extra_paths.push(root.join("ghidraRun.bat"));
                } else {
                    extra_paths.push(root.join("support/analyzeHeadless"));
                    extra_paths.push(root.join("ghidraRun"));
                }
            }
        }
        _ => {}
    }

    if cfg!(windows) {
        let local_app = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let roaming_app = std::env::var_os("APPDATA").map(PathBuf::from);
        let prog_files = std::env::var_os("ProgramFiles")
            .map_or_else(|| PathBuf::from(r"C:\Program Files"), PathBuf::from);

        match entry.id {
            "adb" => {
                if let Some(ref la) = local_app {
                    extra_paths.push(la.join(r"Android\Sdk\platform-tools\adb.exe"));
                }
            }
            "android-emulator" => {
                if let Some(ref la) = local_app {
                    extra_paths.push(la.join(r"Android\Sdk\emulator\emulator.exe"));
                }
            }
            "unity" => {
                if let Some(p) = latest_subdir_binary(
                    &prog_files.join(r"Unity\Hub\Editor"),
                    None,
                    Path::new(r"Editor\Unity.exe"),
                ) {
                    return Some(p);
                }
                extra_paths.push(prog_files.join(r"Unity Hub\Unity Hub.exe"));
            }
            "blender" => {
                if let Some(p) = latest_subdir_binary(
                    &prog_files.join("Blender Foundation"),
                    None,
                    Path::new("blender.exe"),
                ) {
                    return Some(p);
                }
            }
            "godot" => {
                if let Some(p) = local_app
                    .as_deref()
                    .and_then(|la| winget_package_binary(la, "godotengine.godotengine", "godot"))
                {
                    return Some(p);
                }
                extra_paths.push(prog_files.join(r"Godot\godot.exe"));
                if let Some(ref h) = home {
                    extra_paths.push(h.join(r"scoop\apps\godot\current\godot.exe"));
                }
            }
            "ghidra" => {
                for root in [prog_files.as_path(), Path::new(r"C:\tools")] {
                    if let Some(p) = latest_subdir_binary(
                        root,
                        Some("ghidra"),
                        Path::new(r"support\analyzeHeadless.bat"),
                    ) {
                        return Some(p);
                    }
                }
                if let Some(ref h) = home {
                    extra_paths.push(
                        h.join(r"scoop\apps\ghidra\current\support\analyzeHeadless.bat"),
                    );
                }
            }
            "llvm-objdump" => {
                extra_paths.push(prog_files.join(r"LLVM\bin\llvm-objdump.exe"));
            }
            "tshark" => {
                extra_paths.push(prog_files.join(r"Wireshark\tshark.exe"));
            }
            "radare2" => {
                extra_paths.push(prog_files.join(r"radare2\bin\r2.exe"));
                if let Some(ref la) = local_app {
                    extra_paths.push(la.join(r"Programs\radare2\bin\r2.exe"));
                }
            }
            "rizin" => {
                extra_paths.push(prog_files.join(r"Rizin\bin\rizin.exe"));
                if let Some(ref la) = local_app {
                    extra_paths.push(la.join(r"Programs\rizin\bin\rizin.exe"));
                }
            }
            "renderdoc" => {
                extra_paths.push(prog_files.join(r"RenderDoc\renderdoccmd.exe"));
                extra_paths.push(prog_files.join(r"RenderDoc\qrenderdoc.exe"));
            }
            "dolphin" => {
                extra_paths.push(prog_files.join(r"Dolphin\Dolphin.exe"));
                extra_paths.push(prog_files.join(r"Dolphin-x64\Dolphin.exe"));
                if let Some(ref h) = home {
                    extra_paths.push(h.join(r"scoop\apps\dolphin\current\Dolphin.exe"));
                }
            }
            "assetripper" | "il2cppdumper" | "gdre-tools" => {
                let (pkg, exe) = match entry.id {
                    "assetripper" => ("assetripper.assetripper", "assetripper"),
                    "il2cppdumper" => ("perfare.il2cppdumper", "il2cppdumper"),
                    _ => ("gdretools.gdsdecomp", "gdre_tools"),
                };
                if let Some(p) = local_app
                    .as_deref()
                    .and_then(|la| winget_package_binary(la, pkg, exe))
                {
                    return Some(p);
                }
            }
            "qemu" => {
                extra_paths.push(prog_files.join(r"qemu\qemu-system-x86_64.exe"));
            }
            "retroarch" => {
                extra_paths.push(PathBuf::from(r"C:\RetroArch-Win64\retroarch.exe"));
                if let Some(ref ra) = roaming_app {
                    extra_paths.push(ra.join(r"RetroArch\retroarch.exe"));
                }
            }
            _ => {}
        }
        if let Some(ref h) = home {
            for bin in entry.binaries {
                extra_paths.push(h.join(".cargo").join("bin").join(format!("{bin}.exe")));
                extra_paths.push(h.join("scoop").join("shims").join(format!("{bin}.exe")));
                extra_paths.push(h.join("go").join("bin").join(format!("{bin}.exe")));
                extra_paths.push(h.join(".local").join("bin").join(format!("{bin}.exe")));
                extra_paths.push(h.join(".dotnet").join("tools").join(format!("{bin}.exe")));
            }
        }
        if let Some(ref la) = local_app {
            let wg_links = la.join(r"Microsoft\WinGet\Links");
            for bin in entry.binaries {
                extra_paths.push(wg_links.join(format!("{bin}.exe")));
            }
        }
        if matches!(entry.id, "playwright" | "asar")
            && let Some(ref ra) = roaming_app
        {
            for bin in entry.binaries {
                extra_paths.push(ra.join("npm").join(format!("{bin}.cmd")));
            }
        }
        if let Some(ref h) = home {
            for bin in entry.binaries {
                let app = bin.to_ascii_lowercase();
                extra_paths.push(h.join("scoop").join("apps").join(app).join("current").join(format!("{bin}.exe")));
            }
        }
        // MSIX / Store packages expose their executables as aliases here.
        if let Some(ref la) = local_app {
            for bin in entry.binaries {
                extra_paths.push(la.join(r"Microsoft\WindowsApps").join(format!("{bin}.exe")));
            }
        }
        if let Some(p) = extra_paths.iter().find(|p| is_launchable_file(p)) {
            return Some(p.clone());
        }
        extra_paths.clear();

        // Nothing at the conventional places: ask Windows itself. Installers let the user
        // pick any folder (e.g. `F:\Programmi\Blender`), most GUI apps never touch PATH,
        // and a PATH edited by an installer is invisible to already-running processes.
        let index = windows_install_index();
        for bin in entry.binaries {
            for dir in &index.path_dirs {
                for ext in ["exe", "cmd", "bat"] {
                    extra_paths.push(dir.join(format!("{bin}.{ext}")));
                }
            }
            let exe = format!("{bin}.exe").to_ascii_lowercase();
            extra_paths.extend(
                index
                    .app_paths
                    .iter()
                    .filter(|(name, _)| *name == exe)
                    .map(|(_, path)| path.clone()),
            );
        }
        for root in &index.roots {
            for rel in windows_install_rel_paths(entry.id) {
                extra_paths.push(root.join(rel));
            }
        }
    } else if cfg!(target_os = "macos") {
        match entry.id {
            "adb" => {
                if let Some(ref h) = home {
                    extra_paths.push(h.join("Library/Android/sdk/platform-tools/adb"));
                }
            }
            "android-emulator" => {
                if let Some(ref h) = home {
                    extra_paths.push(h.join("Library/Android/sdk/emulator/emulator"));
                }
            }
            "blender" => extra_paths.push(PathBuf::from(
                "/Applications/Blender.app/Contents/MacOS/Blender",
            )),
            "unity" => {
                if let Some(p) = latest_subdir_binary(
                    Path::new("/Applications/Unity/Hub/Editor"),
                    None,
                    Path::new("Unity.app/Contents/MacOS/Unity"),
                ) {
                    return Some(p);
                }
                extra_paths.push(PathBuf::from(
                    "/Applications/Unity Hub.app/Contents/MacOS/Unity Hub",
                ));
            }
            "godot" => {
                extra_paths.push(PathBuf::from("/Applications/Godot.app/Contents/MacOS/Godot"));
            }
            "dolphin" => extra_paths.push(PathBuf::from(
                "/Applications/Dolphin.app/Contents/MacOS/Dolphin",
            )),
            "ghidra" => {
                if let Some(p) = latest_subdir_binary(
                    Path::new("/Applications"),
                    Some("ghidra"),
                    Path::new("support/analyzeHeadless"),
                ) {
                    return Some(p);
                }
                let cask_root = Path::new("/opt/homebrew/Caskroom/ghidra");
                if let Ok(rd) = std::fs::read_dir(cask_root) {
                    let mut vers: Vec<PathBuf> = rd
                        .flatten()
                        .map(|e| e.path())
                        .filter(|p| p.is_dir())
                        .collect();
                    vers.sort();
                    for vdir in vers.into_iter().rev() {
                        if let Some(p) = latest_subdir_binary(
                            &vdir,
                            Some("ghidra"),
                            Path::new("support/analyzeHeadless"),
                        ) {
                            return Some(p);
                        }
                    }
                }
            }
            "llvm-objdump" => {
                extra_paths.push(PathBuf::from("/opt/homebrew/opt/llvm/bin/llvm-objdump"));
                extra_paths.push(PathBuf::from("/usr/local/opt/llvm/bin/llvm-objdump"));
            }
            "tshark" => {
                extra_paths.push(PathBuf::from(
                    "/Applications/Wireshark.app/Contents/MacOS/tshark",
                ));
            }
            _ => {}
        }
        for bin in entry.binaries {
            extra_paths.push(PathBuf::from("/opt/homebrew/bin").join(bin));
            extra_paths.push(PathBuf::from("/usr/local/bin").join(bin));
        }
        if let Some(ref h) = home {
            for bin in entry.binaries {
                extra_paths.push(h.join(".local/bin").join(bin));
                extra_paths.push(h.join(".cargo/bin").join(bin));
                extra_paths.push(h.join("go/bin").join(bin));
                extra_paths.push(h.join(".dotnet/tools").join(bin));
            }
        }
    } else {
        // Linux / BSD
        match entry.id {
            "ghidra" => {
                extra_paths.push(PathBuf::from("/opt/ghidra/support/analyzeHeadless"));
                extra_paths.push(PathBuf::from("/usr/share/ghidra/support/analyzeHeadless"));
                if let Some(p) = latest_subdir_binary(
                    Path::new("/opt"),
                    Some("ghidra"),
                    Path::new("support/analyzeHeadless"),
                ) {
                    return Some(p);
                }
            }
            "unity" => {
                extra_paths.push(PathBuf::from("/opt/unityhub/unityhub"));
            }
            "blender" => {
                extra_paths.push(PathBuf::from("/snap/bin/blender"));
                extra_paths.push(PathBuf::from(
                    "/var/lib/flatpak/exports/bin/org.blender.Blender",
                ));
            }
            "godot" => {
                extra_paths.push(PathBuf::from("/usr/bin/godot4"));
                extra_paths.push(PathBuf::from("/snap/bin/godot4"));
            }
            _ => {}
        }
        if let Some(ref h) = home {
            match entry.id {
                "adb" => extra_paths.push(h.join("Android/Sdk/platform-tools/adb")),
                "android-emulator" => extra_paths.push(h.join("Android/Sdk/emulator/emulator")),
                "unity" => {
                    if let Some(p) = latest_subdir_binary(
                        &h.join("Unity/Hub/Editor"),
                        None,
                        Path::new("Editor/Unity"),
                    ) {
                        return Some(p);
                    }
                }
                _ => {}
            }
            for bin in entry.binaries {
                extra_paths.push(h.join(".local/bin").join(bin));
                extra_paths.push(h.join(".cargo/bin").join(bin));
                extra_paths.push(h.join("go/bin").join(bin));
                extra_paths.push(h.join(".dotnet/tools").join(bin));
                extra_paths.push(h.join(".npm-global/bin").join(bin));
            }
        }
    }

    if let Some(ref h) = home {
        match entry.id {
            "autocraft" => {
                // The package does not link its own bins into `node_modules/.bin`, so a
                // cloned checkout with dependencies installed is the real install marker.
                let checkout = h.join(".autocraft");
                if checkout.join("node_modules").is_dir() {
                    extra_paths.push(checkout.join("src").join("cli.ts"));
                }
                for bin in entry.binaries {
                    if cfg!(windows) {
                        extra_paths.push(
                            h.join(".autocraft")
                                .join("node_modules")
                                .join(".bin")
                                .join(format!("{bin}.cmd")),
                        );
                    } else {
                        extra_paths.push(h.join(".autocraft/node_modules/.bin").join(bin));
                        extra_paths.push(h.join(".local/share/pnpm").join(bin));
                    }
                }
            }
            "craft-launcher" if cfg!(windows) => {
                if let Some(la) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
                    for bin in entry.binaries {
                        extra_paths.push(la.join("ArtCraft").join(format!("{bin}.exe")));
                        extra_paths.push(la.join("craft-launcher").join(format!("{bin}.exe")));
                    }
                }
            }
            "craft-anything" | "indd-utils" | "tokencraft" => {
                for bin in entry.binaries {
                    let name = if cfg!(windows) {
                        format!("{bin}.exe")
                    } else {
                        (*bin).to_owned()
                    };
                    extra_paths.push(h.join(".cargo").join("bin").join(name));
                }
            }
            _ => {}
        }
    }

    extra_paths.into_iter().find(|p| is_launchable_file(p))
}

/// Scan subdirectories of `parent` (optionally filtered by case-insensitive prefix)
/// in reverse lexicographical order so newer version folders (e.g. `Blender 5.3` over
/// `Blender 3.6`, `6000.x` over `2022.3.x`) are preferred.
fn latest_subdir_binary(
    parent: &Path,
    prefix_ci: Option<&str>,
    rel_subpath: &Path,
) -> Option<PathBuf> {
    let rd = std::fs::read_dir(parent).ok()?;
    let mut dirs: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            if !p.is_dir() {
                return false;
            }
            match prefix_ci {
                Some(pref) => p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.to_ascii_lowercase().starts_with(pref)),
                None => true,
            }
        })
        .collect();
    dirs.sort();
    for dir in dirs.into_iter().rev() {
        let cand = dir.join(rel_subpath);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

/// Find `<exe_prefix>*.exe` inside the newest WinGet portable package folder whose name
/// starts with `pkg_prefix` (both lowercase), looking at most two levels deep.
fn winget_package_binary(local_app: &Path, pkg_prefix: &str, exe_prefix: &str) -> Option<PathBuf> {
    fn find_exe(dir: &Path, exe_prefix: &str, depth: u8) -> Option<PathBuf> {
        let entries: Vec<PathBuf> = std::fs::read_dir(dir).ok()?.flatten().map(|e| e.path()).collect();
        let hit = entries.iter().find(|p| {
            p.is_file()
                && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    let nl = n.to_ascii_lowercase();
                    nl.starts_with(exe_prefix) && nl.ends_with(".exe")
                })
        });
        if let Some(p) = hit {
            return Some(p.clone());
        }
        if depth == 0 {
            return None;
        }
        entries
            .iter()
            .filter(|p| p.is_dir())
            .find_map(|p| find_exe(p, exe_prefix, depth - 1))
    }

    let rd = std::fs::read_dir(local_app.join(r"Microsoft\WinGet\Packages")).ok()?;
    let mut pkgs: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.to_ascii_lowercase().starts_with(pkg_prefix))
        })
        .collect();
    pkgs.sort();
    pkgs.into_iter().rev().find_map(|p| find_exe(&p, exe_prefix, 2))
}

/// Executable location, relative to an app's registered install folder, for tools whose
/// Windows installer lets the user choose the destination.
fn windows_install_rel_paths(tool_id: &str) -> &'static [&'static str] {
    match tool_id {
        "blender" => &["blender.exe"],
        "dolphin" => &["Dolphin.exe"],
        "unity" => &["Unity Hub.exe", r"Editor\Unity.exe"],
        "godot" => &["godot.exe"],
        "renderdoc" => &["renderdoccmd.exe", "qrenderdoc.exe"],
        "qemu" => &["qemu-system-x86_64.exe"],
        "retroarch" => &["retroarch.exe"],
        "tshark" => &["tshark.exe"],
        "llvm-objdump" => &[r"bin\llvm-objdump.exe"],
        "rizin" => &[r"bin\rizin.exe"],
        "radare2" => &[r"bin\r2.exe"],
        _ => &[],
    }
}

/// What Windows itself records about installed software, read with `reg query`.
#[derive(Debug, Default)]
struct WindowsInstallIndex {
    /// Install folders: `InstallLocation` plus the folder of each `DisplayIcon`, from the
    /// machine-wide, 32-bit and per-user *Uninstall* keys.
    roots: Vec<PathBuf>,
    /// *App Paths* registrations: lowercase `name.exe` -> full executable path.
    app_paths: Vec<(String, PathBuf)>,
    /// The persisted machine + user `Path`, which may be newer than this process' `PATH`.
    path_dirs: Vec<PathBuf>,
}

static WINDOWS_INDEX: Mutex<Option<Arc<WindowsInstallIndex>>> = Mutex::new(None);

/// Forget the cached registry snapshot so the next probe sees freshly installed software.
pub fn invalidate_detection_cache() {
    if let Ok(mut guard) = WINDOWS_INDEX.lock() {
        *guard = None;
    }
}

fn windows_install_index() -> Arc<WindowsInstallIndex> {
    let Ok(mut guard) = WINDOWS_INDEX.lock() else {
        return Arc::new(build_windows_install_index());
    };
    Arc::clone(guard.get_or_insert_with(|| Arc::new(build_windows_install_index())))
}

fn reg_query(args: &[&str]) -> Vec<(String, String)> {
    Command::new("reg")
        .arg("query")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .map(|o| parse_reg_values(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
}

fn build_windows_install_index() -> WindowsInstallIndex {
    let mut index = WindowsInstallIndex::default();
    if !cfg!(windows) {
        return index;
    }
    const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    const UNINSTALL_32: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";
    const APP_PATHS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";

    let mut push_root = |p: PathBuf| {
        if !p.as_os_str().is_empty() && !index.roots.contains(&p) {
            index.roots.push(p);
        }
    };
    for key in [
        format!(r"HKLM\{UNINSTALL}"),
        format!(r"HKLM\{UNINSTALL_32}"),
        format!(r"HKCU\{UNINSTALL}"),
    ] {
        for (_, value) in reg_query(&[&key, "/s", "/v", "InstallLocation"]) {
            push_root(PathBuf::from(value));
        }
        for (_, value) in reg_query(&[&key, "/s", "/v", "DisplayIcon"]) {
            // `C:\App\app.exe,0` -> `C:\App`
            let file = value.rsplit_once(',').map_or(value.as_str(), |(f, idx)| {
                if idx.trim().trim_start_matches('-').chars().all(|c| c.is_ascii_digit()) {
                    f
                } else {
                    value.as_str()
                }
            });
            if let Some(dir) = Path::new(file.trim().trim_matches('"')).parent() {
                push_root(dir.to_path_buf());
            }
        }
    }

    for hive in ["HKLM", "HKCU"] {
        let key = format!(r"{hive}\{APP_PATHS}");
        for (subkey, value) in reg_query(&[&key, "/s", "/ve"]) {
            // Only `App Paths\<name>.exe` itself, not deeper subkeys.
            let Some((parent, name)) = subkey.rsplit_once('\\') else {
                continue;
            };
            if parent.ends_with("App Paths") {
                index.app_paths.push((name.to_ascii_lowercase(), PathBuf::from(value)));
            }
        }
    }

    for key in [
        r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        r"HKCU\Environment",
    ] {
        for (_, value) in reg_query(&[key, "/v", "Path"]) {
            for dir in value.split(';').map(str::trim).filter(|d| !d.is_empty()) {
                let dir = PathBuf::from(expand_percent_vars(dir));
                if !index.path_dirs.contains(&dir) {
                    index.path_dirs.push(dir);
                }
            }
        }
    }
    index
}

/// Expand `%NAME%` references from the process environment (unknown names are kept).
fn expand_percent_vars(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) => {
                let name = &after[..end];
                match std::env::var(name) {
                    Ok(val) if !name.is_empty() => out.push_str(&val),
                    _ => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Parse `reg query` output into `(key, value data)` pairs, skipping empty values. The
/// value name is not returned: callers always query a single name (`/v X` or `/ve`).
fn parse_reg_values(reg_output: &str) -> Vec<(String, String)> {
    let mut key = String::new();
    let mut out = Vec::new();
    for line in reg_output.lines() {
        if line.starts_with("HKEY_") {
            line.trim_end().clone_into(&mut key);
            continue;
        }
        if !line.starts_with("    ") {
            continue;
        }
        // `    <name>    REG_<TYPE>    <data>`; the name may contain spaces or be localized.
        let Some(pos) = line.find("    REG_") else {
            continue;
        };
        let after_type = &line[pos + 4..];
        let Some((_, data)) = after_type.split_once(char::is_whitespace) else {
            continue;
        };
        let data = data.trim().trim_matches('"');
        if !data.is_empty() {
            out.push((key.clone(), data.to_owned()));
        }
    }
    out
}

/// Shell prefix that clones `url` into `<home>/<dir>` only when no checkout exists there
/// yet, so re-running an install recipe never fails on a non-empty destination.
fn clone_once(url: &str, dir: &str, os: &str) -> String {
    if os == "windows" {
        format!(
            "git -C \"$HOME/{dir}\" rev-parse --git-dir 2>$null || git clone {url} \"$HOME/{dir}\""
        )
    } else {
        format!("{{ [ -d ~/{dir}/.git ] || git clone {url} ~/{dir}; }}")
    }
}

/// Extract the first `X.Y` or `X.Y.Z` semantic version emitted by `binary version_args`.
fn probe_tool_version(binary: &Path, args: &[&str]) -> Option<String> {
    if args.is_empty() {
        return None;
    }
    let output = Command::new(binary)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .ok()?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    static VER_RE: OnceLock<Regex> = OnceLock::new();
    let ver_re = VER_RE
        .get_or_init(|| Regex::new(r"([0-9]+\.[0-9]+(?:\.[0-9]+)?)").expect("valid version regex"));
    ver_re.captures(&combined).map(|c| c[1].to_owned())
}

/// Compare two version strings (`installed >= minimum`) using numeric semver tuples.
#[must_use]
pub fn semver_ge(installed: &str, minimum: &str) -> bool {
    let parse = |s: &str| -> (u64, u64, u64) {
        let clean = s.trim().trim_start_matches('v');
        let mut it = clean.split('.');
        let maj = it.next().and_then(|x| x.parse().ok()).unwrap_or(0);
        let min = it.next().and_then(|x| x.parse().ok()).unwrap_or(0);
        let pat = it
            .next()
            .and_then(|x| x.split(|c: char| !c.is_ascii_digit()).next())
            .and_then(|x| x.parse().ok())
            .unwrap_or(0);
        (maj, min, pat)
    };
    parse(installed) >= parse(minimum)
}

/// Detect the preferred shell binary for the current OS.
#[must_use]
pub fn detect_default_shell() -> String {
    if cfg!(windows) {
        if which::which("pwsh").is_ok() {
            "pwsh".to_owned()
        } else if which::which("powershell").is_ok() {
            "powershell".to_owned()
        } else {
            "cmd".to_owned()
        }
    } else if let Ok(sh) = std::env::var("SHELL")
        && !sh.is_empty()
    {
        sh
    } else if which::which("bash").is_ok() {
        "bash".to_owned()
    } else {
        "sh".to_owned()
    }
}

/// Detect available system and language package managers on this host.
#[must_use]
pub fn detect_package_managers() -> Vec<PackageManager> {
    let candidates = [
        PackageManager::Winget,
        PackageManager::Scoop,
        PackageManager::Choco,
        PackageManager::Brew,
        PackageManager::Apt,
        PackageManager::Dnf,
        PackageManager::Pacman,
        PackageManager::Cargo,
        PackageManager::Pnpm,
        PackageManager::Npm,
        PackageManager::Dotnet,
        PackageManager::Uv,
        PackageManager::Pip,
    ];
    candidates
        .into_iter()
        .filter(|pm| which::which(pm.binary()).is_ok())
        .collect()
}

/// `<home>/<rel>` spelled for the host shell (`$HOME` is quoted on Windows because the
/// profile folder may contain spaces; PowerShell does not expand `~` for native tools).
fn home_dir_arg(rel: &str, os: &str) -> String {
    if os == "windows" {
        format!("\"$HOME/{rel}\"")
    } else {
        format!("~/{rel}")
    }
}

/// Resolve the cleanest cross-platform install command for `tool_id` given
/// the host OS and detected package managers.
#[must_use]
pub fn resolve_install_command(
    tool_id: &str,
    os: &str,
    pms: &[PackageManager],
) -> Option<String> {
    let has = |pm: PackageManager| pms.contains(&pm);

    // Universal language / cross-platform tool installers
    match tool_id {
        "cargo-audit" if has(PackageManager::Cargo) => {
            return Some("cargo install cargo-audit".to_owned());
        }
        "asar" if has(PackageManager::Npm) => {
            return Some("npm install -g @electron/asar".to_owned());
        }
        "ilspycmd" if has(PackageManager::Dotnet) => {
            return Some("dotnet tool install -g ilspycmd".to_owned());
        }
        "playwright" if has(PackageManager::Npm) => {
            return Some("npm install -g playwright && npx playwright install chromium".to_owned());
        }
        "driftwatch" if has(PackageManager::Npm) => {
            let clone = clone_once("https://github.com/atrisorb/driftwatch", ".driftwatch", os);
            let dir = home_dir_arg(".driftwatch", os);
            return Some(format!("{clone} && npm --prefix {dir} install"));
        }
        "craft-launcher" if has(PackageManager::Cargo) => {
            return Some("cargo install --git https://github.com/storytold/craft-launcher --locked".to_owned());
        }
        "craft-anything" if has(PackageManager::Cargo) => {
            let clone = clone_once(
                "https://github.com/storytold/craft-anything",
                ".craft-anything",
                os,
            );
            let dir = home_dir_arg(".craft-anything/apps/craft-anything-cli", os);
            return Some(format!("{clone} && cargo install --path {dir}"));
        }
        "indd-utils" if has(PackageManager::Cargo) => {
            return Some("cargo install --git https://github.com/storytold/indd-utils --locked".to_owned());
        }
        "tokencraft" if has(PackageManager::Cargo) => {
            return Some("cargo install --git https://github.com/storytold/tokencraft --locked tokencraft".to_owned());
        }
        "autocraft" if has(PackageManager::Pnpm) || has(PackageManager::Npm) => {
            let pnpm = if has(PackageManager::Pnpm) { "pnpm" } else { "npx pnpm" };
            let clone = clone_once("https://github.com/storytold/autocraft", ".autocraft", os);
            let root = home_dir_arg(".autocraft", os);
            let web = home_dir_arg(".autocraft/web", os);
            return Some(format!(
                "{clone} && {pnpm} --dir {root} install && {pnpm} --dir {web} install && {pnpm} --dir {web} build"
            ));
        }
        "python" if has(PackageManager::Uv) => {
            return Some("uv python install --default".to_owned());
        }
        "frida" if has(PackageManager::Uv) => {
            return Some("uv tool install frida-tools".to_owned());
        }
        "frida" if has(PackageManager::Pip) => {
            return Some("pip install frida-tools".to_owned());
        }
        "mitmproxy" if has(PackageManager::Uv) => {
            return Some("uv tool install mitmproxy".to_owned());
        }
        "hermes-dec" if has(PackageManager::Uv) => {
            return Some("uv tool install git+https://github.com/P1sec/hermes-dec".to_owned());
        }
        "hermes-dec" if has(PackageManager::Pip) => {
            return Some("pip install git+https://github.com/P1sec/hermes-dec".to_owned());
        }
        _ => {}
    }

    let os_recipe = match os {
        "windows" => {
            let mut found = None;
            // winget-pkgs only carries Dolphin 5.0 (2016) and its download now answers
            // HTTP 403; Scoop's `games` bucket and Chocolatey track current releases.
            if tool_id == "dolphin" {
                if has(PackageManager::Scoop) {
                    found = Some("scoop bucket add games; scoop install games/dolphin".to_owned());
                } else if has(PackageManager::Choco) {
                    found = Some("choco install dolphin -y".to_owned());
                }
            }
            if found.is_none() && has(PackageManager::Winget) {
                let pkg = match tool_id {
                    "rg" => Some("BurntSushi.ripgrep.MSVC"),
                    "jq" => Some("jqlang.jq"),
                    "fd" => Some("sharkdp.fd"),
                    "cargo" => Some("Rustlang.Rustup"),
                    "go" => Some("GoLang.Go"),
                    "node" => Some("OpenJS.NodeJS.LTS"),
                    "sqlite3" => Some("SQLite.SQLite"),
                    "tshark" => Some("WiresharkFoundation.Wireshark"),
                    "python" => Some("Python.Python.3.14"),
                    "llvm-objdump" => Some("LLVM.LLVM"),
                    "rizin" => Some("Rizin.Rizin"),
                    "jadx" => Some("Skylot.jadx"),
                    "wabt" => Some("WebAssembly.wabt"),
                    "ipsw" => Some("blacktop.ipsw"),
                    "mitmproxy" => Some("mitmproxy.mitmproxy"),
                    "adb" => Some("Google.PlatformTools"),
                    "scrcpy" => Some("Genymobile.scrcpy"),
                    "unity" => Some("Unity.UnityHub"),
                    "godot" => Some("GodotEngine.GodotEngine"),
                    "blender" => Some("BlenderFoundation.Blender"),
                    "renderdoc" => Some("BaldurKarlsson.RenderDoc"),
                    "ffmpeg" => Some("Gyan.FFmpeg"),
                    "qemu" => Some("SoftwareFreedomConservancy.QEMU"),
                    "retroarch" => Some("Libretro.RetroArch"),
                    "dolphin" => Some("DolphinEmulator.Dolphin"),
                    "assetripper" => Some("AssetRipper.AssetRipper"),
                    "il2cppdumper" => Some("Perfare.Il2CppDumper"),
                    "gdre-tools" => Some("GDRETools.gdsdecomp"),
                    "android-emulator" => Some("Google.AndroidStudio"),
                    _ => None,
                };
                if let Some(id) = pkg {
                    found = Some(format!("winget install --id {id} -e --source winget"));
                }
            }
            if found.is_none() && has(PackageManager::Scoop) {
                let pkg = match tool_id {
                    "rg" => Some("ripgrep"),
                    "jq" => Some("jq"),
                    "fd" => Some("fd"),
                    "cargo" => Some("rustup"),
                    "go" => Some("go"),
                    "node" => Some("nodejs-lts"),
                    "radare2" => Some("radare2"),
                    "rizin" => Some("rizin"),
                    "jadx" => Some("jadx"),
                    "apktool" => Some("apktool"),
                    "adb" => Some("adb"),
                    "scrcpy" => Some("scrcpy"),
                    "ipsw" => Some("ipsw"),
                    "mitmproxy" => Some("mitmproxy"),
                    "godot" => Some("godot"),
                    "blender" => Some("blender"),
                    "ffmpeg" => Some("ffmpeg"),
                    "sqlite3" => Some("sqlite"),
                    "wabt" => Some("wabt"),
                    "llvm-objdump" => Some("llvm"),
                    "ghidra" => Some("ghidra"),
                    "python" => Some("python"),
                    _ => None,
                };
                if let Some(name) = pkg {
                    found = Some(format!("scoop install {name}"));
                }
            }
            found
        }
        "macos" => {
            if has(PackageManager::Brew) {
                let pkg = match tool_id {
                    "rg" => Some("ripgrep"),
                    "jq" => Some("jq"),
                    "fd" => Some("fd"),
                    "cargo" => Some("rustup"),
                    "go" => Some("go"),
                    "node" => Some("node"),
                    "radare2" => Some("radare2"),
                    "rizin" => Some("rizin"),
                    "llvm-objdump" => Some("llvm"),
                    "jadx" => Some("jadx"),
                    "apktool" => Some("apktool"),
                    "adb" => Some("--cask android-platform-tools"),
                    "android-emulator" => Some("--cask android-studio"),
                    "scrcpy" => Some("scrcpy"),
                    "ipsw" => Some("blacktop/tap/ipsw"),
                    "mitmproxy" => Some("mitmproxy"),
                    "unity" => Some("--cask unity-hub"),
                    "godot" => Some("--cask godot"),
                    "blender" => Some("--cask blender"),
                    "renderdoc" => Some("--cask renderdoc"),
                    "ffmpeg" => Some("ffmpeg"),
                    "qemu" => Some("qemu"),
                    "retroarch" => Some("--cask retroarch"),
                    "dolphin" => Some("--cask dolphin"),
                    "wabt" => Some("wabt"),
                    "sqlite3" => Some("sqlite"),
                    "tshark" => Some("wireshark"),
                    "binwalk" => Some("binwalk"),
                    "ghidra" => Some("--cask ghidra"),
                    "python" => Some("python"),
                    _ => None,
                };
                pkg.map(|name| format!("brew install {name}"))
            } else {
                None
            }
        }
        _ => {
            let mut found = None;
            if has(PackageManager::Apt) {
                let pkg = match tool_id {
                    "rg" => Some("ripgrep"),
                    "jq" => Some("jq"),
                    "fd" => Some("fd-find"),
                    "go" => Some("golang"),
                    "node" => Some("nodejs npm"),
                    "radare2" => Some("radare2"),
                    "rizin" => Some("rizin"),
                    "llvm-objdump" => Some("llvm"),
                    "apktool" => Some("apktool"),
                    "adb" => Some("adb"),
                    "scrcpy" => Some("scrcpy"),
                    "mitmproxy" => Some("mitmproxy"),
                    "blender" => Some("blender"),
                    "godot" => Some("godot4"),
                    "renderdoc" => Some("renderdoc"),
                    "ffmpeg" => Some("ffmpeg"),
                    "qemu" => Some("qemu-system qemu-user"),
                    "retroarch" => Some("retroarch"),
                    "dolphin" => Some("dolphin-emu"),
                    "wabt" => Some("wabt"),
                    "sqlite3" => Some("sqlite3"),
                    "tshark" => Some("tshark"),
                    "binwalk" => Some("binwalk"),
                    "python" => Some("python3"),
                    _ => None,
                };
                if let Some(name) = pkg {
                    found = Some(format!("sudo apt-get install -y {name}"));
                }
            }
            if found.is_none() && has(PackageManager::Dnf) {
                let pkg = match tool_id {
                    "rg" => Some("ripgrep"),
                    "jq" => Some("jq"),
                    "fd" => Some("fd-find"),
                    "cargo" => Some("rustup"),
                    "go" => Some("golang"),
                    "node" => Some("nodejs npm"),
                    "radare2" => Some("radare2"),
                    "rizin" => Some("rizin"),
                    "llvm-objdump" => Some("llvm"),
                    "adb" => Some("android-tools"),
                    "scrcpy" => Some("scrcpy"),
                    "mitmproxy" => Some("mitmproxy"),
                    "godot" => Some("godot"),
                    "blender" => Some("blender"),
                    "renderdoc" => Some("renderdoc"),
                    "ffmpeg" => Some("ffmpeg"),
                    "qemu" => Some("qemu-system-x86 qemu-user"),
                    "retroarch" => Some("retroarch"),
                    "dolphin" => Some("dolphin-emu"),
                    "wabt" => Some("wabt"),
                    "sqlite3" => Some("sqlite"),
                    "tshark" => Some("wireshark-cli"),
                    "binwalk" => Some("binwalk"),
                    "python" => Some("python3"),
                    _ => None,
                };
                if let Some(name) = pkg {
                    found = Some(format!("sudo dnf install -y {name}"));
                }
            }
            if found.is_none() && has(PackageManager::Pacman) {
                let pkg = match tool_id {
                    "rg" => Some("ripgrep"),
                    "jq" => Some("jq"),
                    "fd" => Some("fd"),
                    "cargo" => Some("rustup"),
                    "go" => Some("go"),
                    "node" => Some("nodejs npm"),
                    "radare2" => Some("radare2"),
                    "rizin" => Some("rizin"),
                    "llvm-objdump" => Some("llvm"),
                    "jadx" => Some("jadx"),
                    "apktool" => Some("android-apktool"),
                    "adb" => Some("android-tools"),
                    "scrcpy" => Some("scrcpy"),
                    "mitmproxy" => Some("mitmproxy"),
                    "godot" => Some("godot"),
                    "blender" => Some("blender"),
                    "renderdoc" => Some("renderdoc"),
                    "ffmpeg" => Some("ffmpeg"),
                    "qemu" => Some("qemu-full"),
                    "retroarch" => Some("retroarch"),
                    "dolphin" => Some("dolphin-emu"),
                    "wabt" => Some("wabt"),
                    "sqlite3" => Some("sqlite"),
                    "tshark" => Some("wireshark-cli"),
                    "binwalk" => Some("binwalk"),
                    "ghidra" => Some("ghidra"),
                    "python" => Some("python"),
                    _ => None,
                };
                if let Some(name) = pkg {
                    found = Some(format!("sudo pacman -S --needed {name}"));
                }
            }
            if found.is_none() && has(PackageManager::Brew) {
                found = resolve_install_command(tool_id, "macos", pms);
            }
            found
        }
    };

    if os_recipe.is_some() {
        return os_recipe;
    }

    // Cross-platform Rust fallback for Binwalk v3 when no system package manager matched.
    if tool_id == "binwalk" && has(PackageManager::Cargo) {
        return Some("cargo install binwalk".to_owned());
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_handles_major_minor_patch() {
        assert!(semver_ge("1.99.1", "1.85.0"));
        assert!(semver_ge("v22.14.0", "20.0.0"));
        assert!(semver_ge("4.3", "4.0.0"));
        assert!(!semver_ge("3.10.12", "3.11.0"));
        assert!(semver_ge("14.0.0", "14.0.0"));
    }

    #[test]
    fn reg_query_values_are_parsed() {
        let sample = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\X\\Uninstall\\{BCCB}\r\n    InstallLocation    REG_SZ    F:\\Programmi\\Blender\\\r\n\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\X\\Uninstall\\Empty\r\n    InstallLocation    REG_SZ    \r\n\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\X\\App Paths\\my app.exe\r\n    (Predefinito)    REG_EXPAND_SZ    \"C:\\Program Files\\My App\\my app.exe\"\r\n\r\nFine della ricerca: trovate 3 corrispondenze.\r\n";
        assert_eq!(
            parse_reg_values(sample),
            vec![
                (
                    r"HKEY_LOCAL_MACHINE\SOFTWARE\X\Uninstall\{BCCB}".to_owned(),
                    r"F:\Programmi\Blender\".to_owned()
                ),
                (
                    r"HKEY_LOCAL_MACHINE\SOFTWARE\X\App Paths\my app.exe".to_owned(),
                    r"C:\Program Files\My App\my app.exe".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn percent_vars_expand_from_the_environment() {
        let home = std::env::var("PATH").expect("PATH is set");
        assert_eq!(expand_percent_vars(r"%PATH%\bin"), format!(r"{home}\bin"));
        assert_eq!(expand_percent_vars(r"C:\x\%NO_SUCH_VAR_42%\y"), r"C:\x\%NO_SUCH_VAR_42%\y");
        assert_eq!(expand_percent_vars("100%"), "100%");
    }

    #[test]
    fn resolve_install_commands_cover_winget_dnf_godot4_and_python() {
        let win_winget = [PackageManager::Winget];
        assert_eq!(
            resolve_install_command("rizin", "windows", &win_winget).as_deref(),
            Some("winget install --id Rizin.Rizin -e --source winget")
        );
        assert_eq!(
            resolve_install_command("jadx", "windows", &win_winget).as_deref(),
            Some("winget install --id Skylot.jadx -e --source winget")
        );
        assert_eq!(
            resolve_install_command("wabt", "windows", &win_winget).as_deref(),
            Some("winget install --id WebAssembly.wabt -e --source winget")
        );
        assert_eq!(
            resolve_install_command("ipsw", "windows", &win_winget).as_deref(),
            Some("winget install --id blacktop.ipsw -e --source winget")
        );
        assert_eq!(
            resolve_install_command("mitmproxy", "windows", &win_winget).as_deref(),
            Some("winget install --id mitmproxy.mitmproxy -e --source winget")
        );
        // Radare2 has no official winget-pkgs ID; must fall through cleanly to Scoop.
        assert_eq!(resolve_install_command("radare2", "windows", &win_winget), None);
        assert_eq!(
            resolve_install_command(
                "radare2",
                "windows",
                &[PackageManager::Winget, PackageManager::Scoop]
            )
            .as_deref(),
            Some("scoop install radare2")
        );

        // Dolphin: winget only has the dead 5.0 installer, so prefer Scoop / Chocolatey.
        assert_eq!(
            resolve_install_command(
                "dolphin",
                "windows",
                &[PackageManager::Winget, PackageManager::Scoop, PackageManager::Choco]
            )
            .as_deref(),
            Some("scoop bucket add games; scoop install games/dolphin")
        );
        assert_eq!(
            resolve_install_command(
                "dolphin",
                "windows",
                &[PackageManager::Winget, PackageManager::Choco]
            )
            .as_deref(),
            Some("choco install dolphin -y")
        );
        assert_eq!(
            resolve_install_command("gdre-tools", "windows", &win_winget).as_deref(),
            Some("winget install --id GDRETools.gdsdecomp -e --source winget")
        );

        // Re-running a clone recipe must not fail on an existing checkout.
        let ac_win = resolve_install_command("autocraft", "windows", &[PackageManager::Npm])
            .expect("autocraft windows recipe");
        assert!(ac_win.starts_with(
            "git -C \"$HOME/.autocraft\" rev-parse --git-dir 2>$null || git clone "
        ));
        assert!(ac_win.contains("npx pnpm --dir \"$HOME/.autocraft/web\" build"));
        let ac_nix = resolve_install_command("autocraft", "linux", &[PackageManager::Pnpm])
            .expect("autocraft linux recipe");
        assert!(ac_nix.starts_with("{ [ -d ~/.autocraft/.git ] || git clone "));
        assert!(ac_nix.ends_with("pnpm --dir ~/.autocraft/web build"));

        // Windows npm driftwatch clone uses $HOME (not unexpanded ~)
        let dw_win = resolve_install_command("driftwatch", "windows", &[PackageManager::Npm])
            .expect("driftwatch windows recipe");
        assert!(dw_win.contains("$HOME/.driftwatch"));
        assert!(!dw_win.contains("~/.driftwatch"));

        // Linux APT installs godot4 (consistent with min_version 4.0.0)
        assert_eq!(
            resolve_install_command("godot", "linux", &[PackageManager::Apt]).as_deref(),
            Some("sudo apt-get install -y godot4")
        );

        // Linux DNF is supported on Fedora/RHEL
        assert_eq!(
            resolve_install_command("rg", "linux", &[PackageManager::Dnf]).as_deref(),
            Some("sudo dnf install -y ripgrep")
        );
        assert_eq!(
            resolve_install_command("godot", "linux", &[PackageManager::Dnf]).as_deref(),
            Some("sudo dnf install -y godot")
        );

        // Python recipes install an actual python/python3 binary
        assert_eq!(
            resolve_install_command("python", "linux", &[PackageManager::Uv]).as_deref(),
            Some("uv python install --default")
        );
        assert_eq!(
            resolve_install_command("python", "macos", &[PackageManager::Brew]).as_deref(),
            Some("brew install python")
        );
    }
}
