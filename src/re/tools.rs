//! Cross-platform RE toolchain catalog covering Core CLI, Native Binaries,
//! Mobile (Android & iOS), Emulators, Game Engines & 3D/Asset Tools (Unity,
//! Godot, Unreal, Blender, RenderDoc, FFmpeg), Web/Playwright, Craft App Suite,
//! standalone RE/Document tools (`craft-anything`, `indd-utils`), and Driftwatch — with deep
//! non-PATH resolution, semver >= minimum checks, and realistic disk-footprint
//! estimates for preflight storage gating.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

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
        let path_index = Arc::new(PathIndex::from_env());
        store_path_snapshot(&path_index);
        let package_managers = detect_package_managers_in(&path_index);
        let dw_local = crate::integrations::DriftwatchBridge::discover().server_js_path;

        // One thread per tool: a deep scan runs `--version` on every installed binary and
        // some take seconds to start (Python entry points, JVM launchers), so probing them
        // one after another made `doctor` and the setup wizard wait for the sum of them.
        // Results are collected in catalog order, so the outcome does not depend on timing.
        let catalog = tool_catalog();
        let tools = std::thread::scope(|scope| {
            let handles: Vec<_> = catalog
                .iter()
                .map(|entry| {
                    let (dw, os, pms) = (
                        dw_local.as_deref(),
                        os.as_str(),
                        package_managers.as_slice(),
                    );
                    let idx: &PathIndex = &path_index;
                    scope.spawn(move || probe_entry(entry, dw, idx, probe_versions, os, pms))
                })
                .collect();
            handles
                .into_iter()
                .zip(catalog)
                .map(|(handle, entry)| {
                    // A panicking probe must not take the scan down, and re-running the
                    // same code would only panic again: report the tool as not found.
                    handle
                        .join()
                        .unwrap_or_else(|_| build_status(entry, None, None, &os, &package_managers))
                })
                .collect()
        });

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
        tool_catalog().iter().find(|e| e.id == id).map(|e| {
            probe_entry(
                e,
                dw_local.as_deref(),
                &PathIndex::from_env(),
                true,
                &self.os,
                &self.package_managers,
            )
        })
    }

    /// Refresh detected package managers from scratch (e.g. after installing `cargo`,
    /// `node`, or `python` during interactive setup so downstream recipes unlock immediately).
    pub fn refresh_package_managers(&mut self) {
        invalidate_detection_cache();
        self.package_managers = detect_package_managers();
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
    ]
}

/// Snapshot of the executables reachable through `PATH`, built by listing each directory
/// once. Looking a missing binary up with `which` stats every directory times every
/// `PATHEXT` suffix (about 0.1 s on a long Windows `PATH`) and a scan asks for well over a
/// hundred names, so lookups are answered from this snapshot instead.
///
/// On Windows the snapshot resolves names itself with the shell's rules (first `PATH`
/// directory wins, then `PATHEXT` order, case-insensitive). Elsewhere it only rules out
/// names no directory contains and leaves real hits to `which`.
#[derive(Debug, Default)]
struct PathIndex {
    /// Windows: lowercase `name.ext` and bare `name` -> resolved executable.
    resolved: HashMap<String, PathBuf>,
    /// Other systems: lowercase name of every file present in a `PATH` directory
    /// (lowercase because macOS file systems are usually case-insensitive).
    names: HashSet<String>,
    /// A `PATH` directory exists but could not be listed, so the snapshot may be missing
    /// names: misses are then double-checked with `which`.
    incomplete: bool,
    /// Built with the Windows rules (`resolved`) rather than the Unix ones (`names`).
    windows: bool,
}

impl PathIndex {
    fn from_env() -> Self {
        let pathext = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_owned());
        Self::from_dirs(
            std::env::var_os("PATH")
                .iter()
                .flat_map(std::env::split_paths),
            &pathext,
            cfg!(windows),
        )
    }

    fn from_dirs(dirs: impl Iterator<Item = PathBuf>, pathext: &str, windows: bool) -> Self {
        let exts: Vec<String> = pathext
            .split(';')
            .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|e| !e.is_empty())
            .collect();
        let mut index = Self {
            windows,
            ..Self::default()
        };
        for dir in dirs {
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(err) => {
                    if err.kind() != std::io::ErrorKind::NotFound {
                        index.incomplete = true;
                    }
                    continue;
                }
            };
            // Best `PATHEXT` rank seen in this directory for each bare name.
            let mut by_stem: HashMap<String, (usize, PathBuf)> = HashMap::new();
            for entry in entries.flatten() {
                let file_name = entry.file_name();
                let Some(name) = file_name.to_str() else {
                    continue;
                };
                if !windows {
                    index.names.insert(name.to_lowercase());
                    continue;
                }
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                let lower = name.to_ascii_lowercase();
                let Some((stem, ext)) = lower.rsplit_once('.') else {
                    continue;
                };
                let Some(rank) = exts.iter().position(|e| e == ext) else {
                    continue;
                };
                let path = dir.join(name);
                if is_store_python_stub(&path) {
                    // Not Python: a placeholder that only advertises the Store page.
                    continue;
                }
                match by_stem.get(stem) {
                    Some((best, _)) if *best <= rank => {}
                    _ => {
                        by_stem.insert(stem.to_owned(), (rank, path.clone()));
                    }
                }
                index.resolved.entry(lower).or_insert(path);
            }
            // Earlier `PATH` directories win over later ones.
            for (stem, (_, path)) in by_stem {
                index.resolved.entry(stem).or_insert(path);
            }
        }
        index
    }

    /// Resolve `bin` the way the shell would, or `None` when it is not on `PATH`.
    fn which(&self, bin: &str) -> Option<PathBuf> {
        // Anything with a separator is a path, not a name: let `which` decide.
        if bin.contains(['/', '\\']) {
            return which::which(bin).ok();
        }
        let found = if self.windows {
            self.resolved.get(&bin.to_ascii_lowercase()).cloned()
        } else if self.names.contains(&bin.to_lowercase()) {
            which::which(bin).ok()
        } else {
            None
        };
        found.or_else(|| {
            self.incomplete
                .then(|| which::which(bin).ok())
                .flatten()
                .filter(|p| !is_store_python_stub(p))
        })
    }
}

/// How long a shared `PATH` snapshot may be reused by [`find_on_path`].
const PATH_SNAPSHOT_TTL: Duration = Duration::from_secs(2);

static PATH_SNAPSHOT: Mutex<Option<(Instant, Arc<PathIndex>)>> = Mutex::new(None);

fn store_path_snapshot(index: &Arc<PathIndex>) {
    if let Ok(mut guard) = PATH_SNAPSHOT.lock() {
        *guard = Some((Instant::now(), Arc::clone(index)));
    }
}

/// Drop-in for `which::which(bin).ok()` for callers that look up many names in a row
/// (integration discovery): they share one `PATH` snapshot for up to two seconds instead
/// of each paying for a full `PATH` walk. [`invalidate_detection_cache`] drops it.
#[must_use]
pub fn find_on_path(bin: &str) -> Option<PathBuf> {
    let cached = PATH_SNAPSHOT.lock().ok().and_then(|guard| {
        guard
            .as_ref()
            .filter(|(at, _)| at.elapsed() < PATH_SNAPSHOT_TTL)
            .map(|(_, index)| Arc::clone(index))
    });
    let index = cached.unwrap_or_else(|| {
        let fresh = Arc::new(PathIndex::from_env());
        store_path_snapshot(&fresh);
        fresh
    });
    index.which(bin)
}

fn probe_entry(
    entry: &ToolCatalogEntry,
    dw_local: Option<&Path>,
    path_index: &PathIndex,
    probe_versions: bool,
    os: &str,
    package_managers: &[PackageManager],
) -> ToolProbeStatus {
    let installed_path = resolve_tool_path(entry, dw_local, path_index);
    let installed_version = if probe_versions {
        installed_path
            .as_deref()
            .and_then(|p| probe_tool_version(p, entry.version_args))
    } else {
        None
    };
    let (installed_path, installed_version) = prefer_new_enough_copy(
        installed_path,
        installed_version,
        entry.min_version,
        || registered_tool_paths(entry),
        |p| probe_tool_version(p, entry.version_args),
    );
    build_status(
        entry,
        installed_path,
        installed_version,
        os,
        package_managers,
    )
}

/// Several copies can be registered (say Blender 3.6 and 5.3 in two custom folders) and
/// the first one found may be too old. When `found` is below `min_version`, every other
/// copy from `candidates` is asked its version with `probe` and the newest one that is
/// new enough wins (the earliest on a tie). With none new enough, or nothing to compare,
/// `found` is kept as is and is then reported as outdated.
fn prefer_new_enough_copy(
    found: Option<PathBuf>,
    found_version: Option<String>,
    min_version: Option<&str>,
    candidates: impl FnOnce() -> Vec<PathBuf>,
    probe: impl Fn(&Path) -> Option<String>,
) -> (Option<PathBuf>, Option<String>) {
    let (Some(min), Some(version)) = (min_version, found_version.as_deref()) else {
        return (found, found_version);
    };
    if semver_ge(version, min) {
        return (found, found_version);
    }
    let best = candidates()
        .into_iter()
        .filter(|p| Some(p) != found.as_ref())
        .filter_map(|p| probe(&p).map(|v| (p, v)))
        .filter(|(_, v)| semver_ge(v, min))
        .reduce(|best, cand| {
            if semver_ge(&best.1, &cand.1) {
                best
            } else {
                cand
            }
        });
    match best {
        Some((path, version)) => (Some(path), Some(version)),
        None => (found, found_version),
    }
}

fn build_status(
    entry: &ToolCatalogEntry,
    installed_path: Option<PathBuf>,
    installed_version: Option<String>,
    os: &str,
    package_managers: &[PackageManager],
) -> ToolProbeStatus {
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

/// True when `dir` is a per-user `...\Microsoft\WindowsApps` folder, where Windows keeps
/// the execution aliases of MSIX / Store packages.
fn is_windows_apps_dir(dir: &Path) -> bool {
    let mut parts = dir
        .components()
        .rev()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase());
    parts.next().as_deref() == Some("windowsapps") && parts.next().as_deref() == Some("microsoft")
}

/// Windows ships `python.exe` / `python3.exe` placeholders in `WindowsApps` that only
/// print "Python was not found" and point at the Store. They become real aliases once a
/// Store Python is installed, which also creates a `PythonSoftwareFoundation.Python*`
/// folder next to them: without that folder the file is not Python.
fn is_store_python_stub(p: &Path) -> bool {
    if !cfg!(windows) {
        return false;
    }
    let is_python = p
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().starts_with("python"));
    let Some(dir) = p.parent().filter(|d| is_python && is_windows_apps_dir(d)) else {
        return false;
    };
    let store_python_installed = std::fs::read_dir(dir).is_ok_and(|rd| {
        rd.flatten().any(|e| {
            e.file_name()
                .to_string_lossy()
                .to_ascii_lowercase()
                .starts_with("pythonsoftwarefoundation.python")
        })
    });
    !store_python_installed
}

/// An MSIX *app execution alias*: a reparse point directly inside `WindowsApps` that
/// `Path::is_file` cannot follow although the shell launches it fine.
#[cfg(windows)]
fn is_app_execution_alias(p: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    p.parent().is_some_and(is_windows_apps_dir)
        && std::fs::symlink_metadata(p)
            .is_ok_and(|m| !m.is_dir() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

#[cfg(not(windows))]
fn is_app_execution_alias(_p: &Path) -> bool {
    false
}

/// True for an existing regular file (a link must resolve to one) and for a Windows app
/// execution alias; never for the Store's Python placeholder.
fn is_launchable_file(p: &Path) -> bool {
    !is_store_python_stub(p) && (p.is_file() || is_app_execution_alias(p))
}

/// Every copy of the tool that Windows has registered in an install folder, in registry
/// order. Empty on other systems and for tools without a known in-folder layout.
fn registered_tool_paths(entry: &ToolCatalogEntry) -> Vec<PathBuf> {
    let rel_paths = windows_install_rel_paths(entry.id);
    if !cfg!(windows) || rel_paths.is_empty() {
        return Vec::new();
    }
    let index = windows_install_index();
    let mut out: Vec<PathBuf> = Vec::new();
    for root in &index.roots {
        for rel in rel_paths {
            let cand = root.join(rel);
            if is_launchable_file(&cand) && !out.contains(&cand) {
                out.push(cand);
            }
        }
    }
    out
}

/// Deep cross-platform path resolution: checks `PATH` first, then OS-standard
/// application/SDK install paths (Android SDK, Blender, Unity Hub/Editor, Godot,
/// Ghidra, RenderDoc, LLVM, Wireshark, radare2, Homebrew, Cargo, Scoop,
/// .NET tools, uv/npm global bins, local Driftwatch).
fn resolve_tool_path(
    entry: &ToolCatalogEntry,
    dw_local: Option<&Path>,
    path_index: &PathIndex,
) -> Option<PathBuf> {
    if let Some(found) = entry
        .binaries
        .iter()
        .find_map(|b| path_index.which(b).filter(|p| !is_store_python_stub(p)))
    {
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
                    extra_paths
                        .push(h.join(r"scoop\apps\ghidra\current\support\analyzeHeadless.bat"));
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
                extra_paths.push(h.join("scoop").join("shims").join(format!("{bin}.cmd")));
                extra_paths.push(h.join("scoop").join("shims").join(format!("{bin}.bat")));
                extra_paths.push(h.join("go").join("bin").join(format!("{bin}.exe")));
                extra_paths.push(h.join(".local").join("bin").join(format!("{bin}.exe")));
                extra_paths.push(h.join(".dotnet").join("tools").join(format!("{bin}.exe")));
            }
        }
        let choco_bin = PathBuf::from(r"C:\ProgramData\chocolatey\bin");
        for bin in entry.binaries {
            extra_paths.push(choco_bin.join(format!("{bin}.exe")));
            extra_paths.push(choco_bin.join(format!("{bin}.cmd")));
            extra_paths.push(choco_bin.join(format!("{bin}.bat")));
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
                extra_paths.push(
                    h.join("scoop")
                        .join("apps")
                        .join(app)
                        .join("current")
                        .join(format!("{bin}.exe")),
                );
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
                extra_paths.push(PathBuf::from(
                    "/Applications/Godot.app/Contents/MacOS/Godot",
                ));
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
            "craft-launcher" if cfg!(windows) => {
                if let Some(la) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
                    for bin in entry.binaries {
                        extra_paths.push(la.join("ArtCraft").join(format!("{bin}.exe")));
                        extra_paths.push(la.join("craft-launcher").join(format!("{bin}.exe")));
                    }
                }
            }
            "craft-anything" | "indd-utils" => {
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
        let entries: Vec<PathBuf> = std::fs::read_dir(dir)
            .ok()?
            .flatten()
            .map(|e| e.path())
            .collect();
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
    pkgs.into_iter()
        .rev()
        .find_map(|p| find_exe(&p, exe_prefix, 2))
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
        "radare2" => &[r"bin\r2.exe"],
        _ => &[],
    }
}

/// What Windows itself records about installed software, read from the registry.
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

/// Forget the cached registry and `PATH` snapshots so the next probe sees freshly
/// installed software.
pub fn invalidate_detection_cache() {
    if let Ok(mut guard) = WINDOWS_INDEX.lock() {
        *guard = None;
    }
    if let Ok(mut guard) = PATH_SNAPSHOT.lock() {
        *guard = None;
    }
}

fn windows_install_index() -> Arc<WindowsInstallIndex> {
    let Ok(mut guard) = WINDOWS_INDEX.lock() else {
        return Arc::new(read_windows_install_index());
    };
    Arc::clone(guard.get_or_insert_with(|| Arc::new(read_windows_install_index())))
}

#[cfg(not(windows))]
fn read_windows_install_index() -> WindowsInstallIndex {
    WindowsInstallIndex::default()
}

/// Read the index with the registry API: values come back as UTF-16, so folders with
/// accented or other non-ASCII names survive (console tools answer in the OEM code page).
#[cfg(windows)]
fn read_windows_install_index() -> WindowsInstallIndex {
    use windows_registry::{CURRENT_USER, LOCAL_MACHINE};

    const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    const UNINSTALL_32: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";
    const APP_PATHS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";

    // `REG_EXPAND_SZ` data keeps its `%ProgramFiles%`-style references: expand them.
    let clean = |raw: &str| expand_percent_vars(raw.trim().trim_matches('"'));
    let mut index = WindowsInstallIndex::default();

    for (hive, path) in [
        (LOCAL_MACHINE, UNINSTALL),
        (LOCAL_MACHINE, UNINSTALL_32),
        (CURRENT_USER, UNINSTALL),
    ] {
        let Ok(key) = hive.open(path) else {
            continue;
        };
        let Ok(subkeys) = key.keys() else {
            continue;
        };
        for name in subkeys {
            let Ok(app) = key.open(&name) else {
                continue;
            };
            let location = app
                .get_string("InstallLocation")
                .ok()
                .map(|v| PathBuf::from(clean(&v)));
            let icon_dir = app
                .get_string("DisplayIcon")
                .ok()
                .and_then(|v| display_icon_dir(&expand_percent_vars(&v)));
            for root in [location, icon_dir].into_iter().flatten() {
                if !root.as_os_str().is_empty() && !index.roots.contains(&root) {
                    index.roots.push(root);
                }
            }
        }
    }

    for hive in [LOCAL_MACHINE, CURRENT_USER] {
        let Ok(key) = hive.open(APP_PATHS) else {
            continue;
        };
        let Ok(subkeys) = key.keys() else {
            continue;
        };
        for name in subkeys {
            // The default value of `App Paths\<name>.exe` is the executable itself.
            if let Ok(exe) = key.open(&name).and_then(|k| k.get_string("")) {
                let exe = clean(&exe);
                if !exe.is_empty() {
                    index
                        .app_paths
                        .push((name.to_ascii_lowercase(), PathBuf::from(exe)));
                }
            }
        }
    }

    let machine_env =
        LOCAL_MACHINE.open(r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment");
    let user_env = CURRENT_USER.open("Environment");
    for value in [machine_env, user_env]
        .into_iter()
        .filter_map(|key| key.and_then(|k| k.get_string("Path")).ok())
    {
        for dir in value.split(';').map(str::trim).filter(|d| !d.is_empty()) {
            let dir = PathBuf::from(clean(dir));
            if !index.path_dirs.contains(&dir) {
                index.path_dirs.push(dir);
            }
        }
    }
    index
}

/// Folder of a `DisplayIcon` value: `"C:\App\app.exe",0`, `C:\App\app.exe,-101` or a
/// bare path (which may itself contain commas). Windows paths only: elsewhere `\` is not
/// a separator.
#[cfg(windows)]
fn display_icon_dir(value: &str) -> Option<PathBuf> {
    let value = value.trim();
    let file = if let Some(rest) = value.strip_prefix('"') {
        rest.split('"').next().unwrap_or(rest)
    } else {
        match value.rsplit_once(',') {
            Some((file, idx))
                if !idx.trim().is_empty()
                    && idx
                        .trim()
                        .trim_start_matches('-')
                        .chars()
                        .all(|c| c.is_ascii_digit()) =>
            {
                file
            }
            _ => value,
        }
    };
    let dir = Path::new(file.trim()).parent()?;
    (!dir.as_os_str().is_empty()).then(|| dir.to_path_buf())
}

/// Expand `%NAME%` references from the process environment (unknown names are kept).
#[cfg(any(windows, test))]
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

/// Upper bound for one `--version` call. A tool that has not answered by then keeps its
/// "installed, version unknown" status instead of blocking the whole scan.
const VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(15);

/// Kill `child` together with everything it started. Launchers such as `.cmd` shims hand
/// the work to `node`, `java` or `python`; killing only the launcher would leave those
/// running.
fn kill_process_tree(child: &mut std::process::Child) {
    if cfg!(windows) {
        let _ = Command::new("taskkill")
            .args(["/PID", &child.id().to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Run `binary args` with no stdin and return stdout + stderr, or `None` when it cannot
/// be started or is still running after `timeout` (its whole process tree is then killed).
fn run_with_timeout(binary: &Path, args: &[&str], timeout: Duration) -> Option<String> {
    type Shared = Arc<Mutex<Vec<u8>>>;

    /// Collect a pipe into a shared buffer as data arrives; the receiver fires at EOF.
    fn drain(pipe: Option<impl Read + Send + 'static>) -> (Shared, std::sync::mpsc::Receiver<()>) {
        let buf: Shared = Arc::new(Mutex::new(Vec::new()));
        let (tx, rx) = std::sync::mpsc::channel();
        if let Some(mut pipe) = pipe {
            let sink = Arc::clone(&buf);
            // Detached on purpose: a process that outlives its launcher can keep the pipe
            // open, and the scan must not wait for it.
            std::thread::spawn(move || {
                let mut chunk = [0_u8; 4096];
                loop {
                    match pipe.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if let Ok(mut guard) = sink.lock() {
                                guard.extend_from_slice(&chunk[..n]);
                            }
                        }
                    }
                }
                let _ = tx.send(());
            });
        }
        (buf, rx)
    }

    let mut child = Command::new(binary)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let (stdout, stdout_done) = drain(child.stdout.take());
    let (stderr, stderr_done) = drain(child.stderr.take());

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(15)),
            _ => {
                kill_process_tree(&mut child);
                return None;
            }
        }
    }
    // The process is gone. Normally both pipes are at EOF already; if something it started
    // still holds one open, wait briefly (once, for both) and use what has been written.
    let grace_end = Instant::now() + Duration::from_secs(2);
    for done in [stdout_done, stderr_done] {
        let _ = done.recv_timeout(grace_end.saturating_duration_since(Instant::now()));
    }
    let take = |buf: &Shared| buf.lock().map(|g| g.clone()).unwrap_or_default();
    Some(format!(
        "{}\n{}",
        String::from_utf8_lossy(&take(&stdout)),
        String::from_utf8_lossy(&take(&stderr))
    ))
}

/// Extract the first `X.Y` or `X.Y.Z` semantic version emitted by `binary version_args`.
fn probe_tool_version(binary: &Path, args: &[&str]) -> Option<String> {
    if args.is_empty() {
        return None;
    }
    let combined = run_with_timeout(binary, args, VERSION_PROBE_TIMEOUT)?;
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
    detect_package_managers_in(&PathIndex::from_env())
}

fn detect_package_managers_in(path_index: &PathIndex) -> Vec<PackageManager> {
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
        .filter(|pm| path_index.which(pm.binary()).is_some() || find_non_path_pm(*pm))
        .collect()
}

/// Detect package managers installed in standard OS locations or persisted Windows `Path`
/// directories even before the current shell reloads `PATH` (e.g. right after installing
/// `cargo`, `node`, `python`, `scoop`, `choco`, or `uv` during `reforge setup`).
fn find_non_path_pm(pm: PackageManager) -> bool {
    let bin = pm.binary();
    let home = dirs::home_dir();
    let mut candidates = Vec::new();
    if cfg!(windows) {
        let idx = windows_install_index();
        for dir in &idx.path_dirs {
            for ext in ["exe", "cmd", "bat"] {
                candidates.push(dir.join(format!("{bin}.{ext}")));
            }
        }
        if let Some(ref h) = home {
            match pm {
                PackageManager::Cargo => candidates.push(h.join(r".cargo\bin\cargo.exe")),
                PackageManager::Scoop => {
                    candidates.push(h.join(r"scoop\shims\scoop.cmd"));
                    candidates.push(h.join(r"scoop\shims\scoop.ps1"));
                }
                PackageManager::Uv => {
                    candidates.push(h.join(r".local\bin\uv.exe"));
                    candidates.push(h.join(r".cargo\bin\uv.exe"));
                }
                PackageManager::Pnpm => {
                    if let Some(la) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
                        candidates.push(la.join(r"pnpm\pnpm.exe"));
                        candidates.push(la.join(r"pnpm\pnpm.cmd"));
                    }
                }
                _ => {}
            }
        }
        match pm {
            PackageManager::Choco => {
                candidates.push(PathBuf::from(r"C:\ProgramData\chocolatey\bin\choco.exe"));
            }
            PackageManager::Npm => {
                candidates.push(PathBuf::from(r"C:\Program Files\nodejs\npm.cmd"));
            }
            PackageManager::Dotnet => {
                candidates.push(PathBuf::from(r"C:\Program Files\dotnet\dotnet.exe"));
            }
            PackageManager::Winget => {
                if let Some(la) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
                    candidates.push(la.join(r"Microsoft\WindowsApps\winget.exe"));
                }
            }
            _ => {}
        }
    } else {
        if let Some(ref h) = home {
            match pm {
                PackageManager::Cargo => candidates.push(h.join(".cargo/bin/cargo")),
                PackageManager::Uv => {
                    candidates.push(h.join(".local/bin/uv"));
                    candidates.push(h.join(".cargo/bin/uv"));
                }
                PackageManager::Pnpm => {
                    candidates.push(h.join(".local/share/pnpm/pnpm"));
                    candidates.push(h.join(".local/bin/pnpm"));
                }
                PackageManager::Pip => candidates.push(h.join(".local/bin/pip")),
                _ => {}
            }
        }
        if pm == PackageManager::Brew {
            candidates.push(PathBuf::from("/opt/homebrew/bin/brew"));
            candidates.push(PathBuf::from("/usr/local/bin/brew"));
            candidates.push(PathBuf::from("/home/linuxbrew/.linuxbrew/bin/brew"));
        }
    }
    candidates.iter().any(|p| is_launchable_file(p))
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
pub fn resolve_install_command(tool_id: &str, os: &str, pms: &[PackageManager]) -> Option<String> {
    let has = |pm: PackageManager| pms.contains(&pm);

    // Universal language / cross-platform tool installers
    match tool_id {
        "cargo-audit" if has(PackageManager::Cargo) => {
            return Some("cargo install cargo-audit".to_owned());
        }
        "asar" if has(PackageManager::Npm) => {
            return Some("npm install -g @electron/asar".to_owned());
        }
        "asar" if has(PackageManager::Pnpm) => {
            return Some("pnpm add -g @electron/asar".to_owned());
        }
        "ilspycmd" if has(PackageManager::Dotnet) => {
            return Some("dotnet tool install -g ilspycmd".to_owned());
        }
        "playwright" if has(PackageManager::Npm) => {
            return Some("npm install -g playwright && npx playwright install chromium".to_owned());
        }
        "playwright" if has(PackageManager::Pnpm) => {
            return Some(
                "pnpm add -g playwright && pnpm dlx playwright install chromium".to_owned(),
            );
        }
        "driftwatch" if has(PackageManager::Npm) => {
            let clone = clone_once("https://github.com/atrisorb/driftwatch", ".driftwatch", os);
            let dir = home_dir_arg(".driftwatch", os);
            return Some(format!("{clone} && npm --prefix {dir} install"));
        }
        "driftwatch" if has(PackageManager::Pnpm) => {
            let clone = clone_once("https://github.com/atrisorb/driftwatch", ".driftwatch", os);
            let dir = home_dir_arg(".driftwatch", os);
            return Some(format!("{clone} && pnpm --dir {dir} install"));
        }
        "craft-launcher" if has(PackageManager::Cargo) => {
            return Some(
                "cargo install --git https://github.com/storytold/craft-launcher --locked"
                    .to_owned(),
            );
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
            return Some(
                "cargo install --git https://github.com/storytold/indd-utils --locked".to_owned(),
            );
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
                found = match tool_id {
                    // `main` bucket packages (available on every Scoop installation).
                    "rg" => Some("scoop install ripgrep".to_owned()),
                    "jq" => Some("scoop install jq".to_owned()),
                    "fd" => Some("scoop install fd".to_owned()),
                    "cargo" => Some("scoop install rustup".to_owned()),
                    "go" => Some("scoop install go".to_owned()),
                    "node" => Some("scoop install nodejs-lts".to_owned()),
                    "radare2" => Some("scoop install radare2".to_owned()),
                    "apktool" => Some("scoop install apktool".to_owned()),
                    "adb" => Some("scoop install adb".to_owned()),
                    "scrcpy" => Some("scoop install scrcpy".to_owned()),
                    "ffmpeg" => Some("scoop install ffmpeg".to_owned()),
                    "sqlite3" => Some("scoop install sqlite".to_owned()),
                    "llvm-objdump" => Some("scoop install llvm".to_owned()),
                    "python" => Some("scoop install python".to_owned()),
                    "qemu" => Some("scoop install qemu".to_owned()),
                    // `extras` bucket packages: self-register the bucket for fresh Scoop hosts.
                    "jadx" => Some("scoop bucket add extras; scoop install extras/jadx".to_owned()),
                    "mitmproxy" => {
                        Some("scoop bucket add extras; scoop install extras/mitmproxy".to_owned())
                    }
                    "godot" => {
                        Some("scoop bucket add extras; scoop install extras/godot".to_owned())
                    }
                    "blender" => {
                        Some("scoop bucket add extras; scoop install extras/blender".to_owned())
                    }
                    "wabt" => Some("scoop bucket add extras; scoop install extras/wabt".to_owned()),
                    "ghidra" => {
                        Some("scoop bucket add extras; scoop install extras/ghidra".to_owned())
                    }
                    "tshark" => {
                        Some("scoop bucket add extras; scoop install extras/wireshark".to_owned())
                    }
                    "renderdoc" => {
                        Some("scoop bucket add extras; scoop install extras/renderdoc".to_owned())
                    }
                    "retroarch" => {
                        Some("scoop bucket add extras; scoop install extras/retroarch".to_owned())
                    }
                    // Official third-party bucket for blacktop/ipsw.
                    "ipsw" => Some(
                        "scoop bucket add blacktop https://github.com/blacktop/scoop-bucket.git; scoop install blacktop/ipsw"
                            .to_owned(),
                    ),
                    _ => None,
                };
            }
            if found.is_none() && has(PackageManager::Choco) {
                let pkg = match tool_id {
                    "rg" => Some("ripgrep"),
                    "jq" => Some("jq"),
                    "fd" => Some("fd"),
                    "cargo" => Some("rustup.install"),
                    "go" => Some("golang"),
                    "node" => Some("nodejs-lts"),
                    "python" => Some("python"),
                    "radare2" => Some("radare2"),
                    "llvm-objdump" => Some("llvm"),
                    "jadx" => Some("jadx"),
                    "apktool" => Some("apktool"),
                    "ghidra" => Some("ghidra"),
                    "adb" => Some("adb"),
                    "scrcpy" => Some("scrcpy"),
                    "mitmproxy" => Some("mitmproxy"),
                    "godot" => Some("godot"),
                    "blender" => Some("blender"),
                    "renderdoc" => Some("renderdoc"),
                    "ffmpeg" => Some("ffmpeg"),
                    "qemu" => Some("qemu"),
                    "retroarch" => Some("retroarch"),
                    "sqlite3" => Some("sqlite"),
                    "tshark" => Some("wireshark"),
                    _ => None,
                };
                if let Some(name) = pkg {
                    found = Some(format!("choco install {name} -y"));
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
                // Homebrew on Linux has formulae only: casks are macOS apps.
                found = resolve_install_command(tool_id, "macos", &[PackageManager::Brew])
                    .filter(|recipe| !recipe.contains("--cask"));
            }
            found
        }
    };

    if os_recipe.is_some() {
        return os_recipe;
    }

    // Cross-platform language fallbacks when no system package manager matched.
    match tool_id {
        "binwalk" if has(PackageManager::Cargo) => {
            return Some("cargo install binwalk".to_owned());
        }
        "rg" if has(PackageManager::Cargo) => {
            return Some("cargo install ripgrep".to_owned());
        }
        "fd" if has(PackageManager::Cargo) => {
            return Some("cargo install fd-find".to_owned());
        }
        "mitmproxy" if has(PackageManager::Pip) => {
            return Some("pip install mitmproxy".to_owned());
        }
        _ => {}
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

    #[cfg(windows)]
    #[test]
    fn display_icon_values_yield_their_folder() {
        let dir = |v: &str| display_icon_dir(v);
        assert_eq!(dir(r"C:\App\app.exe,0"), Some(PathBuf::from(r"C:\App")));
        assert_eq!(dir(r"C:\App\app.exe,-101"), Some(PathBuf::from(r"C:\App")));
        assert_eq!(dir(r#""C:\a,b\app.exe",0"#), Some(PathBuf::from(r"C:\a,b")));
        assert_eq!(dir(r"C:\a,b\app.exe"), Some(PathBuf::from(r"C:\a,b")));
        assert_eq!(
            dir(r"  C:\Program Files\qemu\qemu-uninstall.exe "),
            Some(PathBuf::from(r"C:\Program Files\qemu"))
        );
        assert_eq!(dir("app.ico"), None);
        assert_eq!(dir(""), None);
    }

    #[test]
    fn store_python_placeholder_and_dangling_links_are_not_tools() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let apps = tmp.path().join("Microsoft").join("WindowsApps");
        std::fs::create_dir_all(&apps).expect("mkdir");
        assert!(is_windows_apps_dir(&apps));
        assert!(!is_windows_apps_dir(tmp.path()));

        let python = apps.join("python3.exe");
        let other = apps.join("unityhub.exe");
        std::fs::write(&python, b"").expect("write");
        std::fs::write(&other, b"").expect("write");
        // Missing files and directories are never launchable.
        assert!(!is_launchable_file(&apps.join("gone.exe")));
        assert!(!is_launchable_file(&apps));
        assert!(is_launchable_file(&other));
        if cfg!(windows) {
            // No Store Python package folder next to it: a placeholder, not Python.
            assert!(is_store_python_stub(&python));
            assert!(!is_launchable_file(&python));
            let idx = PathIndex::from_dirs([apps.clone()].into_iter(), ".EXE", true);
            assert_eq!(idx.resolved.get("python3"), None);
            assert_eq!(idx.resolved.get("unityhub"), Some(&other));

            std::fs::create_dir_all(
                apps.join("PythonSoftwareFoundation.Python.3.14_qbz5n2kfra8p0"),
            )
            .expect("mkdir");
            assert!(!is_store_python_stub(&python));
            assert!(is_launchable_file(&python));
        }
        // A python.exe anywhere else is never treated as the placeholder.
        let real = tmp.path().join("python.exe");
        std::fs::write(&real, b"").expect("write");
        assert!(!is_store_python_stub(&real));
    }

    #[test]
    fn run_with_timeout_returns_output_and_kills_slow_processes() {
        let cargo = which::which("cargo").expect("cargo on PATH");
        let out = run_with_timeout(&cargo, &["--version"], Duration::from_secs(60))
            .expect("cargo --version answers");
        assert!(out.contains("cargo "));
        assert!(probe_tool_version(&cargo, &["--version"]).is_some());

        // A process that outlives the timeout is killed and reported as "no answer".
        let (bin, args): (&str, &[&str]) = if cfg!(windows) {
            ("ping", &["-n", "30", "127.0.0.1"])
        } else {
            ("sleep", &["30"])
        };
        let slow = which::which(bin).expect("slow helper on PATH");
        let started = Instant::now();
        assert_eq!(
            run_with_timeout(&slow, args, Duration::from_millis(300)),
            None
        );
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(
            run_with_timeout(Path::new("no-such-binary-42"), &[], Duration::from_secs(1)),
            None
        );
    }

    #[test]
    fn scans_list_every_catalog_tool_in_catalog_order() {
        let env = EnvironmentProbe::scan(PathBuf::from("."));
        let ids: Vec<&str> = env.tools.iter().map(|t| t.id.as_str()).collect();
        let expected: Vec<&str> = tool_catalog().iter().map(|e| e.id).collect();
        assert_eq!(ids, expected);
    }

    /// Same file, ignoring the letter case Windows does not care about.
    fn same_path(a: Option<PathBuf>, b: Option<PathBuf>) -> bool {
        let norm = |p: Option<PathBuf>| {
            p.map(|p| {
                let s = p.to_string_lossy().replace('/', "\\");
                if cfg!(windows) {
                    s.to_ascii_lowercase()
                } else {
                    s
                }
            })
        };
        norm(a) == norm(b)
    }

    #[test]
    fn path_index_agrees_with_which() {
        let idx = PathIndex::from_env();
        assert!(idx.which("cargo").is_some());
        assert!(same_path(idx.which("cargo"), which::which("cargo").ok()));
        assert_eq!(idx.which("definitely-not-a-real-binary-42"), None);
        assert_eq!(find_on_path("definitely-not-a-real-binary-42"), None);
        assert!(same_path(find_on_path("cargo"), which::which("cargo").ok()));
        if cfg!(windows) {
            // Case and extension are irrelevant on Windows, exactly as for `which`.
            assert!(idx.which("CARGO.EXE").is_some());
            assert!(same_path(
                idx.which("CARGO.EXE"),
                which::which("CARGO.EXE").ok()
            ));
        }
        // Every catalog binary and package manager resolves like `which` does.
        let extra = [
            "winget", "scoop", "choco", "brew", "apt", "dnf", "pacman", "cargo", "pnpm", "npm",
            "dotnet", "uv", "pip", "pwsh", "git", "node", "sqlite3",
        ];
        let catalog_bins = tool_catalog()
            .iter()
            .flat_map(|e| e.binaries.iter().copied());
        for bin in catalog_bins.chain(extra) {
            // Like `which`, except that the Store's Python placeholder is skipped.
            let expected = which::which_all(bin)
                .ok()
                .and_then(|mut all| all.find(|p| !is_store_python_stub(p)));
            assert!(
                same_path(idx.which(bin), expected.clone()),
                "{bin}: index={:?} which={expected:?}",
                idx.which(bin)
            );
        }
    }

    #[test]
    fn path_index_follows_path_order_then_pathext_order() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (first, second) = (tmp.path().join("a"), tmp.path().join("b"));
        std::fs::create_dir_all(&first).expect("mkdir");
        std::fs::create_dir_all(&second).expect("mkdir");
        for (dir, name) in [
            (&first, "tool.cmd"),
            (&first, "tool.exe"),
            (&first, "notes.txt"),
            (&first, "plain"),
            (&second, "tool.com"),
            (&second, "other.bat"),
        ] {
            std::fs::write(dir.join(name), b"").expect("write");
        }
        std::fs::create_dir_all(first.join("folder.exe")).expect("mkdir");

        let idx = PathIndex::from_dirs(
            [first.clone(), tmp.path().join("missing"), second.clone()].into_iter(),
            ".COM;.EXE;.BAT;.CMD",
            true,
        );
        let get = |k: &str| idx.resolved.get(k).cloned();
        // First directory wins even though `.com` ranks higher in the second one.
        assert_eq!(get("tool"), Some(first.join("tool.exe")));
        assert_eq!(get("tool.cmd"), Some(first.join("tool.cmd")));
        assert_eq!(get("tool.com"), Some(second.join("tool.com")));
        assert_eq!(get("other"), Some(second.join("other.bat")));
        // Not executables: wrong extension, no extension, a directory.
        assert_eq!(get("notes"), None);
        assert_eq!(get("notes.txt"), None);
        assert_eq!(get("plain"), None);
        assert_eq!(get("folder"), None);
    }

    #[test]
    fn percent_vars_expand_from_the_environment() {
        let home = std::env::var("PATH").expect("PATH is set");
        assert_eq!(expand_percent_vars(r"%PATH%\bin"), format!(r"{home}\bin"));
        assert_eq!(
            expand_percent_vars(r"C:\x\%NO_SUCH_VAR_42%\y"),
            r"C:\x\%NO_SUCH_VAR_42%\y"
        );
        assert_eq!(expand_percent_vars("100%"), "100%");
    }

    #[test]
    fn resolve_install_commands_cover_winget_dnf_godot4_and_python() {
        let win_winget = [PackageManager::Winget];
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
        // Radare2 has no official winget-pkgs ID; must fall through cleanly to Scoop or Choco.
        assert_eq!(
            resolve_install_command("radare2", "windows", &win_winget),
            None
        );
        assert_eq!(
            resolve_install_command(
                "radare2",
                "windows",
                &[PackageManager::Winget, PackageManager::Scoop]
            )
            .as_deref(),
            Some("scoop install radare2")
        );
        assert_eq!(
            resolve_install_command(
                "radare2",
                "windows",
                &[PackageManager::Winget, PackageManager::Choco]
            )
            .as_deref(),
            Some("choco install radare2 -y")
        );
        // Scoop extras & blacktop buckets self-register so fresh Scoop installs succeed.
        assert_eq!(
            resolve_install_command("ghidra", "windows", &[PackageManager::Scoop]).as_deref(),
            Some("scoop bucket add extras; scoop install extras/ghidra")
        );
        assert_eq!(
            resolve_install_command("ipsw", "windows", &[PackageManager::Scoop]).as_deref(),
            Some(
                "scoop bucket add blacktop https://github.com/blacktop/scoop-bucket.git; scoop install blacktop/ipsw"
            )
        );
        assert_eq!(
            resolve_install_command("apktool", "windows", &[PackageManager::Choco]).as_deref(),
            Some("choco install apktool -y")
        );

        // Dolphin: winget only has the dead 5.0 installer, so prefer Scoop / Chocolatey.
        assert_eq!(
            resolve_install_command(
                "dolphin",
                "windows",
                &[
                    PackageManager::Winget,
                    PackageManager::Scoop,
                    PackageManager::Choco
                ]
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

        // Windows npm driftwatch clone uses $HOME (not unexpanded ~), and pnpm works as fallback.
        let dw_win = resolve_install_command("driftwatch", "windows", &[PackageManager::Npm])
            .expect("driftwatch windows recipe");
        assert!(dw_win.contains("$HOME/.driftwatch"));
        assert!(!dw_win.contains("~/.driftwatch"));
        let dw_pnpm = resolve_install_command("driftwatch", "windows", &[PackageManager::Pnpm])
            .expect("driftwatch pnpm recipe");
        assert!(dw_pnpm.contains("pnpm --dir \"$HOME/.driftwatch\" install"));
        assert_eq!(
            resolve_install_command("asar", "linux", &[PackageManager::Pnpm]).as_deref(),
            Some("pnpm add -g @electron/asar")
        );
        assert_eq!(
            resolve_install_command("rg", "linux", &[PackageManager::Cargo]).as_deref(),
            Some("cargo install ripgrep")
        );
        assert_eq!(
            resolve_install_command("mitmproxy", "linux", &[PackageManager::Pip]).as_deref(),
            Some("pip install mitmproxy")
        );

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

    #[test]
    fn macos_and_linux_package_managers_get_their_own_recipes() {
        use PackageManager::{Apt, Brew, Cargo, Dnf, Pacman, Uv};
        let r = |id: &str, os: &str, pms: &[PackageManager]| resolve_install_command(id, os, pms);

        // macOS: Homebrew formulae and casks.
        assert_eq!(
            r("rg", "macos", &[Brew]).as_deref(),
            Some("brew install ripgrep")
        );
        assert_eq!(
            r("blender", "macos", &[Brew]).as_deref(),
            Some("brew install --cask blender")
        );
        assert_eq!(
            r("ipsw", "macos", &[Brew]).as_deref(),
            Some("brew install blacktop/tap/ipsw")
        );
        assert_eq!(r("rg", "macos", &[]), None);
        // Linux package managers are never offered on macOS.
        assert_eq!(r("rg", "macos", &[Apt, Dnf, Pacman]), None);

        // Linux: apt first, then dnf, then pacman, then Linuxbrew.
        assert_eq!(
            r("fd", "linux", &[Apt, Dnf, Pacman]).as_deref(),
            Some("sudo apt-get install -y fd-find")
        );
        assert_eq!(
            r("adb", "linux", &[Dnf, Pacman]).as_deref(),
            Some("sudo dnf install -y android-tools")
        );
        assert_eq!(
            r("qemu", "linux", &[Pacman]).as_deref(),
            Some("sudo pacman -S --needed qemu-full")
        );
        // apt has no rustup package: the next manager that has one answers.
        assert_eq!(
            r("cargo", "linux", &[Apt, Pacman]).as_deref(),
            Some("sudo pacman -S --needed rustup")
        );
        assert_eq!(
            r("rg", "linux", &[Brew]).as_deref(),
            Some("brew install ripgrep")
        );
        // Casks are macOS-only: Linuxbrew gets no recipe for GUI apps.
        assert_eq!(r("blender", "linux", &[Brew]), None);
        assert_eq!(r("ghidra", "linux", &[Brew]), None);
        assert_eq!(
            r("ghidra", "linux", &[Pacman, Brew]).as_deref(),
            Some("sudo pacman -S --needed ghidra")
        );
        // winget / scoop never apply off Windows.
        assert_eq!(
            r(
                "jadx",
                "linux",
                &[PackageManager::Winget, PackageManager::Scoop]
            ),
            None
        );
        // Cross-platform installers win over the system package manager.
        assert_eq!(
            r("python", "linux", &[Apt, Uv]).as_deref(),
            Some("uv python install --default")
        );
        assert_eq!(
            r("binwalk", "linux", &[Cargo]).as_deref(),
            Some("cargo install binwalk")
        );
        assert_eq!(
            r("binwalk", "linux", &[Apt, Cargo]).as_deref(),
            Some("sudo apt-get install -y binwalk")
        );
        // Unix recipes use `~`, never PowerShell's `$HOME` / `2>$null`.
        let dw = r("driftwatch", "macos", &[PackageManager::Npm]).expect("driftwatch macOS recipe");
        assert!(
            dw.contains("~/.driftwatch") && !dw.contains("$HOME") && !dw.contains("$null"),
            "{dw}"
        );
    }

    #[test]
    fn unix_path_index_keeps_lowercase_names_and_defers_hits_to_which() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let bin = tmp.path().join("bin");
        std::fs::create_dir_all(bin.join("SubDir")).expect("mkdir");
        for name in ["Radare2", "ghidra", "notes.txt"] {
            std::fs::write(bin.join(name), b"").expect("write");
        }
        let not_a_dir = tmp.path().join("file-in-path");
        std::fs::write(&not_a_dir, b"").expect("write");

        // Unix rules: every entry name, lowercased; no PATHEXT, nothing resolved here.
        let idx = PathIndex::from_dirs(
            [bin.clone(), tmp.path().join("missing")].into_iter(),
            ".EXE",
            false,
        );
        assert!(!idx.windows && idx.resolved.is_empty());
        let mut names: Vec<&str> = idx.names.iter().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, ["ghidra", "notes.txt", "radare2", "subdir"]);
        // A missing PATH directory is normal and keeps the snapshot complete.
        assert!(!idx.incomplete);
        // Names no directory has are answered without asking `which`.
        assert_eq!(idx.which("definitely-not-a-real-binary-42"), None);
        assert_eq!(
            idx.which("cargo"),
            None,
            "cargo's folder is not in this snapshot"
        );

        // A PATH entry that exists but cannot be listed makes the snapshot incomplete,
        // and then misses fall back to `which` on the real PATH.
        let partial = PathIndex::from_dirs([not_a_dir, bin].into_iter(), "", false);
        assert!(partial.incomplete);
        assert!(same_path(
            partial.which("cargo"),
            which::which("cargo").ok()
        ));
        assert_eq!(partial.which("definitely-not-a-real-binary-42"), None);

        // Hits are confirmed by `which`: build the snapshot from cargo's own folder.
        let cargo = which::which("cargo").expect("cargo on PATH");
        let cargo_dir = cargo.parent().expect("cargo dir").to_path_buf();
        let real = PathIndex::from_dirs([cargo_dir].into_iter(), "", false);
        let file = cargo
            .file_name()
            .and_then(|n| n.to_str())
            .expect("name")
            .to_owned();
        assert!(real.names.contains(&file.to_lowercase()));
        assert!(same_path(real.which(&file), which::which(&file).ok()));
        let upper = file.to_uppercase();
        assert!(same_path(real.which(&upper), which::which(&upper).ok()));
    }

    #[test]
    fn windows_path_index_resolves_without_which() {
        let tmp = tempfile::tempdir().expect("tempdir");
        std::fs::write(tmp.path().join("Tool.EXE"), b"").expect("write");
        let idx = PathIndex::from_dirs([tmp.path().to_path_buf()].into_iter(), ".EXE", true);
        assert!(idx.windows && idx.names.is_empty());
        // Resolved from the snapshot on any host: case and extension do not matter.
        assert_eq!(idx.which("tool"), Some(tmp.path().join("Tool.EXE")));
        assert_eq!(idx.which("TOOL.exe"), Some(tmp.path().join("Tool.EXE")));
        assert_eq!(idx.which("other"), None);
    }

    /// Version probe answering from a fixed table, counting how often it is asked.
    fn table_probe<'a>(
        table: &'a [(&'a str, &'a str)],
        asked: &'a std::cell::Cell<usize>,
    ) -> impl Fn(&Path) -> Option<String> + 'a {
        move |p: &Path| {
            asked.set(asked.get() + 1);
            table
                .iter()
                .find(|(path, _)| Path::new(path) == p)
                .map(|(_, v)| (*v).to_owned())
        }
    }

    #[test]
    fn a_new_enough_registered_copy_replaces_an_outdated_first_hit() {
        let asked = std::cell::Cell::new(0);
        let p = |s: &str| Some(PathBuf::from(s));
        let v = |s: &str| Some(s.to_owned());
        let cands = |list: &[&str]| list.iter().map(PathBuf::from).collect::<Vec<_>>();

        // Old copy found first, newer registered copy second: the newer one wins.
        let table = [("old", "3.6.1"), ("new", "5.3.0")];
        let chosen = prefer_new_enough_copy(
            p("old"),
            v("3.6.1"),
            Some("4.0.0"),
            || cands(&["old", "new"]),
            table_probe(&table, &asked),
        );
        assert_eq!(chosen, (p("new"), v("5.3.0")));
        // The first hit is not asked again.
        assert_eq!(asked.get(), 1);

        // Two copies new enough: the highest version wins, wherever it is listed.
        let table = [("a", "4.1.0"), ("b", "5.3.0"), ("c", "4.5"), ("broken", "")];
        let chosen = prefer_new_enough_copy(
            p("old"),
            v("3.6.1"),
            Some("4.0.0"),
            || cands(&["a", "broken", "b", "c"]),
            table_probe(&table, &asked),
        );
        assert_eq!(chosen, (p("b"), v("5.3.0")));
        // Same version twice: the earliest registered copy is kept.
        let table = [("x", "4.2.0"), ("y", "4.2.0")];
        let chosen = prefer_new_enough_copy(
            p("old"),
            v("1.0"),
            Some("4.0.0"),
            || cands(&["x", "y"]),
            table_probe(&table, &asked),
        );
        assert_eq!(chosen, (p("x"), v("4.2.0")));

        // None new enough (or none answering): the original stays and stays outdated.
        let table = [("x", "3.0.0"), ("y", "2.9")];
        let chosen = prefer_new_enough_copy(
            p("old"),
            v("3.6.1"),
            Some("4.0.0"),
            || cands(&["x", "y", "silent"]),
            table_probe(&table, &asked),
        );
        assert_eq!(chosen, (p("old"), v("3.6.1")));
        let entry = tool_catalog()
            .iter()
            .find(|e| e.min_version.is_some())
            .expect("entry with a minimum");
        let status = build_status(entry, chosen.0, Some("0.0.1".to_owned()), "windows", &[]);
        assert!(status.needs_upgrade() && !status.is_installed());

        // Nothing to look for when the first hit is fine, has no version or no minimum.
        let before = asked.get();
        let never = || -> Vec<PathBuf> { panic!("candidates must not be listed") };
        assert_eq!(
            prefer_new_enough_copy(
                p("ok"),
                v("4.0.0"),
                Some("4.0.0"),
                never,
                table_probe(&[], &asked)
            ),
            (p("ok"), v("4.0.0"))
        );
        assert_eq!(
            prefer_new_enough_copy(
                p("ok"),
                None,
                Some("4.0.0"),
                never,
                table_probe(&[], &asked)
            ),
            (p("ok"), None)
        );
        assert_eq!(
            prefer_new_enough_copy(p("ok"), v("1.0"), None, never, table_probe(&[], &asked)),
            (p("ok"), v("1.0"))
        );
        assert_eq!(
            prefer_new_enough_copy(None, None, Some("4.0.0"), never, table_probe(&[], &asked)),
            (None, None)
        );
        assert_eq!(asked.get(), before);
    }

    /// A tiny executable script in `dir` that prints `Tool <version>` and exits.
    fn version_script(dir: &Path, version: &str) -> PathBuf {
        std::fs::create_dir_all(dir).expect("mkdir");
        if cfg!(windows) {
            let path = dir.join("tool.cmd");
            std::fs::write(&path, format!("@echo Tool {version}\r\n")).expect("write");
            path
        } else {
            let path = dir.join("tool");
            std::fs::write(&path, format!("#!/bin/sh\necho Tool {version}\n")).expect("write");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                    .expect("chmod");
            }
            path
        }
    }

    #[test]
    fn newest_copy_selection_runs_the_real_version_probe() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let old = version_script(&tmp.path().join("old"), "3.6.1");
        let mid = version_script(&tmp.path().join("mid"), "4.2.0");
        let new = version_script(&tmp.path().join("new"), "5.3.0");
        let probe = |p: &Path| probe_tool_version(p, &["--version"]);
        assert_eq!(probe(&old).as_deref(), Some("3.6.1"));

        let first_version = probe(&old);
        let chosen = prefer_new_enough_copy(
            Some(old.clone()),
            first_version.clone(),
            Some("4.0.0"),
            || vec![old.clone(), mid.clone(), new.clone()],
            probe,
        );
        assert_eq!(chosen, (Some(new), Some("5.3.0".to_owned())));

        let chosen = prefer_new_enough_copy(
            Some(old.clone()),
            first_version,
            Some("6.0.0"),
            || vec![mid],
            probe,
        );
        assert_eq!(chosen, (Some(old), Some("3.6.1".to_owned())));
    }

    #[test]
    fn every_catalog_tool_has_an_automatic_recipe_on_equipped_hosts() {
        use PackageManager::*;
        let win_all = [Winget, Scoop, Choco, Cargo, Npm, Dotnet, Uv];
        for entry in tool_catalog() {
            assert!(
                resolve_install_command(entry.id, "windows", &win_all).is_some(),
                "catalog tool `{}` has no automatic Windows recipe",
                entry.id
            );
        }
        // Removed out-of-scope / duplicate tools must no longer appear in the catalog.
        for removed in ["craft-repo-status", "tokencraft", "autocraft", "rizin"] {
            assert!(
                tool_catalog().iter().all(|e| e.id != removed),
                "tool `{removed}` should have been removed from catalog"
            );
        }
        // On macOS and Linux, every non-vendor-installer catalog tool resolves with standard PMs.
        let mac_all = [Brew, Cargo, Npm, Dotnet, Uv];
        let linux_all = [Apt, Dnf, Pacman, Brew, Cargo, Npm, Dotnet, Uv];
        let mac_vendor_only = ["assetripper", "il2cppdumper", "gdre-tools"];
        let linux_vendor_only = [
            "assetripper",
            "il2cppdumper",
            "gdre-tools",
            "android-emulator",
            "unity",
        ];
        for entry in tool_catalog() {
            if !mac_vendor_only.contains(&entry.id) {
                assert!(
                    resolve_install_command(entry.id, "macos", &mac_all).is_some(),
                    "catalog tool `{}` has no automatic macOS recipe",
                    entry.id
                );
            }
            if !linux_vendor_only.contains(&entry.id) {
                assert!(
                    resolve_install_command(entry.id, "linux", &linux_all).is_some(),
                    "catalog tool `{}` has no automatic Linux recipe",
                    entry.id
                );
            }
        }
    }
}
