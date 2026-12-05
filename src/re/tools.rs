//! Cross-platform RE toolchain catalog covering Core CLI, Native Binaries,
//! Mobile (Android & iOS), Emulators, Game Engines & 3D/Asset Tools (Unity,
//! Godot, Unreal, Blender, RenderDoc, FFmpeg), Web/Playwright, ArtCraft Suite,
//! and Driftwatch — with deep non-PATH resolution, semver >= minimum checks,
//! and realistic disk-footprint estimates for preflight storage gating.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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
                let installed_path = resolve_tool_path(entry, dw_local.as_deref());
                let installed_version = if probe_versions {
                    installed_path
                        .as_deref()
                        .and_then(|p| probe_tool_version(p, entry.version_args))
                } else {
                    None
                };
                let version_satisfied = match (&installed_path, entry.min_version, &installed_version) {
                    (None, _, _) => false,
                    (Some(_), None, _) => true,
                    (Some(_), Some(_), None) => true, // Found on disk; don't force reinstall if version unparseable
                    (Some(_), Some(min), Some(found)) => semver_ge(found, min),
                };
                let install_command = resolve_install_command(entry.id, &os, &package_managers);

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
                    install_command,
                }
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
            min_version: Some("1.75.0"),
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
            min_version: Some("1.21.0"),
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
            min_version: Some("18.0.0"),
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
            min_version: Some("3.10.0"),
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
            binaries: &["unity-hub", "Unity Hub", "Unity"],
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
            min_version: Some("3.6.0"),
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
        ToolCatalogEntry {
            id: "tokencraft",
            name: "ArtCraft TokenCraft",
            category: "ArtCraft Suite",
            binaries: &["tokencraft"],
            purpose: "Local ArtCraft multi-provider AI gateway with catalog pricing, quotes, and request tracing",
            fallback: "Direct built-in OpenAI/Anthropic/Gemini/Ollama providers",
            recommended: false,
            estimated_disk_mb: 85,
            min_version: None,
            is_visual: false,
            version_args: &["--version"],
        },
        ToolCatalogEntry {
            id: "autocraft",
            name: "ArtCraft AutoCraft",
            category: "ArtCraft Suite",
            binaries: &["autocraft-server", "autocraft"],
            purpose: "Structured GitHub backlog/PR task harness & single-gate merge pipeline receiving Reforge handoffs",
            fallback: "Built-in Reforge AutoCraft-compatible handoff JSON exporter",
            recommended: false,
            estimated_disk_mb: 110,
            min_version: None,
            is_visual: false,
            version_args: &[],
        },
    ]
}

/// Deep cross-platform path resolution: checks `PATH` first, then OS-standard
/// application/SDK install paths (Android SDK, Blender, Unity Hub, Godot, RenderDoc,
/// Homebrew, Cargo, Scoop, local Driftwatch).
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

    if cfg!(windows) {
        let local_app = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let prog_files = PathBuf::from(r"C:\Program Files");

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
                extra_paths.push(prog_files.join(r"Unity Hub\Unity Hub.exe"));
            }
            "blender" => {
                let bf = prog_files.join("Blender Foundation");
                if let Ok(rd) = std::fs::read_dir(bf) {
                    for e in rd.flatten() {
                        let cand = e.path().join("blender.exe");
                        if cand.is_file() {
                            return Some(cand);
                        }
                    }
                }
            }
            "renderdoc" => {
                extra_paths.push(prog_files.join(r"RenderDoc\renderdoccmd.exe"));
                extra_paths.push(prog_files.join(r"RenderDoc\qrenderdoc.exe"));
            }
            "dolphin" => {
                extra_paths.push(prog_files.join(r"Dolphin\Dolphin.exe"));
            }
            _ => {}
        }
        if let Some(ref h) = home {
            for bin in entry.binaries {
                extra_paths.push(h.join(".cargo").join("bin").join(format!("{bin}.exe")));
                extra_paths.push(h.join("scoop").join("shims").join(format!("{bin}.exe")));
                extra_paths.push(h.join("go").join("bin").join(format!("{bin}.exe")));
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
            "blender" => extra_paths.push(PathBuf::from("/Applications/Blender.app/Contents/MacOS/Blender")),
            "unity" => extra_paths.push(PathBuf::from("/Applications/Unity Hub.app/Contents/MacOS/Unity Hub")),
            "godot" => extra_paths.push(PathBuf::from("/Applications/Godot.app/Contents/MacOS/Godot")),
            "dolphin" => extra_paths.push(PathBuf::from("/Applications/Dolphin.app/Contents/MacOS/Dolphin")),
            _ => {}
        }
        for bin in entry.binaries {
            extra_paths.push(PathBuf::from("/opt/homebrew/bin").join(bin));
            extra_paths.push(PathBuf::from("/usr/local/bin").join(bin));
        }
    } else {
        // Linux / BSD
        if let Some(ref h) = home {
            match entry.id {
                "adb" => extra_paths.push(h.join("Android/Sdk/platform-tools/adb")),
                "android-emulator" => extra_paths.push(h.join("Android/Sdk/emulator/emulator")),
                _ => {}
            }
            for bin in entry.binaries {
                extra_paths.push(h.join(".local/bin").join(bin));
                extra_paths.push(h.join(".cargo/bin").join(bin));
                extra_paths.push(h.join("go/bin").join(bin));
            }
        }
    }

    extra_paths.into_iter().find(|p| p.is_file())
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
    let ver_re = Regex::new(r"([0-9]+\.[0-9]+(?:\.[0-9]+)?)").ok()?;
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
            return Some("git clone https://github.com/atrisorb/driftwatch ~/.driftwatch && npm --prefix ~/.driftwatch install".to_owned());
        }
        "tokencraft" if has(PackageManager::Cargo) => {
            return Some("cargo install --git https://github.com/storytold/tokencraft tokencraft".to_owned());
        }
        "autocraft" if has(PackageManager::Npm) => {
            return Some("git clone https://github.com/storytold/autocraft ~/.autocraft && npm --prefix ~/.autocraft install".to_owned());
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

    match os {
        "windows" => {
            if has(PackageManager::Winget) {
                let pkg = match tool_id {
                    "rg" => Some("BurntSushi.ripgrep.MSVC"),
                    "jq" => Some("jqlang.jq"),
                    "fd" => Some("sharkdp.fd"),
                    "cargo" => Some("Rustlang.Rustup"),
                    "go" => Some("GoLang.Go"),
                    "node" => Some("OpenJS.NodeJS.LTS"),
                    "sqlite3" => Some("SQLite.SQLite"),
                    "tshark" => Some("WiresharkFoundation.Wireshark"),
                    "python" => Some("astral-sh.uv"),
                    "llvm-objdump" => Some("LLVM.LLVM"),
                    "radare2" => Some("Radare.radare2"),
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
                    "android-emulator" => Some("Google.AndroidStudio"),
                    _ => None,
                };
                if let Some(id) = pkg {
                    return Some(format!("winget install --id {id} -e"));
                }
            }
            if has(PackageManager::Scoop) {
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
                    "godot" => Some("godot"),
                    "blender" => Some("blender"),
                    "ffmpeg" => Some("ffmpeg"),
                    "sqlite3" => Some("sqlite"),
                    "wabt" => Some("wabt"),
                    "llvm-objdump" => Some("llvm"),
                    "ghidra" => Some("ghidra"),
                    "python" => Some("uv"),
                    _ => None,
                };
                if let Some(name) = pkg {
                    return Some(format!("scoop install {name}"));
                }
            }
            if tool_id == "binwalk" && has(PackageManager::Cargo) {
                return Some("cargo install binwalk".to_owned());
            }
            None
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
                    "python" => Some("uv"),
                    _ => None,
                };
                if let Some(name) = pkg {
                    return Some(format!("brew install {name}"));
                }
            }
            None
        }
        _ => {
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
                    "blender" => Some("blender"),
                    "godot" => Some("godot3"),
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
                    return Some(format!("sudo apt-get install -y {name}"));
                }
            }
            if has(PackageManager::Pacman) {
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
                    "python" => Some("uv"),
                    _ => None,
                };
                if let Some(name) = pkg {
                    return Some(format!("sudo pacman -S --needed {name}"));
                }
            }
            if has(PackageManager::Brew) {
                return resolve_install_command(tool_id, "macos", pms);
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_handles_major_minor_patch() {
        assert!(semver_ge("1.99.1", "1.75.0"));
        assert!(semver_ge("v20.11.0", "18.0.0"));
        assert!(semver_ge("4.3", "4.0.0"));
        assert!(!semver_ge("3.9.12", "3.10.0"));
        assert!(semver_ge("14.0.0", "14.0.0"));
    }
}
