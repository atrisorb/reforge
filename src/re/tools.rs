//! Cross-platform RE toolchain catalog, OS/package-manager detection,
//! and live capability probing.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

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

/// Curated optional RE tool metadata with cross-platform install recipes.
#[derive(Debug, Clone)]
pub struct ToolCatalogEntry {
    /// Stable ID.
    pub id: &'static str,
    /// Display name.
    pub name: &'static str,
    /// Category label.
    pub category: &'static str,
    /// Candidate executable names to probe in `PATH`.
    pub binaries: &'static [&'static str],
    /// Short explanation of what RE workflows this tool unlocks.
    pub purpose: &'static str,
    /// Native fallback available if user skips installing this tool.
    pub fallback: &'static str,
    /// Whether recommended for almost all RE users.
    pub recommended: bool,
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
    /// Resolved executable path if installed.
    pub installed_path: Option<PathBuf>,
    /// Best OS-specific install command for this machine (if resolvable).
    pub install_command: Option<String>,
}

impl ToolProbeStatus {
    /// Returns true if the tool binary was found in `PATH`.
    #[must_use]
    pub fn is_installed(&self) -> bool {
        self.installed_path.is_some()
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
    /// Scan the current host environment and all cataloged RE tools.
    #[must_use]
    pub fn scan(cwd: PathBuf) -> Self {
        let os = std::env::consts::OS.to_owned();
        let arch = std::env::consts::ARCH.to_owned();
        let shell = detect_default_shell();
        let package_managers = detect_package_managers();

        let dw_local = crate::integrations::DriftwatchBridge::discover().server_js_path;
        let tools = tool_catalog()
            .iter()
            .map(|entry| {
                let installed_path = entry
                    .binaries
                    .iter()
                    .find_map(|bin| which::which(bin).ok())
                    .or_else(|| {
                        if entry.id == "driftwatch" {
                            dw_local.clone()
                        } else {
                            None
                        }
                    });
                let install_command = resolve_install_command(entry.id, &os, &package_managers);
                ToolProbeStatus {
                    id: entry.id.to_owned(),
                    name: entry.name.to_owned(),
                    category: entry.category.to_owned(),
                    purpose: entry.purpose.to_owned(),
                    fallback: entry.fallback.to_owned(),
                    recommended: entry.recommended,
                    installed_path,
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

    /// Count installed catalog tools.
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

    /// List missing tool IDs.
    #[must_use]
    pub fn missing_tools(&self) -> Vec<&ToolProbeStatus> {
        self.tools.iter().filter(|t| !t.is_installed()).collect()
    }
}

/// Curated cross-platform catalog of optional Reverse Engineering tools
/// aligned with the LeanREA methodology.
#[must_use]
pub const fn tool_catalog() -> &'static [ToolCatalogEntry] {
    &[
        ToolCatalogEntry {
            id: "rg",
            name: "ripgrep (rg)",
            category: "Core Search",
            binaries: &["rg"],
            purpose: "Ultra-fast regex search across extracted bundles (`rg -uu`) and disassembly dumps",
            fallback: "Built-in pure-Rust `search_files` tool",
            recommended: true,
        },
        ToolCatalogEntry {
            id: "jq",
            name: "jq",
            category: "Core Search",
            binaries: &["jq"],
            purpose: "Fast JSON/source-map/package.json/HAR slicing and inspection",
            fallback: "Built-in `read_slice` / Python `json`",
            recommended: true,
        },
        ToolCatalogEntry {
            id: "fd",
            name: "fd (fd-find)",
            category: "Core Search",
            binaries: &["fd", "fdfind"],
            purpose: "Fast file inventory inside unpacked archives, APKs, and firmware trees",
            fallback: "Built-in `list_dir` tool",
            recommended: true,
        },
        ToolCatalogEntry {
            id: "cargo",
            name: "Rust / Cargo",
            category: "Toolchain",
            binaries: &["cargo"],
            purpose: "Inspect Rust binaries, install Rust RE tools (`cargo-audit`, `blutter`, etc.), rebuild PoCs",
            fallback: "Built-in native binary triage (`re_triage`)",
            recommended: true,
        },
        ToolCatalogEntry {
            id: "cargo-audit",
            name: "cargo-audit",
            category: "Rust RE",
            binaries: &["cargo-audit"],
            purpose: "Extract crate dependency graphs from Rust binaries (`cargo audit bin <target>`)",
            fallback: "Built-in `/rustc/` + `.dep-v0` marker detection in `re_triage`",
            recommended: false,
        },
        ToolCatalogEntry {
            id: "go",
            name: "Go Toolchain",
            category: "Go RE",
            binaries: &["go"],
            purpose: "Instant Go binary module/dependency & symbol extraction (`go version -m`, `go tool nm`)",
            fallback: "Built-in `re_strings` + `re_triage` Go buildinfo marker",
            recommended: false,
        },
        ToolCatalogEntry {
            id: "node",
            name: "Node.js / npx",
            category: "Electron / JS",
            binaries: &["node", "npx"],
            purpose: "Run `@electron/asar`, `@electron/fuses`, and `prettier` for JS/Electron analysis",
            fallback: "Built-in `re_triage` + `search_files`",
            recommended: true,
        },
        ToolCatalogEntry {
            id: "asar",
            name: "@electron/asar",
            category: "Electron / JS",
            binaries: &["asar"],
            purpose: "Extract Electron `app.asar` archives directly without npx download delay",
            fallback: "`npx -y @electron/asar` when Node.js is installed",
            recommended: false,
        },
        ToolCatalogEntry {
            id: "radare2",
            name: "radare2 (r2)",
            category: "Native Binary",
            binaries: &["r2", "radare2"],
            purpose: "Scriptable cross-platform disassembler, cross-references, and pseudocode (`r2 -qc`)",
            fallback: "Built-in `re_triage` + `re_hexdump` + `llvm-objdump`",
            recommended: true,
        },
        ToolCatalogEntry {
            id: "rizin",
            name: "Rizin (rz-bin / rizin)",
            category: "Native Binary",
            binaries: &["rizin", "rz-bin"],
            purpose: "Modern fork of radare2 for headless binary disassembly and control-flow analysis",
            fallback: "radare2 or `llvm-objdump`",
            recommended: false,
        },
        ToolCatalogEntry {
            id: "llvm-objdump",
            name: "LLVM Binutils (llvm-objdump)",
            category: "Native Binary",
            binaries: &["llvm-objdump", "objdump"],
            purpose: "Cross-platform PE/ELF/Mach-O disassembly (`--no-show-raw-insn -C`)",
            fallback: "Built-in `re_triage` structural analysis + `radare2`",
            recommended: true,
        },
        ToolCatalogEntry {
            id: "jadx",
            name: "JADX",
            category: "Mobile / APK",
            binaries: &["jadx"],
            purpose: "Decompile Android APKs and DEX bytecode into clean searchable Java source",
            fallback: "`unzip -l` + `re_strings`",
            recommended: false,
        },
        ToolCatalogEntry {
            id: "apktool",
            name: "apktool",
            category: "Mobile / APK",
            binaries: &["apktool"],
            purpose: "Decode AndroidManifest.xml and APK binary resources without full decompilation",
            fallback: "`jadx` or `unzip`",
            recommended: false,
        },
        ToolCatalogEntry {
            id: "ilspycmd",
            name: "ILSpy CLI (ilspycmd)",
            category: ".NET RE",
            binaries: &["ilspycmd"],
            purpose: "Decompile .NET assemblies (`.dll`/`.exe`) into readable C# project trees",
            fallback: "Built-in `re_triage` CLR detection + `re_strings`",
            recommended: false,
        },
        ToolCatalogEntry {
            id: "wabt",
            name: "WABT (wasm-objdump / wasm2wat)",
            category: "WASM RE",
            binaries: &["wasm-objdump", "wasm2wat", "wasm-decompile"],
            purpose: "Inspect, disassemble, and decompile WebAssembly (`.wasm`) modules",
            fallback: "Built-in `re_triage` WASM magic detection + `re_strings`",
            recommended: false,
        },
        ToolCatalogEntry {
            id: "sqlite3",
            name: "SQLite CLI (sqlite3)",
            category: "Data / DB",
            binaries: &["sqlite3"],
            purpose: "Read-only schema and table inspection of SQLite databases (`?mode=ro`)",
            fallback: "Python `sqlite3` module or `re_strings`",
            recommended: true,
        },
        ToolCatalogEntry {
            id: "tshark",
            name: "Wireshark CLI (tshark)",
            category: "Network / PCAP",
            binaries: &["tshark"],
            purpose: "Command-line PCAP/PCAPNG protocol dissection, DNS/SNI/HTTP extraction",
            fallback: "Built-in `re_triage` PCAP detection + `re_strings`",
            recommended: false,
        },
        ToolCatalogEntry {
            id: "binwalk",
            name: "binwalk",
            category: "Firmware RE",
            binaries: &["binwalk"],
            purpose: "Scan and extract embedded filesystems and compressed blobs from firmware images",
            fallback: "Built-in `re_triage` entropy & magic scanner",
            recommended: false,
        },
        ToolCatalogEntry {
            id: "python",
            name: "Python / uv",
            category: "Scripting",
            binaries: &["uv", "python3", "python"],
            purpose: "Run custom format parsers, unpackers, `hermes-dec`, `pefile`, and verification scripts",
            fallback: "Built-in native Rust tools",
            recommended: true,
        },
        ToolCatalogEntry {
            id: "ghidra",
            name: "Ghidra (analyzeHeadless)",
            category: "Decompiler",
            binaries: &["analyzeHeadless", "ghidraRun"],
            purpose: "Full-scale headless native decompilation to C pseudocode for complex binaries",
            fallback: "`llvm-objdump` / `radare2`",
            recommended: false,
        },
        ToolCatalogEntry {
            id: "playwright",
            name: "Playwright CLI",
            category: "Web / Runtime RE",
            binaries: &["playwright"],
            purpose: "Headless browser DOM, XHR/Fetch/GraphQL network capture & desktop/mobile visual parity checks",
            fallback: "Built-in pure-Rust `web_static_recon` + `re_parse_har`",
            recommended: true,
        },
        ToolCatalogEntry {
            id: "driftwatch",
            name: "Driftwatch (atrisorb/driftwatch)",
            category: "Platform Drift",
            binaries: &["driftwatch"],
            purpose: "Stateful upstream changelog/breaking-change tracking and codebase impact assessment",
            fallback: "Built-in pure-Rust `drift_target_audit` (npm/crates.io/PyPI/GitHub)",
            recommended: true,
        },
        ToolCatalogEntry {
            id: "tokencraft",
            name: "ArtCraft TokenCraft",
            category: "ArtCraft Suite",
            binaries: &["tokencraft"],
            purpose: "Local ArtCraft multi-provider AI gateway with catalog pricing, quotes, and request tracing",
            fallback: "Direct built-in OpenAI/Anthropic/Gemini/Ollama providers",
            recommended: false,
        },
        ToolCatalogEntry {
            id: "autocraft",
            name: "ArtCraft AutoCraft",
            category: "ArtCraft Suite",
            binaries: &["autocraft-server", "autocraft"],
            purpose: "Structured GitHub backlog/PR task harness & single-gate merge pipeline receiving Reforge handoffs",
            fallback: "Built-in Reforge AutoCraft-compatible handoff JSON exporter",
            recommended: false,
        },
    ]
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

    // Language-specific tools first where universal across OSes.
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
            if tool_id == "rg" && has(PackageManager::Cargo) {
                return Some("cargo install ripgrep".to_owned());
            }
            if tool_id == "fd" && has(PackageManager::Cargo) {
                return Some("cargo install fd-find".to_owned());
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
            // Linux / BSD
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
            if tool_id == "cargo" {
                return Some(
                    "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh".to_owned(),
                );
            }
            None
        }
    }
}
