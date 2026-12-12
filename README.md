<p align="center">
  <img src="assets/reforge-logo.svg" alt="REFORGE Logo" width="560" height="96" />
</p>

<h1 align="center">Reforge (<code>reforge</code>)</h1>

<p align="center">
  <strong>Universal cross-platform CLI/TUI LLM agent client specialized for software reverse engineering.</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/rust-1.95%2B%20(edition%202024)-orange.svg" alt="Rust 1.95+ (Edition 2024)" />
  <img src="https://img.shields.io/badge/unsafe__code-forbid-brightgreen.svg" alt="unsafe_code = forbid" />
  <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey.svg" alt="Cross-Platform: Windows | macOS | Linux" />
</p>

Built in pure safe Rust (`ratatui` + `tokio` + `goblin` + `reqwest`) as a single fast native binary for **Windows, macOS, and Linux** with zero runtime dependencies. Reforge pairs a multi-protocol LLM agent workbench with deterministic zero-token binary/web triage, a 14-archetype / 6-stage reverse-engineering pipeline engine, unified Connectors + MCP 2.0, full Git & structural binary diff tooling, and defense-in-depth prompt-injection & Secret-DLP protection.

> **Single-Source Brand Identity**: The canonical `70x12` solid-block **REFORGE** wordmark ([`assets/reforge-logo.svg`](assets/reforge-logo.svg), [`assets/reforge-logo.png`](assets/reforge-logo.png)) and its 24-bit TrueColor half-block terminal rendering (`70x6` cells) are generated from one shared pixel matrix and RGB palette (`src/theme/logo.rs`), verified pixel-for-pixel by automated tests. Run `reforge logo` (or `/logo` inside TUI) to inspect or export it anytime.

---

## Table of Contents

- [Installation](#installation)
  - [Prerequisites](#prerequisites)
  - [Install with Cargo](#install-with-cargo)
  - [Build from Source](#build-from-source)
  - [Optional Reverse-Engineering Toolchain Setup](#optional-reverse-engineering-toolchain-setup)
  - [Verify Installation](#verify-installation)
- [LLM Providers, Credentials & Configuration](#llm-providers-credentials--configuration)
  - [Supported Wire Protocols & Built-In Presets](#supported-wire-protocols--built-in-presets)
  - [Multi-Source Credential Discovery](#multi-source-credential-discovery)
  - [Dual-Scope Layered Configuration](#dual-scope-layered-configuration)
- [Architecture](#architecture)
  - [System Overview](#system-overview)
  - [Crate Module Layout](#crate-module-layout)
  - [Core Engineering Invariants](#core-engineering-invariants)
- [How Reforge Works](#how-reforge-works)
  - [Interactive 6-Tab TUI & Headless CLI](#interactive-6-tab-tui--headless-cli)
  - [Agent Execution Loop & 28 Native Tools](#agent-execution-loop--28-native-tools)
  - [Unified Connectors & MCP 2.0](#unified-connectors--mcp-20)
- [Structured Reverse-Engineering Pipelines](#structured-reverse-engineering-pipelines)
  - [14-Archetype Deterministic Classifier](#14-archetype-deterministic-classifier)
  - [Interactive Preflight Dependency & Disk Space Gate](#interactive-preflight-dependency--disk-space-gate)
  - [6-Stage Hybrid Pipeline & Artifacts](#6-stage-hybrid-pipeline--artifacts)
- [Native RE, Web, Git/Diff & Integrations](#native-re-web-gitdiff--integrations)
- [Security Model & Context Hygiene](#security-model--context-hygiene)
  - [Security Profiles & Sandboxing](#security-profiles--sandboxing)
  - [Prompt-Injection Defense, Taint Interlock & Secret-DLP](#prompt-injection-defense-taint-interlock--secret-dlp)
  - [3-Stage Context Hygiene & Multi-Breakpoint Caching](#3-stage-context-hygiene--multi-breakpoint-caching)
- [CLI Command Reference](#cli-command-reference)
- [TUI Keyboard Shortcuts & Slash Commands](#tui-keyboard-shortcuts--slash-commands)
- [Development, Testing & Licensing Policy](#development-testing--licensing-policy)
- [License](#license)

---

## Installation

### Prerequisites

- **Rust toolchain `>= 1.95`** (Rust Edition 2024) — install via [rustup](https://rustup.rs/)
- **Git** (for cloning from source and Git workbench features)
- **Optional OS package managers** (auto-detected by `reforge setup` for optional external RE tools):
  - **Windows**: `winget`, `scoop` (auto-registers `extras`/`games`/`blacktop` buckets), `choco`
  - **macOS**: `brew`
  - **Linux**: `apt`, `dnf`, `pacman`
  - **Language package managers**: `cargo`, `npm`/`pnpm`, `dotnet`, `uv`/`pip`

### Install with Cargo

Install directly from GitHub into your Cargo bin directory (`~/.cargo/bin` or `%USERPROFILE%\.cargo\bin`):

```bash
cargo install --git https://github.com/atrisorb/reforge.git
```

### Build from Source

```bash
git clone https://github.com/atrisorb/reforge.git
cd reforge

# Install the optimized release binary into PATH
cargo install --path .

# Or build a standalone stripped LTO release binary at target/release/reforge(.exe)
cargo build --release
```

The `[profile.release]` configuration enables `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, and `strip = true` for a compact, fast native binary.

### Optional Reverse-Engineering Toolchain Setup

Reforge ships with pure-Rust built-in triage, strings, hexdump, diffing, web recon, and INDD inspection — **no external RE tool is mandatory to start**.

On first interactive launch (or anytime via `reforge setup` / `/setup` inside TUI), Reforge runs an interactive one-by-one installer across its **42-tool RE catalog** (`rg`, `jq`, `fd`, `radare2`, `llvm-objdump`, `ghidra`, `jadx`, `apktool`, `ipsw`, `ilspycmd`, `gdre-tools`, `wabt`, `binwalk`, `sqlite3`, `tshark`, `mitmproxy`, `frida`, `asar`, `playwright`, `qemu`, `blender`, `ffmpeg`, `renderdoc`, `cargo`, `cargo-audit`, `go`, `node`, `python`, etc.):

```bash
# Run or re-run the optional toolchain & provider setup wizard
reforge setup

# Launch TUI directly without triggering the first-run wizard
reforge --no-setup
```

The setup wizard:
- Probes tools in parallel across `PATH`, OS-standard non-PATH directories, and (on Windows) Uninstall/`App Paths` Registry keys.
- Verifies installed versions against minimum `semver` constraints and confirms post-install binary resolution instead of trusting exit codes alone.
- Refreshes newly installed package managers live during the session and prompts interactively for LLM provider selection when API keys are detected.

### Verify Installation

```bash
reforge doctor
```

`reforge doctor` prints a full host diagnostic: OS/arch/shell, mounted storage volumes and free space, installed vs. missing RE tools, discovered `.env` files, Windows Registry env fallback counts, masked authentication status for every LLM provider, configuration migration advisories, and integration availability.

---

## LLM Providers, Credentials & Configuration

Reforge is **model-agnostic**: you can switch protocols, endpoints, models, and reasoning effort levels at any time via CLI flags, environment variables, `config.toml`, or the in-TUI `F3` Settings Studio.

### Supported Wire Protocols & Built-In Presets

| Preset ID | Wire Protocol | Default Endpoint | Primary Env Var | Automatic Fallback Aliases |
| --- | --- | --- | --- | --- |
| `openai` | OpenAI Responses API (`/v1/responses`) | `https://api.openai.com/v1` | `OPENAI_API_KEY` | `OPENAI_KEY`, `OPENAI_TOKEN`, `OPENAI_SECRET_KEY` |
| `anthropic` | Anthropic Messages (`2026-10-21`, `/v1/messages`) | `https://api.anthropic.com` | `ANTHROPIC_API_KEY` | `CLAUDE_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_KEY` |
| `gemini` | Google Gemini Native (`x-goog-api-key`) | `https://generativelanguage.googleapis.com/v1beta` | `GEMINI_API_KEY` | `GOOGLE_API_KEY`, `GOOGLE_GENERATIVE_AI_API_KEY`, `GOOGLE_AI_API_KEY`, `GEMINI_KEY` |
| `openrouter` | OpenAI Chat Compatible (`/v1/chat/completions`) | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` | `OPENROUTER_KEY`, `OPEN_ROUTER_API_KEY` |
| `deepseek` | OpenAI Chat Compatible | `https://api.deepseek.com` | `DEEPSEEK_API_KEY` | `DEEPSEEK_KEY`, `DEEP_SEEK_API_KEY` |
| `xai` | OpenAI Chat Compatible | `https://api.x.ai/v1` | `XAI_API_KEY` | `GROK_API_KEY`, `X_AI_API_KEY`, `XAI_KEY` |
| `mistral` | OpenAI Chat Compatible | `https://api.mistral.ai/v1` | `MISTRAL_API_KEY` | `MISTRAL_KEY` |
| `groq` | OpenAI Chat Compatible | `https://api.groq.com/openai/v1` | `GROQ_API_KEY` | `GROQ_KEY` |
| `ollama` | Ollama Native (`/api/chat`, `/api/tags`) | `http://127.0.0.1:11434` (`OLLAMA_HOST`) | *(local, optional)* | `OLLAMA_API_KEY` |
| `lmstudio` | OpenAI Chat Compatible | `http://127.0.0.1:1234/v1` | *(local, optional)* | `LMSTUDIO_API_KEY`, `LM_STUDIO_API_KEY` |
| `custom-openai` | OpenAI Chat Compatible | `http://127.0.0.1:8000/v1` | `CUSTOM_OPENAI_API_KEY` | Custom via `api_key_env_aliases` |
| `custom-anthropic` | Anthropic Messages Compatible | `http://127.0.0.1:8080` | `CUSTOM_ANTHROPIC_API_KEY` | Custom via `api_key_env_aliases` |

Protocol capabilities supported natively:
- **OpenAI Responses & Chat**: 5-level `reasoning.effort` (`none|low|medium|high|xhigh`), reasoning summary streaming, `prompt_cache_key`, tool calling.
- **Anthropic Messages (`2026-10-21`)**: Adaptive Thinking (`thinking: { type: "adaptive", display: "summarized" }`), `output_config.effort`, signed `thinking` block replay across multi-step tool turns, multi-breakpoint `cache_control: ephemeral`.
- **Google Gemini Native**: `x-goog-api-key` header auth, `thinkingConfig.thinkingLevel`, thought streaming, and multi-turn `thoughtSignature` preservation.
- **Ollama Native**: local model listing (`/api/tags`), native `think` / `message.thinking` streaming, and automatic `OLLAMA_HOST` normalization.

### Multi-Source Credential Discovery

Reforge resolves API keys using a thread-safe, zero-`unsafe` snapshot (`CredentialStore`) with strict precedence (highest to lowest):

1. **`REFORGE_API_KEY`** — runtime override bound to the active provider (also re-bound automatically when passing `--provider <id>`); never persisted to `config.toml`.
2. **Inline `api_key`** in `config.toml` — always redacted in logs, `Debug` output, TUI, and `reforge config show`.
3. **Process Environment (`std::env`)** — checks the provider's primary `api_key_env`, then user-configured `api_key_env_aliases`, then built-in fallback aliases.
4. **`.env.local` / `.env` files** (pure-Rust parser supporting UTF-8 BOM, CRLF, `export `, quotes, inline comments, and `${VAR}` expansion; capped at 1 MiB):
   - `<cwd>/.env.local` → `<cwd>/.env`
   - `<project_root>/.env.local` → `<project_root>/.env`
   - `.reforge/.env.local` → `.reforge/.env`
   - `<user_config_dir>/.env.local` → `<user_config_dir>/.env`
5. **Windows Registry fallback** (`cfg(windows)`): `HKCU\Environment` → `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment` (with `%VAR%` expansion for `REG_EXPAND_SZ`), allowing keys added via `setx` or Windows System Settings to work without restarting your shell.

Additional safety & UX guarantees:
- **Placeholder Filtering**: Template strings (`<YOUR_API_KEY>`, `your_api_key_here`, `CHANGEME`, `sk-...`, etc.) are automatically skipped so copied `.env.example` files never shadow real keys in lower layers.
- **Untrusted-Repo Anti-Hijacking**: Workspace/CWD `.env` files **cannot** override routing or runtime settings (`REFORGE_PROVIDER`, `REFORGE_MODEL`, `REFORGE_THEME`, `REFORGE_API_KEY`, `OLLAMA_HOST`); those are accepted only from trusted sources (process env, user-scoped `<user_config_dir>/.env`, or Windows Registry).
- **Zero-Config Auto-Selection**: On first run (when `active_provider` is not explicitly set in `config.toml`, `REFORGE_PROVIDER`, or `--provider`), if the default provider has no key, Reforge automatically activates the highest-priority detected cloud provider. When `active_provider` *is* explicitly saved in `config.toml`, Reforge never silently switches billing providers; instead, `reforge doctor`, `reforge setup`, and the TUI startup toast highlight the ready providers.
- **Live Reload**: Press **`r`** in `F3` Settings (`Providers` tab) to re-scan env/`.env`/Registry credentials without restarting Reforge.

**Quick credential setup examples:**

```bash
# Linux / macOS (shell env)
export ANTHROPIC_API_KEY="sk-ant-..."
# or export GOOGLE_API_KEY="AIza..."   # automatically matched as alias for gemini

# Or user-scoped .env (~/.config/reforge/.env)
mkdir -p ~/.config/reforge
echo 'GEMINI_API_KEY="AIza..."' >> ~/.config/reforge/.env
```

```powershell
# Windows PowerShell (current session)
$env:OPENAI_API_KEY = "sk-..."

# Windows persistent user variable (picked up immediately via HKCU Registry fallback)
setx GEMINI_API_KEY "AIza..."
```

### Dual-Scope Layered Configuration

Every setting can be inspected, modified, and saved to either **User Scope** or **Project Scope** via CLI or `F3` Settings (`u` = Save User, `p` = Save Project):

```text
Defaults
  └─> User Scope    (~/.config/reforge/config.toml | %APPDATA%\reforge\config.toml | $REFORGE_HOME/config.toml)
        └─> Project Scope  (.reforge/config.toml)
              └─> Trusted Environment  (REFORGE_PROVIDER, REFORGE_MODEL, REFORGE_THEME, REFORGE_API_KEY, OLLAMA_HOST, NO_COLOR)
                    └─> CLI Flags      (--provider, --model, --theme, --profile, --ascii)
```

```bash
# Inspect merged effective config (keys redacted) and scope paths
reforge config show
reforge config path

# Update settings by dot-path key
reforge config set active_provider anthropic --scope user
reforge config set providers.gemini.api_key_env_aliases "GOOGLE_API_KEY,MY_GEMINI_KEY" --scope user
reforge config set agent.security_profile read-only --scope project
reforge config set ui.theme forge-ember --scope user

# Reset a scope to clean defaults (env-stored keys remain unaffected)
reforge config reset --scope user
```

---

## Architecture

### System Overview

```mermaid
flowchart TB
    subgraph Frontends["User Frontends"]
        TUI["Interactive 6-Tab TUI (ratatui + crossterm)"]
        CLI["Headless / Scriptable CLI (clap)"]
        SETUP["First-Run Setup & Preflight Gate"]
    end

    subgraph Config["Config & Discovery Layer"]
        CFGMGR["ConfigManager (User + Project TOML)"]
        CREDS["CredentialStore (Process Env / .env / Win Registry / Aliases)"]
        CONN["ConnectorRegistry + Deterministic Converter + MCP 2.0 Client"]
    end

    subgraph Core["Agent & Pipeline Runtime"]
        AGENT["AgentEngine (Multi-Step Tool Loop)"]
        AWARE["Self-Awareness (2-Tier Prompt + Env Delta Sensor)"]
        HYGIENE["3-Stage Context Hygiene (Prune / Compact / Overflow Guard)"]
        DEFENSE["Defense & DLP (Spotlighting / Taint Interlock / Secret Redaction)"]
        PIPE["6-Stage RE Pipeline Engine + 14-Archetype Classifier"]
    end

    subgraph Execution["LLM & Tool Execution Backends"]
        LLM["Multi-Protocol LlmClient (OpenAI / Anthropic / Gemini / Ollama)"]
        TOOLS["28 Native Tools + Profile-Gated Shell + Sandbox"]
        RE["Pure-Rust RE Triage, Strings, Hexdump, Diff"]
        WEB["Web Recon, Playwright Capture, HAR, SourceMap"]
        GIT["Git Workbench, DLP/BiDi Pre-Commit Gate, Structural Diff"]
        INT["Integrations (Context7, Driftwatch, Craft Suite, craft-anything, indd-utils)"]
    end

    Frontends --> Config
    Frontends --> Core
    Config --> Core
    AGENT --> AWARE
    AGENT --> HYGIENE
    AGENT --> DEFENSE
    AGENT --> LLM
    AGENT --> TOOLS
    PIPE --> AGENT
    PIPE --> RE
    PIPE --> WEB
    PIPE --> INT
    TOOLS --> RE
    TOOLS --> WEB
    TOOLS --> GIT
    TOOLS --> INT
    TOOLS --> CONN
```

### Crate Module Layout

| Module | Responsibility |
| --- | --- |
| `src/cli.rs` | `clap` CLI parser, global flag overrides, and execution of all 17 subcommands |
| `src/tui/` | Full-screen 6-tab Ratatui workbench (`mod.rs`, `state.rs`, `render.rs`, `markdown.rs`) with mouse support, command palette, and autocomplete |
| `src/config/` | Dual-scope TOML `ConfigManager`, `AppConfig`/`ProviderConfig` (`mod.rs`), multi-source `CredentialStore` & `.env`/Windows Registry loader (`credentials.rs`) |
| `src/llm/` | Multi-protocol streaming HTTP client (`client.rs`, `types.rs`) for OpenAI Responses/Chat, Anthropic `2026-10-21`, Gemini Native, and Ollama |
| `src/agent/` | Autonomous tool loop (`engine.rs`), 28 native tool schemas & dispatch (`tools.rs`), command & path security classifier (`security.rs`), prompt-injection defense & Secret-DLP (`defense.rs`), 3-stage context hygiene (`hygiene.rs`) |
| `src/awareness/` | Cache-stable 2-tier system prompt assembly, `<reforge_env_delta>` change detector, and `REFORGE_PIPELINE.md` auto-loader |
| `src/connectors/` | Canonical `connector.toml` schema (`schema.rs`), 14 built-in RE connectors (`builtins.rs`), deterministic foreign Skill/MCP/Plugin/Craft converter (`converter.rs`), live MCP 2.0 HTTP/Stdio bridge (`mcp.rs`), dual-scope registry (`registry.rs`) |
| `src/pipeline/` | 14-archetype deterministic target classifier + LLM ambiguity fallback (`classifier.rs`), deterministic `REFORGE_PIPELINE.md` generator (`handbook.rs`), resumable 6-stage orchestrator (`mod.rs`) |
| `src/re/` | Pure-Rust binary/format triage, strings & hexdump (`triage.rs`), 42-tool parallel host probe & OS/Registry index (`tools.rs`), isolated copy sandbox (`sandbox.rs`), mounted disk space scanner (`disk.rs`) |
| `src/web/` | Zero-browser static HTTP recon, native headless Playwright DOM/network/screenshot capture, HAR API distiller, path-safe SourceMap unpacker |
| `src/git/` | Structured Git inspection, noise-collapsed colorized diffs, DLP/BiDi pre-commit gate, checkpoints (`mod.rs`), universal text & RE Structural Binary Diff engine (`diff.rs`) |
| `src/integrations/` | Version-aware `Context7` client (`context7.rs`), `atrisorb/driftwatch` multi-registry auditor & MCP bridge (`driftwatch.rs`), 16-app Craft Suite bridge (`craft_suite.rs`), standalone `craft-anything` bridge (`craft_anything.rs`), pure-Rust + CLI `indd-utils` bridge (`indd.rs`) |
| `src/setup/` | Interactive one-by-one optional RE tool installer + provider selector (`mod.rs`) and pipeline preflight dependency/disk gate (`preflight.rs`) |
| `src/session/` | JSON session persistence, message/reasoning-block history, and portable handoff/report export |
| `src/theme/` | 10 visual & WCAG accessibility themes (`mod.rs`) and single-source pixel-perfect REFORGE brand renderer (`logo.rs`) |
| `src/error.rs` | Typed `thiserror` error hierarchy across config, LLM, RE, Git, MCP, and I/O layers |

### Core Engineering Invariants

- **Zero `unsafe` Code**: Enforced at compile time via `[lints.rust] unsafe_code = "forbid"` in `Cargo.toml`, paired with `clippy::correctness = "deny"`.
- **Non-Destructive Sandbox Isolation**: Original binaries and target artifacts are never modified in place; extractions and copies run inside `$TMPDIR/reforge-re/<target-hash>/` (or custom `re.sandbox_root`).
- **Zero-Token Fast Paths**: Binary triage, structural binary diffs, prompt-injection/BiDi scans, pre-commit DLP scans, and 14-archetype pipeline classification execute deterministically in pure Rust using **0 LLM tokens**.
- **Strict Evidence Discipline**: Outputs distinguish `[SEEN]` (verified directly from tool evidence), `[INFERRED]` (reasoned from seen evidence), and `[UNKNOWN]` (unverified), with bounded tool output caps and automatic full-output archival to sandbox files.

---

## How Reforge Works

### Interactive 6-Tab TUI & Headless CLI

- **Interactive Workbench (`reforge` / `reforge chat`)**:
  - **`F1` Chat**: Streaming Markdown & reasoning renderer, live tool execution cards, inline `[SEEN]`/`[INFERRED]`/`[UNKNOWN]` badges, context-budget meter, multiline UTF-8 input (`Shift+Enter`), slash-command autocomplete.
  - **`F2` Connectors**: Live switchboard to toggle built-in, User, and Project connectors ON/OFF per conversation (with real-time token cost estimates and `/` filter).
  - **`F3` Settings Studio**: Visual editor for providers, wire protocols, endpoints, env var names & aliases, masked inline keys, models, themes (with live color swatches & WCAG 2.1 contrast grade), security profile, defense/DLP modes, and `u`/`p` scope persistence + `r` credential reload + `t` live connectivity test.
  - **`F4` RE Environment**: Live host inventory across all 42 cataloged RE tools (`installed`/`missing` filter), resolved binary paths, fallbacks, and `[w]` launch to Setup Wizard.
  - **`F5` Sessions**: Browse, resume, or start fresh persisted sessions.
  - **`F6` Git & Diff Workbench**: Branch/ahead-behind/dirty telemetry, 3 sub-views (Changes & Diff, Commit History, Branches & Stashes), colorized unified diff gutter, interactive staging, DLP/BiDi-gated commits, AI commit drafting (`C`), AI diff review (`R`), and non-destructive checkpoints (`w`).
- **Headless / Scriptable Mode (`reforge ask`)**:
  ```bash
  # Attach auto-triaged binary context, enforce read-only profile, emit JSON
  reforge ask "Map exported symbols, network indicators, and embedded versions" \
    --file ./target.bin \
    --profile read-only \
    --json
  ```

### Agent Execution Loop & 28 Native Tools

On each turn, `AgentEngine` assembles a cache-stable prompt, injects any live `<reforge_env_delta>` since the previous turn, filters tool schemas according to the active `SecurityProfile`, enforces duplicate-call guards, runs every untrusted tool output through Defense + DLP spotlighting, and automatically applies context hygiene before approaching model limits.

Native agent tools exposed to the model:

| Category | Tools |
| --- | --- |
| **RE & Binary Inspection** | `re_triage`, `re_strings`, `re_hexdump`, `re_sandbox_copy`, `env_inspect`, `diff_compare` |
| **Filesystem & Execution** | `list_dir`, `read_slice`, `search_files`, `write_file`, `shell_exec` |
| **Web & Browser RE** | `web_static_recon`, `web_playwright_capture`, `re_parse_har`, `re_unpack_sourcemap` |
| **Git & Diff Synergy** | `git_status`, `git_diff`, `git_log`, `git_blame`, `git_show`, `git_stage`, `git_commit`, `git_checkpoint`, `git_apply_patch` |
| **Knowledge & Ecosystem** | `context7_lookup`, `drift_target_audit`, `craft_suite_inspect`, `craft_anything_inspect`, `re_indd_inspect` |

### Unified Connectors & MCP 2.0

Reforge unifies Skills, MCP servers, Plugins, and instruction files into a single canonical primitive (`connector.toml`) that can be toggled **ON/OFF live mid-session** to avoid paying context token overhead for unused capabilities:

- **14 Built-In Connectors** (default enabled: `leanrea-core`, `native-binary-re`, `context7-docs`, `driftwatch-re`; toggleable on demand: `electron-web-re`, `web-playwright-re`, `mobile-apk-re`, `ios-mobile-re`, `game-engines-re`, `wasm-firmware-re`, `data-net-re`, `build-diff-re`, `craft-app-suite`, `craft-anything`).
- **Deterministic Auto-Converter**: Import any foreign `SKILL.md`, `mcp_config.json` (`mcpServers`), Plugin directory (`plugin.json`), rules file (`CLAUDE.md` / `.cursorrules`), Craft extension, or `theme.json` via `reforge connector import <path>`, `/import <path>`, or by dropping it into `connectors/inbox/`. Conversion performs deterministic fingerprint deduplication and runs prompt-injection scanning on imported instructions.
- **MCP 2.0 (`2026-07-28`) Bridge**: Native Streamable HTTP & Stdio MCP client sending per-request `_meta` and mirrored `MCP-Protocol-Version` / `Mcp-Method` / `Mcp-Name` / `Mcp-Param-*` headers, `server/discover` probing, JSON + SSE response parsing, and automatic fallback to the legacy `initialize` handshake (`2025-11-25` and earlier).

---

## Structured Reverse-Engineering Pipelines

Reforge's pipeline engine (`reforge pipeline`) turns any file, directory, or URL into a resumable, evidence-backed engineering workflow.

### 14-Archetype Deterministic Classifier

`reforge pipeline classify <target>` inspects magic bytes, file extensions, binary headers/imports/markers, and directory trees deterministically (0 LLM tokens). When a target is ambiguous, Reforge explicitly asks whether to delegate selection to the environment-aware LLM or pick an archetype manually (`--kind <slug>`).

| Slug | Archetype | Default Stack | Locked Required Tools | Optional Enhancers |
| --- | --- | --- | --- | --- |
| `android-mobile` | Android Mobile App (APK / AAB / Flutter / Hermes) | `kotlin` | `jadx`, `apktool` | `adb`, `android-emulator`, `scrcpy`, `mitmproxy`, `frida`, `hermes-dec`, `rg` |
| `ios-mobile` | iOS / Apple Mobile App (IPA / Mach-O / IPSW) | `swift` | `ipsw` | `radare2`, `llvm-objdump`, `mitmproxy`, `frida`, `ghidra`, `rg` |
| `unity-game` | Unity Game (IL2CPP / Mono / AssetBundles) | `csharp` | `ilspycmd` | `assetripper`, `il2cppdumper`, `unity`, `blender`, `renderdoc`, `ffmpeg`, `radare2`, `rg` |
| `godot-game` | Godot Game (`.pck` / GDPC / GDScript) | `gdscript` | `gdre-tools` | `godot`, `blender`, `renderdoc`, `ffmpeg`, `rg` |
| `unreal-game` | Unreal Engine Game (`.pak` / `.utoc` / `.ucas` / Native) | `rust` | `radare2` | `llvm-objdump`, `ghidra`, `blender`, `renderdoc`, `ffmpeg`, `python`, `rg` |
| `game-emulator-3d` | Game / Console ROM / Emulator / 3D Asset | `rust` | `ffmpeg` | `blender`, `retroarch`, `dolphin`, `qemu`, `renderdoc`, `radare2`, `python`, `rg` |
| `electron-desktop` | Electron / JS Desktop App (`app.asar` / IPC / Fuses) | `typescript` | `node` | `asar`, `rg`, `jq`, `playwright`, `driftwatch` |
| `web-application` | Web App / Website / API (Playwright + HAR + SourceMaps) | `typescript` | `node` | `playwright`, `jq`, `mitmproxy`, `rg`, `driftwatch` |
| `native-binary` | Native Executable / Library (PE / ELF / Mach-O / Rust / Go) | `rust` | *(native built-ins)* | `llvm-objdump`, `radare2`, `ghidra`, `cargo`, `cargo-audit`, `go`, `qemu`, `rg` |
| `dotnet-app` | .NET / Mono CLR Application | `csharp` | `ilspycmd` | `rg`, `jq`, `radare2` |
| `wasm-module` | WebAssembly Module (`.wasm`) | `rust` | `wabt` | `cargo`, `node`, `rg` |
| `firmware-embedded` | Embedded Firmware / IoT Image (SquashFS / Binwalk / QEMU) | `rust` | `binwalk` | `qemu`, `radare2`, `llvm-objdump`, `ghidra`, `rg`, `python` |
| `data-network-forensics` | Data & Network Forensics (SQLite / PCAP / HAR / Plist) | `python` | `sqlite3` | `tshark`, `mitmproxy`, `jq`, `python` |
| `craft-creative-format` | Creative & Document Formats (DWG/DXF/INDD/IDML/PSD/PDF/SVG/FIG) | `rust` | *(native built-ins)* | `indd-utils`, `craft-launcher`, `craft-anything`, `cargo`, `python`, `rg` |

### Interactive Preflight Dependency & Disk Space Gate

Before executing a pipeline (unless `--skip-preflight` is passed), Reforge runs an interactive preflight gate:
- Verifies installed tool versions (`semver >= min_version`) across `PATH` and OS install locations.
- Displays **fundamental tools as LOCKED** (cannot be unchecked) and **optional enhancers as multi-select checkboxes**.
- Scans free space on **every mounted volume**, **hard-blocks** installations if disk space is insufficient for selected tools, and lets you press **`[r]`** to refresh live disk space without closing the terminal.

### 6-Stage Hybrid Pipeline & Artifacts

```mermaid
flowchart LR
    S1["1. Ingest<br/>Sandbox Copy & Manifest"] --> S2["2. Extract<br/>Triage, Inventory, Web/INDD/Craft"]
    S2 --> S3["3. Enrich<br/>Context7 Docs + Driftwatch Audit"]
    S3 --> S4["4. Spec<br/>Evidence-Backed Specification"]
    S4 --> S5["5. Build<br/>Clean-Room Implementation"]
    S5 --> S6["6. Verify<br/>Parity & Mechanical Gate"]
```

- **Modes**: `--mode clean-room` (behavioral/interface specification for independent clean-room rebuilds, default) or `--mode deep` (full internal structural, symbol, and protocol analysis).
- **Offline Deterministic Mode**: `--offline` runs stages deterministically without network Context7/Driftwatch or LLM calls.
- **Resumable Execution**: Stop early with `--through <stage>` and continue later with `reforge pipeline resume <run-id> --through verify`.
- **Always-Loaded Handbook**: Every run generates a deterministic `REFORGE_PIPELINE.md` (exact resolved tool paths, versions, fallbacks, domain pitfalls, artifact contracts) and mirrors it to `.reforge/REFORGE_PIPELINE.md` so the agent automatically reads it on every turn.

Persisted workspace layout under `.reforge/pipelines/<run-id>/`:

```text
.reforge/
├── REFORGE_PIPELINE.md          # Active handbook mirror (auto-loaded into LLM context)
└── pipelines/
    └── <run-id>/
        ├── manifest.json        # Run metadata, archetype, stage status & timestamps
        ├── REFORGE_PIPELINE.md  # Deterministic run-specific engineering handbook
        ├── 01-extract.md        # Human-readable extraction & inventory report
        ├── 01-extract.json      # Structured extraction payload (deps, frameworks, markers)
        ├── 02-enrichment.md     # Driftwatch upstream version audit + Context7 doc hits
        ├── 03-spec.md           # [SEEN]/[INFERRED]/[UNKNOWN] architectural specification
        ├── 04-build.md          # Clean-room build log & emitted file summary
        ├── build/               # Clean-room build output workspace
        ├── playwright/          # Optional Playwright DOM, XHR/GraphQL & screenshots
        ├── 05-verify.md         # Parity verification report
        └── 06-verify-gate.json  # Machine-readable verification gate verdict
```

---

## Native RE, Web, Git/Diff & Integrations

- **Pure-Rust Native Binary Triage (`reforge triage <file>`)**: Instant zero-token structural inspection for PE, ELF, Mach-O/Fat, WASM, Android APK/DEX, Electron ASAR, Flutter AOT snapshots (extracts Dart snapshot hash), Hermes bytecode, SQLite3, PCAP/PCAPNG, SquashFS firmware, and minified JS bundles, with `--strings` (UTF-8 & UTF-16LE), `--hexdump`, and `--json`.
- **Native Web & Playwright RE Suite (`reforge web`)**:
  - `web recon <url>`: fast zero-browser static HTTP/HTML/framework/script recon.
  - `web capture <url>`: headless Playwright DOM + XHR/Fetch/GraphQL/WebSocket + desktop/mobile screenshot capture.
  - `web har <file>`: distills `.har` archives into deduplicated API endpoint inventories.
  - `web sourcemap <file>`: path-traversal-safe JavaScript `.js.map` unpacker into the RE sandbox.
- **Git & Universal Structural Binary Diff (`reforge git`, `reforge diff`)**:
  - `reforge diff <A> <B>` works inside or outside Git: emits color-coded unified text diffs or full **RE Structural Binary Diffs** (size, entropy, section, import, export, string, and byte-offset deltas — force with `--binary`).
  - `reforge git scan` / `reforge git commit`: mandatory pre-commit **Secret-DLP & Trojan-Source BiDi** gate on staged `+` additions, plus `status`, `diff` (auto-collapses lockfile/minified noise), `log`, `show`, `blame`, `checkpoint`, and headless `review`.
- **Context7 Live Docs (`reforge docs <library> <concept>`)**: Version-accurate library & framework documentation cached locally inside the RE sandbox (`CONTEXT7_API_KEY` optional, with Windows Registry fallback).
- **Driftwatch Dependency Auditing (`reforge drift`)**: Pure-Rust multi-registry auditor (npm, crates.io, PyPI, GitHub — using `GITHUB_TOKEN`/`GH_TOKEN` with Windows Registry fallback) that extracts dependency versions directly from workspaces or compiled binaries, plus live `atrisorb/driftwatch` MCP sync (`audit`, `sync`, `digest`).
- **Craft App Suite (`reforge craft`)**: Discovers `craft-launcher`, `artcraft` core, `craft-extensions` store, and all 16 canonical pure-Rust Craft Apps (`PhotoCraft`, `VectorCraft`, `FilmCraft`, `LightCraft`, `PdfCraft`, `EffectCraft`, `DesignCraft`, `WordCraft`, `DeckCraft`, `GridCraft`, `CADCraft`, `SoundCraft`, `FigCraft`, `TextureCraft`, `MaterialCraft`, `AniCraft`) + companion `<slug>-cli` binaries & sandboxed MCP servers; validates hostile extension manifests (`<= 64 KiB`, rejects traversal & self-declared `trust_tier`) and code-free WCAG 2.1 `theme.json`/`material.json` palettes; includes pure-Rust Adobe InDesign `.indd`/`.indt` header/XMP inspection + sandboxed `indd` CLI (`INDD -> IDML`).
- **Standalone `storytold/craft-anything` (`reforge craft-anything`)**: Cleanly separated MCP 2.0 stdio bridge (`craft-anything-cli mcp --clean-room`), Stage 2 deep-probe enrichment, and Stage 6 `web-pixels-compare` visual parity verification.

---

## Security Model & Context Hygiene

### Security Profiles & Sandboxing

Switchable live per session via `--profile`, `/profile`, or `F3` Settings:

| Profile | Behavior |
| --- | --- |
| `READ-ONLY` | Only read-only inspection tools and verified read-only shell commands are exposed/permitted; all writes, installs, and mutating Git/shell actions are blocked. |
| `ASSISTED` *(default)* | Read-only RE inspection auto-approved; workspace writes, network fetches, package installs, and mutating commands require explicit user confirmation. |
| `AUTONOMOUS` | Read-only and sandbox/workspace actions auto-approved; destructive system actions and package installs still prompt for confirmation. |

Shell command classification parses compound chains (`&&`, `||`, `;`, `|`, subshells, encoded PowerShell) and blocks silent access to sensitive host paths (`~/.ssh`, `~/.aws`, `~/.gnupg`, private keys, inline config secrets).

### Prompt-Injection Defense, Taint Interlock & Secret-DLP

- **Cryptographic Spotlighting**: Every non-trusted tool output (binaries, strings, web captures, MCP outputs) is wrapped in a per-session SHA-256 nonced boundary (`<<<UNTRUSTED_DATA nonce=...>>>`) with breakout delimiter escaping.
- **De-Steganography & Injection Scanning**: Strips stealth/zero-width/BiDi/Unicode-Tag characters, scans for indirect prompt-injection patterns (including Base64-encoded payloads), and triggers a **Taint Interlock** that automatically suspends pre-approved mutations whenever injection is suspected (`off` | `standard` | `paranoid`). Also available offline at 0 tokens via `reforge defense scan <file>`.
- **Secret Egress DLP (`host-only` | `strict` | `off-for-local`)**: Before any tool output leaves the machine to an LLM, `redact_secrets` strips active provider API keys, sensitive process env variables (including alias names), sensitive secrets loaded from `.env` files and Windows Registry, and (in `strict` mode) generic credential & PEM private key patterns.

Reforge checks the HTTP(S) endpoint host to determine whether a provider runs locally. Only `localhost` and loopback IP addresses qualify for `off-for-local`. A remote Ollama server still works without a key and follows the remote redaction policy.

### 3-Stage Context Hygiene & Multi-Breakpoint Caching

Token totals include cached input. The cache hit rate divides tokens read from cache by all input tokens, including cache writes. Older sessions keep their saved counters, so historical Anthropic totals can undercount cached input.

- **2-Tier Cache-Stable Prompt + Env Delta Sensor**: Separates static instructions from deterministically sorted environment/connector manifests so prompt caches stay warm across turns, emitting compact `<reforge_env_delta>` updates only when host state changes.
- **Stage 1 — Zero-Token Auto-Pruning (`/prune`)**: Masks stale bulky tool outputs into sandbox file pointers while keeping the most recent tool results and `[SEEN]` headers intact.
- **Stage 2 — Structured Compaction (`/compact [focus]`) & Handoff (`/handoff [path]`)**: Condenses older turns while preserving `[SEEN]` evidence, negative constraints, `/pin` rules, and valid `tool_call`/`tool_result` turn boundaries.
- **Stage 3 — Overflow Circuit Breaker & Recovery**: Applies model-aware pre-clamp ceilings, triggers emergency compaction before hitting context limits, and performs 1-shot graceful recovery on provider `context_length_exceeded` errors.

---

## CLI Command Reference

Global options available on every command:
`--provider <ID>`, `--model <NAME>`, `--theme <SLUG>`, `--profile <read-only|assisted|autonomous>`, `--ascii`, `--no-setup`.

| Command | Description |
| --- | --- |
| `reforge` / `reforge chat` | Launch the interactive 6-tab TUI workbench |
| `reforge setup` | Interactive one-by-one optional RE tool installer & LLM provider selector |
| `reforge doctor` | Diagnose OS, storage, 42 RE tools, credential sources, providers & integrations |
| `reforge ask <prompt>` | Headless single-turn agent task (`--file`, `-c/--connector`, `-y`, `--json`) |
| `reforge triage <file>` | Instant 0-token pure-Rust binary/format triage (`--strings`, `--hexdump`, `--json`) |
| `reforge pipeline <subcmd>` | `run`, `classify`, `blueprints`, `list`, `status`, `resume` |
| `reforge web <subcmd>` | `recon <url>`, `capture <url>`, `har <file>`, `sourcemap <file>` |
| `reforge git <subcmd>` | `status`, `diff`, `log`, `show`, `blame`, `stage`, `unstage`, `commit`, `scan`, `checkpoint`, `review` |
| `reforge diff <A> <B>` | Universal unified text diff or RE Structural Binary Diff (`--binary`, `-U`, `--json`) |
| `reforge connector <subcmd>` | `list`, `import <path> [--scope user\|project]`, `inspect <id>`, `remove <id>` |
| `reforge config <subcmd>` | `show`, `path`, `set <key> <val> [--scope]`, `reset [--scope]` |
| `reforge drift <subcmd>` | `audit [path]`, `sync <path>`, `digest` |
| `reforge docs <lib> <topic>` | Query cached Context7 version-aware documentation |
| `reforge defense scan <file>` | Offline 0-token prompt-injection, stealth Unicode & secret scan (`--json`) |
| `reforge craft <subcmd>` | `status`, `apps`, `route <file>`, `theme <path>`, `indd <file> [--convert-idml]` |
| `reforge craft-anything <subcmd>` | `status`, `commands`, `doctor`, `compare <before.png> <after.png>` |
| `reforge logo` | Render canonical brand wordmark or export `--svg` / `--png` (`--scale`) |

---

## TUI Keyboard Shortcuts & Slash Commands

### Keyboard Shortcuts

| Key | Action |
| --- | --- |
| `Ctrl+P` | Open fuzzy **Command Palette** from any tab |
| `F1` .. `F6` | Switch tabs: Chat, Connectors, Settings, RE Env, Sessions, Git & Diff (mouse-clickable) |
| `Ctrl+K` / `Ctrl+O` / `Ctrl+G` | Jump directly to Connectors / Settings Studio / Git & Diff Workbench |
| `/` (in `F2` / `F4`) | Live filter Connectors or RE tools (`installed`, `missing`, category, name) |
| `r` (in `F3` Providers) | Hot-reload process env, `.env` files, and Windows Registry credentials |
| `t` / `a` (in `F3` Providers) | Test live provider connectivity / Add custom provider |
| `u` / `p` (in `F3` Settings) | Save configuration to **User Scope** / **Project Scope** |
| `Shift+Enter` | Insert newline in chat input (`Ctrl+A`/`E`/`W`/`U`, `Left`/`Right`/`Home`/`End`) |
| `Ctrl+T` | Cycle 10 visual & WCAG accessibility themes live |
| `Ctrl+N` / `Ctrl+H` / `Ctrl+Q` | New Session / Help Overlay / Save Session & Quit |

### Slash Commands (inside `F1` Chat)

| Command | Action |
| --- | --- |
| `/triage <path>` | Instant 0-token native RE triage into chat |
| `/pipeline <target>` | Launch 6-stage RE pipeline |
| `/web <url>` / `/drift [path]` / `/docs <lib> <topic>` | Run static web recon, Driftwatch audit, or Context7 docs lookup |
| `/git [subcmd]` / `/diff [args]` / `/commit [msg\|ai]` / `/review` / `/blame` | Git & diff actions directly from chat |
| `/provider [id]` / `/model [name]` | List providers (`*ready` markers) or switch active provider/model |
| `/profile [mode]` / `/theme [id]` / `/defense [cmd]` | Switch security profile, visual theme, or prompt-injection shield |
| `/connectors` / `/import <path>` / `/settings` / `/env` / `/setup` | Open tabs, import connectors, or launch Setup Wizard |
| `/prune` / `/compact [focus]` / `/pin <rule\|list\|clear>` / `/hygiene` / `/handoff [path]` | Context hygiene, pinned constraints, cache telemetry & portable handoff |
| `/export [path]` / `/logo` / `/new` / `/help` / `/quit` | Export Markdown report, show logo, manage sessions |

---

## Development, Testing & Licensing Policy

The streaming integration tests use a loopback HTTP server for all five protocols and require no provider accounts. Session JSON, pipeline manifests and configuration files are written to a temporary file in the destination directory and replaced after the write succeeds. Pipeline commands accept an exact run ID or a unique prefix.

```bash
# Check formatting
cargo fmt --all -- --check

# Run unit, integration and documentation tests
cargo test --locked

# Enforce strict zero-warning lints (unsafe_code = "forbid", clippy::correctness = "deny")
cargo clippy --locked --all-targets -- -D warnings

# Verify permissive-only dependency license policy (configured in deny.toml)
cargo deny check licenses
```

[`deny.toml`](deny.toml) restricts third-party dependencies strictly to permissive licenses (`MIT`, `Apache-2.0`, `BSD-3-Clause`, `ISC`, `Unicode-3.0`, `Zlib`, `MPL-2.0`, `CDLA-Permissive-2.0`).

---

## License

Licensed under the **MIT License** — Copyright (c) 2026 **atrisorb**. See [`LICENSE`](LICENSE) for the full text.
