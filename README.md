<p align="center">
  <img src="assets/reforge-logo.svg" alt="REFORGE Logo" width="560" height="96" />
</p>

<h1 align="center">Reforge (<code>reforge</code>)</h1>

<p align="center">
  <strong>Universal cross-platform CLI/TUI LLM agent client specialized for software reverse engineering.</strong>
</p>

Built in Rust (`ratatui` + `tokio` + `goblin` + `reqwest`) as a single fast native binary for **Windows, macOS, and Linux** with zero runtime dependencies.

> **100% Pixel-Perfect Brand Identity**: The official `70x12` solid-block **REFORGE** wordmark (`assets/reforge-logo.svg` & `assets/reforge-logo.png`, with anodized dual-temperature metallic sheen and refined split-leg `R`) and its 24-bit TrueColor half-block terminal rendering (`▀`/`▄`/`█`, `70x6` cells) are generated from the **exact same single-source pixel matrix and RGB palette** (`src/theme/logo.rs`), verified mathematically pixel-for-pixel by automated tests. Run `reforge logo` (or `/logo` inside TUI) to inspect or export it anytime.

## Highlights

- **Universal Multi-Protocol LLM Support**:
  - **OpenAI Responses API** (`/v1/responses`) + **OpenAI-Compatible Chat Completions** (`/v1/chat/completions`) for OpenAI, xAI, Mistral, DeepSeek, Groq, OpenRouter, TokenCraft, LM Studio, vLLM, or any custom endpoint — with 5-level `reasoning.effort` (`none|low|medium|high|xhigh`) and reasoning summary streaming
  - **Anthropic Messages API (`2026-10-21`)** (`/v1/messages` with `Authorization: Bearer` auth) with **Adaptive Thinking** (`thinking: { type: "adaptive", display: "summarized" }`, `output_config.effort`, signed `thinking` blocks replayed across tool-use turns) and multi-breakpoint prompt caching (`cache_control: ephemeral`)
  - **Google Gemini Native API** with `x-goog-api-key` header auth, `thinkingConfig.thinkingLevel`, thought streaming, and multi-turn `thoughtSignature` preservation
  - **Ollama Native API** (`/api/chat` + `/api/tags`) with local model discovery and native `think` / `message.thinking` streaming
  - **MCP 2.0 (`2026-07-28`) Streamable HTTP & Stdio Bridge**: stateless per-request `_meta` (protocol version, client info, capabilities), mirrored `MCP-Protocol-Version` / `Mcp-Method` / `Mcp-Name` / `Mcp-Param-*` headers, `server/discover` probing, JSON + SSE response parsing, and automatic fallback to the `initialize` handshake for legacy (`2025-11-25` and earlier) servers
- **Built for Reverse Engineering (LeanREA-Native)**:
  - Zero-dependency pure-Rust triage (`re_triage`, `re_strings`, `re_hexdump`) for PE/ELF/Mach-O/Fat binaries, WebAssembly, Android APK/DEX, Electron ASAR, Flutter AOT snapshots (auto-extracts Dart snapshot hash), Hermes bytecode, SQLite3, PCAP/PCAPNG, SquashFS firmware, and minified JS bundles.
  - Isolated copy sandbox (`$TMPDIR/reforge-re/<target-hash>/`) so originals are never modified.
  - Strict evidence discipline (`[SEEN]` / `[INFERRED]` / `[UNKNOWN]`) and token-saving output caps with automatic full-output overflow capture.
- **Interactive One-by-One Optional Tool Setup (`reforge setup`)**:
  - Automatically prompts on first run (and anytime via `reforge setup` or `/setup`) to install optional RE tools one by one (`rg`, `jq`, `fd`, `cargo`, `cargo-audit`, `go`, `node`, `asar`, `radare2`, `rizin`, `llvm-objdump`, `jadx`, `apktool`, `ilspycmd`, `wabt`, `sqlite3`, `tshark`, `binwalk`, `python/uv`, `ghidra`) using the detected OS package manager.
- **Maximum Agent Self-Awareness**:
  - Live Environment Manifest injected dynamically: OS, CPU arch, shell, CWD, sandbox dir, installed vs missing RE tools (with built-in fallbacks), active Security Profile (`READ-ONLY` / `ASSISTED` / `AUTONOMOUS`), active Connectors, and context token budget.
- **Unified Connectors + Deterministic Auto-Converter**:
  - Replaces fragmented MCP servers, Skills, and Plugins with ONE unified `Connector` primitive (`connector.toml`) toggled ON/OFF live per conversation (`F2` / `Ctrl+K`) — even mid-session!
  - Deterministically converts any `SKILL.md`, `mcp_config.json` (`mcpServers`), Plugin bundle (`plugin.json`), or rules file (`CLAUDE.md` / `.cursorrules`) via `reforge connector import <path>`, `/import <path>`, or dropping into `connectors/inbox/`, automatically deduplicating identical competencies and MCP endpoints.
- **Agnostic 14-Archetype Pipeline Classifier + LLM Ambiguity Fallback + Always-Loaded `REFORGE_PIPELINE.md`**:
  - Deterministically routes ANY target across **14 complete pipelines**: Android Mobile (APK/AAB/Flutter/Hermes/Emulator), iOS Mobile (IPA/IPSW/Mach-O/ObjC-Swift), Unity Game (Mono/IL2CPP/AssetRipper/Unity), Godot Game (`.pck`/`gdre_tools`/Godot), Unreal Game (`.pak`/`.utoc`/`.ucas`), Generic Game/ROM/3D/Emulators (Blender/RenderDoc/FFmpeg/RetroArch/Dolphin/QEMU), Electron Desktop, Web/Playwright, Native PE/ELF/Mach-O/Rust/Go, .NET CLR, WebAssembly, Firmware/IoT, SQLite/PCAP Forensics, and Creative/Document Formats (DWG/DXF/INDD/IDML/PSD/PDF/SVG/FIG/RAW).
  - When a target is ambiguous, explicitly asks the user whether to let the environment-aware LLM select the optimal pipeline or choose manually.
  - **Interactive Preflight Dependency & Disk Gate**: checks installed versions (`semver >= min_version`) and non-PATH OS paths first, displays **fundamental tools as LOCKED** and **optional tools as multi-select checkboxes**, lists free space on **every mounted disk**, **hard-blocks** installation if free space is insufficient, and lets you press **`[r]` to refresh disk space live** without closing the terminal!
  - Deterministically generates **`REFORGE_PIPELINE.md`** (automatically loaded into every LLM turn just like `CLAUDE.md`) with exact resolved paths, versions, fallbacks, domain pitfalls, and artifact contracts.
- **Structured 6-Stage Hybrid RE Pipeline (`reforge pipeline`)**:
  - `1. Ingest & Sandbox` -> `2. Extract & Inventory` (native binary triage / INDD-XMP / Playwright web capture / optional `craft-anything-cli` probe) -> `3. Enrich` (**Context7** live docs + **`atrisorb/driftwatch`** version drift audit) -> `4. Spec Synthesis` (`[SEEN]`/`[INFERRED]`/`[UNKNOWN]`) -> `5. Clean-Room Build` -> `6. Verify & Parity Gate` (`06-verify-gate.json`, optional `craft-anything` `web-pixels-compare`, and opt-in `--autocraft` packet).
  - Fully persisted under `.reforge/pipelines/<run-id>/` and resumable at any stage.
- **Native Web & Playwright RE Suite (`reforge web`)**:
  - Pure-Rust static HTTP recon (`web_static_recon`), native headless **Playwright** DOM + XHR/Fetch/GraphQL/WebSocket + desktop/mobile screenshot capture (`web_playwright_capture`), pure-Rust HAR API distiller (`re_parse_har`), and path-safe SourceMap unpacker (`re_unpack_sourcemap`).
- **ArtCraft / Craft App Suite Collection (`reforge craft`, Connector `craft-app-suite`)**:
  - **Launcher & All 16 Pure-Rust Craft Apps**: Discovers `craft-launcher`, `artcraft` core, and all 16 canonical apps (`PhotoCraft`, `VectorCraft`, `FilmCraft`, `LightCraft`, `PdfCraft`, `EffectCraft`, `DesignCraft`, `WordCraft`, `DeckCraft`, `GridCraft`, `CADCraft`, `SoundCraft`, `FigCraft`, `TextureCraft`, `MaterialCraft`, `AniCraft`) with extension-based format routing (`CADCraft` backed by external pure-Rust crate `hakanaktt/acadrust`).
  - **Craft Extensions (`craft-ext-core` / `craft-ext-store`)**: Hostile-input manifest validator (`<= 64 KiB`, rejects path traversal, rejects self-declared `trust_tier`, enforces code-free themes) + `theme.json`/`material.json` WCAG 2.1 contrast validator.
- **Standalone `storytold` Ecosystem Synergy** *(cleanly separated from the Craft App Suite — zero duplication)*:
  - **`craft-anything` (`reforge craft-anything`, Connector `craft-anything`)**: Live MCP 2.0 stdio bridge (`craft-anything-cli mcp --clean-room`), Stage 2 deep-probe enrichment, and Stage 6 `web-pixels-compare` visual parity gate — without nesting `rebuild` or duplicating Reforge's orchestrator.
  - **`tokencraft` (`reforge tokencraft`, Connector `tokencraft-gateway`)**: Built-in `tokencraft` provider preset + `/ready` health probe, `/v1/catalog/models` multi-modal discovery, `/v1/quotes` budget estimation, and `/v1/requests/{id}` tracking.
  - **`indd-utils` (`reforge craft indd` / `re_indd_inspect`)**: Built-in zero-dependency pure-Rust INDD header & embedded XMP inspector + standalone `indd` CLI bridge (`info`, `uids`, `xmp`, `audit --tsv`, and sandbox-isolated `INDD -> IDML` conversion).
  - **`autocraft` (`reforge autocraft`, Connector `autocraft-github`) & `craft-repo-status-app`**: Standalone GitHub backlog/PR harness (`pnpm`/Node 24/SQLite `mirror.db` read-only inspection) with strictly opt-in `--autocraft` single-gate packets using authentic AutoCraft states (`waiting` / `needs_answer`).
- **Supercharged `atrisorb/driftwatch` + `Context7` Harmony (`reforge drift`, `reforge docs`)**:
  - Auto-discovers local `atrisorb/driftwatch` MCP server (`get_digest`, `assess_update`, `add_platform`) AND provides a pure-Rust multi-registry auditor (npm, crates.io, PyPI, GitHub) that extracts exact dependency versions directly from compiled binaries or extracted bundles.
  - Native JSON-RPC/SSE Context7 client with local sandbox disk cache tuned for RE comprehension and clean-room rebuilds.
- **Total Git & Diff Synergy (`F6` / `Ctrl+G`, `reforge git`, `reforge diff`)**:
  - **Interactive `F6 Git & Diff Workbench`**: live branch/ahead-behind/dirty badges in header & status bar, 3 sub-views (**Changes & Diff**, **Commit History**, **Branches & Stashes**), color-coded unified diff viewer with old/new line-number gutter, interactive staging (`Space`/`a`), commit modal (`c`), **AI Commit drafting (`C`)**, **AI Diff/Commit Review (`R`)**, non-destructive checkpoints (`w`), branch switching & stash management.
  - **Pre-Commit Secret-DLP & Trojan-Source Gate**: deterministically scans staged `+` additions for API keys, private keys (PEM), BiDi override attacks, and indirect prompt injection (`reforge git scan`, `reforge git commit`, `/commit`).
  - **10 Native Agent Git/Diff Tools**: `git_status`, `git_diff` (auto-collapses lockfile/minified noise), `git_log`, `git_blame`, `git_show`, `diff_compare`, `git_stage`, `git_commit`, `git_checkpoint`, `git_apply_patch` — capability-filtered in `READ-ONLY` profile and cryptographically spotlighted against prompt injection.
  - **Universal Pure-Rust `reforge diff <A> <B>` & `/diff`**: works inside OR outside Git — emits color-coded unified diffs for text files and full **RE Structural Binary Diffs** (size/entropy/section/import/export/string/byte-offset deltas) for compiled builds, APKs, or firmware.
- **Universal In-CLI Visual Configuration, Ergonomics & Accessibility**:
  - Edit providers, endpoints, masked API keys, models, themes, accessibility modes, safety profiles, and RE settings directly inside the TUI (`F3` / `Ctrl+O`) with a **live theme color swatch & WCAG 2.1 contrast grade**, and persist to **User Scope** (`[u]`) or **Project Scope** (`[p]`).
  - **10 curated themes**: `Obsidian RE`, `Forge Ember` (official brand palette), `Tokyo Night RE`, `Catppuccin Mocha`, `Nord Arctic`, `Solarized Dark`, **WCAG AAA High-Contrast Dark/Light**, **Okabe-Ito Colorblind Safe**, and **Monochrome / `NO_COLOR`** plus `--ascii`, reduced motion, rounded modern borders, and vertical scrollbars on every panel.
  - **State-of-the-Art TUI UX**: Startup Welcome Hero with the exact pixel-perfect logo, fuzzy **Command Palette (`Ctrl+P`)**, stateful Markdown + syntax-accented code blocks & inline `[SEEN]`/`[INFERRED]`/`[UNKNOWN]` badges, visual **Context Budget gauge**, UTF-8 cursor-aware multiline input (`Shift+Enter`, `Left`/`Right`/`Home`/`End`/`Ctrl+A`/`E`/`W`/`U`), live `/` search filters on Connectors & 42+ RE tools, selectable slash-command autocomplete, and full mouse support (click tabs, click rows/switches, wheel-scroll active panes).

## Quick Start

```bash
# Build & install locally
cargo install --path .

# First-run interactive setup + TUI workbench
reforge

# Re-run one-by-one optional RE tools installer
reforge setup

# Instant zero-token native binary triage
reforge triage ./path/to/binary --strings --hexdump

# Deterministically import a foreign Skill, MCP JSON, or Plugin into a unified Connector
reforge connector import ./path/to/SKILL.md --scope user
reforge connector import ./mcp_config.json --scope project
reforge connector list

# Inspect host awareness, RE tools, providers, and scopes
reforge doctor

# Headless / scriptable RE agent turn
reforge ask "Summarize imported capabilities and embedded strings" --file ./app.bin --profile read-only
```

## TUI Keyboard Shortcuts

| Key | Action |
| --- | --- |
| `Ctrl+P` | Open fuzzy **Command Palette** from any tab |
| `F1` .. `F6` | Switch tabs: Chat, Connectors, Settings, RE Env, Sessions, **Git & Diff** (also mouse-clickable) |
| `Ctrl+G` | Jump directly to the **F6 Git & Diff Workbench** (live refresh) |
| `Ctrl+K` / `Ctrl+O` | Jump to Connectors Switchboard / Universal Settings Studio (`u` User / `p` Project) |
| `/` (in `F2` / `F4`) | Live search/filter Connectors or 42+ RE tools (`installed`, `missing`, category, name) |
| `Shift+Enter` | Insert newline in chat prompt (`Ctrl+A`/`E`/`W`/`U`, `Left`/`Right`/`Home`/`End`) |
| `Ctrl+T` | Cycle 10 Visual & Accessibility Themes live |
| `Ctrl+N` / `Ctrl+H` / `Ctrl+Q` | New Session / Scrollable Help Overlay / Save Session & Quit |

## LLM Context Hygiene, Prompt-Injection Defense & Environment Symbiosis

- **Cryptographic Spotlighting & Taint Interlock**: Every non-trusted tool output (binaries, strings, web captures, MCP results) is wrapped in a per-session SHA-256 nonced boundary (`<<<UNTRUSTED_DATA nonce=...>>>`), stripped of stealth/bidi/Unicode-Tag steganography, scanned for indirect prompt injection (including Base64-encoded payloads), and protected by a Taint Interlock that suspends pre-approved patterns and forces explicit confirmation whenever injection is suspected.
- **Compound Shell & Sensitive Path Guard + Egress DLP**: Parses chained shell pipelines (`&&`, `||`, `;`, `|`, subshells, encoded PowerShell), blocks silent reads of `~/.ssh`, `~/.aws`, `~/.gnupg`, or inline API keys, redacts active host secrets before egress (`host-only` / `strict` / `off-for-local`), and scans imported foreign `SKILL.md`/plugins during Connector conversion.
- **3-Stage Context Hygiene & Multi-Breakpoint Caching**:
  - **2-Tier Cache-Stable System Prompt** + zero-invalidation `<reforge_env_delta>` live environment sensor + capability-aware sorted tool schemas + live `env_inspect` tool.
  - **Multi-Breakpoint Prompt Caching**: Anthropic ephemeral breakpoints (static prefix, environment block, tools, rolling conversation turn) and OpenAI `prompt_cache_key`.
  - **Stage 1 Auto-Pruning (`/prune`)**: zero-token observation masking archives stale bulky tool outputs to the sandbox while preserving recent results and `[SEEN]` headers.
  - **Stage 2 Structured Compaction (`/compact [focus]`) & Portable Handoff (`/handoff`)**: preserves `[SEEN]` evidence, negative constraints, `/pin` rules, and safe `tool_call`/`tool_result` turn boundaries.
  - **Stage 3 Overflow Circuit Breaker & Recovery**: model-aware pre-clamp ceilings (e.g. 240K practical ceiling on 1M-token models), automatic emergency compaction before overflow, and 1-shot graceful recovery on provider `context_length_exceeded`.
  - **Offline Scanner CLI**: `reforge defense scan <file> [--json]` (0 LLM tokens).

