# Reforge (`reforge`)

**Universal cross-platform CLI/TUI LLM agent client specialized for software reverse engineering.**

Built in Rust (`ratatui` + `tokio` + `goblin` + `reqwest`) as a single fast native binary for **Windows, macOS, and Linux** with zero runtime dependencies.

## Highlights

- **Universal Multi-Protocol LLM Support**:
  - OpenAI Chat Completions (`/v1/chat/completions`) — OpenAI, OpenRouter, DeepSeek, Groq, xAI, Mistral, LM Studio, vLLM, LocalAI, or any custom compatible endpoint
  - OpenAI Responses API (`/v1/responses`)
  - Anthropic Messages API (`/v1/messages`) — Claude & Anthropic-compatible proxies with automatic prompt caching (`cache_control: ephemeral`) and extended thinking support
  - Google Gemini Native API (`streamGenerateContent`)
  - Ollama Native API (`/api/chat` + `/api/tags` local discovery)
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
- **Structured 6-Stage Hybrid RE Pipeline (`reforge pipeline`)**:
  - `1. Ingest & Sandbox` -> `2. Extract & Inventory` (native binary triage / Playwright web capture) -> `3. Enrich` (**Context7** live docs + **`atrisorb/driftwatch`** version drift audit) -> `4. Spec Synthesis` (`[SEEN]`/`[INFERRED]`/`[UNKNOWN]`) -> `5. Clean-Room Build` -> `6. Verify & ArtCraft AutoCraft Handoff` (`06-autocraft-handoff.json`).
  - Fully persisted under `.reforge/pipelines/<run-id>/` and resumable at any stage.
- **Native Web & Playwright RE Suite (`reforge web`)**:
  - Pure-Rust static HTTP recon (`web_static_recon`), native headless **Playwright** DOM + XHR/Fetch/GraphQL/WebSocket + desktop/mobile screenshot capture (`web_playwright_capture`), pure-Rust HAR API distiller (`re_parse_har`), and path-safe SourceMap unpacker (`re_unpack_sourcemap`).
- **ArtCraft Suite Complementary Synergy** *(zero duplication with `craft-anything`)*:
  - **TokenCraft**: built-in `tokencraft` provider preset + `/v1/catalog/models` discovery.
  - **AutoCraft**: single-gate mechanical verification + `reforge.autocraft.handoff.v1` JSON handoff.
  - **Craft Extensions**: deterministic conversion of `craft-extension.toml` packages under hostile-input bounds + WCAG 2.1 contrast ratio validator for themes.
  - **Specialized Formats**: native routing for CAD (`DWG`/`DXF` -> `acadrust`), InDesign (`INDD` -> `indd-utils`), PSD/PDF.
- **Supercharged `atrisorb/driftwatch` + `Context7` Harmony (`reforge drift`, `reforge docs`)**:
  - Auto-discovers local `atrisorb/driftwatch` MCP server (`get_digest`, `assess_update`, `add_platform`) AND provides a pure-Rust multi-registry auditor (npm, crates.io, PyPI, GitHub) that extracts exact dependency versions directly from compiled binaries or extracted bundles.
  - Native JSON-RPC/SSE Context7 client with local sandbox disk cache tuned for RE comprehension and clean-room rebuilds.
- **Universal In-CLI Visual Configuration & Accessibility**:
  - Edit providers, endpoints, masked API keys, models, themes, accessibility modes, safety profiles, and RE settings directly inside the TUI (`F3` / `Ctrl+O`) and persist to **User Scope** (`[u]`) or **Project Scope** (`[p]`).
  - 8 curated themes including **WCAG AAA High-Contrast Dark/Light**, **Okabe-Ito Colorblind Safe**, and **Monochrome / `NO_COLOR`** plus `--ascii`, reduced motion, and full keyboard-only navigation.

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
| `F1` .. `F5` | Switch tabs: Chat, Connectors, Settings, RE Env, Sessions |
| `Ctrl+K` | Open Connectors Switchboard (live ON/OFF toggles per conversation) |
| `Ctrl+O` | Open Universal Settings Studio (`u` Save User / `p` Save Project) |
| `Ctrl+E` | Open Host Self-Awareness & RE Toolchain Workbench |
| `Ctrl+T` | Cycle Visual & Accessibility Themes |
| `Ctrl+N` | Start New Session |
| `Ctrl+H` | Toggle Help Overlay |
| `Ctrl+Q` | Save Session & Quit |
