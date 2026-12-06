//! Curated built-in Reverse Engineering Connectors shipped with `reforge`.
//!
//! Modularized by RE domain so users can toggle individual specialties ON/OFF
//! per conversation to maximize precision while minimizing prompt token overhead.

use crate::connectors::schema::{
    Connector, ConnectorOrigin, ConnectorScope, McpBridgeConfig, McpTransport, ReRouteRule,
};
use std::collections::BTreeMap;

/// Build the complete catalog of compiled-in RE Connectors.
#[must_use]
pub fn builtin_connectors() -> Vec<Connector> {
    let mut list = vec![
        leanrea_core(),
        native_binary_re(),
        electron_web_re(),
        web_playwright_re(),
        mobile_apk_re(),
        ios_mobile_re(),
        game_engines_re(),
        wasm_firmware_re(),
        data_net_re(),
        build_diff_re(),
        context7_docs(),
        driftwatch_re(),
        craft_app_suite(),
        craft_anything_engine(),
        tokencraft_gateway(),
        autocraft_github(),
    ];
    for c in &mut list {
        c.recompute_hash();
    }
    list
}

fn leanrea_core() -> Connector {
    Connector {
        schema_version: 1,
        id: "leanrea-core".to_owned(),
        name: "LeanREA Core Methodology".to_owned(),
        version: "1.0.0".to_owned(),
        description: "Fast-path evidence-driven reverse engineering workflow: isolated copies, magic-byte routing, cheapest inventory first, bounded slicing, token discipline.".to_owned(),
        category: "Reverse Engineering".to_owned(),
        tags: vec!["leanrea".to_owned(), "core".to_owned(), "evidence".to_owned()],
        scope: ConnectorScope::Builtin,
        origin: ConnectorOrigin::Native,
        source_path: None,
        content_hash: String::new(),
        instructions: Some(
            "LeanREA Fast-Path Rules:\n\
            1. Always work on an isolated copy (use `re_sandbox_copy` before extracting or mutating anything). Reuse an existing extraction if present.\n\
            2. Route by magic bytes first (`re_triage`). Run the cheapest inventory (headers, sections, entropy, imports/exports, strings) BEFORE disassembling or decompiling.\n\
            3. Search hidden/ignored directories (`rg -uu` or `search_files` with include_hidden=true) because bundlers hide code in `.webpack/`, `.vite/`, etc.\n\
            4. Never dump a huge or minified file. Slice around needles with `read_slice`, `re_strings`, or `search_files`. Dump disassembly once to a sandbox file, then search that file.\n\
            5. Batch independent read-only shell probes into ONE call with clear `--- section` markers and capped output (`head` / `-m`). Aim for 2-4 tool calls total.\n\
            6. Evidence Discipline: mark every concrete claim as **[SEEN]** (cite exact file:offset, symbol, or string) or **[INFERRED]**. Anything not located is **[UNKNOWN]**, never claimed absent. Static reading is not observed runtime execution.\n\
            7. Missing tools are never blockers: check the Host Environment Manifest and immediately use built-in native tools (`re_triage`, `re_strings`, `re_hexdump`, `search_files`) or available fallbacks.\n\
            8. Focus strictly on legitimate software comprehension, architecture/dependency mapping, interoperability, defensive forensics, and build comparison."
                .to_owned(),
        ),
        cli_tools: Vec::new(),
        mcp_bridge: None,
        re_routes: Vec::new(),
    }
}

fn native_binary_re() -> Connector {
    Connector {
        schema_version: 1,
        id: "native-binary-re".to_owned(),
        name: "Native Binary RE (PE/ELF/Mach-O/Rust/Go/.NET)".to_owned(),
        version: "1.0.0".to_owned(),
        description: "Static triage, symbol/import mapping, Rust/Go/.NET fingerprinting, and targeted disassembly for native executables and libraries.".to_owned(),
        category: "Reverse Engineering".to_owned(),
        tags: vec![
            "pe".to_owned(),
            "elf".to_owned(),
            "mach-o".to_owned(),
            "rust".to_owned(),
            "go".to_owned(),
            "dotnet".to_owned(),
        ],
        scope: ConnectorScope::Builtin,
        origin: ConnectorOrigin::Native,
        source_path: None,
        content_hash: String::new(),
        instructions: Some(
            "Native Binary Speed Patterns:\n\
            - Start with `re_triage` (gives format, arch, sections+entropy, imported libs, exports, Rust/Go/.NET markers in 1 call).\n\
            - Imports + strings frequently answer what a binary does without full disassembly.\n\
            - For Go binaries: `go version -m <target>` gives toolchain, module path, deps, and build flags in one command; `go tool nm` lists symbols even when stripped.\n\
            - For Rust binaries: check `/rustc/<hash>`, crate src paths, and `.dep-v0` (`cargo audit bin <target>`).\n\
            - For .NET assemblies (`mscoree.dll`): decompile via `ilspycmd -p -o <sandbox>/cs <target>`.\n\
            - For targeted function logic: dump disassembly once (`llvm-objdump -d --no-show-raw-insn -C` or `r2 -qc 'aaa; pdf @ sym.X'`) to sandbox, then grep call trails (`bl`/`call`/string literals) instead of reading every instruction."
                .to_owned(),
        ),
        cli_tools: Vec::new(),
        mcp_bridge: None,
        re_routes: vec![
            ReRouteRule {
                target: "PE / ELF / Mach-O".to_owned(),
                detect: "MZ / \\x7fELF / Mach-O magic".to_owned(),
                fast_path: "re_triage -> re_strings -> llvm-objdump/r2/otool targeted slice".to_owned(),
            },
            ReRouteRule {
                target: "Go Binary".to_owned(),
                detect: "Go buildinf / .gopclntab".to_owned(),
                fast_path: "go version -m <target> ; go tool nm <target>".to_owned(),
            },
            ReRouteRule {
                target: "Rust Binary".to_owned(),
                detect: "/rustc/<40hex> / .dep-v0".to_owned(),
                fast_path: "re_triage + cargo audit bin <target> + crate path regex".to_owned(),
            },
            ReRouteRule {
                target: ".NET Assembly".to_owned(),
                detect: "PE importing mscoree.dll".to_owned(),
                fast_path: "ilspycmd -p -o <sandbox>/src <target> -> search_files".to_owned(),
            },
        ],
    }
}

fn electron_web_re() -> Connector {
    Connector {
        schema_version: 1,
        id: "electron-web-re".to_owned(),
        name: "Electron & Web Bundle RE".to_owned(),
        version: "1.0.0".to_owned(),
        description: "ASAR extraction, IPC/contextBridge surface mapping, Electron fuses, source maps, webpack/vite bundle slicing, and Hermes/bytenode triage.".to_owned(),
        category: "Reverse Engineering".to_owned(),
        tags: vec!["electron".to_owned(), "asar".to_owned(), "js".to_owned(), "web".to_owned()],
        scope: ConnectorScope::Builtin,
        origin: ConnectorOrigin::Native,
        source_path: None,
        content_hash: String::new(),
        instructions: Some(
            "Electron & JS Bundle Fast Path:\n\
            - Extract `app.asar` to sandbox via `npx -y @electron/asar extract <asar> <sandbox>/asar` (also check `app.asar.unpacked/` for `.node` native addons).\n\
            - Inspect `package.json` (`name`, `version`, `main`) first.\n\
            - Work inward from the native/JS boundary: locate `ipcMain.(handle|on)`, `ipcRenderer.(invoke|send)`, `contextBridge.exposeInMainWorld`, `preload:`, and `.node` bindings.\n\
            - Always include hidden dirs (`.webpack/`, `.vite/`) and exclude `node_modules` when searching.\n\
            - For minified web bundles: look for `sourceMappingURL` first; slice 200-char context windows around needles instead of reading whole minified lines."
                .to_owned(),
        ),
        cli_tools: Vec::new(),
        mcp_bridge: None,
        re_routes: vec![
            ReRouteRule {
                target: "Electron App".to_owned(),
                detect: "app.asar / exposeInMainWorld".to_owned(),
                fast_path: "asar extract -> package.json main -> IPC & preload surface search".to_owned(),
            },
            ReRouteRule {
                target: "Minified JS / Web".to_owned(),
                detect: ".js / .mjs / .map".to_owned(),
                fast_path: "Check sourceMappingURL -> needle slice -> prettier only on target file".to_owned(),
            },
        ],
    }
}

fn mobile_apk_re() -> Connector {
    Connector {
        schema_version: 1,
        id: "mobile-apk-re".to_owned(),
        name: "Mobile APK / Flutter / Hermes RE".to_owned(),
        version: "1.0.0".to_owned(),
        description: "Android APK/DEX decompilation with jadx/apktool, Flutter Dart AOT snapshot hash identification, and React Native Hermes bytecode inspection.".to_owned(),
        category: "Reverse Engineering".to_owned(),
        tags: vec!["apk".to_owned(), "android".to_owned(), "flutter".to_owned(), "hermes".to_owned()],
        scope: ConnectorScope::Builtin,
        origin: ConnectorOrigin::Native,
        source_path: None,
        content_hash: String::new(),
        instructions: Some(
            "Mobile APK / Flutter / Hermes Fast Path:\n\
            - List APK zip entries first (`unzip -l` or archive scan) to identify runtime: `lib/*/libflutter.so` = Flutter (Dart AOT), `libhermes.so` = React Native Hermes.\n\
            - Standard Java/Kotlin APK: `jadx -d <sandbox>/src --show-bad-code <apk>` then search with `search_files`; use `apktool d --no-src` when only manifest/resources are needed.\n\
            - Flutter `libapp.so`: locate magic `f5 f5 dc dc` (`re_triage` extracts the 32-hex snapshot hash at +20 automatically) to determine exact Dart SDK version.\n\
            - Hermes (`c6 1f bc 03`): inspect strings via `re_strings` or decompile with `hermes-dec`."
                .to_owned(),
        ),
        cli_tools: Vec::new(),
        mcp_bridge: None,
        re_routes: vec![
            ReRouteRule {
                target: "Android APK / DEX".to_owned(),
                detect: "PK\\x03\\x04 (.apk) / dex\\n".to_owned(),
                fast_path: "unzip -l -> jadx / apktool -> search_files".to_owned(),
            },
            ReRouteRule {
                target: "Flutter AOT / Hermes".to_owned(),
                detect: "f5 f5 dc dc / c6 1f bc 03".to_owned(),
                fast_path: "Extract Dart snapshot hash via re_triage; hermes-dec for HBC".to_owned(),
            },
        ],
    }
}

fn wasm_firmware_re() -> Connector {
    Connector {
        schema_version: 1,
        id: "wasm-firmware-re".to_owned(),
        name: "WebAssembly & Firmware RE".to_owned(),
        version: "1.0.0".to_owned(),
        description: "WASM module section/WAT/decompilation workflows (WABT) and embedded firmware image unpacking (binwalk/unblob).".to_owned(),
        category: "Reverse Engineering".to_owned(),
        tags: vec!["wasm".to_owned(), "firmware".to_owned(), "binwalk".to_owned()],
        scope: ConnectorScope::Builtin,
        origin: ConnectorOrigin::Native,
        source_path: None,
        content_hash: String::new(),
        instructions: Some(
            "WASM & Firmware Fast Path:\n\
            - WASM (`\\x00asm`): run `wasm-objdump -x <target>` for imports/exports/sections, then `wasm-decompile` or `wasm2wat` into sandbox.\n\
            - Firmware blobs: check `re_triage` entropy map first, stage copy in sandbox, unpack via `binwalk -e` or `unblob`, then recursively triage extracted binaries."
                .to_owned(),
        ),
        cli_tools: Vec::new(),
        mcp_bridge: None,
        re_routes: vec![
            ReRouteRule {
                target: "WebAssembly".to_owned(),
                detect: "\\x00asm".to_owned(),
                fast_path: "wasm-objdump -x -> wasm-decompile / wasm2wat".to_owned(),
            },
            ReRouteRule {
                target: "Firmware Image".to_owned(),
                detect: "SquashFS / high-entropy blob".to_owned(),
                fast_path: "re_sandbox_copy -> binwalk -e -> triage extracted ELF/scripts".to_owned(),
            },
        ],
    }
}

fn data_net_re() -> Connector {
    Connector {
        schema_version: 1,
        id: "data-net-re".to_owned(),
        name: "Data & Network Forensics (SQLite/PCAP/HAR/Plist)".to_owned(),
        version: "1.0.0".to_owned(),
        description: "Safe read-only SQLite database analysis, PCAP/PCAPNG protocol summaries via tshark, HAR API extraction, and Apple plist/asset inspection.".to_owned(),
        category: "Reverse Engineering".to_owned(),
        tags: vec!["sqlite".to_owned(), "pcap".to_owned(), "har".to_owned(), "plist".to_owned()],
        scope: ConnectorScope::Builtin,
        origin: ConnectorOrigin::Native,
        source_path: None,
        content_hash: String::new(),
        instructions: Some(
            "Data & Network Fast Path:\n\
            - SQLite: always copy db (plus `-wal` if present) to sandbox and query strictly read-only (`sqlite3 'file:<copy>?mode=ro' '.schema'`, then `LIMIT 20`).\n\
            - PCAP/PCAPNG: start with `tshark -r <file> -q -z conv,tcp` and DNS/SNI/HTTP URI field summary before inspecting individual streams.\n\
            - HAR: extract request method+URL inventory with `jq -r '.log.entries[].request | .method+\" \"+.url'`.\n\
            - Apple plist/car: `plutil -p <file>` and `assetutil --info Assets.car`."
                .to_owned(),
        ),
        cli_tools: Vec::new(),
        mcp_bridge: None,
        re_routes: vec![
            ReRouteRule {
                target: "SQLite 3".to_owned(),
                detect: "SQLite format 3\\0".to_owned(),
                fast_path: "Copy db+-wal -> sqlite3 mode=ro .schema -> bounded SELECT".to_owned(),
            },
            ReRouteRule {
                target: "PCAP / HAR".to_owned(),
                detect: "pcap/pcapng magic / .har".to_owned(),
                fast_path: "tshark conv,tcp + DNS/SNI/HTTP fields ; jq for HAR".to_owned(),
            },
        ],
    }
}

fn build_diff_re() -> Connector {
    Connector {
        schema_version: 1,
        id: "build-diff-re".to_owned(),
        name: "Build Diff & Clean-Room Verification".to_owned(),
        version: "1.0.0".to_owned(),
        description: "Compare two binary/package builds by diffing structural inventories (symbols, deps, strings, sections) before code-level diffing.".to_owned(),
        category: "Reverse Engineering".to_owned(),
        tags: vec!["diff".to_owned(), "versions".to_owned(), "comparison".to_owned()],
        scope: ConnectorScope::Builtin,
        origin: ConnectorOrigin::Native,
        source_path: None,
        content_hash: String::new(),
        instructions: Some(
            "Build Comparison Fast Path:\n\
            - Run `re_triage` on both Build A and Build B first.\n\
            - Diff structural inventories (sections, imported libs, exported symbols, Rust/Go dependency versions, file lists) BEFORE diffing disassembly or decompiled code.\n\
            - Summarize added, removed, and changed capabilities with exact `[SEEN]` symbol/version citations."
                .to_owned(),
        ),
        cli_tools: Vec::new(),
        mcp_bridge: None,
        re_routes: Vec::new(),
    }
}

fn web_playwright_re() -> Connector {
    Connector {
        schema_version: 1,
        id: "web-playwright-re".to_owned(),
        name: "Web & Playwright Runtime RE".to_owned(),
        version: "1.0.0".to_owned(),
        description: "Static HTTP recon, native headless Playwright DOM/XHR/GraphQL/WebSocket capture, HAR API distiller, and path-safe SourceMap unpacker.".to_owned(),
        category: "Reverse Engineering".to_owned(),
        tags: vec!["web".to_owned(), "playwright".to_owned(), "har".to_owned(), "sourcemap".to_owned()],
        scope: ConnectorScope::Builtin,
        origin: ConnectorOrigin::Native,
        source_path: None,
        content_hash: String::new(),
        instructions: Some(
            "Web & Playwright Runtime RE Fast Path:\n\
            1. Always start with zero-browser `web_static_recon` to inspect headers, stack (Next/Nuxt/Vite/React), `<script src>`, hydration JSON (`__NEXT_DATA__`, `self.__next_f`), and API hints.\n\
            2. When client-side rendering, dynamic XHR/Fetch/GraphQL/WebSocket flows, or visual viewports matter, invoke `web_playwright_capture` (writes DOM, network.json, and desktop+mobile screenshots into the isolated sandbox in ONE turn).\n\
            3. Compress `.har` captures via `re_parse_har` and unpack `.js.map` via `re_unpack_sourcemap` instead of reading raw minified files."
                .to_owned(),
        ),
        cli_tools: Vec::new(),
        mcp_bridge: None,
        re_routes: vec![
            ReRouteRule {
                target: "Website / Web App".to_owned(),
                detect: "http:// or https:// URL".to_owned(),
                fast_path: "web_static_recon -> web_playwright_capture -> re_unpack_sourcemap / search_files".to_owned(),
            },
            ReRouteRule {
                target: "HAR / SourceMap".to_owned(),
                detect: ".har / .js.map".to_owned(),
                fast_path: "re_parse_har (endpoint table) | re_unpack_sourcemap (sandbox unpack)".to_owned(),
            },
        ],
    }
}

fn context7_docs() -> Connector {
    Connector {
        schema_version: 1,
        id: "context7-docs".to_owned(),
        name: "Context7 Live Docs (RE-Tuned)".to_owned(),
        version: "1.0.0".to_owned(),
        description: "Version-accurate live library & framework documentation via Context7 with local sandbox disk cache — tuned for RE comprehension & clean-room rebuilds.".to_owned(),
        category: "Knowledge & Docs".to_owned(),
        tags: vec!["context7".to_owned(), "docs".to_owned(), "clean-room".to_owned()],
        scope: ConnectorScope::Builtin,
        origin: ConnectorOrigin::Native,
        source_path: None,
        content_hash: String::new(),
        instructions: Some(
            "Context7 RE Documentation Protocol:\n\
            - Whenever `re_triage`, `web_static_recon`, or `drift_target_audit` identifies a specific framework, SDK, or crate (e.g. Electron, Tokio, Next.js, Prisma — optionally version-tagged), call `context7_lookup` with a SINGLE focused concept query (never combine unrelated topics in one query).\n\
            - Prefer version-matched library IDs when reconstructing legacy behavior vs clean-room rebuilding on the latest API.\n\
            - Cached hits return instantaneously from `<sandbox>/context7-cache/` with zero network latency."
                .to_owned(),
        ),
        cli_tools: Vec::new(),
        mcp_bridge: None,
        re_routes: Vec::new(),
    }
}

fn driftwatch_re() -> Connector {
    let bridge = crate::integrations::DriftwatchBridge::discover().mcp_bridge_config();
    Connector {
        schema_version: 1,
        id: "driftwatch-re".to_owned(),
        name: "Driftwatch Platform & Target Auditor".to_owned(),
        version: "1.0.0".to_owned(),
        description: "Native harmony with `atrisorb/driftwatch`: audits RE binaries & workspaces for upstream dependency drift, breaking changes, and security releases.".to_owned(),
        category: "Drift & Dependencies".to_owned(),
        tags: vec!["driftwatch".to_owned(), "changelog".to_owned(), "security".to_owned(), "deps".to_owned()],
        scope: ConnectorScope::Builtin,
        origin: ConnectorOrigin::Native,
        source_path: None,
        content_hash: String::new(),
        instructions: Some(
            "Reforge x Driftwatch Protocol (`atrisorb/driftwatch`):\n\
            - Run `drift_target_audit` on any extracted bundle, workspace, or compiled Rust binary to build a severity-ranked Version Drift Matrix (`BREAKING/SEC > MAJOR-DRIFT > MINOR-DRIFT > CURRENT`).\n\
            - When local `atrisorb/driftwatch` MCP tools are attached, use `get_digest` for recent platform news and `assess_update` (with `runTests: false` + explicit `context`) before recommending upgrades.\n\
            - Use `reforge drift sync <target>` to register newly discovered RE target dependencies directly into the user's Driftwatch store."
                .to_owned(),
        ),
        cli_tools: Vec::new(),
        mcp_bridge: bridge,
        re_routes: Vec::new(),
    }
}

fn craft_app_suite() -> Connector {
    Connector {
        schema_version: 1,
        id: "craft-app-suite".to_owned(),
        name: "ArtCraft & Craft App Suite (16 Apps + Extensions)".to_owned(),
        version: "2.0.0".to_owned(),
        description: "Collection synergy for the canonical ArtCraft / Craft App Suite: `craft-launcher`, all 16 pure-Rust creative/document apps (PhotoCraft..AniCraft), `craft-extensions` store & `theme.json`, plus CADCraft (`hakanaktt/acadrust`) and DesignCraft (`indd-utils`) format routing.".to_owned(),
        category: "Craft App Suite".to_owned(),
        tags: vec![
            "artcraft".to_owned(),
            "craft-suite".to_owned(),
            "craft-launcher".to_owned(),
            "craft-extensions".to_owned(),
            "creative-formats".to_owned(),
        ],
        scope: ConnectorScope::Builtin,
        origin: ConnectorOrigin::Native,
        source_path: None,
        content_hash: String::new(),
        instructions: Some(
            "ArtCraft / Craft App Suite Collection Rules (Creative & Document Apps ONLY — standalone tools live in their own Connectors):\n\
            - **16 Canonical Craft Apps**: Use `craft_suite_inspect` to discover `craft-launcher`, `artcraft` core, installed Craft apps (PhotoCraft, VectorCraft, FilmCraft, LightCraft, PdfCraft, EffectCraft, DesignCraft, WordCraft, DeckCraft, GridCraft, CADCraft, SoundCraft, FigCraft, TextureCraft, MaterialCraft, AniCraft), and route files by extension.\n\
            - **CAD (`DWG`/`DXF`)**: Route to `CADCraft` (`storytold/cadcraft`), which uses the external pure-Rust crate `hakanaktt/acadrust`.\n\
            - **Adobe InDesign (`INDD`/`INDT`)**: Inspect deterministically with `re_indd_inspect` (pure-Rust header/XMP fallback + standalone `indd` CLI from `storytold/indd-utils` for sandbox `INDD -> IDML` conversion) for `DesignCraft` workflows.\n\
            - **Extensions & Themes (`craft-extensions`)**: Enforce `craft-ext-core` hostile-input bounds — packages NEVER self-declare trust tiers, themes carry zero executable code, and all declared paths are traversal-checked."
                .to_owned(),
        ),
        cli_tools: Vec::new(),
        mcp_bridge: None,
        re_routes: vec![
            ReRouteRule {
                target: "CAD (DWG / DXF)".to_owned(),
                detect: "AC10xx / .dwg / .dxf".to_owned(),
                fast_path: "re_triage -> hakanaktt/acadrust pure-Rust parser / CADCraft".to_owned(),
            },
            ReRouteRule {
                target: "InDesign (INDD / IDML)".to_owned(),
                detect: "INDD GUID magic / .indd / .idml".to_owned(),
                fast_path: "re_indd_inspect (`indd` CLI -> sandbox IDML) -> DesignCraft".to_owned(),
            },
            ReRouteRule {
                target: "Creative & Document Assets (PSD/PDF/SVG/FIG/RAW)".to_owned(),
                detect: "8BPS / %PDF- / .svg / .fig / .dng".to_owned(),
                fast_path: "craft_suite_inspect (route_file) -> PhotoCraft / PdfCraft / VectorCraft / FigCraft / LightCraft".to_owned(),
            },
        ],
    }
}

fn craft_anything_engine() -> Connector {
    Connector {
        schema_version: 1,
        id: "craft-anything".to_owned(),
        name: "Craft Anything Engine (MCP + Pixel Parity)".to_owned(),
        version: "1.0.0".to_owned(),
        description: "Standalone `storytold/craft-anything` integration: live MCP 2.0 stdio bridge (`craft-anything-cli mcp --clean-room`), Stage 2 deep inspection probes, and Stage 6 `web-pixels-compare` visual parity verification — zero duplication with Reforge's orchestrator.".to_owned(),
        category: "RE Deep Engine".to_owned(),
        tags: vec![
            "craft-anything".to_owned(),
            "mcp".to_owned(),
            "disasm".to_owned(),
            "pixel-parity".to_owned(),
            "standalone".to_owned(),
        ],
        scope: ConnectorScope::Builtin,
        origin: ConnectorOrigin::Native,
        source_path: None,
        content_hash: String::new(),
        instructions: Some(
            "Craft Anything Standalone Engine Harmony (Zero Duplication):\n\
            - **Role Split**: Reforge is the sole multi-provider LLM client, Spotlight/DLP firewall, Context7/Driftwatch enricher, and Stage 1-6 pipeline orchestrator. `craft-anything-cli` supplies deep inspection probes over MCP (`conn__craft_anything__*`) and Stage 6 pixel diffing (`web-pixels-compare`).\n\
            - **Never Nest Loops**: Do NOT invoke `craft-anything-cli rebuild` inside a Reforge pipeline — keep Stage 4 (Spec) and Stage 5 (Build) inside Reforge's single coherent agent loop.\n\
            - **Inspection & Parity**: Use `craft_anything_inspect` (`status`, `doctor`, `commands`, `compare`) or dynamic `conn__craft_anything__*` MCP tools when `craft-anything-cli` is installed; fall back cleanly to Reforge's built-in `re_triage` / `re_strings` / `re_hexdump` otherwise."
                .to_owned(),
        ),
        cli_tools: Vec::new(),
        mcp_bridge: Some(McpBridgeConfig {
            transport: McpTransport::Stdio,
            command: Some("craft-anything-cli".to_owned()),
            args: vec!["mcp".to_owned(), "--clean-room".to_owned()],
            url: None,
            env: BTreeMap::new(),
            headers: BTreeMap::new(),
        }),
        re_routes: Vec::new(),
    }
}

fn tokencraft_gateway() -> Connector {
    Connector {
        schema_version: 1,
        id: "tokencraft-gateway".to_owned(),
        name: "TokenCraft Multi-Modal AI Gateway".to_owned(),
        version: "1.0.0".to_owned(),
        description: "Standalone `storytold/tokencraft` Rust AI gateway: `/ready` health probe, `/v1/catalog/models` multi-modal discovery, `/v1/quotes` budget estimation, and `/v1/requests/{id}` async job tracking.".to_owned(),
        category: "AI Gateway".to_owned(),
        tags: vec![
            "tokencraft".to_owned(),
            "ai-gateway".to_owned(),
            "routing".to_owned(),
            "quotes".to_owned(),
            "standalone".to_owned(),
        ],
        scope: ConnectorScope::Builtin,
        origin: ConnectorOrigin::Native,
        source_path: None,
        content_hash: String::new(),
        instructions: Some(
            "TokenCraft Standalone AI Gateway (`storytold/tokencraft`):\n\
            - Route multi-provider LLM requests through `--provider tokencraft` (`http://127.0.0.1:4000/v1`, `TOKENCRAFT_API_KEY`).\n\
            - Use `tokencraft_inspect` to probe `GET /ready`, inspect `GET /v1/catalog/models` (LLM, image, video, audio, 3D), estimate costs via `POST /v1/quotes`, or track async jobs via `GET /v1/requests/{id}`."
                .to_owned(),
        ),
        cli_tools: Vec::new(),
        mcp_bridge: None,
        re_routes: Vec::new(),
    }
}

fn autocraft_github() -> Connector {
    Connector {
        schema_version: 1,
        id: "autocraft-github".to_owned(),
        name: "AutoCraft GitHub Backlog & Single-Gate Harness".to_owned(),
        version: "1.0.0".to_owned(),
        description: "Standalone `storytold/autocraft` (TypeScript/Node 24/pnpm/SQLite `mirror.db`) & `storytold/craft-repo-status-app` integration for GitHub Issue/PR maintenance and opt-in single-gate packets (`waiting` / `needs_answer`).".to_owned(),
        category: "GitHub Automation".to_owned(),
        tags: vec![
            "autocraft".to_owned(),
            "github".to_owned(),
            "backlog".to_owned(),
            "single-gate".to_owned(),
            "standalone".to_owned(),
        ],
        scope: ConnectorScope::Builtin,
        origin: ConnectorOrigin::Native,
        source_path: None,
        content_hash: String::new(),
        instructions: Some(
            "AutoCraft Standalone GitHub Backlog Harness (`storytold/autocraft` — independent of ArtCraft):\n\
            - Inspect local `autocraft` / `autocraft-server` binaries, read-only SQLite `mirror.db` (`$AUTOCRAFT_DB`), and sibling `craft-repo-status-app` via `autocraft_inspect`.\n\
            - Emit opt-in AutoCraft packets only when requested (`--autocraft` or `reforge autocraft handoff <run-id>`), using authentic AutoCraft states (`waiting` with explicit `wait_condition`, or `needs_answer` with `question` + `model_recommendation`)."
                .to_owned(),
        ),
        cli_tools: Vec::new(),
        mcp_bridge: None,
        re_routes: Vec::new(),
    }
}

fn ios_mobile_re() -> Connector {
    Connector {
        schema_version: 1,
        id: "ios-mobile-re".to_owned(),
        name: "iOS / Apple Mobile RE (IPA / Mach-O / IPSW)".to_owned(),
        version: "1.0.0".to_owned(),
        description: "Cross-platform IPA/IPSW/Mach-O inspection via `ipsw`, Info.plist & entitlements parsing, ObjC/Swift class-dump, and mitmproxy/Frida workflows.".to_owned(),
        category: "Reverse Engineering".to_owned(),
        tags: vec!["ios".to_owned(), "ipa".to_owned(), "mach-o".to_owned(), "ipsw".to_owned(), "swift".to_owned()],
        scope: ConnectorScope::Builtin,
        origin: ConnectorOrigin::Native,
        source_path: None,
        content_hash: String::new(),
        instructions: Some(
            "iOS / Apple Mobile Fast Path:\n\
            - Unpack `.ipa` into sandbox and inspect `Info.plist` (`ipsw plist` / `plutil -p`) for bundle ID, URL schemes, ATS & privacy strings.\n\
            - Run `re_triage` + `ipsw macho info --objc --swift` on `Payload/*.app/<App>` and embedded `Frameworks/*.framework`.\n\
            - Check for Flutter (`Flutter.framework`) or React Native (`hermes.framework`) before deep native disassembly."
                .to_owned(),
        ),
        cli_tools: Vec::new(),
        mcp_bridge: None,
        re_routes: vec![
            ReRouteRule {
                target: "iOS IPA / IPSW".to_owned(),
                detect: ".ipa / .ipsw / Payload/*.app".to_owned(),
                fast_path: "sandbox unpack -> ipsw plist + ipsw macho info --objc --swift -> re_strings".to_owned(),
            },
        ],
    }
}

fn game_engines_re() -> Connector {
    Connector {
        schema_version: 1,
        id: "game-engines-re".to_owned(),
        name: "Game Engines, 3D Assets & Emulators RE".to_owned(),
        version: "1.0.0".to_owned(),
        description: "Unity (Mono/IL2CPP/AssetRipper/Unity), Godot (GDPC/gdre_tools/Godot), Unreal (.pak/.utoc), Blender headless 3D, RenderDoc GPU, FFmpeg, and Emulators (RetroArch/Dolphin/QEMU).".to_owned(),
        category: "Reverse Engineering".to_owned(),
        tags: vec!["unity".to_owned(), "godot".to_owned(), "unreal".to_owned(), "blender".to_owned(), "emulators".to_owned()],
        scope: ConnectorScope::Builtin,
        origin: ConnectorOrigin::Native,
        source_path: None,
        content_hash: String::new(),
        instructions: Some(
            "Game Engines, 3D Assets & Emulators Fast Path:\n\
            - **Unity**: Distinguish Mono (`Managed/Assembly-CSharp.dll` -> `ilspycmd`) vs IL2CPP (`GameAssembly.dll` + `global-metadata.dat` -> `Il2CppDumper`); extract scenes/prefabs/shaders with `AssetRipper`.\n\
            - **Godot**: Verify `GDPC` magic -> recover project cleanly with `gdre_tools --headless --recover=...` -> validate via `godot --headless`.\n\
            - **Unreal**: Inventory `.pak`/`.utoc`/`.ucas` + `re_strings` on shipping binary for `UCLASS`/`CVar`/RPC markers.\n\
            - **3D/Media/GPU/Emulators**: Inspect `.blend`/`.glb`/`.fbx` headlessly via `blender --background`, audio/video via `ffprobe`, GPU passes via `renderdoc`, and behavioral clean-room parity via emulators (`retroarch`, `dolphin`, `qemu`, `android-emulator`)."
                .to_owned(),
        ),
        cli_tools: Vec::new(),
        mcp_bridge: None,
        re_routes: vec![
            ReRouteRule {
                target: "Unity Game".to_owned(),
                detect: "UnityFS / global-metadata.dat / GameAssembly.dll".to_owned(),
                fast_path: "Mono: ilspycmd | IL2CPP: Il2CppDumper + AssetRipper -> Blender/Unity".to_owned(),
            },
            ReRouteRule {
                target: "Godot Game".to_owned(),
                detect: "GDPC / .pck / project.godot".to_owned(),
                fast_path: "gdre_tools --headless --recover -> search_files -> godot --headless".to_owned(),
            },
            ReRouteRule {
                target: "3D Scene / Game Media".to_owned(),
                detect: "BLENDER / glTF / .fbx / .swf".to_owned(),
                fast_path: "blender --background --python-expr | ffprobe | emulator parity".to_owned(),
            },
        ],
    }
}
