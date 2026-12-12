//! Deterministic `REFORGE_PIPELINE.md` Handbook Generator (the LLM's always-loaded
//! pipeline bible, analogous to `CLAUDE.md` for Claude Code).
//!
//! Covers EVERY SINGLE ONE of Reforge's 14 pipeline archetypes deterministically —
//! injecting exact resolved tool paths, detected versions, skipped-tool fallbacks,
//! stage-by-stage deterministic commands, domain-specific pitfalls, Context7/Driftwatch
//! enrichment procedures, artifact contracts, and strict evidence rules.

use crate::pipeline::PipelineRun;
use crate::pipeline::classifier::{PipelineBlueprint, PipelineKind};
use crate::re::{DiskVolume, EnvironmentProbe, format_mb};
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Deterministically synthesize `REFORGE_PIPELINE.md` once preflight completes.
/// This document is saved inside `<run_dir>/REFORGE_PIPELINE.md` AND mirrored to
/// `.reforge/REFORGE_PIPELINE.md` so the agent ALWAYS reads it on every turn.
#[must_use]
pub fn generate_pipeline_handbook(
    run: &PipelineRun,
    blueprint: PipelineBlueprint,
    env: &EnvironmentProbe,
    selected_disk: Option<&DiskVolume>,
    skipped_optional: &BTreeSet<String>,
) -> String {
    let mut out = String::with_capacity(8192);

    let _ = writeln!(
        out,
        "# REFORGE_PIPELINE.md — Active Pipeline Instructions (Always-Loaded)"
    );
    let _ = writeln!(
        out,
        "\n> **MANDATORY AGENT CONTRACT**: This file was generated deterministically by `reforge` after environment & storage preflight. Follow every rule, resolved binary path, fallback, and artifact contract below with strict precision.\n"
    );

    // -------------------------------------------------------------------------
    // 1. Active Mission & Execution Context
    // -------------------------------------------------------------------------
    out.push_str("## 1. Active Pipeline Context\n\n");
    let _ = writeln!(out, "- **Run ID**: `{}`", run.id);
    let _ = writeln!(
        out,
        "- **Archetype**: `{}` — **{}**",
        blueprint.slug, blueprint.display_name
    );
    let _ = writeln!(out, "- **Mode**: `{}`", run.mode.label());
    let _ = writeln!(
        out,
        "- **Target**: `{}` ({:?})",
        run.target, run.target_kind
    );
    let _ = writeln!(out, "- **Goal**: {}", run.goal);
    let _ = writeln!(out, "- **Target Clean-Room Stack**: `{}`", run.target_stack);
    let _ = writeln!(out, "- **Pipeline Workspace**: `{}`", run.run_dir.display());
    if let Some(ref copy) = run.staged_copy {
        let _ = writeln!(out, "- **Isolated Staged Copy**: `{}`", copy.display());
    }
    if let Some(vol) = selected_disk {
        let _ = writeln!(
            out,
            "- **Selected Storage Volume**: `{}` ({}, {} free)",
            vol.mount_point.display(),
            vol.file_system,
            format_mb(vol.available_mb)
        );
    }
    let _ = writeln!(
        out,
        "- **Host**: `{}` (`{}`) | **Shell**: `{}`",
        env.os, env.arch, env.shell
    );
    let _ = writeln!(
        out,
        "- **Recommended Connectors**: `{}`\n",
        blueprint.recommended_connectors.join(", ")
    );

    // -------------------------------------------------------------------------
    // 2. Resolved Toolchain Matrix (Exact Paths & Verified Semver Versions)
    // -------------------------------------------------------------------------
    out.push_str("## 2. Resolved Toolchain & Fallbacks (DO NOT Guess Paths!)\n\n");
    out.push_str("| Role | Tool ID | Type | Status / Version | Resolved Path or Fallback |\n");
    out.push_str("|---|---|---|---|---|\n");

    let mut listed = BTreeSet::new();
    for &id in blueprint.required_tools {
        listed.insert(id);
        append_tool_row(&mut out, "REQUIRED", id, env, skipped_optional);
    }
    for &id in blueprint.optional_tools {
        if listed.insert(id) {
            append_tool_row(&mut out, "OPTIONAL", id, env, skipped_optional);
        }
    }
    out.push('\n');

    // -------------------------------------------------------------------------
    // 3. Archetype-Specific Ultra-Detailed Deterministic Playbook
    // -------------------------------------------------------------------------
    let _ = writeln!(
        out,
        "## 3. Deterministic Domain Playbook — {}\n",
        blueprint.display_name
    );
    out.push_str(archetype_playbook(blueprint.kind));
    out.push('\n');

    // -------------------------------------------------------------------------
    // 4. Structured 6-Stage Artifact Contract
    // -------------------------------------------------------------------------
    out.push_str("## 4. Mandatory 6-Stage Pipeline & Artifact Contract\n\n");
    out.push_str(
        "1. **Stage 1 (`Ingest & Sandbox`)**: Never mutate original targets. All extractions, disassemblies, screenshots, and unpacked sources MUST live under the isolated sandbox or `<run_dir>`.\n\
         2. **Stage 2 (`Extract & Inventory` -> `01-extract.md` + `01-extract.json`)**: Run cheapest deterministic inventory first (magic bytes, headers, sections+entropy, manifests, imports/exports, bounded strings/DOM/HAR).\n\
         3. **Stage 3 (`Enrich` -> `02-enrichment.md`)**:\n\
            - Call `drift_target_audit` (Reforge x `atrisorb/driftwatch`) on discovered dependencies to flag `BREAKING/SEC` and `MAJOR-DRIFT` versions.\n\
            - Call `context7_lookup` (single focused concept per call, cached locally) for exact version-matched API docs of every key framework/SDK.\n\
         4. **Stage 4 (`Spec Synthesis` -> `03-spec.md`)**: Write an evidence-backed specification with explicit sections: **Observed Facts `[SEEN]`**, **Inferred Architecture `[INFERRED]`**, **Unknowns `[UNKNOWN]`**, **Interfaces/Data Models**, and **Clean-Room Blueprint**.\n\
         5. **Stage 5 (`Clean-Room Build` -> `<run_dir>/build/` + `04-build.md`)**: Implement cleanly from the behavioral specification in the target stack, using verified Context7 idioms and pinned compatible dependency versions, accompanied by automated tests.\n\
         6. **Stage 6 (`Verify & Parity Gate` -> `05-verify.md` + `06-verify-gate.json`)**: Execute mechanical build/test checks and behavioral/visual parity checks (including standalone `craft-anything-cli --clean-room web-pixels-compare` when screenshots exist).\n\n",
    );

    // -------------------------------------------------------------------------
    // 5. Strict Evidence, Token Efficiency & Scope Discipline
    // -------------------------------------------------------------------------
    out.push_str("## 5. Evidence, Token Efficiency & Scope Guardrails\n\n");
    out.push_str(
        "- **Evidence Tagging**: Every concrete claim MUST be tagged `[SEEN]` (citing exact `file:offset`, symbol, header, manifest key, or URL) or `[INFERRED]`. Unverified items MUST be marked `[UNKNOWN]` — never assert absence without exhaustive proof.\n\
         - **Static vs Runtime**: Never describe static disassembly or decompiled code as observed runtime execution unless verified via emulator/Playwright/logs.\n\
         - **Token Economy**: Never `cat` giant or minified files. Use `read_slice`, `re_strings`, `search_files` (with hidden dirs enabled), `re_parse_har`, and `re_unpack_sourcemap`. Batch independent read-only shell probes into single calls with capped outputs.\n\
         - **Ethical & Clean-Room Scope**: Focus strictly on legitimate software comprehension, interoperability, preservation, debugging, dependency auditing, defensive forensics, and independent clean-room reimplementation. Never automate DRM/copy-protection circumvention or offensive exploitation.\n",
    );

    out
}

fn append_tool_row(
    out: &mut String,
    role: &str,
    id: &str,
    env: &EnvironmentProbe,
    skipped_optional: &BTreeSet<String>,
) {
    if let Some(t) = env.tool(id) {
        let kind = if t.is_visual { "GUI/CLI" } else { "CLI" };
        let (status, detail) = if t.is_installed() {
            (
                format!("READY ({})", t.version_badge()),
                t.installed_path
                    .as_ref()
                    .map(|p| format!("`{}`", p.display()))
                    .unwrap_or_else(|| "PATH".to_owned()),
            )
        } else if skipped_optional.contains(id) {
            (
                "SKIPPED BY USER".to_owned(),
                format!("DO NOT INVOKE — Fallback: {}", t.fallback),
            )
        } else {
            (
                format!("UNAVAILABLE ({})", t.version_badge()),
                format!("Fallback: {}", t.fallback),
            )
        };
        let _ = writeln!(
            out,
            "| **{role}** | `{id}` | {kind} | {status} | {detail} |"
        );
    } else {
        let _ = writeln!(
            out,
            "| **{role}** | `{id}` | CLI | UNKNOWN | Use native Reforge tools |"
        );
    }
}

/// Comprehensive deterministic playbooks for every single one of the 14 archetypes.
#[must_use]
const fn archetype_playbook(kind: PipelineKind) -> &'static str {
    match kind {
        PipelineKind::AndroidMobile => "\
### Phase A — Deterministic Container & Runtime Routing
1. Inspect ZIP/APK/AAB entries first (`unzip -l <target>`) BEFORE decompiling to detect the real runtime immediately:
   - `lib/*/libflutter.so` + `libapp.so` -> **Flutter (Dart AOT)**: run `re_triage` on `libapp.so` to extract the 32-hex Dart snapshot hash (`f5 f5 dc dc` +20) and map the exact Dart SDK version.
   - `lib/*/libhermes.so` + `assets/index.android.bundle` (magic `c6 1f bc 03`) -> **React Native Hermes**: run `re_strings` first, then `hbc-decompiler` (`hermes-dec`) if installed.
   - `lib/*/libil2cpp.so` + `assets/bin/Data/Managed/Metadata/global-metadata.dat` -> **Unity Android IL2CPP**: switch into IL2CPP workflow (`Il2CppDumper` + `AssetRipper`).
   - Standard Java/Kotlin DEX -> decompile code via `jadx -d <sandbox>/src --show-bad-code <target>` and decode binary manifest/resources via `apktool d --no-src -o <sandbox>/res <target>`.
2. Parse `AndroidManifest.xml` first: package name, exported Activities/Services/BroadcastReceivers/ContentProviders, deep links (`intent-filter`), permissions, and `networkSecurityConfig`.
3. Search `<sandbox>/src` with `search_files` for Retrofit/OkHttp/GraphQL/gRPC base URLs, serialization models, and native `System.loadLibrary` JNI boundaries.

### Phase B — Optional Dynamic / Emulator Verification (only when adb/emulator/scrcpy/mitmproxy ready)
- Verify emulator/device via `adb devices`. Capture structured app logs with `adb logcat --pid=$(adb shell pidof <pkg>)`.
- Capture API contract cleanly via `mitmdump` -> export `.har` -> distill with `re_parse_har`.
- Use `scrcpy` or `adb exec-out screencap -p` for visual UI parity screenshots against the clean-room build.
- **Craft App Suite Synergy**: Use `craft_suite_inspect` (`action='pipeline'`, `pipeline='android-mobile'`, or `route`/`mcp_list`/`mcp_call`/`cli`) to inspect or rebuild UI/icon/vector/raster assets via `PhotoCraft`, `VectorCraft`, and `FigCraft` inside the sandbox.

### Known Traps
- Split APKs (`.xapk` / `.aab`): native `.so` libs live in `split_config.<abi>.apk` rather than `base.apk`.
- ProGuard/R8 obfuscated names: anchor on string constants, Android framework overrides (`onCreate`, `doInBackground`), and Retrofit annotations.",

        PipelineKind::IosMobile => "\
### Phase A — Deterministic IPA / Mach-O / Entitlements Inventory
1. If `.ipa`, extract into `<sandbox>/ipa/` and locate `Payload/*.app/`.
2. Inspect `Info.plist` (`ipsw plist` or `plutil -p` on macOS): `CFBundleIdentifier`, `CFBundleShortVersionString`, `CFBundleURLTypes` (URL schemes), `NSAppTransportSecurity`, and privacy usage descriptions.
3. Run `re_triage` on the main Mach-O binary inside `Payload/*.app/<AppName>` AND any embedded frameworks in `Frameworks/*.framework/`.
   - If Universal Fat binary on macOS, thin first (`lipo -thin arm64 -o <sandbox>/thin <bin>`).
4. Extract ObjC classes/methods, Swift types, and dylib imports using `ipsw macho info --objc --swift <bin>` (cross-platform!) or `otool -L` / `otool -ov` / `xcrun swift-demangle` on macOS.
5. Check `Frameworks/` for `Flutter.framework` (Dart AOT) or `hermes.framework` (React Native Hermes) and route accordingly.

### Phase B — Deep Analysis & Clean-Room Parity
- Dump disassembly once to `<sandbox>/dis.txt` (`llvm-objdump -d --no-show-raw-insn -C` or `r2 -qc`) and trace string literal cross-references and call graphs.
- Capture network contracts with `mitmdump` -> `re_parse_har` and cross-check Apple SDK APIs via `context7_lookup`.
- **Craft App Suite Synergy**: Use `craft_suite_inspect` (`action='pipeline'`, `pipeline='ios-mobile'`, or `mcp_list`/`mcp_call`/`cli`) to inspect or rebuild `.svg`/`.png`/`.psd`/`.fig` UI assets via `FigCraft`, `VectorCraft`, and `PhotoCraft`.

### Known Traps
- App Store FairPlay-encrypted segments (`LC_ENCRYPTION_INFO_64` `cryptid == 1`): static disassembly of encrypted `__TEXT` is meaningless; note `[SEEN] cryptid=1` and stick strictly to unencrypted metadata, plists, assets, and legal clean-room documentation.",

        PipelineKind::UnityGame => "\
### Phase A — Deterministic Mono vs IL2CPP Detection
1. Inspect the game root directory / `*_Data/` folder to identify the scripting backend immediately:
   - **Mono backend** (`*_Data/Managed/Assembly-CSharp.dll` present): decompile directly with `ilspycmd -p -o <sandbox>/cs <Managed>/Assembly-CSharp.dll` -> search with `search_files`!
   - **IL2CPP backend** (`GameAssembly.dll` or `libil2cpp.so` + `*_Data/il2cpp_data/Metadata/global-metadata.dat` magic `af 1b b1 fa`): run `Il2CppDumper <GameAssembly> <global-metadata.dat> <sandbox>/il2cpp/` to generate `dump.cs` (all C# classes, fields, method RVAs!) and `script.json`.
2. Run `re_triage` on `UnityPlayer.dll` / `global-metadata.dat` and inspect `*_Data/globalgamemanagers` or `data.unity3d` to identify the exact Unity Editor version (`2022.3.x`, `6000.x`, etc.).

### Phase B — Asset, Scene, Shader & 3D Extraction
- Run `AssetRipper` into `<sandbox>/assets/` to inspect scenes, prefabs, ScriptableObjects, audio banks, and shaders.
- Inspect exported 3D models (`.glb`/`.fbx`/`.obj`) headlessly via `blender --background --python-expr ...` and audio/video clips via `ffprobe`/`ffmpeg`.
- If `RenderDoc` is enabled for clean-room rendering parity, inspect draw calls, render passes, and uniform layouts.
- Use `context7_lookup` for the exact Unity version APIs when designing the clean-room architecture (or porting to Godot/Bevy/Rust!).
- **Craft App Suite Synergy**: Call `craft_suite_inspect` (`action='pipeline'`, `pipeline='unity-game'` -> `mcp_list`/`mcp_call`/`cli`) to inspect/author extracted GPU textures (`TextureCraft`: `.ktx2`/`.dds`/`.tga`/`.exr`), PBR materials (`MaterialCraft`: `.mtlx`/`material.json`), audio (`SoundCraft`: `.wav`/`.ogg`/`.flac`/`.mid`), cutscenes/VFX (`FilmCraft`/`EffectCraft`), 2D rigs (`AniCraft`), and UI atlases (`PhotoCraft`).

### Known Traps
- Do NOT try to run `ilspycmd` on `GameAssembly.dll` — IL2CPP compiles C# to native AOT C++; `ilspycmd` only works on Mono `Managed/*.dll` or Il2CppDumper's `DummyDll/`.",

        PipelineKind::GodotGame => "\
### Phase A — Deterministic PCK & Project Recovery
1. Verify `GDPC` magic bytes (`re_triage`) and Godot major/minor version (Godot 3.x vs Godot 4.x).
2. Extract `.pck` or embedded executable cleanly into `<sandbox>/godot_proj/` via:
   `gdre_tools --headless --recover=<staged_target> --output=<sandbox>/godot_proj`
3. Inspect `project.godot` first: `run/main_scene`, `[autoload]` singletons, `[input]` action map, `[rendering]` pipeline (Forward+ / Mobile / Compatibility), and `[gdnative]` / `GDExtension` native libraries.

### Phase B — Script, Scene & 3D/Media Analysis
- Search `.gd` (GDScript) and `.tscn` (scene tree) files using `search_files` starting from `[autoload]` singletons and `main_scene`.
- Inspect `.glb`/`.blend` 3D assets headlessly with `blender --background` and audio/video with `ffprobe`.
- Validate clean-room Godot builds headlessly with `godot --headless --path <build_dir> --quit` (and visual parity if GUI Godot is installed).
- **Craft App Suite Synergy**: Call `craft_suite_inspect` (`action='pipeline'`, `pipeline='godot-game'` -> `mcp_list`/`mcp_call`/`cli`) for GPU textures (`TextureCraft`), PBR materials (`MaterialCraft`), audio (`SoundCraft`), cutscenes (`FilmCraft`), 2D sprite/rig animations (`AniCraft`), and UI sprites/vectors (`PhotoCraft`, `VectorCraft`).

### Known Traps
- Godot 3 vs Godot 4 GDScript syntax (`export` -> `@export`, `yield` -> `await`, `KinematicBody2D` -> `CharacterBody2D`): always verify exact Godot version via `context7_lookup` before Stage 5 Build!",

        PipelineKind::UnrealGame => "\
### Phase A — Deterministic Unreal Container & Binary Triage
1. Inventory `<Game>/Content/Paks/` to distinguish legacy `.pak` from UE5 Zen/IoStore (`.utoc` + `.ucas`) archives.
2. Run `re_triage` on `<Game>/Binaries/<Platform>/<Game>-<Platform>-Shipping` to inspect architecture, imports (Steam/EOS/networking/physics), PDB/symbol markers, and embedded Unreal Engine version string (`++UE4+Release-` or `++UE5+Release-`).
3. Use `re_strings` on the shipping binary to locate custom `UCLASS`, `USTRUCT`, `UFUNCTION`, console variables (`CVar`), and network RPC names (`Server_`, `Client_`, `Multicast_`).

### Phase B — Deep Analysis, 3D & Rendering Verification
- Use `llvm-objdump` / `radare2` / `ghidra` on targeted subsystems identified via string cross-references.
- Use `blender --background` for 3D geometry inspection, `ffmpeg`/`ffprobe` for media streams, and `renderdoc` for GPU pass & shader parameter verification during clean-room recreation.
- **Craft App Suite Synergy**: Call `craft_suite_inspect` (`action='pipeline'`, `pipeline='unreal-game'` -> `mcp_list`/`mcp_call`/`cli`) for extracted GPU textures (`TextureCraft`), PBR materials (`MaterialCraft`), audio (`SoundCraft`), video/VFX (`FilmCraft`/`EffectCraft`), and raster UI assets (`PhotoCraft`).

### Known Traps
- Shipping Unreal binaries are large (50–300 MB): NEVER dump full disassembly! Filter strings and target specific symbol/string XREFs.",

        PipelineKind::GenericGameAnd3D => "\
### Phase A — Format & Media Inventory
1. Route immediately via `re_triage`:
   - **3D Scenes (`.blend`, `.glb`, `.gltf`, `.fbx`)**: inspect hierarchy, vertex/material/rig counts via `blender --background <target> --python-expr \"import bpy; ...\"`.
   - **Flash (`.swf`)**: inspect ActionScript & vector assets cleanly.
   - **Console ROM / ISO / Game Archive**: inspect header magic, region/platform metadata, embedded strings, and file table via `re_hexdump` + `re_strings` + `ffprobe` for audio/video streams.
2. Document exact data formats (tile maps, palettes, state machines, physics constants, audio codecs) with `[SEEN]` hex offsets.

### Phase B — Emulator-Backed Clean-Room Parity Verification
- When an emulator (`retroarch`, `dolphin`, `qemu`) is available and user-approved, use it strictly for clean-room behavioral parity checks (comparing deterministic input -> output states, frame timing, and rendering metrics against the clean-room build).
- Validate any rebuilt 3D/media assets with `blender --background` and `ffprobe`.
- **Craft App Suite Synergy**: Call `craft_suite_inspect` (`action='pipeline'`, `pipeline='game-emulator-3d'` -> `mcp_list`/`mcp_call`/`cli`) across `TextureCraft`, `MaterialCraft`, `SoundCraft`, `FilmCraft`, `EffectCraft`, `AniCraft`, `PhotoCraft`, and `CADCraft` for sandbox-confined inspection & clean-room asset authoring.",

        PipelineKind::ElectronDesktop => "\
### Phase A — Deterministic ASAR & Native Boundary Mapping
1. Stage `app.asar` (and inspect sibling `app.asar.unpacked/` for `.node` native addons!) into `<sandbox>/asar/`.
2. Extract with `asar extract <copy> <sandbox>/asar` (or `npx -y @electron/asar extract ...`).
3. Read `package.json` (`name`, `version`, `main`, `dependencies`) and run `drift_target_audit` on `<sandbox>/asar` to audit Electron + npm package versions!
4. Work from the native/IPC boundary inward using `search_files` (with `include_hidden=true` for `.webpack/` & `.vite/`!):
   - `ipcMain.(handle|handleOnce|on|once)`
   - `ipcRenderer.(invoke|send|sendSync|on)`
   - `contextBridge.exposeIn(Main|Isolated)World`
   - `webPreferences`, `preload:`, `nodeIntegration`, `contextIsolation`, `sandbox`, `.node`
5. Inspect Electron Fuses (`npx -y @electron/fuses read --app ...`) if inspecting an app bundle.
6. **Craft App Suite Synergy**: Call `craft_suite_inspect` (`action='pipeline'`, `pipeline='electron-desktop'` -> `mcp_list`/`mcp_call`/`cli`) to inspect or regenerate extracted UI/icon/vector/raster assets via `FigCraft`, `VectorCraft`, and `PhotoCraft`.

### Known Traps
- Bundlers hide compiled code inside `.webpack/` or `.vite/` — NEVER skip hidden directories!
- Minified JS files must be sliced around needles (`search_files`), never read in full.",

        PipelineKind::WebApplication => "\
### Phase A — Two-Tier Web Reconnaissance (Static -> Dynamic Playwright)
1. Always execute `web_static_recon` first (zero browser cost): captures HTTP status, identifying headers, framework stack (Next.js/Nuxt/Vite/React/Angular/SvelteKit/Astro), `<script src>` list, hydration JSON (`__NEXT_DATA__`, `self.__next_f`, `__NUXT__`), and inline API hints.
2. Execute `web_playwright_capture` into `<sandbox>/playwright/` for rendered DOM, complete XHR/Fetch/GraphQL/WebSocket endpoint log (`network.json`), redacted storage key inventory, console errors, and desktop (`1440x900`) + mobile (`390x844`) visual screenshots.
3. If `.har` files exist, compress them with `re_parse_har`; if `.js.map` source maps exist, unpack them safely with `re_unpack_sourcemap` into `<sandbox>/sourcemaps/`.

### Phase B — Context7 + Driftwatch + Visual Parity
- Query `context7_lookup` for the detected frontend/backend stack before Stage 5 clean-room build.
- Compare clean-room build DOM landmarks, API contracts, and desktop/mobile screenshots in Stage 6 Verify.
- **Craft App Suite Synergy**: Call `craft_suite_inspect` (`action='pipeline'`, `pipeline='web-application'` -> `mcp_list`/`mcp_call`/`cli`) to inspect or author UI specs (`FigCraft`), SVG icons/illustrations (`VectorCraft`), raster screenshots/assets (`PhotoCraft`), and embedded PDFs (`PdfCraft`).",

        PipelineKind::NativeBinary => "\
### Phase A — Cheapest Structural Inventory First
1. Run `re_triage` on the staged copy: captures format (PE/ELF/Mach-O/Fat), arch, entry point, per-section Shannon entropy (flags packed sections `>= 7.2`), imported DLLs/dylibs/SOs, exports, and Rust/Go/.NET markers.
2. Route by detected toolchain:
   - **Go (`Go buildinf`)**: `go version -m <target>` (exact toolchain, module, deps, build flags) + `go tool nm <target>` (symbols survive stripping!).
   - **Rust (`/rustc/<hash>`, `.dep-v0`)**: run `drift_target_audit <target>` (extracts embedded crate versions!) + `cargo audit bin <target>` if installed.
   - **C/C++**: inspect imports (`nm -u`) + bounded strings (`re_strings` with `include_utf16=true` on Windows PE) BEFORE disassembling!
3. Dump targeted disassembly ONCE to `<sandbox>/dis.txt` (`llvm-objdump -d --no-show-raw-insn -C` or `r2 -qc 'aaa; pdf @ sym.X'`) and trace call graphs + string literals instead of reading every instruction.

### Phase B — Clean-Room Rebuild & Behavioral Diff
- Write minimal clean-room Rust/C/Go implementation in `<run_dir>/build/` and verify identical input -> output behavior against the original binary (using `qemu` if cross-arch).",

        PipelineKind::DotNetApplication => "\
### Phase A — Deterministic CLR Decompilation
1. Verify `.NET CLR` (`mscoree.dll`) via `re_triage` (note: NativeAOT binaries have no IL — route those to `NativeBinary`).
2. Decompile full assembly cleanly into `<sandbox>/cs/` via `ilspycmd -p -o <sandbox>/cs <staged_copy>`.
3. Map entry point (`Program.Main`), NuGet dependencies (`*.deps.json`), P/Invoke native calls (`search_files` for `DllImport|LibraryImport`), and HTTP/gRPC/DB contracts.

### Phase B — Context7 + Clean-Room Verification
- Verify .NET APIs via `context7_lookup` and compile/test clean-room build via `dotnet test` (or Rust equivalent).",

        PipelineKind::WebAssemblyModule => "\
### Phase A — Deterministic WASM Inspection
1. Run `re_triage` (`\\x00asm`) + `wasm-objdump -x <copy>` to list all sections, host imports, exported functions, linear memory layout, and data segments.
2. Generate readable pseudocode once into `<sandbox>/mod.dcmp` (`wasm-decompile <copy> > <sandbox>/mod.dcmp`) or WAT (`wasm2wat`).
3. Trace host-to-WASM ABI boundaries (imports/exports + memory offsets) before reading function bodies.",

        PipelineKind::FirmwareEmbedded => "\
### Phase A — Entropy, Extraction & Recursive Routing
1. Run `re_triage` to inspect overall & section entropy and magic bytes (`hsqs`/`sqsh` SquashFS, uImage, GZIP/XZ/LZMA/ZSTD).
2. Stage isolated copy and extract embedded filesystems into `<sandbox>/fw/` via `binwalk -e -C <sandbox>/fw <copy>`.
3. Inventory extracted tree (`list_dir`): check `/etc/init.d/`, `/etc/passwd`, web server configs (`lighttpd`/`nginx`/`uhttpd`), and main ELF daemons.
4. Recursively run `re_triage` on discovered ELF binaries; use `qemu` user/system emulation only if dynamic verification is needed.",

        PipelineKind::DataNetworkForensics => "\
### Phase A — Strictly Read-Only Data & Traffic Inspection
1. **SQLite**: stage copy of `.db`/`.sqlite` PLUS companion `-wal` / `-shm` files if present! Query strictly read-only: `sqlite3 'file:<copy>?mode=ro' '.schema'` then bounded `SELECT * FROM <t> LIMIT 20`.
2. **PCAP / PCAPNG**: start with `tshark -r <copy> -q -z conv,tcp` and unique DNS/SNI/HTTP URIs:
   `tshark -r <copy> -T fields -e dns.qry.name -e tls.handshake.extensions_server_name -e http.request.full_uri`
3. **HAR**: distill immediately with built-in `re_parse_har`.
4. **Apple Plist**: inspect via `ipsw plist` or `plutil -p`.
5. **Craft App Suite Synergy**: Call `craft_suite_inspect` (`action='pipeline'`, `pipeline='data-network-forensics'` -> `mcp_list`/`mcp_call`/`cli`) for tabular exports (`GridCraft`: `.parquet`/`.csv`/`.xlsx`/`.ods`) and forensic documents (`PdfCraft`, `WordCraft`, `DeckCraft`).",

        PipelineKind::CreativeDocumentFormat => "\
### Phase A — Craft App Suite & Standalone Document RE Format Routing
1. Inspect header magic via `re_triage` and `re_hexdump`, and discover installed Craft Suite apps via `craft_suite_inspect`:
   - **CAD (`DWG` `AC10xx` / `DXF`)**: leverage the external pure-Rust `hakanaktt/acadrust` crate (used by `CADCraft`, `storytold/cadcraft`) to parse entities, layers, blocks, and tables deterministically.
   - **Adobe InDesign (`INDD` / `INDT` / `IDML`)**: run built-in `re_indd_inspect` (pure-Rust header & embedded XMP parser) or standalone `indd` CLI (`storytold/indd-utils`: `indd info`, `indd audit --tsv`, sandbox `indd convert <in.indd> <out.idml>`), then inspect XML spreads/stories or review in `DesignCraft`.
   - **Raster / PDF / Vector / UI / RAW / Office / Media (`PSD`/`PSB`, `PDF`, `SVG`, `FIG`, `DNG`, `DOCX`/`PPTX`/`XLSX`, `KTX2`/`MTLX`/`WAV`/`MP4`/`ANICRAFT`)**: parse headers/blocks via `re_hexdump` + `re_strings`, route via `craft_suite_inspect` (`action='route'`), and invoke companion `<slug>-cli` / sandboxed MCP servers (`action='mcp_list'`, `action='mcp_call'`, `action='cli'` with `--automation-read-root` & `--automation-write-root`) across all 16 Craft App Suite tools.
   - **Deep Inspection (`craft-anything` MCP)**: if standalone `craft-anything-cli` is installed, invoke read-only `conn__craft_anything__*` probes (never nest `craft-anything-cli rebuild`).
2. Build clean-room pure-Rust parsers/converters in Stage 5 enforcing `craft-ext-core` hostile-input bounds (capped allocations, zero `unwrap()`, zero `unsafe`, no path traversal, host-assigned trust).",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::{PipelineMode, PipelineOptions, PipelineStage, PipelineStore};
    use tempfile::tempdir;

    #[test]
    fn generates_complete_handbook_for_every_single_archetype() {
        let dir = tempdir().expect("tempdir");
        let store = PipelineStore::new(dir.path().join("pipelines"));
        let env = EnvironmentProbe::scan(dir.path().to_path_buf());
        let skipped = BTreeSet::from(["unity".to_owned()]);

        for &kind in PipelineKind::ALL {
            let bp = kind.blueprint();
            let opts = PipelineOptions {
                kind,
                target: "sample.target".to_owned(),
                goal: "Analyze and build clean-room spec".to_owned(),
                mode: PipelineMode::CleanRoom,
                target_stack: bp.default_stack.to_owned(),
                through: PipelineStage::Verify,
                use_playwright: false,
                enable_network_enrichment: false,
                offline_deterministic_only: true,
            };
            let run = store.create_run(&opts);
            let md = generate_pipeline_handbook(&run, bp, &env, None, &skipped);
            assert!(md.contains("# REFORGE_PIPELINE.md"));
            assert!(md.contains(bp.slug));
            assert!(md.contains("Phase A"));
            assert!(md.contains("06-verify-gate.json"));
        }
    }
}
