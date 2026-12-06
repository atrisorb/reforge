//! Zero-dependency native binary & artifact triage engine.
//!
//! Performs magic-byte routing, PE/ELF/Mach-O/Archive parsing via `goblin`,
//! per-section Shannon entropy calculation, Rust/Go/.NET/Flutter/Hermes/Electron
//! fingerprinting, bounded string extraction, and hex slicing — without needing
//! any external tools installed.

use crate::error::{ReforgeError, Result};
use goblin::Object;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Maximum file size read completely into memory for deep parsing (128 MiB).
const MAX_FULL_PARSE_BYTES: u64 = 128 * 1024 * 1024;

/// Binary section metadata with entropy indicator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectionInfo {
    /// Section or segment name.
    pub name: String,
    /// Virtual address (if applicable).
    pub virtual_address: u64,
    /// Raw size in bytes.
    pub size: u64,
    /// Shannon entropy in `[0.0, 8.0]`. Values > 7.2 often indicate compression/packing.
    pub entropy: f64,
    /// Quick label (`normal`, `high-entropy/packed`, `empty`).
    pub note: String,
}

/// Extracted printable string with exact file offset.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringHit {
    /// Byte offset inside the file.
    pub offset: usize,
    /// Encoding (`ascii` or `utf16le`).
    pub encoding: String,
    /// Decoded string text.
    pub value: String,
}

/// Complete compact triage report for an artifact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageReport {
    /// Target file path.
    pub path: String,
    /// File size in bytes.
    pub size_bytes: u64,
    /// SHA-256 hex digest.
    pub sha256: String,
    /// First 16 magic bytes in hex.
    pub magic_hex: String,
    /// Detected high-level format (PE, ELF, Mach-O, WASM, APK, ASAR, SQLite, etc.).
    pub detected_format: String,
    /// Target architecture / bitness (when binary).
    pub architecture: Option<String>,
    /// Entry point virtual address (when binary).
    pub entry_point: Option<String>,
    /// Overall Shannon entropy.
    pub overall_entropy: f64,
    /// Ecosystem/toolchain markers (Rust commit, Go buildinfo, .NET CLR, Flutter hash, Hermes).
    pub markers: Vec<String>,
    /// Sections with entropy analysis.
    pub sections: Vec<SectionInfo>,
    /// Imported shared libraries / DLLs.
    pub imported_libs: Vec<String>,
    /// Capped imported symbols sample.
    pub imports: Vec<String>,
    /// Total import count before capping.
    pub total_imports: usize,
    /// Capped exported symbols sample.
    pub exports: Vec<String>,
    /// Total export count before capping.
    pub total_exports: usize,
    /// Recommended LeanREA fast-path next steps based on detected format.
    pub recommended_next_steps: Vec<String>,
}

impl TriageReport {
    /// Render a concise, token-efficient Markdown summary of the triage report.
    #[must_use]
    pub fn to_compact_markdown(&self) -> String {
        let mut out = String::with_capacity(2048);
        let _ = writeln!(out, "### Native RE Triage: `{}`", self.path);
        let _ = writeln!(
            out,
            "- **Format [SEEN]**: {} | **Size**: {} bytes | **Entropy**: {:.2}/8.00",
            self.detected_format, self.size_bytes, self.overall_entropy
        );
        let _ = writeln!(
            out,
            "- **SHA-256 [SEEN]**: `{}` | **Magic**: `{}`",
            self.sha256, self.magic_hex
        );
        if let Some(ref arch) = self.architecture {
            let entry = self.entry_point.as_deref().unwrap_or("n/a");
            let _ = writeln!(out, "- **Arch [SEEN]**: {arch} | **Entry**: `{entry}`");
        }
        if !self.markers.is_empty() {
            let _ = writeln!(out, "- **Markers [SEEN]**: {}", self.markers.join(" ; "));
        }
        if !self.sections.is_empty() {
            out.push_str("\n**Sections**:\n");
            for s in self.sections.iter().take(24) {
                let _ = writeln!(
                    out,
                    "  - `{}` va=`0x{:x}` size={} entropy={:.2} ({})",
                    s.name, s.virtual_address, s.size, s.entropy, s.note
                );
            }
            if self.sections.len() > 24 {
                let _ = writeln!(out, "  - ... (+{} more sections)", self.sections.len() - 24);
            }
        }
        if !self.imported_libs.is_empty() {
            let _ = writeln!(
                out,
                "\n**Imported Libraries ({})**: {}",
                self.imported_libs.len(),
                self.imported_libs.join(", ")
            );
        }
        if !self.exports.is_empty() {
            let _ = writeln!(
                out,
                "\n**Exports (showing {}/{})**: {}",
                self.exports.len(),
                self.total_exports,
                self.exports.join(", ")
            );
        }
        if !self.imports.is_empty() {
            let _ = writeln!(
                out,
                "\n**Imports (showing {}/{})**: {}",
                self.imports.len(),
                self.total_imports,
                self.imports.join(", ")
            );
        }
        if !self.recommended_next_steps.is_empty() {
            out.push_str("\n**LeanREA Recommended Fast-Path**:\n");
            for step in &self.recommended_next_steps {
                let _ = writeln!(out, "  - {step}");
            }
        }
        out
    }
}

/// Perform instant native triage on `path`.
///
/// # Errors
/// Returns `ReforgeError::ReEngine` or `ReforgeError::Io` if the file cannot be read.
pub fn triage_file(path: &Path, max_preview_items: usize) -> Result<TriageReport> {
    if !path.exists() {
        return Err(ReforgeError::ReEngine(format!(
            "target path does not exist: {}",
            path.display()
        )));
    }
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(ReforgeError::ReEngine(format!(
            "target is not a regular file: {}",
            path.display()
        )));
    }

    let size_bytes = meta.len();
    let cap = max_preview_items.clamp(10, 500);

    // Stream SHA-256 and capture head bytes even for huge files.
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut head_sample = Vec::with_capacity(65_536);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        if head_sample.len() < 65_536 {
            let remaining = 65_536 - head_sample.len();
            head_sample.extend_from_slice(&buf[..n.min(remaining)]);
        }
    }
    let sha256 = hex_encode(&hasher.finalize());
    let magic_len = head_sample.len().min(16);
    let magic_hex = hex_encode(&head_sample[..magic_len]);

    let full_bytes: Option<Vec<u8>> = if size_bytes <= MAX_FULL_PARSE_BYTES {
        Some(std::fs::read(path)?)
    } else {
        None
    };
    let sample_slice: &[u8] = full_bytes.as_deref().unwrap_or(&head_sample);
    let overall_entropy = shannon_entropy(sample_slice);

    let (mut detected_format, mut recommended_next_steps) =
        classify_magic(path, sample_slice);
    let mut architecture = None;
    let mut entry_point = None;
    let mut sections = Vec::new();
    let mut imported_libs = Vec::new();
    let mut imports = Vec::new();
    let mut total_imports = 0usize;
    let mut exports = Vec::new();
    let mut total_exports = 0usize;
    let mut markers = detect_ecosystem_markers(sample_slice);

    if let Some(ref bytes) = full_bytes
        && let Ok(obj) = Object::parse(bytes)
    {
        match obj {
            Object::PE(pe) => {
                detected_format = if pe.is_lib {
                    "PE/COFF Shared Library (DLL)".to_owned()
                } else {
                    "PE/COFF Executable".to_owned()
                };
                architecture = Some(format!(
                    "{} ({}-bit)",
                    pe_machine_name(pe.header.coff_header.machine),
                    if pe.is_64 { 64 } else { 32 }
                ));
                entry_point = Some(format!("0x{:x}", pe.entry));
                for sec in &pe.sections {
                    let name = String::from_utf8_lossy(&sec.name)
                        .trim_end_matches('\0')
                        .to_owned();
                    let start = sec.pointer_to_raw_data as usize;
                    let len = sec.size_of_raw_data as usize;
                    let ent = slice_entropy(bytes, start, len);
                    sections.push(SectionInfo {
                        name,
                        virtual_address: u64::from(sec.virtual_address),
                        size: u64::from(sec.size_of_raw_data),
                        entropy: ent,
                        note: entropy_note(ent, len),
                    });
                }
                imported_libs = pe.libraries.iter().map(|s| (*s).to_owned()).collect();
                total_imports = pe.imports.len();
                imports = pe
                    .imports
                    .iter()
                    .take(cap)
                    .map(|i| format!("{}!{}", i.dll, i.name))
                    .collect();
                total_exports = pe.exports.len();
                exports = pe
                    .exports
                    .iter()
                    .take(cap)
                    .filter_map(|e| e.name.map(ToOwned::to_owned))
                    .collect();
                if imported_libs
                    .iter()
                    .any(|l| l.eq_ignore_ascii_case("mscoree.dll"))
                {
                    markers.push(".NET CLR Assembly (mscoree.dll)".to_owned());
                    recommended_next_steps.push(
                        "Decompile .NET assembly: `ilspycmd -p -o <sandbox>/src <target>`"
                            .to_owned(),
                    );
                }
            }
            Object::Elf(elf) => {
                detected_format = if elf.is_lib {
                    "ELF Shared Object".to_owned()
                } else {
                    "ELF Executable".to_owned()
                };
                architecture = Some(format!(
                    "{} ({}-bit, {})",
                    elf_machine_name(elf.header.e_machine),
                    if elf.is_64 { 64 } else { 32 },
                    if elf.little_endian { "LE" } else { "BE" }
                ));
                entry_point = Some(format!("0x{:x}", elf.entry));
                for sh in &elf.section_headers {
                    let name = elf
                        .shdr_strtab
                        .get_at(sh.sh_name)
                        .unwrap_or("")
                        .to_owned();
                    if name.is_empty() {
                        continue;
                    }
                    let start = sh.sh_offset as usize;
                    let len = sh.sh_size as usize;
                    let ent = slice_entropy(bytes, start, len);
                    sections.push(SectionInfo {
                        name,
                        virtual_address: sh.sh_addr,
                        size: sh.sh_size,
                        entropy: ent,
                        note: entropy_note(ent, len),
                    });
                }
                imported_libs = elf.libraries.iter().map(|s| (*s).to_owned()).collect();
                let mut imp_list = Vec::new();
                let mut exp_list = Vec::new();
                for sym in &elf.dynsyms {
                    if let Some(name) = elf.dynstrtab.get_at(sym.st_name)
                        && !name.is_empty()
                    {
                        if sym.is_import() {
                            imp_list.push(name.to_owned());
                        } else if sym.st_value != 0 {
                            exp_list.push(name.to_owned());
                        }
                    }
                }
                total_imports = imp_list.len();
                imports = imp_list.into_iter().take(cap).collect();
                total_exports = exp_list.len();
                exports = exp_list.into_iter().take(cap).collect();
            }
            Object::Mach(mach) => match mach {
                goblin::mach::Mach::Binary(m) => {
                    detected_format = "Mach-O Binary".to_owned();
                    architecture = Some(format!(
                        "{} ({}-bit)",
                        mach_cpu_name(m.header.cputype),
                        if m.is_64 { 64 } else { 32 }
                    ));
                    entry_point = Some(format!("0x{:x}", m.entry));
                    for seg in &m.segments {
                        if let Ok(secs) = seg.sections() {
                            for (sec, data) in secs {
                                let name = format!(
                                    "{},{}",
                                    sec.segname().unwrap_or(""),
                                    sec.name().unwrap_or("")
                                );
                                let ent = shannon_entropy(data);
                                sections.push(SectionInfo {
                                    name,
                                    virtual_address: sec.addr,
                                    size: sec.size,
                                    entropy: ent,
                                    note: entropy_note(ent, data.len()),
                                });
                            }
                        }
                    }
                    imported_libs = m.libs.iter().map(|s| (*s).to_owned()).collect();
                    if let Ok(imps) = m.imports() {
                        total_imports = imps.len();
                        imports = imps
                            .iter()
                            .take(cap)
                            .map(|i| format!("{} ({})", i.name, i.dylib))
                            .collect();
                    }
                    if let Ok(exps) = m.exports() {
                        total_exports = exps.len();
                        exports = exps.iter().take(cap).map(|e| e.name.clone()).collect();
                    }
                }
                goblin::mach::Mach::Fat(fat) => {
                    detected_format = "Mach-O Universal Fat Binary".to_owned();
                    let arches: Vec<String> = fat
                        .arches()
                        .unwrap_or_default()
                        .iter()
                        .map(|a| mach_cpu_name(a.cputype).to_owned())
                        .collect();
                    architecture = Some(arches.join(" + "));
                    recommended_next_steps.push(
                        "Thin universal binary first: `lipo -thin arm64 -o <sandbox>/thin <target>`"
                            .to_owned(),
                    );
                }
            },
            Object::Archive(ar) => {
                detected_format = "Unix Static Archive (.a)".to_owned();
                let members: Vec<String> = ar.members().into_iter().map(ToOwned::to_owned).collect();
                total_exports = members.len();
                exports = members.into_iter().take(cap).collect();
            }
            _ => {}
        }
    }

    Ok(TriageReport {
        path: path.display().to_string(),
        size_bytes,
        sha256,
        magic_hex,
        detected_format,
        architecture,
        entry_point,
        overall_entropy,
        markers,
        sections,
        imported_libs,
        imports,
        total_imports,
        exports,
        total_exports,
        recommended_next_steps,
    })
}

/// Extract printable ASCII (and optionally UTF-16LE) strings from `path` with optional regex filter.
///
/// # Errors
/// Returns an error if the file cannot be read or the regex is invalid.
pub fn extract_strings(
    path: &Path,
    min_len: usize,
    pattern: Option<&str>,
    max_results: usize,
    include_utf16: bool,
) -> Result<Vec<StringHit>> {
    let min_len = min_len.max(3);
    let cap = max_results.clamp(1, 2000);
    let regex = match pattern {
        Some(pat) if !pat.trim().is_empty() => Some(
            Regex::new(pat)
                .map_err(|e| ReforgeError::ReEngine(format!("invalid string regex: {e}")))?,
        ),
        _ => None,
    };

    // Read up to 64 MiB for string scan.
    let mut file = File::open(path)?;
    let mut data = Vec::new();
    file.by_ref()
        .take(64 * 1024 * 1024)
        .read_to_end(&mut data)?;

    let mut hits = Vec::with_capacity(cap.min(256));

    // ASCII pass
    let mut start = None;
    for (idx, &b) in data.iter().enumerate() {
        let printable = (0x20..=0x7e).contains(&b) || b == b'\t';
        if printable {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(s) = start.take()
            && idx - s >= min_len
        {
            let candidate = String::from_utf8_lossy(&data[s..idx]).into_owned();
            if regex.as_ref().is_none_or(|r| r.is_match(&candidate)) {
                hits.push(StringHit {
                    offset: s,
                    encoding: "ascii".to_owned(),
                    value: candidate,
                });
                if hits.len() >= cap {
                    return Ok(hits);
                }
            }
        }
    }
    if let Some(s) = start
        && data.len() - s >= min_len
        && hits.len() < cap
    {
        let candidate = String::from_utf8_lossy(&data[s..]).into_owned();
        if regex.as_ref().is_none_or(|r| r.is_match(&candidate)) {
            hits.push(StringHit {
                offset: s,
                encoding: "ascii".to_owned(),
                value: candidate,
            });
        }
    }

    // Optional UTF-16LE pass (very common in Windows PE binaries)
    if include_utf16 && hits.len() < cap && data.len() >= min_len * 2 {
        let mut i = 0usize;
        while i + 1 < data.len() && hits.len() < cap {
            let start_off = i;
            let mut chars = String::new();
            while i + 1 < data.len() {
                let lo = data[i];
                let hi = data[i + 1];
                if hi == 0 && (0x20..=0x7e).contains(&lo) {
                    chars.push(lo as char);
                    i += 2;
                } else {
                    break;
                }
            }
            if chars.len() >= min_len && regex.as_ref().is_none_or(|r| r.is_match(&chars)) {
                hits.push(StringHit {
                    offset: start_off,
                    encoding: "utf16le".to_owned(),
                    value: chars,
                });
            }
            i = i.max(start_off + 2);
        }
    }

    Ok(hits)
}

/// Produce a bounded canonical hex + ASCII dump of a file slice.
///
/// # Errors
/// Returns an error if the file cannot be opened or seeked.
pub fn hexdump_slice(path: &Path, offset: u64, length: usize) -> Result<String> {
    let clamped_len = length.clamp(1, 4096);
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; clamped_len];
    let n = file.read(&mut buf)?;
    buf.truncate(n);

    let mut out = String::with_capacity(n * 4);
    for (row_idx, chunk) in buf.chunks(16).enumerate() {
        let addr = offset.saturating_add((row_idx * 16) as u64);
        let _ = write!(out, "{addr:08x}  ");
        for i in 0..16 {
            if let Some(&b) = chunk.get(i) {
                let _ = write!(out, "{b:02x} ");
            } else {
                out.push_str("   ");
            }
            if i == 7 {
                out.push(' ');
            }
        }
        out.push_str(" |");
        for &b in chunk {
            let ch = if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            };
            out.push(ch);
        }
        out.push_str("|\n");
    }
    Ok(out)
}

/// Compute Shannon entropy in bits/byte `[0.0, 8.0]`.
#[must_use]
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn slice_entropy(bytes: &[u8], start: usize, len: usize) -> f64 {
    if len == 0 || start >= bytes.len() {
        return 0.0;
    }
    let end = start.saturating_add(len).min(bytes.len());
    shannon_entropy(&bytes[start..end])
}

fn entropy_note(ent: f64, size: usize) -> String {
    if size == 0 {
        "empty".to_owned()
    } else if ent >= 7.2 {
        "high-entropy/compressed-or-packed".to_owned()
    } else if ent <= 1.5 {
        "low-entropy/sparse".to_owned()
    } else {
        "normal".to_owned()
    }
}

fn classify_magic(path: &Path, bytes: &[u8]) -> (String, Vec<String>) {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if bytes.starts_with(b"MZ") {
        return (
            "PE/COFF Binary (MZ)".to_owned(),
            vec![
                "Check imports & exports first (already extracted natively above).".to_owned(),
                "Search strings with `re_strings` before disassembling.".to_owned(),
                "Disassemble target function with `llvm-objdump -d -M intel` or `r2`.".to_owned(),
            ],
        );
    }
    if bytes.starts_with(b"\x7fELF") {
        return (
            "ELF Binary".to_owned(),
            vec![
                "Review dynamic libraries & exports above, then run `re_strings`.".to_owned(),
                "Inspect headers/relocs: `readelf -hlSW` / `objdump -d -M intel`.".to_owned(),
            ],
        );
    }
    if bytes.len() >= 4
        && matches!(
            &bytes[..4],
            [0xfe, 0xed, 0xfa, 0xce]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xcf, 0xfa, 0xed, 0xfe]
                | [0xca, 0xfe, 0xba, 0xbe]
                | [0xbe, 0xba, 0xfe, 0xca]
        )
    {
        if ext == "class" {
            return (
                "Java Class Bytecode".to_owned(),
                vec!["Inspect bytecode with `javap -c -p` or `jadx`.".to_owned()],
            );
        }
        return (
            "Mach-O / Universal Binary".to_owned(),
            vec![
                "Run `otool -L` / `nm -u` / `otool -tV` (dump once to sandbox, then grep)."
                    .to_owned(),
            ],
        );
    }
    if bytes.starts_with(b"\x00asm") {
        return (
            "WebAssembly (WASM) Module".to_owned(),
            vec![
                "Inspect sections: `wasm-objdump -x <target>`.".to_owned(),
                "Decompile to readable pseudo-code: `wasm-decompile <target>` or `wasm2wat`."
                    .to_owned(),
            ],
        );
    }
    if bytes.starts_with(&[0xc6, 0x1f, 0xbc, 0x03]) {
        return (
            "Hermes Bytecode (React Native)".to_owned(),
            vec![
                "Decompile Hermes bytecode with `hermes-dec` / `hbc-decompiler`.".to_owned(),
                "Extract readable strings with `re_strings` first.".to_owned(),
            ],
        );
    }
    if bytes.starts_with(b"SQLite format 3\0") {
        return (
            "SQLite 3 Database".to_owned(),
            vec![
                "Stage copy (+ `-wal` if present) in sandbox first.".to_owned(),
                "Read schema safely: `sqlite3 'file:<copy>?mode=ro' '.schema'`.".to_owned(),
            ],
        );
    }
    if bytes.starts_with(b"bplist") {
        return (
            "Apple Binary Property List (bplist)".to_owned(),
            vec!["Convert to readable text: `plutil -p <target>`.".to_owned()],
        );
    }
    if bytes.len() >= 4
        && matches!(
            &bytes[..4],
            [0xd4, 0xc3, 0xb2, 0xa1]
                | [0xa1, 0xb2, 0xc3, 0xd4]
                | [0x0a, 0x0d, 0x0d, 0x0a]
        )
    {
        return (
            "Network Capture (PCAP / PCAPNG)".to_owned(),
            vec![
                "Summarize TCP flows: `tshark -r <target> -q -z conv,tcp`.".to_owned(),
                "List DNS/SNI/HTTP hosts: `tshark -r <target> -T fields -e dns.qry.name -e tls.handshake.extensions_server_name -e http.request.full_uri`.".to_owned(),
            ],
        );
    }
    if bytes.starts_with(b"dex\n") {
        return (
            "Android Dalvik Executable (DEX)".to_owned(),
            vec!["Decompile to Java with `jadx -d <sandbox>/src <target>`.".to_owned()],
        );
    }
    if bytes.starts_with(b"GDPC") || ext == "pck" {
        return (
            "Godot Engine Package (.pck)".to_owned(),
            vec![
                "Extract scenes, resources & GDScript cleanly into sandbox with `gdre_tools --headless --recover=<target>`.".to_owned(),
                "Verify rebuilt scenes with `godot --headless`.".to_owned(),
            ],
        );
    }
    if bytes.starts_with(b"UnityFS") || bytes.starts_with(b"UnityWeb") || bytes.starts_with(b"UnityRaw") {
        return (
            "Unity AssetBundle (UnityFS)".to_owned(),
            vec![
                "Extract assets/prefabs/shaders into sandbox with `AssetRipper`.".to_owned(),
                "Check companion `GameAssembly.dll` + `global-metadata.dat` (IL2CPP) or `Managed/Assembly-CSharp.dll` (Mono).".to_owned(),
            ],
        );
    }
    if bytes.starts_with(&[0xaf, 0x1b, 0xb1, 0xfa]) {
        return (
            "Unity IL2CPP Global Metadata (global-metadata.dat)".to_owned(),
            vec![
                "Pair with `GameAssembly.dll` or `libil2cpp.so` and run `Il2CppDumper` to recover C# type layouts and method RVAs.".to_owned(),
            ],
        );
    }
    if bytes.starts_with(b"BLENDER") || ext == "blend" {
        return (
            "Blender 3D Scene (.blend)".to_owned(),
            vec![
                "Inspect objects/materials/rigs headlessly: `blender --background <target> --python-expr \"import bpy; print([o.name for o in bpy.data.objects])\"`.".to_owned(),
            ],
        );
    }
    if bytes.starts_with(b"glTF") || ext == "glb" {
        return (
            "glTF 2.0 Binary 3D Asset (.glb)".to_owned(),
            vec![
                "Inspect embedded JSON chunk via `re_strings` or open/convert in `blender --background`.".to_owned(),
            ],
        );
    }
    if bytes.len() >= 3 && matches!(&bytes[..3], b"FWS" | b"CWS" | b"ZWS") {
        return (
            "Adobe Flash / ActionScript Archive (.swf)".to_owned(),
            vec![
                "Extract ActionScript & sprites with JPEXS (`ffdec`) or test runtime in `ruffle`.".to_owned(),
            ],
        );
    }
    if ext == "ipa" && bytes.starts_with(b"PK\x03\x04") {
        return (
            "iOS Application Archive (.ipa)".to_owned(),
            vec![
                "Inspect Mach-O binary, Info.plist, and ObjC/Swift metadata with `ipsw` or extract to sandbox.".to_owned(),
            ],
        );
    }
    if ext == "aab" && bytes.starts_with(b"PK\x03\x04") {
        return (
            "Android App Bundle (.aab)".to_owned(),
            vec![
                "Unpack base/split APKs with `bundletool` or inspect DEX/manifest via `jadx`.".to_owned(),
            ],
        );
    }
    if bytes.starts_with(b"PK\x03\x04") {
        if ext == "apk" {
            return (
                "Android Application Package (APK)".to_owned(),
                vec![
                    "Quick inventory: `unzip -l <target>` (check for libflutter.so / libhermes.so)."
                        .to_owned(),
                    "Decompile code: `jadx -d <sandbox>/src --show-bad-code <target>`.".to_owned(),
                    "Manifest/resources only: `apktool d --no-src -o <sandbox>/res <target>`."
                        .to_owned(),
                ],
            );
        }
        return (
            "ZIP / JAR / Archive".to_owned(),
            vec!["List contents first before extracting to isolated sandbox.".to_owned()],
        );
    }
    if ext == "asar" || (bytes.len() >= 16 && &bytes[..4] == b"\x04\x00\x00\x00") {
        return (
            "Electron ASAR Archive".to_owned(),
            vec![
                "Extract into sandbox: `npx -y @electron/asar extract <target> <sandbox>/asar`."
                    .to_owned(),
                "Inspect `package.json` main entry, then search with `search_files` (including hidden `.webpack`/`.vite`).".to_owned(),
            ],
        );
    }
    if bytes.starts_with(b"hsqs") || bytes.starts_with(b"sqsh") {
        return (
            "SquashFS Firmware Filesystem".to_owned(),
            vec!["Extract firmware safely to sandbox: `binwalk -e` or `unblob`.".to_owned()],
        );
    }
    if bytes.starts_with(b"%PDF-") {
        return (
            "PDF Document".to_owned(),
            vec![
                "Inspect structure and embedded streams with `re_strings` or `pdfinfo`."
                    .to_owned(),
                "Craft App Suite: inspect/edit visually with `PdfCraft` (`storytold/pdfcraft`)."
                    .to_owned(),
            ],
        );
    }
    if bytes.starts_with(b"AC10") || ext == "dwg" || ext == "dxf" {
        return (
            "CAD Drawing (DWG / DXF)".to_owned(),
            vec![
                "Craft App Suite (`CADCraft`): inspect/parse deterministically via external pure-Rust crate `hakanaktt/acadrust` or `CADCraft` (`storytold/cadcraft`).".to_owned(),
                "Use `re_strings` to extract layer/block metadata first.".to_owned(),
            ],
        );
    }
    if bytes.starts_with(&[
        0x06, 0x06, 0xed, 0xf5, 0xd8, 0x1d, 0x46, 0xe5, 0xbd, 0x31, 0xef, 0xe7, 0xfe, 0x74, 0xb7,
        0x1d,
    ]) || ext == "indd"
        || ext == "indt"
    {
        return (
            "Adobe InDesign Document (INDD)".to_owned(),
            vec![
                "Standalone `storytold/indd-utils`: run built-in `re_indd_inspect` (header + XMP) or `indd convert <in.indd> <sandbox.idml>` (`indd info`/`indd audit`), then edit/review in Craft App Suite `DesignCraft`.".to_owned(),
            ],
        );
    }
    if bytes.starts_with(b"8BPS") {
        return (
            "Photoshop Raster Document (PSD / PSB)".to_owned(),
            vec![
                "Inspect header/layers via `re_hexdump` + `re_strings` or Craft App Suite `PhotoCraft` (`storytold/photocraft`)."
                    .to_owned(),
            ],
        );
    }
    if ext == "svg" {
        return (
            "Scalable Vector Graphics (SVG)".to_owned(),
            vec![
                "Inspect XML DOM/paths with `search_files` or open visually in Craft App Suite `VectorCraft` (`storytold/vectorcraft`).".to_owned(),
            ],
        );
    }
    if ext == "fig" {
        return (
            "UI Design Document (.fig)".to_owned(),
            vec![
                "Inspect container/metadata via `re_hexdump` + `re_strings` or Craft App Suite `FigCraft` (`storytold/figcraft`).".to_owned(),
            ],
        );
    }
    if ext == "idml" {
        return (
            "InDesign Markup Package (IDML)".to_owned(),
            vec![
                "Unpack ZIP container in sandbox to inspect XML spreads/stories, or open in Craft App Suite `DesignCraft` (`storytold/designcraft`).".to_owned(),
            ],
        );
    }
    if matches!(ext.as_str(), "dng" | "cr2" | "cr3" | "nef" | "arw") {
        return (
            "Camera RAW Image".to_owned(),
            vec![
                "Inspect EXIF/IFD headers via `re_hexdump` + `re_strings` or Craft App Suite `LightCraft` (`storytold/lightcraft`).".to_owned(),
            ],
        );
    }
    if ext == "har" {
        return (
            "HTTP Archive Capture (HAR)".to_owned(),
            vec![
                "Distill unique API endpoints cleanly with built-in `re_parse_har` tool (0 token waste).".to_owned(),
            ],
        );
    }
    if ext == "map" {
        return (
            "JavaScript SourceMap (.js.map)".to_owned(),
            vec![
                "Safely unpack original sources into sandbox with built-in `re_unpack_sourcemap` tool.".to_owned(),
            ],
        );
    }
    if matches!(ext.as_str(), "js" | "mjs" | "cjs") {
        return (
            "JavaScript Bundle / Source Map".to_owned(),
            vec![
                "Never dump whole minified JS! Check for `sourceMappingURL` first.".to_owned(),
                "Slice needles around matches using `search_files` or format with `prettier`."
                    .to_owned(),
            ],
        );
    }

    (
        format!("Generic File (ext: {})", if ext.is_empty() { "none" } else { &ext }),
        vec![
            "Check `re_hexdump` at offset 0 and run `re_strings` to identify embedded structures."
                .to_owned(),
        ],
    )
}

fn detect_ecosystem_markers(bytes: &[u8]) -> Vec<String> {
    let mut markers = Vec::new();

    // Flutter AOT snapshot magic `f5 f5 dc dc` -> 32 hex chars at +20
    if let Some(pos) = find_subslice(bytes, &[0xf5, 0xf5, 0xdc, 0xdc])
        && pos + 52 <= bytes.len()
    {
        let hash_slice = &bytes[pos + 20..pos + 52];
        if hash_slice.iter().all(u8::is_ascii_hexdigit) {
            let hash = String::from_utf8_lossy(hash_slice);
            markers.push(format!("Flutter Dart AOT Snapshot hash={hash} @ 0x{pos:x}"));
        } else {
            markers.push(format!("Flutter Dart AOT magic @ 0x{pos:x}"));
        }
    }

    // Go build info marker
    if find_subslice(bytes, b"\xff Go buildinf:").is_some()
        || find_subslice(bytes, b"Go buildinf:").is_some()
    {
        markers.push("Go binary (Go buildinfo present; run `go version -m <target>`)".to_owned());
    }

    // Rust compiler marker `/rustc/<40hex>` and crate list
    if let Some(pos) = find_subslice(bytes, b"/rustc/") {
        let end = (pos + 47).min(bytes.len());
        let candidate = String::from_utf8_lossy(&bytes[pos..end]);
        markers.push(format!("Rust binary ({candidate})"));
    }

    // Cargo auditable dependency marker
    if find_subslice(bytes, b".dep-v0").is_some() {
        markers.push("cargo-auditable metadata present (`cargo audit bin <target>`)".to_owned());
    }

    // Hermes embedded marker inside larger bundles
    if find_subslice(bytes, &[0xc6, 0x1f, 0xbc, 0x03]).is_some() {
        markers.push("Hermes bytecode signature detected".to_owned());
    }

    // Electron / Node IPC markers
    if find_subslice(bytes, b"exposeInMainWorld").is_some()
        || find_subslice(bytes, b"ipcMain").is_some()
    {
        markers.push("Electron IPC / contextBridge surface detected".to_owned());
    }

    // Deduplicate while preserving order
    let mut seen = BTreeSet::new();
    markers.retain(|m| seen.insert(m.clone()));
    markers
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

const fn pe_machine_name(machine: u16) -> &'static str {
    match machine {
        0x014c => "x86",
        0x8664 => "x86_64",
        0xaa64 => "aarch64",
        0x01c4 => "ARMv7",
        _ => "unknown-pe-arch",
    }
}

const fn elf_machine_name(machine: u16) -> &'static str {
    match machine {
        3 => "x86",
        40 => "ARM",
        62 => "x86_64",
        183 => "aarch64",
        243 => "RISC-V",
        _ => "unknown-elf-arch",
    }
}

const fn mach_cpu_name(cputype: u32) -> &'static str {
    match cputype {
        0x0100_0007 => "x86_64",
        0x0100_000c => "arm64",
        0x0000_0007 => "x86",
        0x0000_000c => "arm",
        _ => "unknown-mach-cpu",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn triages_wasm_and_flutter_markers_and_strings() -> Result<()> {
        let dir = tempdir()?;
        let wasm_path = dir.path().join("sample.wasm");
        let mut payload = b"\x00asm\x01\x00\x00\x00hello_reforge_symbol\x00".to_vec();
        payload.extend_from_slice(b"another_string_marker");
        std::fs::write(&wasm_path, &payload)?;

        let report = triage_file(&wasm_path, 50)?;
        assert!(report.detected_format.contains("WebAssembly"));
        assert_eq!(report.size_bytes, payload.len() as u64);

        let hits = extract_strings(&wasm_path, 6, Some("reforge"), 20, false)?;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].value, "hello_reforge_symbol");

        let hex = hexdump_slice(&wasm_path, 0, 16)?;
        assert!(hex.contains("00 61 73 6d"));
        Ok(())
    }

    #[test]
    fn entropy_distinguishes_flat_vs_high() {
        let flat = vec![0u8; 1024];
        assert!(shannon_entropy(&flat) < 0.01);
        let full: Vec<u8> = (0u8..=255).cycle().take(2048).collect();
        assert!((shannon_entropy(&full) - 8.0).abs() < 0.01);
    }
}
