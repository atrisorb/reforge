//! Standalone integration for **`storytold/indd-utils`** (`indd` CLI) + pure-Rust
//! zero-dependency Adobe InDesign (`.indd` / `.indt`) header & embedded XMP inspector.
//!
//! `indd-utils` is a standalone Rust library and CLI (`indd`) by `storytold` for reading
//! native Adobe InDesign files without InDesign installed and converting them cleanly
//! to `.idml`. It stands independently as a Document RE tool and also interoperates with
//! `DesignCraft` from the Craft App Suite.

use crate::error::{ReforgeError, Result};
use crate::re::SandboxManager;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::process::Command;

/// Canonical 16-byte Adobe InDesign Master Page GUID magic header.
pub const INDD_MAGIC: [u8; 16] = [
    0x06, 0x06, 0xed, 0xf5, 0xd8, 0x1d, 0x46, 0xe5, 0xbd, 0x31, 0xef, 0xe7, 0xfe, 0x74, 0xb7, 0x1d,
];

/// Maximum bytes scanned in pure-Rust fallback for embedded `<x:xmpmeta>` packets (4 MiB).
const MAX_XMP_SCAN_BYTES: usize = 4 * 1024 * 1024;

/// Zero-dependency pure-Rust inspection report for an `.indd` / `.indt` file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InddNativeReport {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub valid_magic: bool,
    pub format_tag: String,
    pub endianness: String,
    pub xmp_found: bool,
    pub xmp_metadata: BTreeMap<String, String>,
    pub indd_cli_installed: bool,
    pub recommended_commands: Vec<String>,
}

/// Bridge to the standalone `indd` CLI binary from `storytold/indd-utils`.
#[derive(Debug, Clone)]
pub struct InddCliBridge {
    /// Resolved path to the `indd` executable, if installed.
    pub binary_path: Option<PathBuf>,
}

impl InddCliBridge {
    /// Discover `indd` on `PATH` or `~/.cargo/bin`.
    #[must_use]
    pub fn discover() -> Self {
        let mut binary_path = crate::re::tools::find_on_path("indd");
        if binary_path.is_none()
            && let Some(home) = dirs::home_dir()
        {
            let candidate = home.join(".cargo").join("bin").join(if cfg!(windows) {
                "indd.exe"
            } else {
                "indd"
            });
            if candidate.is_file() {
                binary_path = Some(candidate);
            }
        }
        Self { binary_path }
    }

    /// Run `indd info <file>` (read-only header & master page summary).
    ///
    /// # Errors
    /// Returns `ReforgeError::ReEngine` if `indd` is missing or fails.
    pub async fn run_info(&self, path: &Path) -> Result<String> {
        self.run_subcommand(&["info"], path).await
    }

    /// Run `indd uids <file>` (fast object UID/class listing).
    ///
    /// # Errors
    /// Returns `ReforgeError::ReEngine` if `indd` is missing or fails.
    pub async fn run_uids(&self, path: &Path) -> Result<String> {
        self.run_subcommand(&["uids"], path).await
    }

    /// Run `indd xmp <file>` (extract embedded XMP XML packet).
    ///
    /// # Errors
    /// Returns `ReforgeError::ReEngine` if `indd` is missing or fails.
    pub async fn run_xmp(&self, path: &Path) -> Result<String> {
        self.run_subcommand(&["xmp"], path).await
    }

    /// Run `indd audit --tsv <file>` (structured object audit).
    ///
    /// # Errors
    /// Returns `ReforgeError::ReEngine` if `indd` is missing or fails.
    pub async fn run_audit(&self, path: &Path) -> Result<String> {
        self.run_subcommand(&["audit", "--tsv"], path).await
    }

    /// Convert an `.indd` file into an `.idml` package strictly inside the isolated RE sandbox
    /// (original file is staged first and never modified).
    ///
    /// # Errors
    /// Returns `ReforgeError::ReEngine` if `indd` is missing, staging fails, or conversion fails.
    pub async fn convert_to_idml_in_sandbox(
        &self,
        path: &Path,
        sandbox: &SandboxManager,
    ) -> Result<PathBuf> {
        let bin = self.binary_path.as_deref().ok_or_else(|| {
            ReforgeError::ReEngine(
                "`indd` CLI (storytold/indd-utils) is not installed; install via `cargo install --git https://github.com/storytold/indd-utils --locked`".to_owned(),
            )
        })?;
        let staged = sandbox.stage_copy(path)?;
        let stem = staged
            .copy_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("document");
        let out_idml = staged.work_dir.join(format!("{stem}.idml"));

        let output = tokio::time::timeout(
            Duration::from_secs(30),
            Command::new(bin)
                .arg("convert")
                .arg(&staged.copy_path)
                .arg(&out_idml)
                .output(),
        )
        .await
        .map_err(|_| ReforgeError::ReEngine("`indd convert` timed out after 30s".to_owned()))??;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(ReforgeError::ReEngine(format!(
                "`indd convert` failed ({}): {}",
                output.status,
                stderr.trim()
            )));
        }
        Ok(out_idml)
    }

    async fn run_subcommand(&self, args: &[&str], path: &Path) -> Result<String> {
        let bin = self.binary_path.as_deref().ok_or_else(|| {
            ReforgeError::ReEngine(
                "`indd` CLI (storytold/indd-utils) is not installed; install via `cargo install --git https://github.com/storytold/indd-utils --locked`".to_owned(),
            )
        })?;
        let output = tokio::time::timeout(
            Duration::from_secs(20),
            Command::new(bin).args(args).arg(path).output(),
        )
        .await
        .map_err(|_| ReforgeError::ReEngine("`indd` command timed out after 20s".to_owned()))??;

        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        if !output.status.success() {
            return Err(ReforgeError::ReEngine(format!(
                "`indd {}` exited with {}: {}",
                args.join(" "),
                output.status,
                stderr.trim()
            )));
        }
        if stderr.trim().is_empty() {
            Ok(stdout)
        } else {
            Ok(format!("{stdout}\n[stderr warnings]\n{stderr}"))
        }
    }
}

/// Pure-Rust zero-dependency inspection of an Adobe InDesign (`.indd` / `.indt`) file:
/// verifies the 16-byte GUID magic, inspects header format tag & byte-order marker,
/// and extracts key fields from any embedded `<x:xmpmeta>` XML packet.
///
/// # Errors
/// Returns an error if the file cannot be read.
pub fn inspect_indd_native(path: &Path) -> Result<InddNativeReport> {
    let meta = std::fs::metadata(path)?;
    let size_bytes = meta.len();

    let mut file = File::open(path)?;
    let cap = usize::try_from(size_bytes.min(MAX_XMP_SCAN_BYTES as u64)).unwrap_or(65_536);
    let mut buf = vec![0u8; cap];
    let n = file.read(&mut buf)?;
    buf.truncate(n);

    let valid_magic = buf.len() >= 16 && buf[..16] == INDD_MAGIC;

    // Bytes 16..24 carry the 8-byte ASCII format tag (`DOCUMENT`) in standard INDD master pages.
    let format_tag = if buf.len() >= 24 {
        let raw = &buf[16..24];
        if raw.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
            String::from_utf8_lossy(raw).trim().to_owned()
        } else {
            "binary".to_owned()
        }
    } else {
        "truncated".to_owned()
    };

    // Byte 24 in INDD master page header encodes byte order (1 = little-endian, 2 = big-endian).
    let endianness = match buf.get(24).copied() {
        Some(1) => "little-endian".to_owned(),
        Some(2) => "big-endian".to_owned(),
        Some(other) => format!("unknown(0x{other:02x})"),
        None => "unknown".to_owned(),
    };

    let (xmp_found, xmp_metadata) = extract_embedded_xmp(&buf);
    let indd_cli_installed = InddCliBridge::discover().binary_path.is_some();

    let mut recommended_commands = Vec::new();
    if indd_cli_installed {
        recommended_commands.push(format!("indd info \"{}\"", path.display()));
        recommended_commands.push(format!("indd audit --tsv \"{}\"", path.display()));
        recommended_commands.push(format!(
            "indd convert \"{}\" <sandbox_out.idml>",
            path.display()
        ));
    } else {
        recommended_commands.push(
            "Install standalone `indd` CLI: `cargo install --git https://github.com/storytold/indd-utils --locked`".to_owned(),
        );
    }

    Ok(InddNativeReport {
        path: path.to_path_buf(),
        size_bytes,
        valid_magic,
        format_tag,
        endianness,
        xmp_found,
        xmp_metadata,
        indd_cli_installed,
        recommended_commands,
    })
}

impl InddNativeReport {
    /// Render a compact Markdown summary suitable for CLI or agent tool output.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = String::with_capacity(512);
        let _ = writeln!(
            out,
            "### InDesign Document Inspection (`{}`)",
            self.path.display()
        );
        let _ = writeln!(
            out,
            "- **INDD Magic Valid**: {} | **Size**: {} bytes | **Tag**: `{}` | **Endianness**: `{}`",
            self.valid_magic, self.size_bytes, self.format_tag, self.endianness
        );
        let _ = writeln!(
            out,
            "- **`indd` CLI (`storytold/indd-utils`)**: {}",
            if self.indd_cli_installed {
                "INSTALLED"
            } else {
                "not installed (pure-Rust native header/XMP fallback active)"
            }
        );
        let _ = writeln!(out, "- **Embedded XMP Packet**: {}", self.xmp_found);
        for (k, v) in &self.xmp_metadata {
            let _ = writeln!(out, "  - `{k}`: `{v}`");
        }
        if !self.recommended_commands.is_empty() {
            out.push_str("- **Next Steps**:\n");
            for cmd in &self.recommended_commands {
                let _ = writeln!(out, "  - {cmd}");
            }
        }
        out
    }
}

fn extract_embedded_xmp(buf: &[u8]) -> (bool, BTreeMap<String, String>) {
    let start_marker = b"<x:xmpmeta";
    let end_marker = b"</x:xmpmeta>";
    let Some(start) = find_subslice(buf, start_marker) else {
        return (false, BTreeMap::new());
    };
    let slice = &buf[start..];
    let end = find_subslice(slice, end_marker)
        .map(|pos| pos + end_marker.len())
        .unwrap_or_else(|| slice.len().min(65_536));
    let xml = String::from_utf8_lossy(&slice[..end]);

    let mut meta = BTreeMap::new();
    for tag in [
        "xmp:CreatorTool",
        "xmp:CreateDate",
        "xmp:ModifyDate",
        "xmpMM:DocumentID",
        "xmpMM:InstanceID",
        "dc:format",
        "dc:title",
    ] {
        if let Some(val) = extract_xml_tag_value(&xml, tag) {
            meta.insert(tag.to_owned(), val);
        }
    }
    (true, meta)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn extract_xml_tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    if let Some(s) = xml.find(&open) {
        let rest = &xml[s + open.len()..];
        if let Some(e) = rest.find(&close) {
            let val = rest[..e].trim();
            if !val.is_empty() {
                return Some(val.chars().take(200).collect());
            }
        }
    }
    // Also support XML attribute form: `xmp:CreatorTool="Adobe InDesign ..."`
    let attr = format!("{tag}=\"");
    if let Some(s) = xml.find(&attr) {
        let rest = &xml[s + attr.len()..];
        if let Some(e) = rest.find('"') {
            let val = rest[..e].trim();
            if !val.is_empty() {
                return Some(val.chars().take(200).collect());
            }
        }
    }
    None
}
