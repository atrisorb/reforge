//! Isolated working-copy and extraction sandbox manager.
//!
//! Enforces LeanREA Rule #1: always operate on an isolated copy under
//! `<TMPDIR>/reforge-re/<target-slug>/` and reuse existing extractions so
//! original files are never corrupted and repeated probes stay instant.

use crate::error::{ReforgeError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Record of a target artifact staged inside the isolated RE sandbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedTarget {
    /// Original source path.
    pub original_path: PathBuf,
    /// Isolated working directory for this artifact.
    pub work_dir: PathBuf,
    /// Path to the copied target file inside `work_dir`.
    pub copy_path: PathBuf,
    /// Short SHA-256 fingerprint of the artifact.
    pub short_hash: String,
    /// True if an existing matching extraction directory was reused.
    pub reused: bool,
}

/// Manages `<sandbox_root>/<target-slug>/` and overflow output captures.
#[derive(Debug, Clone)]
pub struct SandboxManager {
    root: PathBuf,
}

impl SandboxManager {
    /// Create a sandbox manager using either a custom root or `$TMPDIR/reforge-re`.
    #[must_use]
    pub fn new(custom_root: Option<&Path>) -> Self {
        let root = custom_root
            .map(Path::to_path_buf)
            .unwrap_or_else(|| std::env::temp_dir().join("reforge-re"));
        Self { root }
    }

    /// Return the sandbox root directory path.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Stage an isolated copy of `target` in `<root>/<name>-<hash>/`.
    /// Reuses an existing copy if already staged with matching content hash.
    ///
    /// # Errors
    /// Returns an error if the target does not exist or cannot be copied.
    pub fn stage_copy(&self, target: &Path) -> Result<StagedTarget> {
        if !target.is_file() {
            return Err(ReforgeError::ReEngine(format!(
                "cannot stage non-file target: {}",
                target.display()
            )));
        }

        let short_hash = short_sha256(target)?;
        let file_name = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("target");
        let sanitized = sanitize_slug(file_name);
        let work_dir = self.root.join(format!("{sanitized}-{short_hash}"));
        let copy_path = work_dir.join(file_name);

        let reused = copy_path.is_file();
        if !reused {
            std::fs::create_dir_all(&work_dir)?;
            std::fs::copy(target, &copy_path)?;
        }

        Ok(StagedTarget {
            original_path: target.to_path_buf(),
            work_dir,
            copy_path,
            short_hash,
            reused,
        })
    }

    /// Save a large tool output to `<root>/outputs/<label>.txt` so the agent
    /// gets a compact capped slice in context without losing the full output.
    ///
    /// # Errors
    /// Returns an error if directory creation or writing fails.
    pub fn save_overflow_output(&self, label: &str, full_output: &str) -> Result<PathBuf> {
        let out_dir = self.root.join("outputs");
        std::fs::create_dir_all(&out_dir)?;
        let ts = jiff::Timestamp::now().strftime("%Y%m%d-%H%M%S");
        let slug = sanitize_slug(label);
        let path = out_dir.join(format!("{ts}-{slug}.txt"));
        std::fs::write(&path, full_output)?;
        Ok(path)
    }

    /// List currently staged workspace directories inside the sandbox.
    #[must_use]
    pub fn list_staged_dirs(&self) -> Vec<PathBuf> {
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return Vec::new();
        };
        let mut dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir() && p.file_name().and_then(|n| n.to_str()) != Some("outputs"))
            .collect();
        dirs.sort();
        dirs
    }
}

fn short_sha256(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3]
    ))
}

fn sanitize_slug(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "target".to_owned()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn stages_and_reuses_isolated_copy() -> Result<()> {
        let dir = tempdir()?;
        let src = dir.path().join("app.bin");
        std::fs::write(&src, b"reforge-sample-binary")?;

        let sandbox = SandboxManager::new(Some(&dir.path().join("sandbox")));
        let first = sandbox.stage_copy(&src)?;
        assert!(!first.reused);
        assert!(first.copy_path.is_file());

        let second = sandbox.stage_copy(&src)?;
        assert!(second.reused);
        assert_eq!(first.copy_path, second.copy_path);
        Ok(())
    }
}
