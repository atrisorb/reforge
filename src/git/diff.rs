//! Unified diff parser, LLM-hygienic diff distiller, pre-commit Secret-DLP &
//! Trojan-Source security scanner, ANSI colorizer, pure-Rust unified text diff,
//! and RE Structural Binary Diff engine.

use crate::agent::defense::{
    InjectionRisk, redact_secrets, scan_prompt_injection, strip_stealth_unicode,
};
use crate::config::{AppConfig, SecretRedactionMode};
use crate::error::{ReforgeError, Result};
use crate::re::{extract_strings, triage_file};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

/// Classification of a single line in a unified diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiffLineKind {
    /// `diff --git ...`, `--- a/...`, `+++ b/...`
    FileHeader,
    /// `@@ -old,len +new,len @@ ...`
    HunkHeader,
    /// Unchanged context line (` ...`)
    Context,
    /// Added line (`+...`)
    Added,
    /// Removed line (`-...`)
    Removed,
    /// Index, mode, rename, binary, or `\ No newline at end of file` metadata
    Meta,
}

/// A parsed line inside a unified diff with resolved old/new 1-based line numbers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffLine {
    pub kind: DiffLineKind,
    pub old_lineno: Option<usize>,
    pub new_lineno: Option<usize>,
    pub text: String,
}

/// Parsed diff for a single file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDiff {
    pub old_path: String,
    pub new_path: String,
    pub is_binary: bool,
    pub additions: usize,
    pub deletions: usize,
    pub lines: Vec<DiffLine>,
}

impl FileDiff {
    /// Display path (prefers `new_path` unless deleted).
    #[must_use]
    pub fn display_path(&self) -> &str {
        if self.new_path == "/dev/null" || self.new_path.is_empty() {
            &self.old_path
        } else {
            &self.new_path
        }
    }
}

/// Complete parsed unified diff across zero or more files.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParsedDiff {
    pub files: Vec<FileDiff>,
    pub total_additions: usize,
    pub total_deletions: usize,
}

/// Parse standard Git or POSIX unified diff text into typed `FileDiff`s with
/// exact old/new line numbers.
#[must_use]
pub fn parse_unified_diff(raw: &str) -> ParsedDiff {
    let mut parsed = ParsedDiff::default();
    let mut current: Option<FileDiff> = None;
    let mut old_line = 0usize;
    let mut new_line = 0usize;

    for raw_line in raw.lines() {
        if raw_line.starts_with("diff --git ") {
            if let Some(file) = current.take() {
                parsed.total_additions += file.additions;
                parsed.total_deletions += file.deletions;
                parsed.files.push(file);
            }
            let (old_p, new_p) = parse_diff_git_header(raw_line);
            current = Some(FileDiff {
                old_path: old_p,
                new_path: new_p,
                is_binary: false,
                additions: 0,
                deletions: 0,
                lines: vec![DiffLine {
                    kind: DiffLineKind::FileHeader,
                    old_lineno: None,
                    new_lineno: None,
                    text: raw_line.to_owned(),
                }],
            });
            continue;
        }

        // Support standalone unified diffs without `diff --git` header.
        if current.is_none() && raw_line.starts_with("--- ") {
            let old_p = clean_diff_path(raw_line.trim_start_matches("--- "));
            current = Some(FileDiff {
                old_path: old_p,
                new_path: String::new(),
                is_binary: false,
                additions: 0,
                deletions: 0,
                lines: vec![DiffLine {
                    kind: DiffLineKind::FileHeader,
                    old_lineno: None,
                    new_lineno: None,
                    text: raw_line.to_owned(),
                }],
            });
            continue;
        }

        let Some(file) = current.as_mut() else {
            continue;
        };

        if let Some(rest) = raw_line.strip_prefix("--- ") {
            let p = clean_diff_path(rest);
            if !p.is_empty() && p != "/dev/null" {
                file.old_path = p;
            }
            file.lines.push(DiffLine {
                kind: DiffLineKind::FileHeader,
                old_lineno: None,
                new_lineno: None,
                text: raw_line.to_owned(),
            });
        } else if let Some(rest) = raw_line.strip_prefix("+++ ") {
            let p = clean_diff_path(rest);
            if !p.is_empty() {
                file.new_path = p;
            }
            file.lines.push(DiffLine {
                kind: DiffLineKind::FileHeader,
                old_lineno: None,
                new_lineno: None,
                text: raw_line.to_owned(),
            });
        } else if raw_line.starts_with("@@ ") {
            if let Some((o, n)) = parse_hunk_header(raw_line) {
                old_line = o;
                new_line = n;
            }
            file.lines.push(DiffLine {
                kind: DiffLineKind::HunkHeader,
                old_lineno: None,
                new_lineno: None,
                text: raw_line.to_owned(),
            });
        } else if raw_line.starts_with("Binary files ") || raw_line == "GIT binary patch" {
            file.is_binary = true;
            file.lines.push(DiffLine {
                kind: DiffLineKind::Meta,
                old_lineno: None,
                new_lineno: None,
                text: raw_line.to_owned(),
            });
        } else if raw_line.starts_with('+') && !raw_line.starts_with("+++") {
            file.additions += 1;
            file.lines.push(DiffLine {
                kind: DiffLineKind::Added,
                old_lineno: None,
                new_lineno: Some(new_line),
                text: raw_line.to_owned(),
            });
            new_line += 1;
        } else if raw_line.starts_with('-') && !raw_line.starts_with("---") {
            file.deletions += 1;
            file.lines.push(DiffLine {
                kind: DiffLineKind::Removed,
                old_lineno: Some(old_line),
                new_lineno: None,
                text: raw_line.to_owned(),
            });
            old_line += 1;
        } else if raw_line.starts_with(' ') {
            file.lines.push(DiffLine {
                kind: DiffLineKind::Context,
                old_lineno: Some(old_line),
                new_lineno: Some(new_line),
                text: raw_line.to_owned(),
            });
            old_line += 1;
            new_line += 1;
        } else {
            file.lines.push(DiffLine {
                kind: DiffLineKind::Meta,
                old_lineno: None,
                new_lineno: None,
                text: raw_line.to_owned(),
            });
        }
    }

    if let Some(file) = current.take() {
        parsed.total_additions += file.additions;
        parsed.total_deletions += file.deletions;
        parsed.files.push(file);
    }

    parsed
}

fn parse_diff_git_header(line: &str) -> (String, String) {
    let rest = line.trim_start_matches("diff --git ");
    if let Some((a, b)) = rest.split_once(" b/") {
        let old_p = a.trim_start_matches("a/").trim_matches('"').to_owned();
        let new_p = b.trim_matches('"').to_owned();
        return (old_p, new_p);
    }
    let parts: Vec<&str> = rest.split_whitespace().collect();
    let old_p = parts
        .first()
        .map(|s| clean_diff_path(s))
        .unwrap_or_default();
    let new_p = parts
        .get(1)
        .map(|s| clean_diff_path(s))
        .unwrap_or_else(|| old_p.clone());
    (old_p, new_p)
}

fn clean_diff_path(raw: &str) -> String {
    let no_tab = raw.split('\t').next().unwrap_or(raw).trim();
    let unquoted = no_tab.trim_matches('"');
    unquoted
        .strip_prefix("a/")
        .or_else(|| unquoted.strip_prefix("b/"))
        .unwrap_or(unquoted)
        .to_owned()
}

fn parse_hunk_header(line: &str) -> Option<(usize, usize)> {
    // Format: @@ -12,7 +15,9 @@ optional context
    let inner = line.strip_prefix("@@ ")?;
    let end = inner.find(" @@")?;
    let range_part = &inner[..end];
    let mut parts = range_part.split_whitespace();
    let old_part = parts.next()?.strip_prefix('-')?;
    let new_part = parts.next()?.strip_prefix('+')?;
    let old_start = old_part.split(',').next()?.parse::<usize>().ok()?;
    let new_start = new_part.split(',').next()?.parse::<usize>().ok()?;
    Some((old_start, new_start))
}

/// Whether a file path is a high-noise auto-generated lockfile or minified asset
/// that should be summarized instead of dumped raw into LLM context.
#[must_use]
pub fn is_noisy_diff_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let file_name = Path::new(&lower)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&lower);

    matches!(
        file_name,
        "cargo.lock"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "bun.lockb"
            | "bun.lock"
            | "poetry.lock"
            | "uv.lock"
            | "composer.lock"
            | "gemfile.lock"
            | "go.sum"
            | "flake.lock"
    ) || lower.ends_with(".min.js")
        || lower.ends_with(".min.css")
        || lower.ends_with(".map")
        || lower.ends_with(".snap")
}

/// Distilled, token-hygienic diff output ready for LLM consumption.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistilledDiff {
    pub rendered: String,
    pub files_total: usize,
    pub files_collapsed: Vec<String>,
    pub total_additions: usize,
    pub total_deletions: usize,
    pub truncated: bool,
}

/// Compress a unified diff for LLM context hygiene:
/// - Emits a concise per-file summary header (`+add / -del`)
/// - Auto-collapses lockfiles / minified bundles / binary patches
/// - Bounds output cleanly at `max_bytes` on line boundaries
#[must_use]
pub fn distill_diff_for_llm(raw: &str, max_bytes: usize, filter_noise: bool) -> DistilledDiff {
    let parsed = parse_unified_diff(raw);
    if parsed.files.is_empty() {
        let trimmed = raw.trim();
        return DistilledDiff {
            rendered: if trimmed.is_empty() {
                "(no diff changes)".to_owned()
            } else {
                truncate_utf8(trimmed, max_bytes).0
            },
            files_total: 0,
            files_collapsed: Vec::new(),
            total_additions: 0,
            total_deletions: 0,
            truncated: raw.len() > max_bytes,
        };
    }

    let mut out = String::with_capacity(max_bytes.min(raw.len() + 512));
    let _ = writeln!(
        out,
        "Diff Summary: {} file(s), +{} / -{}",
        parsed.files.len(),
        parsed.total_additions,
        parsed.total_deletions
    );
    for f in &parsed.files {
        let tag = if f.is_binary {
            " [binary]".to_owned()
        } else {
            format!(" (+{} / -{})", f.additions, f.deletions)
        };
        let _ = writeln!(out, "  - {}{tag}", f.display_path());
    }
    out.push('\n');

    let mut collapsed = Vec::new();
    let mut truncated = false;

    for f in &parsed.files {
        let disp = f.display_path();
        if filter_noise && is_noisy_diff_path(disp) {
            collapsed.push(disp.to_owned());
            let _ = writeln!(
                out,
                "diff --git a/{} b/{}\n[collapsed lockfile/generated asset: +{} / -{} — pass `filter_noise=false` or `path=\"{}\"` to inspect]\n",
                f.old_path, f.new_path, f.additions, f.deletions, disp
            );
            continue;
        }

        for line in &f.lines {
            if out.len() + line.text.len() + 1 > max_bytes {
                truncated = true;
                break;
            }
            out.push_str(&line.text);
            out.push('\n');
        }
        if truncated {
            let _ = writeln!(
                out,
                "\n... [diff truncated at ~{max_bytes} B; inspect individual files with `git_diff(path=...)`]"
            );
            break;
        }
    }

    DistilledDiff {
        rendered: out,
        files_total: parsed.files.len(),
        files_collapsed: collapsed,
        total_additions: parsed.total_additions,
        total_deletions: parsed.total_deletions,
        truncated,
    }
}

/// Deterministic security audit of added lines in a diff (0 LLM tokens!).
///
/// Catches before `git commit` / `git push`:
/// 1. Hardcoded API keys, private keys (PEM), GitHub/AWS/Slack/Google/OpenAI/Anthropic tokens
/// 2. Trojan-Source BiDi override or Unicode-Tag stealth characters
/// 3. Prompt-injection payloads embedded inside source comments/strings/skills
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiffSecurityAudit {
    pub files_scanned: usize,
    pub added_lines_scanned: usize,
    pub secret_hits: usize,
    pub secret_files: Vec<String>,
    pub stealth_unicode_count: usize,
    pub has_trojan_source_bidi: bool,
    pub injection_risk: InjectionRisk,
    pub findings: Vec<String>,
}

impl DiffSecurityAudit {
    /// Returns `true` when committing should be blocked by default unless explicitly overridden.
    #[must_use]
    pub const fn should_block_commit(&self) -> bool {
        self.secret_hits > 0 || self.has_trojan_source_bidi
    }

    /// Compact human-readable audit summary.
    #[must_use]
    pub fn format_summary(&self) -> String {
        let mut out = String::new();
        let status = if self.should_block_commit() {
            "BLOCKED"
        } else if self.injection_risk >= InjectionRisk::Suspicious || self.stealth_unicode_count > 0
        {
            "WARNING"
        } else {
            "CLEAN"
        };
        let _ = writeln!(
            out,
            "Git Diff Security Audit: [{status}] ({} file(s), {} added line(s))",
            self.files_scanned, self.added_lines_scanned
        );
        let _ = writeln!(
            out,
            "  Secrets detected       : {}{}",
            self.secret_hits,
            if self.secret_files.is_empty() {
                String::new()
            } else {
                format!(" [{}]", self.secret_files.join(", "))
            }
        );
        let _ = writeln!(
            out,
            "  Stealth/BiDi Unicode   : {} (Trojan-Source BiDi: {})",
            self.stealth_unicode_count,
            if self.has_trojan_source_bidi {
                "YES — BLOCKED"
            } else {
                "no"
            }
        );
        let _ = writeln!(
            out,
            "  Prompt-Injection Risk  : {}",
            self.injection_risk.label()
        );
        for f in &self.findings {
            let _ = writeln!(out, "  - {f}");
        }
        out
    }
}

/// Scan ONLY added (`+`) lines of a unified diff for leaked secrets, Trojan-Source
/// BiDi/Unicode-Tag steganography, and indirect prompt injection.
#[must_use]
pub fn scan_diff_security(raw_diff: &str, cfg: &AppConfig) -> DiffSecurityAudit {
    let parsed = parse_unified_diff(raw_diff);
    let mut audit = DiffSecurityAudit {
        files_scanned: parsed.files.len(),
        ..DiffSecurityAudit::default()
    };

    let mut all_added = String::new();

    for file in &parsed.files {
        let path = file.display_path().to_owned();
        let mut file_added = String::new();
        let mut file_added_lines = 0usize;

        for line in &file.lines {
            if line.kind == DiffLineKind::Added {
                let body = line.text.strip_prefix('+').unwrap_or(&line.text);
                file_added.push_str(body);
                file_added.push('\n');
                file_added_lines += 1;
            }
        }

        if file_added_lines == 0 {
            continue;
        }
        audit.added_lines_scanned += file_added_lines;

        // 1. Secret DLP check (Strict mode catches provider keys, env secrets, PEM, cloud tokens)
        let (_redacted, secret_n) =
            redact_secrets(&file_added, SecretRedactionMode::Strict, cfg, false);
        if secret_n > 0 {
            audit.secret_hits += secret_n;
            audit.secret_files.push(path.clone());
            audit.findings.push(format!(
                "[SECRET] {path}: {secret_n} potential credential/private-key hit(s) in added lines"
            ));
        }

        // 2. Trojan-Source BiDi & invisible Unicode check
        let (_clean, stripped, had_bidi) = strip_stealth_unicode(&file_added);
        if stripped > 0 {
            audit.stealth_unicode_count += stripped;
            if had_bidi {
                audit.has_trojan_source_bidi = true;
                audit.findings.push(format!(
                    "[TROJAN-SOURCE] {path}: {stripped} BiDi override / Unicode-Tag char(s) detected"
                ));
            } else {
                audit.findings.push(format!(
                    "[UNICODE] {path}: {stripped} invisible zero-width char(s) detected"
                ));
            }
        }

        all_added.push_str(&file_added);
    }

    // 3. Prompt-injection scan across combined added lines
    if !all_added.is_empty() {
        let inj = scan_prompt_injection(&all_added, None);
        audit.injection_risk = inj.risk;
        for f in inj.findings {
            if f.severity >= InjectionRisk::Suspicious {
                audit.findings.push(format!(
                    "[INJECTION:{}] {}: {}",
                    f.severity.label(),
                    f.category,
                    f.detail
                ));
            }
        }
    }

    audit
}

/// Render a unified diff with clean 24-bit/ANSI colors for terminal output
/// (respects `NO_COLOR`).
#[must_use]
pub fn render_diff_ansi(raw: &str, no_color: bool) -> String {
    if no_color || std::env::var_os("NO_COLOR").is_some() {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len() + raw.len() / 5);
    for line in raw.lines() {
        if line.starts_with("diff --git ") || line.starts_with("--- ") || line.starts_with("+++ ") {
            let _ = writeln!(out, "\x1b[1;38;2;245;214;118m{line}\x1b[0m");
        } else if line.starts_with("@@ ") {
            let _ = writeln!(out, "\x1b[1;38;2;46;213;245m{line}\x1b[0m");
        } else if line.starts_with('+') {
            let _ = writeln!(out, "\x1b[38;2;120;235;155m{line}\x1b[0m");
        } else if line.starts_with('-') {
            let _ = writeln!(out, "\x1b[38;2;255;115;115m{line}\x1b[0m");
        } else if line.starts_with("index ")
            || line.starts_with("new file ")
            || line.starts_with("deleted file ")
            || line.starts_with("Binary files ")
        {
            let _ = writeln!(out, "\x1b[38;2;150;160;178m{line}\x1b[0m");
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

// =============================================================================
// Pure-Rust Unified Text Diff (works outside Git on any two text files!)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditOp {
    Equal(usize, usize),
    Delete(usize),
    Insert(usize),
}

/// Compute a pure-Rust unified diff (`--- label_a` / `+++ label_b` + `@@` hunks)
/// between two text strings. Works anywhere without requiring `git` or `diff`.
#[must_use]
pub fn diff_text_unified(
    label_a: &str,
    text_a: &str,
    label_b: &str,
    text_b: &str,
    context_lines: usize,
) -> String {
    if text_a == text_b {
        return String::new();
    }

    let a: Vec<&str> = text_a.lines().collect();
    let b: Vec<&str> = text_b.lines().collect();

    // Trim shared prefix/suffix to keep DP table tiny even on big source files.
    let mut prefix = 0usize;
    let min_len = a.len().min(b.len());
    while prefix < min_len && a[prefix] == b[prefix] {
        prefix += 1;
    }

    let mut suffix = 0usize;
    while suffix < (a.len() - prefix).min(b.len() - prefix)
        && a[a.len() - 1 - suffix] == b[b.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let a_mid = &a[prefix..a.len() - suffix];
    let b_mid = &b[prefix..b.len() - suffix];

    let mut ops: Vec<EditOp> = Vec::with_capacity(a.len() + b.len());
    for i in 0..prefix {
        ops.push(EditOp::Equal(i, i));
    }

    // Use exact LCS DP when middle matrix fits comfortably in memory (<= 1.5M cells),
    // otherwise fall back to fast line-anchored diff so huge files never stall.
    if a_mid.len().saturating_mul(b_mid.len()) <= 1_500_000 {
        let n = a_mid.len();
        let m = b_mid.len();
        let cols = m + 1;
        let mut dp = vec![0u32; (n + 1) * cols];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                dp[i * cols + j] = if a_mid[i] == b_mid[j] {
                    dp[(i + 1) * cols + (j + 1)] + 1
                } else {
                    dp[(i + 1) * cols + j].max(dp[i * cols + (j + 1)])
                };
            }
        }
        let mut i = 0usize;
        let mut j = 0usize;
        while i < n && j < m {
            if a_mid[i] == b_mid[j] {
                ops.push(EditOp::Equal(prefix + i, prefix + j));
                i += 1;
                j += 1;
            } else if dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)] {
                ops.push(EditOp::Delete(prefix + i));
                i += 1;
            } else {
                ops.push(EditOp::Insert(prefix + j));
                j += 1;
            }
        }
        while i < n {
            ops.push(EditOp::Delete(prefix + i));
            i += 1;
        }
        while j < m {
            ops.push(EditOp::Insert(prefix + j));
            j += 1;
        }
    } else {
        for i in 0..a_mid.len() {
            ops.push(EditOp::Delete(prefix + i));
        }
        for j in 0..b_mid.len() {
            ops.push(EditOp::Insert(prefix + j));
        }
    }

    let a_suf_start = a.len() - suffix;
    let b_suf_start = b.len() - suffix;
    for k in 0..suffix {
        ops.push(EditOp::Equal(a_suf_start + k, b_suf_start + k));
    }

    // Group non-Equal runs into hunks with `context_lines` padding.
    let change_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(idx, op)| (!matches!(op, EditOp::Equal(_, _))).then_some(idx))
        .collect();
    if change_indices.is_empty() {
        return String::new();
    }

    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for idx in change_indices {
        let start = idx.saturating_sub(context_lines);
        let end = (idx + context_lines + 1).min(ops.len());
        if let Some(last) = ranges.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
            continue;
        }
        ranges.push((start, end));
    }

    let mut out = String::new();
    let _ = writeln!(out, "--- a/{label_a}");
    let _ = writeln!(out, "+++ b/{label_b}");

    for (start, end) in ranges {
        let slice = &ops[start..end];
        let old_start = slice
            .iter()
            .find_map(|op| match *op {
                EditOp::Equal(ai, _) | EditOp::Delete(ai) => Some(ai + 1),
                EditOp::Insert(_) => None,
            })
            .unwrap_or(1);
        let new_start = slice
            .iter()
            .find_map(|op| match *op {
                EditOp::Equal(_, bi) | EditOp::Insert(bi) => Some(bi + 1),
                EditOp::Delete(_) => None,
            })
            .unwrap_or(1);
        let old_count = slice
            .iter()
            .filter(|op| matches!(op, EditOp::Equal(_, _) | EditOp::Delete(_)))
            .count();
        let new_count = slice
            .iter()
            .filter(|op| matches!(op, EditOp::Equal(_, _) | EditOp::Insert(_)))
            .count();

        let _ = writeln!(
            out,
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@"
        );
        for op in slice {
            match *op {
                EditOp::Equal(ai, _) => {
                    let _ = writeln!(out, " {}", a[ai]);
                }
                EditOp::Delete(ai) => {
                    let _ = writeln!(out, "-{}", a[ai]);
                }
                EditOp::Insert(bi) => {
                    let _ = writeln!(out, "+{}", b[bi]);
                }
            }
        }
    }

    out
}

// =============================================================================
// Pure-Rust RE Structural Binary Diff (compare builds, APKs, PE/ELF/WASM, etc.)
// =============================================================================

/// Single differing contiguous byte span between two binary files.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ByteDeltaRange {
    pub offset: u64,
    pub length: usize,
    pub preview_a_hex: String,
    pub preview_b_hex: String,
}

/// Section-level comparison between two parsed binary artifacts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectionDelta {
    pub name: String,
    pub status: String,
    pub size_a: Option<u64>,
    pub size_b: Option<u64>,
    pub entropy_a: Option<f64>,
    pub entropy_b: Option<f64>,
}

/// Structured Reverse-Engineering Binary Diff report comparing artifact A vs B.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryDiffReport {
    pub path_a: String,
    pub path_b: String,
    pub identical: bool,
    pub size_a: u64,
    pub size_b: u64,
    pub size_delta: i64,
    pub sha256_a: String,
    pub sha256_b: String,
    pub format_a: String,
    pub format_b: String,
    pub arch_a: Option<String>,
    pub arch_b: Option<String>,
    pub entry_a: Option<String>,
    pub entry_b: Option<String>,
    pub entropy_a: f64,
    pub entropy_b: f64,
    pub section_deltas: Vec<SectionDelta>,
    pub imports_added: Vec<String>,
    pub imports_removed: Vec<String>,
    pub exports_added: Vec<String>,
    pub exports_removed: Vec<String>,
    pub strings_added: Vec<String>,
    pub strings_removed: Vec<String>,
    pub byte_deltas: Vec<ByteDeltaRange>,
    pub total_diff_bytes_sampled: usize,
}

impl BinaryDiffReport {
    /// Render a compact, `[SEEN]`-grounded Markdown summary for CLI, TUI, and LLM.
    #[must_use]
    pub fn format_markdown(&self) -> String {
        let mut out = String::with_capacity(2048);
        let _ = writeln!(out, "## RE Structural Binary Diff");
        let _ = writeln!(
            out,
            "- **Target A [SEEN]**: `{}` ({} B, `{}`, SHA-256 `{}`)",
            self.path_a,
            self.size_a,
            self.format_a,
            &self.sha256_a[..self.sha256_a.len().min(16)]
        );
        let _ = writeln!(
            out,
            "- **Target B [SEEN]**: `{}` ({} B, `{}`, SHA-256 `{}`)",
            self.path_b,
            self.size_b,
            self.format_b,
            &self.sha256_b[..self.sha256_b.len().min(16)]
        );
        if self.identical {
            out.push_str("- **Verdict [SEEN]**: **BYTE-FOR-BYTE IDENTICAL** (matching SHA-256).\n");
            return out;
        }
        let _ = writeln!(
            out,
            "- **Delta [SEEN]**: size `{:+} B` | entropy `{:.3} -> {:.3}` (`{:+.3}`)",
            self.size_delta,
            self.entropy_a,
            self.entropy_b,
            self.entropy_b - self.entropy_a
        );
        if self.arch_a != self.arch_b || self.entry_a != self.entry_b {
            let _ = writeln!(
                out,
                "- **Arch / Entry [SEEN]**: `{:?}` -> `{:?}` | entry `{:?}` -> `{:?}`",
                self.arch_a, self.arch_b, self.entry_a, self.entry_b
            );
        }

        if !self.section_deltas.is_empty() {
            out.push_str("\n### Section Deltas\n");
            for s in self.section_deltas.iter().take(24) {
                let _ = writeln!(
                    out,
                    "- `{}` [{}]: size `{:?}` -> `{:?}` | entropy `{}` -> `{}`",
                    s.name,
                    s.status,
                    s.size_a,
                    s.size_b,
                    s.entropy_a
                        .map_or_else(|| "-".to_owned(), |e| format!("{e:.2}")),
                    s.entropy_b
                        .map_or_else(|| "-".to_owned(), |e| format!("{e:.2}")),
                );
            }
        }

        if !self.imports_added.is_empty() || !self.imports_removed.is_empty() {
            out.push_str("\n### Import Deltas\n");
            if !self.imports_added.is_empty() {
                let _ = writeln!(
                    out,
                    "- **Added ({})**: {}",
                    self.imports_added.len(),
                    self.imports_added.join(", ")
                );
            }
            if !self.imports_removed.is_empty() {
                let _ = writeln!(
                    out,
                    "- **Removed ({})**: {}",
                    self.imports_removed.len(),
                    self.imports_removed.join(", ")
                );
            }
        }

        if !self.exports_added.is_empty() || !self.exports_removed.is_empty() {
            out.push_str("\n### Export Deltas\n");
            if !self.exports_added.is_empty() {
                let _ = writeln!(
                    out,
                    "- **Added ({})**: {}",
                    self.exports_added.len(),
                    self.exports_added.join(", ")
                );
            }
            if !self.exports_removed.is_empty() {
                let _ = writeln!(
                    out,
                    "- **Removed ({})**: {}",
                    self.exports_removed.len(),
                    self.exports_removed.join(", ")
                );
            }
        }

        if !self.strings_added.is_empty() || !self.strings_removed.is_empty() {
            out.push_str("\n### High-Signal String Deltas\n");
            for s in self.strings_added.iter().take(20) {
                let _ = writeln!(out, "+ `{s}`");
            }
            for s in self.strings_removed.iter().take(20) {
                let _ = writeln!(out, "- `{s}`");
            }
        }

        if !self.byte_deltas.is_empty() {
            let _ = writeln!(
                out,
                "\n### First Byte-Offset Deltas ({} diff byte(s) in sampled prefix)",
                self.total_diff_bytes_sampled
            );
            for d in &self.byte_deltas {
                let _ = writeln!(
                    out,
                    "- `0x{:08x}` ({} B): `{}` -> `{}`",
                    d.offset, d.length, d.preview_a_hex, d.preview_b_hex
                );
            }
        }
        out
    }
}

/// Output of `diff_files_auto` — either a unified text diff or a full RE binary diff.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum UniversalDiffOutput {
    Text {
        path_a: String,
        path_b: String,
        identical: bool,
        additions: usize,
        deletions: usize,
        unified: String,
    },
    Binary(Box<BinaryDiffReport>),
}

/// Compare ANY two files (inside or outside Git).
///
/// Automatically selects unified text diff for UTF-8 text files and full RE
/// Structural Binary Diff for binaries (or when `force_binary == true`).
///
/// # Errors
/// Returns an error if either file cannot be read or triaged.
pub fn diff_files_auto(
    path_a: &Path,
    path_b: &Path,
    force_binary: bool,
    context_lines: usize,
) -> Result<UniversalDiffOutput> {
    if !path_a.is_file() {
        return Err(ReforgeError::ToolExecution {
            tool: "diff_compare".to_owned(),
            message: format!(
                "target A does not exist or is not a file: {}",
                path_a.display()
            ),
        });
    }
    if !path_b.is_file() {
        return Err(ReforgeError::ToolExecution {
            tool: "diff_compare".to_owned(),
            message: format!(
                "target B does not exist or is not a file: {}",
                path_b.display()
            ),
        });
    }

    let is_binary = force_binary || looks_binary_file(path_a)? || looks_binary_file(path_b)?;
    if !is_binary
        && let (Ok(text_a), Ok(text_b)) = (fs::read_to_string(path_a), fs::read_to_string(path_b))
    {
        let label_a = path_a.display().to_string();
        let label_b = path_b.display().to_string();
        let unified = diff_text_unified(&label_a, &text_a, &label_b, &text_b, context_lines);
        let parsed = parse_unified_diff(&unified);
        return Ok(UniversalDiffOutput::Text {
            path_a: label_a,
            path_b: label_b,
            identical: unified.is_empty(),
            additions: parsed.total_additions,
            deletions: parsed.total_deletions,
            unified,
        });
    }

    let report = diff_binary_artifacts(path_a, path_b)?;
    Ok(UniversalDiffOutput::Binary(Box::new(report)))
}

/// Perform a deterministic RE Structural Binary Diff on two binary artifacts.
///
/// # Errors
/// Returns an error if either artifact cannot be opened or triaged.
pub fn diff_binary_artifacts(path_a: &Path, path_b: &Path) -> Result<BinaryDiffReport> {
    let ta = triage_file(path_a, 128)?;
    let tb = triage_file(path_b, 128)?;
    let identical = ta.sha256 == tb.sha256 && ta.size_bytes == tb.size_bytes;

    let size_delta = (tb.size_bytes as i128 - ta.size_bytes as i128)
        .clamp(i64::MIN as i128, i64::MAX as i128) as i64;

    // Section deltas
    let map_a: BTreeMap<&str, (u64, f64)> = ta
        .sections
        .iter()
        .map(|s| (s.name.as_str(), (s.size, s.entropy)))
        .collect();
    let map_b: BTreeMap<&str, (u64, f64)> = tb
        .sections
        .iter()
        .map(|s| (s.name.as_str(), (s.size, s.entropy)))
        .collect();
    let all_sec_names: BTreeSet<&str> = map_a.keys().chain(map_b.keys()).copied().collect();

    let mut section_deltas = Vec::new();
    for name in all_sec_names {
        match (map_a.get(name), map_b.get(name)) {
            (Some(&(sa, ea)), Some(&(sb, eb))) => {
                if sa != sb || (ea - eb).abs() >= 0.05 {
                    section_deltas.push(SectionDelta {
                        name: name.to_owned(),
                        status: "changed".to_owned(),
                        size_a: Some(sa),
                        size_b: Some(sb),
                        entropy_a: Some(ea),
                        entropy_b: Some(eb),
                    });
                }
            }
            (Some(&(sa, ea)), None) => section_deltas.push(SectionDelta {
                name: name.to_owned(),
                status: "removed".to_owned(),
                size_a: Some(sa),
                size_b: None,
                entropy_a: Some(ea),
                entropy_b: None,
            }),
            (None, Some(&(sb, eb))) => section_deltas.push(SectionDelta {
                name: name.to_owned(),
                status: "added".to_owned(),
                size_a: None,
                size_b: Some(sb),
                entropy_a: None,
                entropy_b: Some(eb),
            }),
            (None, None) => {}
        }
    }

    let set_diff = |a: &[String], b: &[String], cap: usize| -> (Vec<String>, Vec<String>) {
        let sa: BTreeSet<&str> = a.iter().map(String::as_str).collect();
        let sb: BTreeSet<&str> = b.iter().map(String::as_str).collect();
        let added = sb
            .difference(&sa)
            .take(cap)
            .map(|s| (*s).to_owned())
            .collect();
        let removed = sa
            .difference(&sb)
            .take(cap)
            .map(|s| (*s).to_owned())
            .collect();
        (added, removed)
    };

    let (imports_added, imports_removed) = set_diff(&ta.imports, &tb.imports, 40);
    let (exports_added, exports_removed) = set_diff(&ta.exports, &tb.exports, 40);

    // High-signal string diff (only when not identical)
    let (strings_added, strings_removed) = if identical {
        (Vec::new(), Vec::new())
    } else {
        let str_a = extract_strings(path_a, 7, None, 400, false)
            .map(|v| v.into_iter().map(|h| h.value).collect::<Vec<_>>())
            .unwrap_or_default();
        let str_b = extract_strings(path_b, 7, None, 400, false)
            .map(|v| v.into_iter().map(|h| h.value).collect::<Vec<_>>())
            .unwrap_or_default();
        set_diff(&str_a, &str_b, 30)
    };

    // Sampled byte-offset delta map (up to first 4 MiB)
    let (byte_deltas, total_diff_bytes_sampled) = if identical {
        (Vec::new(), 0)
    } else {
        compute_byte_deltas(path_a, path_b, 4 * 1024 * 1024, 16)
    };

    Ok(BinaryDiffReport {
        path_a: path_a.display().to_string(),
        path_b: path_b.display().to_string(),
        identical,
        size_a: ta.size_bytes,
        size_b: tb.size_bytes,
        size_delta,
        sha256_a: ta.sha256,
        sha256_b: tb.sha256,
        format_a: ta.detected_format,
        format_b: tb.detected_format,
        arch_a: ta.architecture,
        arch_b: tb.architecture,
        entry_a: ta.entry_point,
        entry_b: tb.entry_point,
        entropy_a: ta.overall_entropy,
        entropy_b: tb.overall_entropy,
        section_deltas,
        imports_added,
        imports_removed,
        exports_added,
        exports_removed,
        strings_added,
        strings_removed,
        byte_deltas,
        total_diff_bytes_sampled,
    })
}

fn looks_binary_file(path: &Path) -> Result<bool> {
    use std::io::Read as _;
    let mut file = fs::File::open(path)?;
    let mut buf = [0u8; 4096];
    let n = file.read(&mut buf)?;
    let sample = &buf[..n];
    if sample.contains(&0) {
        return Ok(true);
    }
    Ok(std::str::from_utf8(sample).is_err())
}

fn compute_byte_deltas(
    path_a: &Path,
    path_b: &Path,
    max_scan_bytes: usize,
    max_ranges: usize,
) -> (Vec<ByteDeltaRange>, usize) {
    use std::io::Read as _;
    let read_prefix = |p: &Path| -> Vec<u8> {
        let Ok(mut f) = fs::File::open(p) else {
            return Vec::new();
        };
        let mut buf = vec![0u8; max_scan_bytes];
        let mut total = 0usize;
        while total < max_scan_bytes {
            match f.read(&mut buf[total..]) {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n,
            }
        }
        buf.truncate(total);
        buf
    };

    let ba = read_prefix(path_a);
    let bb = read_prefix(path_b);
    let max_len = ba.len().max(bb.len());
    let mut deltas = Vec::new();
    let mut diff_bytes = 0usize;
    let mut i = 0usize;

    while i < max_len {
        let a_byte = ba.get(i);
        let b_byte = bb.get(i);
        if a_byte != b_byte {
            let start = i;
            while i < max_len && ba.get(i) != bb.get(i) {
                i += 1;
                diff_bytes += 1;
            }
            if deltas.len() < max_ranges {
                let len = i - start;
                let preview_len = len.min(12);
                let hex_a = format_hex_slice(&ba, start, preview_len);
                let hex_b = format_hex_slice(&bb, start, preview_len);
                deltas.push(ByteDeltaRange {
                    offset: start as u64,
                    length: len,
                    preview_a_hex: hex_a,
                    preview_b_hex: hex_b,
                });
            }
        } else {
            i += 1;
        }
    }

    (deltas, diff_bytes)
}

fn format_hex_slice(buf: &[u8], start: usize, len: usize) -> String {
    if start >= buf.len() {
        return "<EOF>".to_owned();
    }
    let end = (start + len).min(buf.len());
    buf[start..end]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn truncate_utf8(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_owned(), false);
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    (s[..cut].to_owned(), true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_rust_unified_diff_round_trips_through_parser() {
        let a = "line 1\nline 2\nline 3\nline 4\n";
        let b = "line 1\nline TWO\nline 3\nline 4\nline 5\n";
        let unified = diff_text_unified("old.rs", a, "new.rs", b, 2);
        assert!(unified.contains("--- a/old.rs"));
        assert!(unified.contains("+++ b/new.rs"));
        assert!(unified.contains("-line 2"));
        assert!(unified.contains("+line TWO"));
        assert!(unified.contains("+line 5"));

        let parsed = parse_unified_diff(&unified);
        assert_eq!(parsed.files.len(), 1);
        assert_eq!(parsed.total_additions, 2);
        assert_eq!(parsed.total_deletions, 1);
    }

    #[test]
    fn diff_security_audit_blocks_leaked_secret_and_bidi_trojan_source() {
        let cfg = AppConfig::default();
        let fake_key = ["sk-ant-", "api03-1234567890abcdef1234567890abcdef"].concat();
        let bidi = char::from_u32(0x202E).expect("bidi");
        let risky_diff = format!(
            "diff --git a/src/auth.rs b/src/auth.rs\n\
             --- a/src/auth.rs\n\
             +++ b/src/auth.rs\n\
             @@ -1,2 +1,4 @@\n\
              fn main() {{}}\n\
             +const KEY: &str = \"{fake_key}\";\n\
             +// trojan {bidi}bidi override\n"
        );
        let audit = scan_diff_security(&risky_diff, &cfg);
        assert!(audit.should_block_commit());
        assert!(audit.secret_hits >= 1);
        assert!(audit.has_trojan_source_bidi);
        assert!(audit.secret_files.iter().any(|f| f == "src/auth.rs"));

        // Removing a secret (only `-` line) must NOT trigger a false-positive block!
        let removal_diff = format!(
            "diff --git a/src/auth.rs b/src/auth.rs\n\
             --- a/src/auth.rs\n\
             +++ b/src/auth.rs\n\
             @@ -1,2 +1,1 @@\n\
             -const KEY: &str = \"{fake_key}\";\n\
              fn main() {{}}\n"
        );
        let clean_audit = scan_diff_security(&removal_diff, &cfg);
        assert!(!clean_audit.should_block_commit());
        assert_eq!(clean_audit.secret_hits, 0);
    }

    #[test]
    fn distiller_collapses_lockfiles_while_keeping_source_hunks() {
        let raw = "diff --git a/Cargo.lock b/Cargo.lock\n\
                   --- a/Cargo.lock\n\
                   +++ b/Cargo.lock\n\
                   @@ -1,2 +1,3 @@\n\
                    version = 3\n\
                   +name = \"noisy\"\n\
                   diff --git a/src/main.rs b/src/main.rs\n\
                   --- a/src/main.rs\n\
                   +++ b/src/main.rs\n\
                   @@ -1,1 +1,2 @@\n\
                    fn main() {}\n\
                   +// important fix\n";
        let distilled = distill_diff_for_llm(raw, 8192, true);
        assert_eq!(distilled.files_total, 2);
        assert_eq!(distilled.files_collapsed, vec!["Cargo.lock".to_owned()]);
        assert!(
            distilled
                .rendered
                .contains("[collapsed lockfile/generated asset")
        );
        assert!(distilled.rendered.contains("+// important fix"));
    }

    #[test]
    fn binary_diff_detects_byte_deltas_and_strings() {
        let dir = tempfile::tempdir().expect("tempdir");
        let a = dir.path().join("v1.bin");
        let b = dir.path().join("v2.bin");
        fs::write(&a, b"\x00\x01\x02\x03OLD_API_ENDPOINT_V1\x00\x00").expect("write a");
        fs::write(&b, b"\x00\x01\x99\x03NEW_API_ENDPOINT_V2\x00\x00\xff").expect("write b");

        let out = diff_files_auto(&a, &b, false, 3).expect("binary diff");
        match out {
            UniversalDiffOutput::Binary(rep) => {
                assert!(!rep.identical);
                assert_eq!(rep.size_delta, 1);
                assert!(!rep.byte_deltas.is_empty());
                assert!(
                    rep.strings_added
                        .iter()
                        .any(|s| s.contains("NEW_API_ENDPOINT_V2"))
                );
                assert!(
                    rep.strings_removed
                        .iter()
                        .any(|s| s.contains("OLD_API_ENDPOINT_V1"))
                );
            }
            UniversalDiffOutput::Text { .. } => panic!("expected binary diff"),
        }
    }
}
