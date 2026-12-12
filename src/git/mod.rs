//! Total Git & Diff Synergy Engine for `reforge`.
//!
//! Provides safe, cross-platform Git repository inspection, structured status,
//! bounded token-hygienic diffs, commit history, blame, branch/stash management,
//! non-destructive checkpoints, Secret-DLP & Trojan-Source pre-commit gating,
//! plus pure-Rust standalone text & RE structural binary diffing.

pub mod diff;

pub use diff::{
    BinaryDiffReport, ByteDeltaRange, DiffLine, DiffLineKind, DiffSecurityAudit, DistilledDiff,
    FileDiff, ParsedDiff, SectionDelta, UniversalDiffOutput, diff_binary_artifacts,
    diff_files_auto, diff_text_unified, distill_diff_for_llm, is_noisy_diff_path,
    parse_unified_diff, render_diff_ansi, scan_diff_security,
};

use crate::config::AppConfig;
use crate::error::{ReforgeError, Result};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Single file entry from `git status --porcelain=v1` enriched with numstat line counts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitFileEntry {
    pub path: String,
    pub orig_path: Option<String>,
    pub index_status: char,
    pub worktree_status: char,
    pub staged: bool,
    pub unstaged: bool,
    pub untracked: bool,
    pub conflicted: bool,
    pub staged_additions: usize,
    pub staged_deletions: usize,
    pub unstaged_additions: usize,
    pub unstaged_deletions: usize,
}

impl GitFileEntry {
    /// Two-char git porcelain badge (e.g. `M `, ` M`, `MM`, `??`, `A `).
    #[must_use]
    pub fn porcelain_code(&self) -> String {
        format!("{}{}", self.index_status, self.worktree_status)
    }

    /// Short human-readable category tag for TUI & CLI lists.
    #[must_use]
    pub fn category_badge(&self) -> &'static str {
        if self.conflicted {
            "CONFLICT"
        } else if self.staged && self.unstaged {
            "BOTH"
        } else if self.staged {
            "STAGED"
        } else if self.untracked {
            "UNTRACKED"
        } else {
            "MODIFIED"
        }
    }

    /// Combined additions (staged + unstaged).
    #[must_use]
    pub const fn total_additions(&self) -> usize {
        self.staged_additions + self.unstaged_additions
    }

    /// Combined deletions (staged + unstaged).
    #[must_use]
    pub const fn total_deletions(&self) -> usize {
        self.staged_deletions + self.unstaged_deletions
    }
}

/// Commit entry from `git log`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitCommitEntry {
    pub short_hash: String,
    pub full_hash: String,
    pub author: String,
    pub relative_date: String,
    pub subject: String,
    pub refs: String,
}

/// Local branch entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitBranchEntry {
    pub name: String,
    pub is_current: bool,
    pub upstream: Option<String>,
    pub track_summary: String,
}

/// Git stash entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitStashEntry {
    pub reference: String,
    pub message: String,
}

/// Full live snapshot of the Git repository containing `cwd`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GitSnapshot {
    pub is_repo: bool,
    pub root: Option<PathBuf>,
    pub branch: String,
    pub head_short: Option<String>,
    pub head_full: Option<String>,
    pub upstream: Option<String>,
    pub ahead: usize,
    pub behind: usize,
    pub entries: Vec<GitFileEntry>,
    pub recent_commits: Vec<GitCommitEntry>,
    pub branches: Vec<GitBranchEntry>,
    pub stashes: Vec<GitStashEntry>,
    pub staged_count: usize,
    pub unstaged_count: usize,
    pub untracked_count: usize,
    pub conflict_count: usize,
    pub total_additions: usize,
    pub total_deletions: usize,
}

impl GitSnapshot {
    /// Total number of dirty files (staged + unstaged + untracked + conflicted, deduplicated by entry).
    #[must_use]
    pub fn dirty_files_count(&self) -> usize {
        self.entries.len()
    }

    /// Whether the working tree is completely clean.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.entries.is_empty()
    }

    /// Compact header/status-bar badge (Unicode or ASCII safe).
    #[must_use]
    pub fn compact_badge(&self, ascii_only: bool) -> Option<String> {
        if !self.is_repo {
            return None;
        }
        let icon = if ascii_only { "git:" } else { "⎇ " };
        let mut s = format!("{icon}{}", self.branch);
        if self.ahead > 0 || self.behind > 0 {
            if ascii_only {
                if self.ahead > 0 {
                    let _ = write!(s, " ^{}", self.ahead);
                }
                if self.behind > 0 {
                    let _ = write!(s, " v{}", self.behind);
                }
            } else {
                if self.ahead > 0 {
                    let _ = write!(s, " ↑{}", self.ahead);
                }
                if self.behind > 0 {
                    let _ = write!(s, " ↓{}", self.behind);
                }
            }
        }
        if self.staged_count > 0 {
            let _ = write!(s, " +{}", self.staged_count);
        }
        if self.unstaged_count > 0 {
            let _ = write!(s, " ~{}", self.unstaged_count);
        }
        if self.untracked_count > 0 {
            let _ = write!(s, " ?{}", self.untracked_count);
        }
        if self.conflict_count > 0 {
            let _ = write!(s, " !{}", self.conflict_count);
        }
        Some(s)
    }

    /// Compact human-readable status summary for CLI, Chat, or LLM tools.
    #[must_use]
    pub fn format_status_report(&self) -> String {
        if !self.is_repo {
            return "Not inside a Git repository.".to_owned();
        }
        let mut out = String::with_capacity(1024);
        let root_str = self
            .root
            .as_ref()
            .map_or_else(|| ".".to_owned(), |p| p.display().to_string());
        let sha = self.head_short.as_deref().unwrap_or("unborn");
        let _ = writeln!(out, "Repository : {root_str}");
        let mut branch_line = format!("Branch     : {} ({sha})", self.branch);
        if let Some(ref up) = self.upstream {
            let _ = write!(
                branch_line,
                " -> {up} [ahead {}, behind {}]",
                self.ahead, self.behind
            );
        }
        let _ = writeln!(out, "{branch_line}");
        let _ = writeln!(
            out,
            "Summary    : staged={} | unstaged={} | untracked={} | conflicts={} | +{} / -{}",
            self.staged_count,
            self.unstaged_count,
            self.untracked_count,
            self.conflict_count,
            self.total_additions,
            self.total_deletions
        );

        if self.entries.is_empty() {
            out.push_str("\nWorking tree clean.\n");
        } else {
            out.push_str("\nChanged Files:\n");
            for e in self.entries.iter().take(120) {
                let stats = if e.total_additions() > 0 || e.total_deletions() > 0 {
                    format!(" (+{} / -{})", e.total_additions(), e.total_deletions())
                } else {
                    String::new()
                };
                let rename = e
                    .orig_path
                    .as_deref()
                    .map(|o| format!("{o} -> "))
                    .unwrap_or_default();
                let _ = writeln!(
                    out,
                    "  [{}] {:9} {}{}{stats}",
                    e.porcelain_code(),
                    e.category_badge(),
                    rename,
                    e.path
                );
            }
            if self.entries.len() > 120 {
                let _ = writeln!(out, "  ... and {} more file(s)", self.entries.len() - 120);
            }
        }
        out
    }
}

/// Options controlling `git_diff`.
#[derive(Debug, Clone, Default)]
pub struct GitDiffOptions {
    pub staged: bool,
    pub ref_a: Option<String>,
    pub ref_b: Option<String>,
    pub path: Option<String>,
    pub stat_only: bool,
    pub context_lines: Option<usize>,
}

/// Result returned after creating a commit with `git_commit`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitCommitResult {
    pub commit_hash: String,
    pub summary: String,
    pub audit: DiffSecurityAudit,
}

/// Result returned after creating a safe non-destructive checkpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitCheckpointResult {
    pub ref_name: String,
    pub commit_hash: String,
    pub dirty_snapshot: bool,
}

/// Execute a `git` command non-interactively with safe defaults (`GIT_TERMINAL_PROMPT=0`,
/// `-c core.quotepath=false`).
fn run_git(cwd: &Path, args: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new("git")
        .arg("-c")
        .arg("core.quotepath=false")
        .args(args)
        .current_dir(cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_PAGER", "cat")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
}

fn run_git_checked(cwd: &Path, args: &[&str], op: &str) -> Result<String> {
    let out = run_git(cwd, args).map_err(|e| ReforgeError::ToolExecution {
        tool: op.to_owned(),
        message: format!("failed to invoke `git`: {e}"),
    })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        let detail = if stderr.is_empty() { stdout } else { stderr };
        return Err(ReforgeError::ToolExecution {
            tool: op.to_owned(),
            message: format!("git failed: {detail}"),
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Validate a git revision / branch argument so it cannot be misinterpreted as a CLI flag.
fn validate_git_ref(raw: &str, field: &str) -> Result<String> {
    let t = raw.trim();
    if t.is_empty() {
        return Err(ReforgeError::ToolExecution {
            tool: "git".to_owned(),
            message: format!("`{field}` cannot be empty"),
        });
    }
    if t.starts_with('-') || t.contains('\0') || t.contains('\n') || t.contains('\r') {
        return Err(ReforgeError::ToolExecution {
            tool: "git".to_owned(),
            message: format!(
                "invalid git {field} `{t}` (cannot start with `-` or contain control chars)"
            ),
        });
    }
    Ok(t.to_owned())
}

/// Inspect the Git repository containing `cwd` (safe & returns `is_repo: false` outside Git).
#[must_use]
pub fn inspect_repo(cwd: &Path) -> GitSnapshot {
    let Ok(root_out) = run_git(cwd, &["rev-parse", "--show-toplevel"]) else {
        return GitSnapshot::default();
    };
    if !root_out.status.success() {
        return GitSnapshot::default();
    }
    let root_str = String::from_utf8_lossy(&root_out.stdout).trim().to_owned();
    if root_str.is_empty() {
        return GitSnapshot::default();
    }
    let root = PathBuf::from(&root_str);

    // Branch + ahead/behind + entries via `git status --porcelain=v1 -b -uall`
    let status_raw = run_git(&root, &["status", "--porcelain=v1", "-b", "-uall"])
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();

    let head_full = run_git(&root, &["rev-parse", "HEAD"])
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty());
    let head_short = head_full.as_ref().map(|h| h.chars().take(8).collect());

    let mut snap = GitSnapshot {
        is_repo: true,
        root: Some(root.clone()),
        branch: "HEAD".to_owned(),
        head_short,
        head_full,
        ..GitSnapshot::default()
    };

    // Parse numstat for staged and unstaged changes
    let unstaged_stats = parse_numstat(&root, false);
    let staged_stats = parse_numstat(&root, true);

    for (idx, line) in status_raw.lines().enumerate() {
        if idx == 0
            && let Some(header) = line.strip_prefix("## ")
        {
            parse_branch_header(header, &mut snap);
            continue;
        }
        if line.len() < 4 {
            continue;
        }
        let mut chars = line.chars();
        let x = chars.next().unwrap_or(' ');
        let y = chars.next().unwrap_or(' ');
        let rest = &line[3..];
        let (orig_path, path) = if let Some((a, b)) = rest.split_once(" -> ") {
            (Some(unquote_git_path(a)), unquote_git_path(b))
        } else {
            (None, unquote_git_path(rest))
        };

        let untracked = x == '?' && y == '?';
        let conflicted = matches!((x, y), ('U', _) | (_, 'U') | ('A', 'A') | ('D', 'D'));
        let staged = !untracked && !conflicted && x != ' ';
        let unstaged = !untracked && !conflicted && y != ' ';

        let (sa, sd) = staged_stats.get(&path).copied().unwrap_or((0, 0));
        let (ua, ud) = unstaged_stats.get(&path).copied().unwrap_or((0, 0));

        if staged {
            snap.staged_count += 1;
        }
        if unstaged {
            snap.unstaged_count += 1;
        }
        if untracked {
            snap.untracked_count += 1;
        }
        if conflicted {
            snap.conflict_count += 1;
        }
        snap.total_additions += sa + ua;
        snap.total_deletions += sd + ud;

        snap.entries.push(GitFileEntry {
            path,
            orig_path,
            index_status: x,
            worktree_status: y,
            staged,
            unstaged,
            untracked,
            conflicted,
            staged_additions: sa,
            staged_deletions: sd,
            unstaged_additions: ua,
            unstaged_deletions: ud,
        });
    }

    // Sort entries: Conflicts -> Staged -> Modified -> Untracked, then path
    snap.entries.sort_by(|a, b| {
        let rank = |e: &GitFileEntry| -> u8 {
            if e.conflicted {
                0
            } else if e.staged && e.unstaged {
                1
            } else if e.staged {
                2
            } else if e.unstaged {
                3
            } else {
                4
            }
        };
        rank(a).cmp(&rank(b)).then_with(|| a.path.cmp(&b.path))
    });

    snap.recent_commits = git_log(&root, 25, None, None, None).unwrap_or_default();
    snap.branches = list_branches(&root);
    snap.stashes = list_stashes(&root);

    snap
}

/// Ultra-fast status line count check for live delta awareness (avoids log/branch calls).
#[must_use]
pub fn quick_git_summary(cwd: &Path) -> Option<(String, usize, usize, usize)> {
    let out = run_git(cwd, &["status", "--porcelain=v1", "-b"]).ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut branch = "HEAD".to_owned();
    let mut staged = 0usize;
    let mut unstaged = 0usize;
    let mut untracked = 0usize;

    for (idx, line) in text.lines().enumerate() {
        if idx == 0
            && let Some(h) = line.strip_prefix("## ")
        {
            let mut tmp = GitSnapshot::default();
            parse_branch_header(h, &mut tmp);
            branch = tmp.branch;
            continue;
        }
        if line.len() < 4 {
            continue;
        }
        let mut chars = line.chars();
        let x = chars.next().unwrap_or(' ');
        let y = chars.next().unwrap_or(' ');
        if x == '?' && y == '?' {
            untracked += 1;
        } else {
            if x != ' ' {
                staged += 1;
            }
            if y != ' ' {
                unstaged += 1;
            }
        }
    }
    Some((branch, staged, unstaged, untracked))
}

fn parse_branch_header(header: &str, snap: &mut GitSnapshot) {
    if let Some(rest) = header.strip_prefix("No commits yet on ") {
        snap.branch = rest.trim().to_owned();
        return;
    }
    if let Some(rest) = header.strip_prefix("Initial commit on ") {
        snap.branch = rest.trim().to_owned();
        return;
    }
    if header.starts_with("HEAD (no branch)") {
        snap.branch = format!("detached@{}", snap.head_short.as_deref().unwrap_or("HEAD"));
        return;
    }

    let (branch_part, track_part) = if let Some((left, right)) = header.split_once(" [") {
        (left, Some(right.trim_end_matches(']')))
    } else {
        (header, None)
    };

    if let Some((local, remote)) = branch_part.split_once("...") {
        snap.branch = local.trim().to_owned();
        snap.upstream = Some(remote.trim().to_owned());
    } else {
        snap.branch = branch_part.trim().to_owned();
    }

    if let Some(track) = track_part {
        for piece in track.split(',') {
            let p = piece.trim();
            if let Some(n) = p.strip_prefix("ahead ") {
                snap.ahead = n.trim().parse().unwrap_or(0);
            } else if let Some(n) = p.strip_prefix("behind ") {
                snap.behind = n.trim().parse().unwrap_or(0);
            }
        }
    }
}

fn unquote_git_path(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
        trimmed[1..trimmed.len() - 1].to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn parse_numstat(root: &Path, staged: bool) -> BTreeMap<String, (usize, usize)> {
    let args: &[&str] = if staged {
        &["diff", "--cached", "--numstat"]
    } else {
        &["diff", "--numstat"]
    };
    let mut map = BTreeMap::new();
    let Ok(out) = run_git(root, args) else {
        return map;
    };
    if !out.status.success() {
        return map;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let mut cols = line.splitn(3, '\t');
        let Some(add_s) = cols.next() else { continue };
        let Some(del_s) = cols.next() else { continue };
        let Some(path) = cols.next() else { continue };
        let add = add_s.parse::<usize>().unwrap_or(0);
        let del = del_s.parse::<usize>().unwrap_or(0);
        map.insert(unquote_git_path(path), (add, del));
    }
    map
}

fn list_branches(root: &Path) -> Vec<GitBranchEntry> {
    let fmt = "%(HEAD)\x1f%(refname:short)\x1f%(upstream:short)\x1f%(upstream:track)";
    let Ok(out) = run_git(root, &["branch", "--format", fmt]) else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let mut parts = line.split('\x1f');
            let head = parts.next()?.trim();
            let name = parts.next()?.trim();
            if name.is_empty() {
                return None;
            }
            let up = parts
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let track = parts.next().map(str::trim).unwrap_or("").to_owned();
            Some(GitBranchEntry {
                name: name.to_owned(),
                is_current: head == "*",
                upstream: up,
                track_summary: track,
            })
        })
        .collect()
}

fn list_stashes(root: &Path) -> Vec<GitStashEntry> {
    let Ok(out) = run_git(root, &["stash", "list", "--format=%gd\x1f%gs"]) else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let (r, msg) = line.split_once('\x1f')?;
            Some(GitStashEntry {
                reference: r.trim().to_owned(),
                message: msg.trim().to_owned(),
            })
        })
        .collect()
}

/// Produce a unified diff (or `--stat`) from the repository.
///
/// # Errors
/// Returns an error if git fails or arguments are invalid.
pub fn git_diff(cwd: &Path, opts: &GitDiffOptions) -> Result<String> {
    let mut args: Vec<String> = vec!["diff".to_owned(), "--no-color".to_owned()];
    if opts.staged {
        args.push("--cached".to_owned());
    }
    if opts.stat_only {
        args.push("--stat".to_owned());
    }
    if let Some(ctx) = opts.context_lines {
        args.push(format!("-U{}", ctx.min(20)));
    }
    match (&opts.ref_a, &opts.ref_b) {
        (Some(a), Some(b)) => {
            args.push(validate_git_ref(a, "ref_a")?);
            args.push(validate_git_ref(b, "ref_b")?);
        }
        (Some(a), None) => {
            args.push(validate_git_ref(a, "ref_a")?);
        }
        (None, Some(b)) => {
            args.push(validate_git_ref(b, "ref_b")?);
        }
        (None, None) => {}
    }
    if let Some(ref p) = opts.path
        && !p.trim().is_empty()
    {
        args.push("--".to_owned());
        args.push(p.trim().to_owned());
    }

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_git_checked(cwd, &arg_refs, "git_diff")
}

/// Produce a synthetic unified diff for an untracked file (so the TUI/CLI diff
/// viewer can inspect newly created untracked files with full `+` highlighting!).
///
/// # Errors
/// Returns an error if the file cannot be read.
pub fn diff_untracked_file(repo_root: &Path, rel_path: &str) -> Result<String> {
    let full = repo_root.join(rel_path);
    let meta = std::fs::metadata(&full)?;
    if meta.len() > 256 * 1024 {
        return Ok(format!(
            "diff --git a/{rel_path} b/{rel_path}\nnew file ({} bytes — too large for inline preview)\n",
            meta.len()
        ));
    }
    match std::fs::read_to_string(&full) {
        Ok(content) => {
            let lines: Vec<&str> = content.lines().collect();
            let mut out = String::with_capacity(content.len() + 128);
            let _ = writeln!(out, "diff --git a/{rel_path} b/{rel_path}");
            let _ = writeln!(out, "new file (untracked)");
            let _ = writeln!(out, "--- /dev/null");
            let _ = writeln!(out, "+++ b/{rel_path}");
            let _ = writeln!(out, "@@ -0,0 +1,{} @@", lines.len());
            for l in lines {
                let _ = writeln!(out, "+{l}");
            }
            Ok(out)
        }
        Err(_) => Ok(format!(
            "diff --git a/{rel_path} b/{rel_path}\nBinary files /dev/null and b/{rel_path} differ ({} bytes)\n",
            meta.len()
        )),
    }
}

/// Fetch structured recent commits via `git log`.
///
/// # Errors
/// Returns an error if `git log` fails.
pub fn git_log(
    cwd: &Path,
    limit: usize,
    path_filter: Option<&str>,
    grep: Option<&str>,
    ref_range: Option<&str>,
) -> Result<Vec<GitCommitEntry>> {
    let n = limit.clamp(1, 200);
    let mut args: Vec<String> = vec![
        "log".to_owned(),
        format!("-n{n}"),
        "--format=%h\x1f%H\x1f%an\x1f%ar\x1f%s\x1f%D".to_owned(),
    ];
    if let Some(g) = grep.map(str::trim).filter(|s| !s.is_empty()) {
        args.push(format!("--grep={g}"));
        args.push("-i".to_owned());
    }
    if let Some(r) = ref_range.map(str::trim).filter(|s| !s.is_empty()) {
        args.push(validate_git_ref(r, "ref_range")?);
    }
    if let Some(p) = path_filter.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--".to_owned());
        args.push(p.to_owned());
    }

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let raw = run_git_checked(cwd, &arg_refs, "git_log")?;
    let commits = raw
        .lines()
        .filter_map(|line| {
            let mut parts = line.split('\x1f');
            let short_hash = parts.next()?.trim().to_owned();
            let full_hash = parts.next()?.trim().to_owned();
            let author = parts.next()?.trim().to_owned();
            let relative_date = parts.next()?.trim().to_owned();
            let subject = parts.next()?.trim().to_owned();
            let refs = parts.next().unwrap_or("").trim().to_owned();
            if short_hash.is_empty() {
                return None;
            }
            Some(GitCommitEntry {
                short_hash,
                full_hash,
                author,
                relative_date,
                subject,
                refs,
            })
        })
        .collect();
    Ok(commits)
}

/// Show a specific commit (metadata + stat/diff).
///
/// # Errors
/// Returns an error if the revision is invalid or git fails.
pub fn git_show(
    cwd: &Path,
    rev: &str,
    path_filter: Option<&str>,
    stat_only: bool,
) -> Result<String> {
    let valid_rev = validate_git_ref(rev, "rev")?;
    let mut args: Vec<String> = vec!["show".to_owned(), "--no-color".to_owned()];
    if stat_only {
        args.push("--stat".to_owned());
    } else {
        args.push("--stat".to_owned());
        args.push("--patch".to_owned());
    }
    args.push(valid_rev);
    if let Some(p) = path_filter.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--".to_owned());
        args.push(p.to_owned());
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_git_checked(cwd, &arg_refs, "git_show")
}

/// Bounded `git blame` for a file (optionally restricted to `start_line..=end_line`).
///
/// # Errors
/// Returns an error if git fails.
pub fn git_blame(
    cwd: &Path,
    path: &str,
    start_line: Option<usize>,
    end_line: Option<usize>,
) -> Result<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(ReforgeError::ToolExecution {
            tool: "git_blame".to_owned(),
            message: "path is required".to_owned(),
        });
    }
    let mut args: Vec<String> = vec!["blame".to_owned(), "--date=short".to_owned()];
    if let Some(s) = start_line {
        let s1 = s.max(1);
        let e1 = end_line.unwrap_or(s1 + 80).max(s1).min(s1 + 250);
        args.push(format!("-L{s1},{e1}"));
    } else if let Some(e) = end_line {
        let e1 = e.clamp(1, 250);
        args.push(format!("-L1,{e1}"));
    }
    args.push("--".to_owned());
    args.push(trimmed.to_owned());

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_git_checked(cwd, &arg_refs, "git_blame")
}

/// Stage specific files (`git add -- <paths>`).
///
/// # Errors
/// Returns an error if no paths are supplied or git fails.
pub fn git_stage(cwd: &Path, paths: &[String]) -> Result<String> {
    if paths.is_empty() {
        return Err(ReforgeError::ToolExecution {
            tool: "git_stage".to_owned(),
            message: "at least one path is required".to_owned(),
        });
    }
    let mut args: Vec<&str> = vec!["add", "--"];
    for p in paths {
        args.push(p.as_str());
    }
    run_git_checked(cwd, &args, "git_stage")?;
    Ok(format!(
        "Staged {} path(s): {}",
        paths.len(),
        paths.join(", ")
    ))
}

/// Stage all tracked & untracked changes (`git add -A`).
///
/// # Errors
/// Returns an error if git fails.
pub fn git_stage_all(cwd: &Path) -> Result<String> {
    run_git_checked(cwd, &["add", "-A"], "git_stage_all")?;
    Ok("Staged all workspace changes (`git add -A`).".to_owned())
}

/// Unstage specific files (`git reset HEAD -- <paths>`).
///
/// # Errors
/// Returns an error if git fails.
pub fn git_unstage(cwd: &Path, paths: &[String]) -> Result<String> {
    if paths.is_empty() {
        return Err(ReforgeError::ToolExecution {
            tool: "git_unstage".to_owned(),
            message: "at least one path is required".to_owned(),
        });
    }
    let mut args: Vec<&str> = vec!["reset", "HEAD", "--"];
    for p in paths {
        args.push(p.as_str());
    }
    // Fallback for unborn HEAD (initial commit)
    if run_git_checked(cwd, &args, "git_unstage").is_err() {
        let mut rm_args: Vec<&str> = vec!["rm", "--cached", "--"];
        for p in paths {
            rm_args.push(p.as_str());
        }
        run_git_checked(cwd, &rm_args, "git_unstage")?;
    }
    Ok(format!(
        "Unstaged {} path(s): {}",
        paths.len(),
        paths.join(", ")
    ))
}

/// Discard unstaged changes to a tracked file (`git checkout -- <path>`).
///
/// # Errors
/// Returns an error if git fails.
pub fn git_discard_file(cwd: &Path, path: &str) -> Result<String> {
    let p = path.trim();
    if p.is_empty() {
        return Err(ReforgeError::ToolExecution {
            tool: "git_discard".to_owned(),
            message: "path is required".to_owned(),
        });
    }
    run_git_checked(cwd, &["checkout", "--", p], "git_discard")?;
    Ok(format!("Discarded unstaged changes in `{p}`."))
}

/// Run the deterministic Secret-DLP + Trojan-Source BiDi + Prompt-Injection audit
/// on the staged (or unstaged) diff.
///
/// # Errors
/// Returns an error if git fails.
pub fn audit_repo_diff(cwd: &Path, staged: bool, cfg: &AppConfig) -> Result<DiffSecurityAudit> {
    let raw = git_diff(
        cwd,
        &GitDiffOptions {
            staged,
            ..GitDiffOptions::default()
        },
    )?;
    Ok(scan_diff_security(&raw, cfg))
}

/// Create a Git commit with mandatory pre-commit Secret-DLP & Trojan-Source scanning.
///
/// Refuses to commit if staged additions contain leaked API keys, private keys, or
/// BiDi Trojan-Source overrides unless `allow_secrets == true`.
///
/// # Errors
/// Returns an error if message is empty, nothing is staged, security gate blocks, or git fails.
pub fn git_commit(
    cwd: &Path,
    message: &str,
    allow_secrets: bool,
    cfg: &AppConfig,
) -> Result<GitCommitResult> {
    let msg = message.trim();
    if msg.is_empty() {
        return Err(ReforgeError::ToolExecution {
            tool: "git_commit".to_owned(),
            message: "commit message cannot be empty".to_owned(),
        });
    }

    let staged_diff = git_diff(
        cwd,
        &GitDiffOptions {
            staged: true,
            ..GitDiffOptions::default()
        },
    )?;
    if staged_diff.trim().is_empty() {
        return Err(ReforgeError::ToolExecution {
            tool: "git_commit".to_owned(),
            message:
                "nothing staged to commit (stage files first with `git_stage` or `Space` in F6 Git)"
                    .to_owned(),
        });
    }

    let audit = scan_diff_security(&staged_diff, cfg);
    if audit.should_block_commit() && !allow_secrets {
        return Err(ReforgeError::ToolExecution {
            tool: "git_commit".to_owned(),
            message: format!(
                "PRE-COMMIT SECURITY GATE BLOCKED COMMIT:\n{}\nFix or remove sensitive tokens / BiDi characters, or pass `--allow-secrets` only if intentionally committing a test fixture.",
                audit.format_summary()
            ),
        });
    }

    let summary = run_git_checked(cwd, &["commit", "-m", msg], "git_commit")?;
    let hash = run_git_checked(cwd, &["rev-parse", "--short", "HEAD"], "git_commit")
        .unwrap_or_else(|_| "HEAD".to_owned())
        .trim()
        .to_owned();

    Ok(GitCommitResult {
        commit_hash: hash,
        summary: summary.trim().to_owned(),
        audit,
    })
}

/// Create a new local branch (and optionally switch to it).
///
/// # Errors
/// Returns an error if the branch name is invalid or git fails.
pub fn git_create_branch(cwd: &Path, name: &str, checkout: bool) -> Result<String> {
    let valid = validate_git_ref(name, "branch")?;
    if checkout {
        run_git_checked(cwd, &["checkout", "-b", &valid], "git_create_branch")?;
        Ok(format!("Created and switched to branch `{valid}`."))
    } else {
        run_git_checked(cwd, &["branch", &valid], "git_create_branch")?;
        Ok(format!("Created branch `{valid}`."))
    }
}

/// Switch to an existing branch or commit.
///
/// # Errors
/// Returns an error if the target is invalid or git fails.
pub fn git_checkout(cwd: &Path, target: &str) -> Result<String> {
    let valid = validate_git_ref(target, "target")?;
    run_git_checked(cwd, &["checkout", &valid], "git_checkout")?;
    Ok(format!("Switched to `{valid}`."))
}

/// Push current working tree modifications to a git stash.
///
/// # Errors
/// Returns an error if git fails.
pub fn git_stash_push(
    cwd: &Path,
    message: Option<&str>,
    include_untracked: bool,
) -> Result<String> {
    let mut args: Vec<String> = vec!["stash".to_owned(), "push".to_owned()];
    if include_untracked {
        args.push("-u".to_owned());
    }
    if let Some(m) = message.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("-m".to_owned());
        args.push(m.to_owned());
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = run_git_checked(cwd, &arg_refs, "git_stash_push")?;
    Ok(out.trim().to_owned())
}

/// Pop a stash entry (`stash@{0}` by default).
///
/// # Errors
/// Returns an error if git fails or conflicts occur.
pub fn git_stash_pop(cwd: &Path, reference: Option<&str>) -> Result<String> {
    let out = if let Some(r) = reference.map(str::trim).filter(|s| !s.is_empty()) {
        let valid = validate_git_ref(r, "stash_ref")?;
        run_git_checked(cwd, &["stash", "pop", &valid], "git_stash_pop")?
    } else {
        run_git_checked(cwd, &["stash", "pop"], "git_stash_pop")?
    };
    Ok(out.trim().to_owned())
}

/// Create a safe, **non-destructive** Reforge checkpoint snapshot without modifying
/// the user's working tree or index (`git stash create` pinned to
/// `refs/reforge/checkpoints/<timestamp>-<slug>`, or `HEAD` if clean).
///
/// # Errors
/// Returns an error if not inside a Git repo or git fails.
pub fn git_checkpoint(cwd: &Path, label: Option<&str>) -> Result<GitCheckpointResult> {
    let ts = Timestamp::now().strftime("%Y%m%d-%H%M%S");
    let slug: String = label
        .unwrap_or("snap")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(32)
        .collect::<String>()
        .trim_matches('-')
        .to_owned();
    let slug = if slug.is_empty() {
        "snap".to_owned()
    } else {
        slug
    };

    let created = run_git_checked(cwd, &["stash", "create"], "git_checkpoint")?;
    let trimmed = created.trim();
    let (commit_hash, dirty_snapshot) = if trimmed.is_empty() {
        let head = run_git_checked(cwd, &["rev-parse", "HEAD"], "git_checkpoint")?
            .trim()
            .to_owned();
        (head, false)
    } else {
        (trimmed.to_owned(), true)
    };

    let ref_name = format!("refs/reforge/checkpoints/{ts}-{slug}");
    run_git_checked(
        cwd,
        &["update-ref", &ref_name, &commit_hash],
        "git_checkpoint",
    )?;

    Ok(GitCheckpointResult {
        ref_name,
        commit_hash,
        dirty_snapshot,
    })
}

/// Validate (with `git apply --check`) and optionally apply a unified diff patch.
///
/// # Errors
/// Returns an error if the patch is empty, fails dry-run verification, or fails to apply.
pub fn git_apply_patch(cwd: &Path, patch_text: &str, check_only: bool) -> Result<String> {
    use std::io::Write as _;

    if patch_text.trim().is_empty() {
        return Err(ReforgeError::ToolExecution {
            tool: "git_apply_patch".to_owned(),
            message: "patch text is empty".to_owned(),
        });
    }

    let run_apply = |extra_args: &[&str]| -> Result<String> {
        let mut child = Command::new("git")
            .arg("-c")
            .arg("core.quotepath=false")
            .arg("apply")
            .args(extra_args)
            .current_dir(cwd)
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| ReforgeError::ToolExecution {
                tool: "git_apply_patch".to_owned(),
                message: format!("failed to spawn git apply: {e}"),
            })?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(patch_text.as_bytes())
                .map_err(|e| ReforgeError::ToolExecution {
                    tool: "git_apply_patch".to_owned(),
                    message: format!("failed to write patch to git apply stdin: {e}"),
                })?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| ReforgeError::ToolExecution {
                tool: "git_apply_patch".to_owned(),
                message: format!("git apply failed: {e}"),
            })?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            return Err(ReforgeError::ToolExecution {
                tool: "git_apply_patch".to_owned(),
                message: format!("git apply rejected patch: {err}"),
            });
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    };

    // Always dry-run check first so partial corruptions never happen!
    run_apply(&["--check", "--whitespace=nowarn"])?;
    if check_only {
        return Ok("Patch dry-run (`git apply --check`) succeeded cleanly.".to_owned());
    }
    run_apply(&["--whitespace=nowarn"])?;
    Ok("Patch verified and applied cleanly to workspace.".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init_temp_repo() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        run_git_checked(dir.path(), &["init", "-b", "main"], "test").expect("git init");
        run_git_checked(
            dir.path(),
            &["config", "user.email", "test@reforge.local"],
            "test",
        )
        .expect("email");
        run_git_checked(dir.path(), &["config", "user.name", "Reforge Test"], "test")
            .expect("name");
        std::fs::write(dir.path().join("hello.txt"), "hello\nworld\n").expect("write");
        run_git_checked(dir.path(), &["add", "hello.txt"], "test").expect("add");
        run_git_checked(dir.path(), &["commit", "-m", "initial commit"], "test").expect("commit");
        dir
    }

    #[test]
    fn inspect_stage_diff_checkpoint_and_secret_gated_commit_end_to_end() {
        let repo = init_temp_repo();
        let cfg = AppConfig::default();

        // Modify tracked file + add untracked file
        std::fs::write(repo.path().join("hello.txt"), "hello\nreforge\n").expect("edit");
        std::fs::write(repo.path().join("notes.md"), "# Notes\n").expect("new file");

        let snap = inspect_repo(repo.path());
        assert!(snap.is_repo);
        assert_eq!(snap.branch, "main");
        assert_eq!(snap.unstaged_count, 1);
        assert_eq!(snap.untracked_count, 1);
        assert_eq!(snap.recent_commits.len(), 1);
        assert_eq!(snap.recent_commits[0].subject, "initial commit");

        // Non-destructive checkpoint captures dirty working tree without cleaning it!
        let ck = git_checkpoint(repo.path(), Some("pre-edit")).expect("checkpoint");
        assert!(ck.dirty_snapshot);
        assert!(ck.ref_name.starts_with("refs/reforge/checkpoints/"));
        assert!(
            std::fs::read_to_string(repo.path().join("hello.txt"))
                .expect("read")
                .contains("reforge")
        );

        // Stage a file containing a leaked API key -> commit MUST be blocked by security gate!
        let fake_key = ["sk-ant-", "api03-abcdef1234567890abcdef1234567890"].concat();
        std::fs::write(
            repo.path().join("secret.rs"),
            format!("const K: &str = \"{fake_key}\";\n"),
        )
        .expect("secret");
        git_stage(repo.path(), &["secret.rs".to_owned()]).expect("stage secret");
        let blocked = git_commit(repo.path(), "oops secret", false, &cfg);
        assert!(blocked.is_err());
        let err_msg = blocked.unwrap_err().to_string();
        assert!(err_msg.contains("PRE-COMMIT SECURITY GATE BLOCKED COMMIT"));

        // Unstage secret, stage clean edit, commit succeeds!
        git_unstage(repo.path(), &["secret.rs".to_owned()]).expect("unstage");
        git_stage(repo.path(), &["hello.txt".to_owned()]).expect("stage clean");
        let res = git_commit(repo.path(), "feat: greet reforge", false, &cfg).expect("commit");
        assert!(!res.commit_hash.is_empty());
        assert!(!res.audit.should_block_commit());

        let log = git_log(repo.path(), 5, None, None, None).expect("log");
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].subject, "feat: greet reforge");
    }

    #[test]
    fn git_apply_patch_verifies_and_applies_cleanly() {
        let repo = init_temp_repo();
        let patch = diff_text_unified(
            "hello.txt",
            "hello\nworld\n",
            "hello.txt",
            "hello\npatched\n",
            2,
        );
        let msg = git_apply_patch(repo.path(), &patch, false).expect("apply patch");
        assert!(msg.contains("applied cleanly"));
        let updated = std::fs::read_to_string(repo.path().join("hello.txt"))
            .expect("read")
            .replace("\r\n", "\n");
        assert_eq!(updated, "hello\npatched\n");
    }
}
