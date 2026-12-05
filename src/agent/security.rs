//! Command & tool risk classifier and Security Profile policy evaluator.

use crate::config::SecurityProfile;
use std::collections::BTreeSet;

/// Risk classification for a tool call or shell command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionRisk {
    /// Strictly read-only inspection (auto-approved in all profiles).
    ReadOnly,
    /// Writes isolated to the temporary RE sandbox directory.
    SandboxWrite,
    /// Writes inside the project workspace.
    WorkspaceWrite,
    /// Network fetch / package download / external MCP call.
    Network,
    /// Package installation, privilege escalation, or destructive filesystem mutation.
    InstallOrDestructive,
}

impl ActionRisk {
    /// Short badge for approval modals.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::ReadOnly => "READ-ONLY",
            Self::SandboxWrite => "SANDBOX-WRITE",
            Self::WorkspaceWrite => "WORKSPACE-WRITE",
            Self::Network => "NETWORK",
            Self::InstallOrDestructive => "INSTALL/DESTRUCTIVE",
        }
    }
}

/// Result of evaluating an action against the active Security Profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    /// Permitted automatically without prompting.
    Allow,
    /// Requires explicit user confirmation in the TUI/CLI.
    AskUser {
        /// Risk tier.
        risk: ActionRisk,
        /// Human-readable reason shown in modal.
        reason: String,
        /// Reusable pattern key if the user selects "Allow Pattern in Session".
        pattern_key: String,
    },
    /// Blocked unconditionally by the active profile.
    Deny {
        /// Explanation returned to the agent so it adapts cleanly.
        reason: String,
    },
}

/// Evaluate whether `tool_name` + `risk` + `pattern_key` is allowed, needs approval,
/// or is denied under `profile` and `approved_patterns`.
#[must_use]
pub fn evaluate_policy(
    profile: SecurityProfile,
    risk: ActionRisk,
    tool_name: &str,
    pattern_key: &str,
    approved_patterns: &BTreeSet<String>,
) -> PolicyDecision {
    if risk == ActionRisk::ReadOnly {
        return PolicyDecision::Allow;
    }

    match profile {
        SecurityProfile::ReadOnly => PolicyDecision::Deny {
            reason: format!(
                "Security profile is READ-ONLY; action `{tool_name}` ({}) is blocked. Ask the user to switch to Assisted or Autonomous via `/profile`.",
                risk.label()
            ),
        },
        SecurityProfile::Assisted => {
            if approved_patterns.contains(pattern_key) && risk != ActionRisk::InstallOrDestructive {
                return PolicyDecision::Allow;
            }
            PolicyDecision::AskUser {
                risk,
                reason: format!(
                    "Assisted profile requires approval for {} action `{tool_name}`",
                    risk.label()
                ),
                pattern_key: pattern_key.to_owned(),
            }
        }
        SecurityProfile::Autonomous => match risk {
            ActionRisk::ReadOnly | ActionRisk::SandboxWrite | ActionRisk::WorkspaceWrite => {
                PolicyDecision::Allow
            }
            ActionRisk::Network => {
                if approved_patterns.contains(pattern_key) {
                    PolicyDecision::Allow
                } else {
                    PolicyDecision::AskUser {
                        risk,
                        reason: format!(
                            "Autonomous profile still asks before network command `{tool_name}`"
                        ),
                        pattern_key: pattern_key.to_owned(),
                    }
                }
            }
            ActionRisk::InstallOrDestructive => PolicyDecision::AskUser {
                risk,
                reason: format!(
                    "High-impact {} action `{tool_name}` always requires explicit user confirmation",
                    risk.label()
                ),
                pattern_key: pattern_key.to_owned(),
            },
        },
    }
}

/// Heuristically classify a shell command string into an `ActionRisk` and
/// canonical approval pattern key (first executable token).
#[must_use]
pub fn classify_shell_command(cmd: &str, sandbox_root_str: &str) -> (ActionRisk, String) {
    let trimmed = cmd.trim();
    let lower = trimmed.to_ascii_lowercase();
    let first_token = trimmed
        .split_whitespace()
        .next()
        .unwrap_or("shell")
        .trim_matches('"')
        .to_ascii_lowercase();
    let pattern_key = format!("shell:{first_token}");

    // Destructive or system-install markers take top priority.
    let destructive_needles = [
        "rm -rf",
        "rm -r ",
        "remove-item",
        "del /f",
        "format ",
        "mkfs",
        "dd if=",
        "sudo ",
        "winget install",
        "scoop install",
        "choco install",
        "brew install",
        "apt-get install",
        "apt install",
        "dnf install",
        "pacman -s",
        "cargo install",
        "npm install -g",
        "npm i -g",
        "dotnet tool install",
        "chmod ",
        "chown ",
    ];
    if destructive_needles.iter().any(|n| lower.contains(n)) {
        return (ActionRisk::InstallOrDestructive, pattern_key);
    }

    // Network markers
    let network_needles = [
        "curl ",
        "wget ",
        "invoke-webrequest",
        "invoke-restmethod",
        "npx ",
        "git clone",
        "git push",
        "pip install",
        "uv pip",
    ];
    if network_needles.iter().any(|n| lower.contains(n)) {
        return (ActionRisk::Network, pattern_key);
    }

    // Redirection or mutating file commands
    let has_redirect = trimmed.contains('>') || lower.contains("out-file") || lower.contains("set-content");
    let mutating_bins = [
        "cp", "copy", "mv", "move", "mkdir", "touch", "unzip", "tar", "jadx", "apktool",
        "ilspycmd", "binwalk", "unblob", "asar", "prettier", "tee",
    ];
    let is_mutating_bin = mutating_bins.contains(&first_token.as_str());

    if has_redirect || is_mutating_bin {
        if !sandbox_root_str.is_empty() && trimmed.contains(sandbox_root_str) {
            return (ActionRisk::SandboxWrite, pattern_key);
        }
        return (ActionRisk::WorkspaceWrite, pattern_key);
    }

    // Known strictly read-only RE & inspection commands
    let readonly_bins = [
        "file",
        "strings",
        "nm",
        "readelf",
        "objdump",
        "llvm-objdump",
        "otool",
        "lipo",
        "codesign",
        "plutil",
        "rg",
        "grep",
        "jq",
        "fd",
        "fdfind",
        "find",
        "ls",
        "dir",
        "get-childitem",
        "head",
        "tail",
        "wc",
        "awk",
        "sed",
        "sort",
        "uniq",
        "diff",
        "sha256sum",
        "shasum",
        "certutil",
        "get-filehash",
        "go",
        "wasm-objdump",
        "wasm2wat",
        "wasm-decompile",
        "tshark",
        "sqlite3",
        "r2",
        "radare2",
        "rizin",
        "rz-bin",
        "javap",
        "git",
        "echo",
        "pwd",
        "which",
        "where",
        "get-command",
        "uname",
        "rustc",
        "cargo",
    ];

    if readonly_bins.contains(&first_token.as_str()) {
        // Double-check `git` / `cargo` subcommands aren't mutating
        if first_token == "git"
            && !matches!(
                trimmed.split_whitespace().nth(1),
                Some("status" | "log" | "diff" | "show" | "branch" | "rev-parse")
            )
        {
            return (ActionRisk::WorkspaceWrite, pattern_key);
        }
        if first_token == "cargo"
            && !matches!(
                trimmed.split_whitespace().nth(1),
                Some("audit" | "metadata" | "tree" | "--version" | "-v")
            )
        {
            return (ActionRisk::WorkspaceWrite, pattern_key);
        }
        return (ActionRisk::ReadOnly, pattern_key);
    }

    (ActionRisk::WorkspaceWrite, pattern_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_readonly_and_install_commands() {
        let (r1, _) = classify_shell_command("rg -uu 'ipcMain' ./out", "/tmp/reforge-re");
        assert_eq!(r1, ActionRisk::ReadOnly);

        let (r2, _) = classify_shell_command("brew install radare2", "/tmp/reforge-re");
        assert_eq!(r2, ActionRisk::InstallOrDestructive);

        let (r3, _) = classify_shell_command("otool -tV bin > /tmp/reforge-re/dis.txt", "/tmp/reforge-re");
        assert_eq!(r3, ActionRisk::SandboxWrite);
    }

    #[test]
    fn policy_enforces_security_profiles() {
        let empty = BTreeSet::new();
        assert_eq!(
            evaluate_policy(SecurityProfile::ReadOnly, ActionRisk::ReadOnly, "re_triage", "re_triage", &empty),
            PolicyDecision::Allow
        );
        assert!(matches!(
            evaluate_policy(SecurityProfile::ReadOnly, ActionRisk::WorkspaceWrite, "write_file", "write_file", &empty),
            PolicyDecision::Deny { .. }
        ));
        assert!(matches!(
            evaluate_policy(SecurityProfile::Assisted, ActionRisk::WorkspaceWrite, "write_file", "write_file", &empty),
            PolicyDecision::AskUser { .. }
        ));
        assert_eq!(
            evaluate_policy(SecurityProfile::Autonomous, ActionRisk::SandboxWrite, "re_sandbox_copy", "re_sandbox_copy", &empty),
            PolicyDecision::Allow
        );
    }
}
