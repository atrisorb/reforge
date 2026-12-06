//! Interactive first-run Setup Wizard and Pipeline Preflight Dependency/Disk Gate.

pub mod preflight;

pub use preflight::{PreflightOutcome, PreflightPlan, PreflightToolItem, run_interactive_preflight};

use crate::config::{AppConfig, ConfigManager, ConfigScope};
use crate::error::Result;
use crate::re::{EnvironmentProbe, ToolProbeStatus, format_mb};
use std::io::{self, BufRead, Write};
use std::process::Command;

/// Summary returned after the interactive setup wizard completes.
#[derive(Debug, Clone, Default)]
pub struct SetupOutcome {
    /// Tools installed during this run and then found on disk by a fresh probe.
    pub installed: Vec<String>,
    /// Tools whose install command succeeded but whose executable could not be found
    /// afterwards; they are not counted as installed.
    pub unverified: Vec<String>,
    /// Tools the package manager already lists as installed although Reforge cannot
    /// locate their executable; no reinstall is attempted.
    pub unlocated: Vec<String>,
    /// Tools skipped by user.
    pub skipped: Vec<String>,
    /// Tools where installation failed.
    pub failed: Vec<(String, String)>,
}

/// Run the interactive one-by-one optional RE tools installer and quick provider check.
///
/// # Errors
/// Returns an error if terminal I/O or saving configuration fails.
pub fn run_interactive_setup(
    cfg_mgr: &mut ConfigManager,
    cfg: &mut AppConfig,
    cwd: &std::path::Path,
) -> Result<SetupOutcome> {
    let probe = EnvironmentProbe::scan_deep(cwd.to_path_buf());
    let storage = crate::re::StorageSnapshot::scan_live();
    let mut stdout = io::stdout();
    let stdin = io::stdin();
    let mut reader = stdin.lock();

    let banner = crate::theme::logo::render_cli_session_banner(
        env!("CARGO_PKG_VERSION"),
        "Reverse Engineering Environment Setup Wizard",
        &[
            format!("Host: {} ({}) | Shell: {}", probe.os, probe.arch, probe.shell),
            format!(
                "Tools Ready: {}/{} | Detected PMs: {}",
                probe.installed_count(),
                probe.tools.len(),
                if probe.package_managers.is_empty() {
                    "none".to_owned()
                } else {
                    probe
                        .package_managers
                        .iter()
                        .map(|p| p.binary())
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            ),
        ],
        cfg.ui.ascii_only,
    );
    writeln!(stdout)?;
    write!(stdout, "{banner}")?;
    writeln!(
        stdout,
        "=================================================================="
    )?;
    let pm_list: Vec<&str> = probe.package_managers.iter().map(|p| p.binary()).collect();
    writeln!(
        stdout,
        "  Detected package managers: {}",
        if pm_list.is_empty() {
            "none".to_owned()
        } else {
            pm_list.join(", ")
        }
    )?;
    writeln!(
        stdout,
        "  RE tools already installed (version verified): {}/{}",
        probe.installed_count(),
        probe.tools.len()
    )?;
    if !storage.volumes.is_empty() {
        let disks: Vec<String> = storage
            .volumes
            .iter()
            .map(|v| format!("{} ({})", v.name, v.display_space()))
            .collect();
        writeln!(stdout, "  Mounted storage: {}", disks.join(" | "))?;
    }

    if probe.installed_count() > 0 {
        writeln!(stdout, "  Ready: {}", probe.installed_names().join(", "))?;
    }

    let missing: Vec<&ToolProbeStatus> = probe.missing_tools();
    let mut outcome = SetupOutcome::default();

    if missing.is_empty() {
        writeln!(
            stdout,
            "\n  All cataloged Reverse Engineering tools are already installed!"
        )?;
    } else {
        writeln!(
            stdout,
            "\n  Optional RE tools can be installed one by one below."
        )?;
        writeln!(
            stdout,
            "  Skipping any tool is safe: Reforge has native fallbacks and full awareness.\n"
        )?;

        let total = missing.len();
        for (idx, tool) in missing.iter().enumerate() {
            let badge = if tool.recommended {
                "RECOMMENDED"
            } else {
                "OPTIONAL"
            };
            writeln!(
                stdout,
                "------------------------------------------------------------------"
            )?;
            let vis_tag = if tool.is_visual { "GUI/CLI" } else { "CLI" };
            writeln!(
                stdout,
                "  [{}/{}] {} [{}] ({} | {} | ~{})",
                idx + 1,
                total,
                tool.name,
                badge,
                tool.category,
                vis_tag,
                format_mb(tool.estimated_disk_mb)
            )?;
            writeln!(stdout, "  Unlocks  : {}", tool.purpose)?;
            writeln!(stdout, "  Fallback : {}", tool.fallback)?;

            // Asking winget takes a second or two: say so instead of pausing silently.
            let ask_winget = tool.installed_path.is_none()
                && tool.install_command.as_deref().is_some_and(|c| winget_package_id(c).is_some());
            if ask_winget {
                writeln!(stdout, "  Checking : whether winget already lists this package...")?;
                stdout.flush()?;
            }
            match &tool.install_command {
                Some(cmd) if ask_winget && package_manager_lists(cmd) => {
                    // Never reinstall on top of an existing package: say what is known.
                    writeln!(
                        stdout,
                        "  Status   : the package manager already lists this package as installed,"
                    )?;
                    writeln!(
                        stdout,
                        "             but its executable could not be located. Not reinstalling."
                    )?;
                    outcome.unlocated.push(tool.id.clone());
                }
                Some(cmd) => {
                    writeln!(stdout, "  Command  : {cmd}")?;
                    let prompt = format!("  Install {}? [y] yes / [n] no / [q] quit setup: ", tool.id);
                    match ask_install_choice(&mut reader, &mut stdout, &prompt)? {
                        InstallChoice::Yes => {
                            writeln!(stdout, "  -> Running: {cmd}")?;
                            stdout.flush()?;
                            match execute_install_command(cmd, &probe.shell) {
                                Ok(result) => {
                                    // The exit code only says the command ran: look for
                                    // the tool again before calling it installed.
                                    let after = probe.reprobe_tool(&tool.id);
                                    let found = after.as_ref().and_then(|t| t.installed_path.as_ref());
                                    match (found, after.as_ref().is_some_and(|t| t.is_installed())) {
                                        (Some(path), true) => {
                                            let how = if result == InstallResult::AlreadyInstalled {
                                                "was already installed"
                                            } else {
                                                "installed"
                                            };
                                            writeln!(
                                                stdout,
                                                "  [OK] {} {how}; verified at {}",
                                                tool.name,
                                                path.display()
                                            )?;
                                            outcome.installed.push(tool.id.clone());
                                        }
                                        (Some(path), false) => {
                                            writeln!(
                                                stdout,
                                                "  [WARN] {} found at {} but still below the minimum version {}.",
                                                tool.name,
                                                path.display(),
                                                tool.min_version.as_deref().unwrap_or("?")
                                            )?;
                                            outcome.unverified.push(tool.id.clone());
                                        }
                                        (None, _) => {
                                            writeln!(
                                                stdout,
                                                "  [WARN] The command finished, but no {} executable was found. Not counted as installed.",
                                                tool.name
                                            )?;
                                            outcome.unverified.push(tool.id.clone());
                                        }
                                    }
                                }
                                Err(err) => {
                                    writeln!(stdout, "  [ERR] Failed to install {}: {err}", tool.name)?;
                                    outcome.failed.push((tool.id.clone(), err));
                                }
                            }
                        }
                        InstallChoice::No => {
                            writeln!(stdout, "  -> Skipped {}.", tool.id)?;
                            outcome.skipped.push(tool.id.clone());
                        }
                        InstallChoice::Quit => {
                            writeln!(
                                stdout,
                                "  -> Leaving the installer: no further tools will be proposed."
                            )?;
                            for rest in &missing[idx..] {
                                outcome.skipped.push(rest.id.clone());
                            }
                            break;
                        }
                    }
                }
                None => {
                    writeln!(
                        stdout,
                        "  Command  : (no automatic package manager recipe detected on this host)"
                    )?;
                    outcome.skipped.push(tool.id.clone());
                }
            }
        }
    }

    if !missing.is_empty() {
        let list = |ids: &[String]| {
            if ids.is_empty() {
                "none".to_owned()
            } else {
                ids.join(", ")
            }
        };
        let failed: Vec<String> = outcome.failed.iter().map(|(id, _)| id.clone()).collect();
        writeln!(
            stdout,
            "\n------------------------------------------------------------------"
        )?;
        writeln!(stdout, "  Installed and verified : {}", list(&outcome.installed))?;
        writeln!(stdout, "  Ran but not verified   : {}", list(&outcome.unverified))?;
        writeln!(stdout, "  Listed but not located : {}", list(&outcome.unlocated))?;
        writeln!(stdout, "  Failed                 : {}", list(&failed))?;
        writeln!(stdout, "  Skipped                : {}", outcome.skipped.len())?;
    }

    // Quick LLM provider selection
    writeln!(
        stdout,
        "\n------------------------------------------------------------------"
    )?;
    writeln!(
        stdout,
        "  Active LLM Provider: {} (model: {})",
        cfg.active_provider,
        cfg.current_model()
    )?;
    if let Some(prov) = cfg.current_provider() {
        writeln!(stdout, "  Auth status: {}", prov.auth_status_label())?;
    }
    writeln!(
        stdout,
        "  Tip: Press F3 (or /settings) anytime inside Reforge TUI to configure"
    )?;
    writeln!(
        stdout,
        "       any OpenAI/Anthropic/Gemini/Ollama provider, theme, or scope."
    )?;

    cfg.re.setup_completed = true;
    let saved_path = cfg_mgr.save(cfg, ConfigScope::User)?;
    writeln!(
        stdout,
        "\n  Setup complete! Saved preferences to {}",
        saved_path.display()
    )?;
    writeln!(
        stdout,
        "==================================================================\n"
    )?;
    stdout.flush()?;

    Ok(outcome)
}

/// Answer to the per-tool install prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InstallChoice {
    /// Install this tool.
    Yes,
    /// Skip this tool and move on to the next one.
    No,
    /// Stop proposing tools altogether.
    Quit,
}

/// Map one typed line to a choice; anything but y / n / q is not an answer.
fn parse_install_choice(line: &str) -> Option<InstallChoice> {
    match line.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => Some(InstallChoice::Yes),
        "n" | "no" => Some(InstallChoice::No),
        "q" | "quit" => Some(InstallChoice::Quit),
        _ => None,
    }
}

/// Ask until the user types y, n or q. A closed stdin counts as quit.
fn ask_install_choice(
    reader: &mut impl BufRead,
    out: &mut impl Write,
    prompt: &str,
) -> io::Result<InstallChoice> {
    loop {
        write!(out, "{prompt}")?;
        out.flush()?;
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            writeln!(out)?;
            return Ok(InstallChoice::Quit);
        }
        if let Some(choice) = parse_install_choice(&line) {
            return Ok(choice);
        }
        writeln!(out, "  Please answer y, n or q.")?;
    }
}

/// The winget package ID inside a `winget install --id <ID> …` recipe.
fn winget_package_id(cmd: &str) -> Option<&str> {
    let mut words = cmd.split_whitespace();
    if words.next()? != "winget" || words.next()? != "install" {
        return None;
    }
    while let Some(w) = words.next() {
        if w == "--id" {
            return words.next();
        }
    }
    None
}

/// True when the recipe's package manager already lists the package as installed.
/// Only winget can be asked reliably; other managers answer `false`.
fn package_manager_lists(cmd: &str) -> bool {
    let Some(id) = winget_package_id(cmd) else {
        return false;
    };
    Command::new("winget")
        .args(["list", "--id", id, "-e", "--disable-interactivity"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// How a successful install command ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InstallResult {
    /// The package manager installed (or upgraded) the tool.
    Installed,
    /// The package manager reported the tool is already present with nothing to upgrade.
    AlreadyInstalled,
}

/// Wrap an install recipe for `powershell -Command` / `pwsh -Command`.
///
/// `-Command` flattens every native failure to exit code 1, so the script hands back the
/// real code (needed to tell "already installed" from a failed install). Recipes chained
/// with `&&` / `||` are rewritten as `if ($LASTEXITCODE ...)` steps, because Windows
/// PowerShell 5.1 - the only PowerShell on a stock Windows - cannot parse those operators.
/// Chains are evaluated left to right, as every shell does.
fn powershell_script(cmd: &str) -> String {
    let mut steps: Vec<(&str, &str)> = Vec::new(); // (operator before the step, step)
    let mut rest = cmd;
    let mut op = "";
    loop {
        let next = [" && ", " || "]
            .iter()
            .filter_map(|sep| rest.find(sep).map(|at| (at, *sep)))
            .min_by_key(|(at, _)| *at);
        match next {
            Some((at, sep)) => {
                steps.push((op, rest[..at].trim()));
                op = sep.trim();
                rest = &rest[at + sep.len()..];
            }
            None => {
                steps.push((op, rest.trim()));
                break;
            }
        }
    }
    if steps.len() == 1 {
        return format!(
            "$global:LASTEXITCODE = 0; {cmd}; if (-not $?) {{ if ($LASTEXITCODE) {{ exit $LASTEXITCODE }}; exit 1 }}; exit 0"
        );
    }
    let mut script = String::from("$global:LASTEXITCODE = 0");
    for (op, step) in steps {
        match op {
            "&&" => script.push_str(&format!("; if ($LASTEXITCODE -eq 0) {{ {step} }}")),
            "||" => script.push_str(&format!("; if ($LASTEXITCODE -ne 0) {{ {step} }}")),
            _ => script.push_str(&format!("; {step}")),
        }
    }
    script.push_str("; exit $LASTEXITCODE");
    script
}

/// winget exit codes that mean "nothing to do": `UPDATE_NOT_APPLICABLE` (0x8A15002B)
/// and `PACKAGE_ALREADY_INSTALLED` (0x8A150061).
const WINGET_ALREADY_INSTALLED: [i32; 2] = [0x8A15_002B_u32 as i32, 0x8A15_0061_u32 as i32];

pub(crate) fn execute_install_command(
    cmd: &str,
    shell: &str,
) -> std::result::Result<InstallResult, String> {
    let status = if cfg!(windows) {
        if shell.eq_ignore_ascii_case("cmd") {
            Command::new("cmd").args(["/C", cmd]).status()
        } else {
            let script = powershell_script(cmd);
            Command::new(shell)
                .args(["-NoProfile", "-Command", &script])
                .status()
        }
    } else {
        Command::new("sh").args(["-c", cmd]).status()
    }
    .map_err(|e| e.to_string())?;

    if status.success() {
        Ok(InstallResult::Installed)
    } else if cmd.trim_start().starts_with("winget ")
        && status.code().is_some_and(|c| WINGET_ALREADY_INSTALLED.contains(&c))
    {
        Ok(InstallResult::AlreadyInstalled)
    } else {
        Err(format!("exited with status {status}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn powershell_chains_are_rewritten_without_pipeline_chain_operators() {
        let plain = powershell_script("winget install --id X -e");
        assert!(plain.contains("winget install --id X -e; if (-not $?)"));

        let chained = powershell_script("a 2>$null || b \"x y\" && c && d");
        assert_eq!(
            chained,
            "$global:LASTEXITCODE = 0; a 2>$null; if ($LASTEXITCODE -ne 0) { b \"x y\" }; \
             if ($LASTEXITCODE -eq 0) { c }; if ($LASTEXITCODE -eq 0) { d }; exit $LASTEXITCODE"
        );
        assert!(!chained.contains("&&") && !chained.contains("||"));
    }

    #[test]
    fn winget_id_is_read_from_the_recipe() {
        assert_eq!(
            winget_package_id("winget install --id Unity.UnityHub -e --source winget"),
            Some("Unity.UnityHub")
        );
        assert_eq!(winget_package_id("scoop install games/dolphin"), None);
        assert_eq!(winget_package_id("winget upgrade --id X"), None);
    }

    #[test]
    fn install_prompt_accepts_only_y_n_q() {
        assert_eq!(parse_install_choice("y\n"), Some(InstallChoice::Yes));
        assert_eq!(parse_install_choice(" N \r\n"), Some(InstallChoice::No));
        assert_eq!(parse_install_choice("q"), Some(InstallChoice::Quit));
        assert_eq!(parse_install_choice("s"), None);
        assert_eq!(parse_install_choice(""), None);
    }

    #[test]
    fn install_prompt_reasks_until_valid_and_quits_on_eof() {
        let mut out = Vec::new();
        let mut input = io::Cursor::new(b"s\n\nn\n".to_vec());
        let choice = ask_install_choice(&mut input, &mut out, "? ").expect("io");
        assert_eq!(choice, InstallChoice::No);
        assert_eq!(String::from_utf8_lossy(&out).matches("Please answer").count(), 2);

        let mut empty = io::Cursor::new(Vec::new());
        let choice = ask_install_choice(&mut empty, &mut Vec::new(), "? ").expect("io");
        assert_eq!(choice, InstallChoice::Quit);
    }
}
