//! Interactive first-run Setup Wizard and Pipeline Preflight Dependency/Disk Gate.

pub mod preflight;

pub use preflight::{PreflightOutcome, PreflightPlan, PreflightToolItem, run_interactive_preflight};

use crate::config::{AppConfig, ConfigManager, ConfigScope};
use crate::error::Result;
use crate::re::{EnvironmentProbe, ToolProbeStatus, format_mb};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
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
    let mut probe = EnvironmentProbe::scan_deep(cwd.to_path_buf());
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

    let missing: Vec<ToolProbeStatus> = probe.missing_tools().into_iter().cloned().collect();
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

            let live_cmd = tool.install_command.clone().or_else(|| {
                crate::re::tools::resolve_install_command(&tool.id, &probe.os, &probe.package_managers)
            });

            // Asking winget takes a second or two: say so instead of pausing silently.
            let ask_winget = tool.installed_path.is_none()
                && live_cmd.as_deref().is_some_and(|c| winget_package_id(c).is_some());
            if ask_winget {
                writeln!(stdout, "  Checking : whether winget already lists this package...")?;
                stdout.flush()?;
            }
            match live_cmd.as_deref() {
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
                            let verdict = install_and_verify(
                                cmd,
                                |c| execute_install_command(c, &probe.shell),
                                || probe.reprobe_tool(&tool.id),
                            );
                            let verified = matches!(verdict, InstallVerdict::Verified { .. });
                            record_install_verdict(&mut stdout, tool, verdict, &mut outcome)?;
                            if verified {
                                probe.refresh_package_managers();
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

/// What a confirmed install amounted to once the tool was looked for again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InstallVerdict {
    /// Found afterwards and new enough. `already`: the package manager said there was
    /// nothing to do.
    Verified { path: PathBuf, already: bool },
    /// Found afterwards, but still below the catalog's minimum version.
    BelowMinimum { path: PathBuf },
    /// The command succeeded, but no executable was found afterwards.
    NotFound,
    /// The command failed or could not be started.
    Failed(String),
}

/// Run one install recipe with `run`, then look for the tool again with `reprobe`:
/// an exit code only says the command ran, not that the tool is now usable.
pub(crate) fn install_and_verify(
    cmd: &str,
    run: impl FnOnce(&str) -> std::result::Result<InstallResult, String>,
    reprobe: impl FnOnce() -> Option<ToolProbeStatus>,
) -> InstallVerdict {
    let result = match run(cmd) {
        Ok(result) => result,
        Err(err) => return InstallVerdict::Failed(err),
    };
    match reprobe() {
        Some(ToolProbeStatus {
            installed_path: Some(path),
            version_satisfied,
            ..
        }) => {
            if version_satisfied {
                InstallVerdict::Verified {
                    path,
                    already: result == InstallResult::AlreadyInstalled,
                }
            } else {
                InstallVerdict::BelowMinimum { path }
            }
        }
        _ => InstallVerdict::NotFound,
    }
}

/// Tell the user how the install of `tool` ended and file it in `outcome`.
fn record_install_verdict(
    out: &mut impl Write,
    tool: &ToolProbeStatus,
    verdict: InstallVerdict,
    outcome: &mut SetupOutcome,
) -> io::Result<()> {
    match verdict {
        InstallVerdict::Verified { path, already } => {
            let how = if already { "was already installed" } else { "installed" };
            writeln!(out, "  [OK] {} {how}; verified at {}", tool.name, path.display())?;
            outcome.installed.push(tool.id.clone());
        }
        InstallVerdict::BelowMinimum { path } => {
            writeln!(
                out,
                "  [WARN] {} found at {} but still below the minimum version {}.",
                tool.name,
                path.display(),
                tool.min_version.as_deref().unwrap_or("?")
            )?;
            outcome.unverified.push(tool.id.clone());
        }
        InstallVerdict::NotFound => {
            writeln!(
                out,
                "  [WARN] The command finished, but no {} executable was found. Not counted as installed.",
                tool.name
            )?;
            outcome.unverified.push(tool.id.clone());
        }
        InstallVerdict::Failed(err) => {
            writeln!(out, "  [ERR] Failed to install {}: {err}", tool.name)?;
            outcome.failed.push((tool.id.clone(), err));
        }
    }
    Ok(())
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

/// Run an install recipe through `shell` (inheriting the terminal) and classify its exit.
pub(crate) fn execute_install_command(
    cmd: &str,
    shell: &str,
) -> std::result::Result<InstallResult, String> {
    let status = install_process(cmd, shell)
        .status()
        .map_err(|e| e.to_string())?;
    classify_install_exit(cmd, status.code())
}

/// The process that runs `cmd`: `cmd /C` or `<powershell> -Command` on Windows, `sh -c`
/// elsewhere.
fn install_process(cmd: &str, shell: &str) -> Command {
    let mut process;
    if cfg!(windows) {
        if shell.eq_ignore_ascii_case("cmd") {
            process = Command::new("cmd");
            process.args(["/C", cmd]);
        } else {
            process = Command::new(shell);
            process.args(["-NoProfile", "-Command", &powershell_script(cmd)]);
        }
    } else {
        process = Command::new("sh");
        process.args(["-c", cmd]);
    }
    process
}

/// Turn the exit code of `cmd` into an outcome. `None` means the process was killed by a
/// signal. winget's "nothing to do" codes count as success.
fn classify_install_exit(
    cmd: &str,
    code: Option<i32>,
) -> std::result::Result<InstallResult, String> {
    match code {
        Some(0) => Ok(InstallResult::Installed),
        Some(c)
            if cmd.trim_start().starts_with("winget ") && WINGET_ALREADY_INSTALLED.contains(&c) =>
        {
            Ok(InstallResult::AlreadyInstalled)
        }
        Some(c) => Err(format!("exited with code {c} (0x{:08X})", c.cast_unsigned())),
        None => Err("was terminated by a signal".to_owned()),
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

    const UPDATE_NOT_APPLICABLE: i32 = 0x8A15_002B_u32.cast_signed();
    const PACKAGE_ALREADY_INSTALLED: i32 = 0x8A15_0061_u32.cast_signed();

    /// A probe result for `id`, found at `path` (or not found) with the given verdict.
    fn probed(id: &str, path: Option<&str>, version_satisfied: bool) -> ToolProbeStatus {
        ToolProbeStatus {
            id: id.to_owned(),
            name: format!("{id} tool"),
            category: "test".to_owned(),
            purpose: String::new(),
            fallback: String::new(),
            recommended: false,
            estimated_disk_mb: 1,
            is_visual: false,
            min_version: Some("2.0.0".to_owned()),
            installed_path: path.map(PathBuf::from),
            installed_version: path.map(|_| "1.0.0".to_owned()),
            version_satisfied: path.is_some() && version_satisfied,
            install_command: Some(format!("winget install --id Test.{id} -e")),
        }
    }

    #[test]
    fn exit_codes_are_classified() {
        let winget = "winget install --id X -e";
        assert_eq!(classify_install_exit(winget, Some(0)), Ok(InstallResult::Installed));
        assert_eq!(classify_install_exit("scoop install x", Some(0)), Ok(InstallResult::Installed));
        for code in [UPDATE_NOT_APPLICABLE, PACKAGE_ALREADY_INSTALLED] {
            assert_eq!(classify_install_exit(winget, Some(code)), Ok(InstallResult::AlreadyInstalled));
            assert_eq!(
                classify_install_exit(&format!("  {winget}"), Some(code)),
                Ok(InstallResult::AlreadyInstalled)
            );
            // Only winget gives these codes that meaning.
            assert!(classify_install_exit("choco install x -y", Some(code)).is_err());
        }
        let err = classify_install_exit(winget, Some(1)).expect_err("plain failure");
        assert_eq!(err, "exited with code 1 (0x00000001)");
        // Any other winget error stays a failure.
        let err = classify_install_exit(winget, Some(0x8A15_0014_u32.cast_signed())).expect_err("winget error");
        assert!(err.contains("0x8A150014"), "{err}");
        assert!(classify_install_exit(winget, None).is_err());
    }

    #[test]
    fn install_is_only_counted_when_the_tool_is_found_afterwards() {
        let ok = |_: &str| Ok(InstallResult::Installed);
        let already = |_: &str| Ok(InstallResult::AlreadyInstalled);
        let path = PathBuf::from(r"C:\Tools\x.exe");

        // Success and found with a good version.
        assert_eq!(
            install_and_verify("i", ok, || Some(probed("x", Some(r"C:\Tools\x.exe"), true))),
            InstallVerdict::Verified { path: path.clone(), already: false }
        );
        // winget said "already installed" and the tool is there.
        assert_eq!(
            install_and_verify("i", already, || Some(probed("x", Some(r"C:\Tools\x.exe"), true))),
            InstallVerdict::Verified { path: path.clone(), already: true }
        );
        // Success, but nothing to be found afterwards: not installed.
        assert_eq!(install_and_verify("i", ok, || Some(probed("x", None, true))), InstallVerdict::NotFound);
        assert_eq!(install_and_verify("i", already, || None), InstallVerdict::NotFound);
        // Found, but still too old.
        assert_eq!(
            install_and_verify("i", ok, || Some(probed("x", Some(r"C:\Tools\x.exe"), false))),
            InstallVerdict::BelowMinimum { path }
        );
        // A failed command is reported as is, without probing.
        let mut probed_after_failure = false;
        let verdict = install_and_verify(
            "i",
            |c| Err(format!("{c}: exited with code 1")),
            || {
                probed_after_failure = true;
                None
            },
        );
        assert_eq!(verdict, InstallVerdict::Failed("i: exited with code 1".to_owned()));
        assert!(!probed_after_failure);
    }

    #[test]
    fn verdicts_land_in_the_right_outcome_list() {
        let mut outcome = SetupOutcome::default();
        let mut out = Vec::new();
        let p = PathBuf::from(r"C:\Tools\t.exe");
        let cases = [
            ("a", InstallVerdict::Verified { path: p.clone(), already: false }),
            ("b", InstallVerdict::Verified { path: p.clone(), already: true }),
            ("c", InstallVerdict::BelowMinimum { path: p }),
            ("d", InstallVerdict::NotFound),
            ("e", InstallVerdict::Failed("exited with code 5 (0x00000005)".to_owned())),
        ];
        for (id, verdict) in cases {
            record_install_verdict(&mut out, &probed(id, None, false), verdict, &mut outcome).expect("io");
        }
        assert_eq!(outcome.installed, ["a", "b"]);
        assert_eq!(outcome.unverified, ["c", "d"]);
        assert_eq!(outcome.failed, [("e".to_owned(), "exited with code 5 (0x00000005)".to_owned())]);
        assert!(outcome.skipped.is_empty() && outcome.unlocated.is_empty());
        let text = String::from_utf8(out).expect("utf8");
        assert!(text.contains(r"[OK] a tool installed; verified at C:\Tools\t.exe"), "{text}");
        assert!(text.contains("[OK] b tool was already installed"), "{text}");
        assert!(text.contains("below the minimum version 2.0.0"), "{text}");
        assert!(text.contains("no d tool executable was found"), "{text}");
        assert!(text.contains("[ERR] Failed to install e tool: exited with code 5"), "{text}");
    }

    /// The PowerShells present on this host: `pwsh` (7.x) and Windows `powershell` (5.1).
    fn powershells() -> Vec<String> {
        ["pwsh", "powershell"]
            .into_iter()
            .filter(|s| which::which(s).is_ok())
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn recipes_run_through_the_real_shells_report_the_real_exit_code() {
        if !cfg!(windows) {
            assert_eq!(execute_install_command("exit 0", "sh"), Ok(InstallResult::Installed));
            let err = execute_install_command("false || exit 7", "sh").expect_err("exit 7");
            assert!(err.contains("code 7"), "{err}");
            return;
        }
        assert_eq!(execute_install_command("exit 0", "cmd"), Ok(InstallResult::Installed));
        let err = execute_install_command("exit 3", "cmd").expect_err("exit 3");
        assert_eq!(err, "exited with code 3 (0x00000003)");

        let shells = powershells();
        assert!(!shells.is_empty(), "no PowerShell on this Windows host");
        for shell in &shells {
            let run = |cmd: &str| execute_install_command(cmd, shell);
            let code = |cmd: &str| match run(cmd) {
                Ok(InstallResult::Installed) => 0,
                Ok(InstallResult::AlreadyInstalled) => panic!("{shell}: {cmd}: not winget"),
                Err(e) => e
                    .strip_prefix("exited with code ")
                    .and_then(|rest| rest.split(' ').next())
                    .and_then(|c| c.parse::<i32>().ok())
                    .unwrap_or_else(|| panic!("{shell}: {cmd}: {e}")),
            };
            // A single native step hands back its own code, not PowerShell's flat 1.
            assert_eq!(code("cmd /c exit 0"), 0, "{shell}");
            assert_eq!(code("cmd /c exit 5"), 5, "{shell}");
            // A failing cmdlet (no native exit code) still fails.
            assert_eq!(code(r"Get-Item C:\no\such\reforge-path-42 2>$null"), 1, "{shell}");
            // Chains, as the recipes use them, evaluated left to right.
            assert_eq!(code("cmd /c exit 3 || cmd /c exit 0 && cmd /c exit 7"), 7, "{shell}");
            assert_eq!(code("cmd /c exit 3 && cmd /c exit 0"), 3, "{shell}");
            assert_eq!(code("cmd /c exit 0 || cmd /c exit 9"), 0, "{shell}");
            assert_eq!(code("cmd /c exit 0 && cmd /c exit 0 && cmd /c exit 4"), 4, "{shell}");
            // The `;` recipes (scoop bucket add ...; scoop install ...) end with the last step.
            assert_eq!(code("cmd /c exit 2; cmd /c exit 6"), 6, "{shell}");
        }
    }

    /// Run `cmd` like [`execute_install_command`] does, with `dir` first on `PATH` and as
    /// the working directory, so a fake `winget.cmd` there answers instead of winget.
    fn run_with_fake_winget(cmd: &str, shell: &str, dir: &std::path::Path) -> std::result::Result<InstallResult, String> {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let joined = std::env::join_paths(std::iter::once(dir.to_path_buf()).chain(std::env::split_paths(&path)))
            .expect("join PATH");
        let status = install_process(cmd, shell)
            .env("PATH", joined)
            .current_dir(dir)
            .stdout(std::process::Stdio::null())
            .status()
            .map_err(|e| e.to_string())?;
        classify_install_exit(cmd, status.code())
    }

    #[test]
    fn winget_already_installed_codes_survive_cmd_and_powershell() {
        if !cfg!(windows) {
            return;
        }
        let tmp = tempfile::tempdir().expect("tempdir");
        // Never the real winget: a script in a folder searched first, for a package ID
        // that does not exist anyway.
        std::fs::write(
            tmp.path().join("winget.cmd"),
            "@echo off\r\nif \"%3\"==\"Reforge.Test.Already\" exit /b -1978335189\r\nif \"%3\"==\"Reforge.Test.Present\" exit /b -1978335135\r\nif \"%3\"==\"Reforge.Test.Fresh\" exit /b 0\r\nexit /b 1\r\n",
        )
        .expect("write fake winget");
        let joined = std::env::join_paths([tmp.path().to_path_buf()]).expect("join");
        let fake = which::which_in("winget", Some(joined), tmp.path()).expect("fake winget resolves");
        assert!(fake.starts_with(tmp.path()), "{fake:?}");

        let mut shells = vec!["cmd".to_owned()];
        shells.extend(powershells());
        for shell in &shells {
            let run = |id: &str| {
                run_with_fake_winget(&format!("winget install --id {id} -e --source winget"), shell, tmp.path())
            };
            assert_eq!(run("Reforge.Test.Already"), Ok(InstallResult::AlreadyInstalled), "{shell}");
            assert_eq!(run("Reforge.Test.Present"), Ok(InstallResult::AlreadyInstalled), "{shell}");
            assert_eq!(run("Reforge.Test.Fresh"), Ok(InstallResult::Installed), "{shell}");
            assert_eq!(run("Reforge.Test.Broken"), Err("exited with code 1 (0x00000001)".to_owned()), "{shell}");
        }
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
