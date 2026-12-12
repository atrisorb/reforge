//! Interactive first-run Setup Wizard and Pipeline Preflight Dependency/Disk Gate.

pub mod preflight;

pub use preflight::{
    PreflightOutcome, PreflightPlan, PreflightToolItem, run_interactive_preflight,
};

use crate::config::{AppConfig, ConfigManager, ConfigScope, CredentialStore};
use crate::error::Result;
use crate::re::{EnvironmentProbe, ToolProbeStatus, format_mb};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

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
            format!(
                "Host: {} ({}) | Shell: {}",
                probe.os, probe.arch, probe.shell
            ),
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
                crate::re::tools::resolve_install_command(
                    &tool.id,
                    &probe.os,
                    &probe.package_managers,
                )
            });

            // Asking winget takes a second or two: say so instead of pausing silently.
            let ask_winget = tool.installed_path.is_none()
                && live_cmd
                    .as_deref()
                    .is_some_and(|c| winget_package_id(c).is_some());
            if ask_winget {
                writeln!(
                    stdout,
                    "  Checking : whether winget already lists this package..."
                )?;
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
                    let prompt =
                        format!("  Install {}? [y] yes / [n] no / [q] quit setup: ", tool.id);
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
        writeln!(
            stdout,
            "  Installed and verified : {}",
            list(&outcome.installed)
        )?;
        writeln!(
            stdout,
            "  Ran but not verified   : {}",
            list(&outcome.unverified)
        )?;
        writeln!(
            stdout,
            "  Listed but not located : {}",
            list(&outcome.unlocated)
        )?;
        writeln!(stdout, "  Failed                 : {}", list(&failed))?;
        writeln!(
            stdout,
            "  Skipped                : {}",
            outcome.skipped.len()
        )?;
    }

    // Refresh credential discovery so keys/dotenv/Registry entries added right before
    // setup are reflected immediately.
    let fresh_store = Arc::new(CredentialStore::discover(
        Some(cwd),
        &cfg_mgr.project_dir,
        &cfg_mgr.user_dir,
    ));
    cfg.attach_credential_store(fresh_store);

    // Quick LLM provider discovery & interactive selection
    run_provider_setup_section(&mut reader, &mut stdout, cfg, &cfg_mgr.user_dir)?;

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

/// Inspect discovered LLM credentials across process env, `.env` files, and Windows
/// Registry, display a safe redacted summary, and let the user select an active provider.
pub(crate) fn run_provider_setup_section(
    reader: &mut dyn BufRead,
    out: &mut dyn Write,
    cfg: &mut AppConfig,
    user_dir: &Path,
) -> io::Result<()> {
    writeln!(
        out,
        "\n------------------------------------------------------------------"
    )?;
    writeln!(out, "  LLM Provider & Credential Discovery")?;

    if let Some(ref store) = cfg.credential_store {
        let dotenvs = store.loaded_dotenv_paths();
        if !dotenvs.is_empty() {
            let joined = dotenvs
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(out, "  Loaded .env   : {joined}")?;
        }
    }
    if let Some(ref auto) = cfg.auto_selected_provider {
        writeln!(out, "  Auto-detected : {}", auto.summary())?;
    }

    let detected_ids: Vec<(String, String, String)> = cfg
        .detected_cloud_providers()
        .into_iter()
        .map(|(p, _)| (p.id.clone(), p.default_model.clone(), p.auth_status_label()))
        .collect();

    writeln!(
        out,
        "  Active LLM    : {} (model: {})",
        cfg.active_provider,
        cfg.current_model()
    )?;
    if let Some(prov) = cfg.current_provider() {
        writeln!(out, "  Auth status   : {}", prov.auth_status_label())?;
    }

    if detected_ids.is_empty() {
        writeln!(
            out,
            "\n  No cloud LLM API keys were detected in process env, .env files, or OS env."
        )?;
        writeln!(
            out,
            "  Supported env vars (incl. aliases): OPENAI_API_KEY, ANTHROPIC_API_KEY/CLAUDE_API_KEY,"
        )?;
        writeln!(
            out,
            "    GEMINI_API_KEY/GOOGLE_API_KEY, OPENROUTER_API_KEY, DEEPSEEK_API_KEY, XAI_API_KEY/GROK_API_KEY."
        )?;
        writeln!(
            out,
            "  You can place keys in ./.env, .reforge/.env, or {}",
            user_dir.join(".env").display()
        )?;
        writeln!(
            out,
            "  Local Ollama/LM Studio require no API key; press F3 (or /settings) anytime."
        )?;
        return Ok(());
    }

    writeln!(
        out,
        "\n  Detected ready cloud provider(s) ({}):",
        detected_ids.len()
    )?;
    for (idx, (id, model, status)) in detected_ids.iter().enumerate() {
        let marker = if *id == cfg.active_provider { "*" } else { " " };
        writeln!(
            out,
            "   {marker}[{}] {:<12} ({}) — {}",
            idx + 1,
            id,
            model,
            status
        )?;
    }

    let active_missing = cfg
        .current_provider()
        .is_some_and(|p| !p.is_local() && p.resolve_api_key_detailed().is_none());

    if active_missing {
        let default_id = &detected_ids[0].0;
        let prompt = format!(
            "  Switch active provider? [Enter={default_id}] / [1-{}] / [k] keep '{}': ",
            detected_ids.len(),
            cfg.active_provider
        );
        if let Some(chosen) = ask_provider_choice(reader, out, &prompt, &detected_ids, true)? {
            cfg.active_provider = chosen;
            cfg.active_model = None;
            cfg.auto_selected_provider = None;
            writeln!(
                out,
                "  -> Active provider set to '{}' (model: {}).",
                cfg.active_provider,
                cfg.current_model()
            )?;
        }
    } else if detected_ids.len() > 1 {
        let prompt = format!(
            "  Keep '{}' or switch? [Enter=keep] / [1-{}] / provider id: ",
            cfg.active_provider,
            detected_ids.len()
        );
        if let Some(chosen) = ask_provider_choice(reader, out, &prompt, &detected_ids, false)? {
            cfg.active_provider = chosen;
            cfg.active_model = None;
            cfg.auto_selected_provider = None;
            writeln!(
                out,
                "  -> Active provider set to '{}' (model: {}).",
                cfg.active_provider,
                cfg.current_model()
            )?;
        }
    }

    writeln!(
        out,
        "  Tip: Press F3 (or /settings) anytime inside Reforge TUI to edit providers or scope."
    )?;
    Ok(())
}

fn ask_provider_choice(
    reader: &mut dyn BufRead,
    out: &mut dyn Write,
    prompt: &str,
    detected: &[(String, String, String)],
    enter_picks_first: bool,
) -> io::Result<Option<String>> {
    loop {
        write!(out, "{prompt}")?;
        out.flush()?;
        let mut line = String::new();
        let bytes = reader.read_line(&mut line)?;
        if bytes == 0 {
            return Ok(None);
        }
        let ans = line.trim();
        if ans.is_empty() {
            return Ok(if enter_picks_first {
                detected.first().map(|(id, _, _)| id.clone())
            } else {
                None
            });
        }
        if ans.eq_ignore_ascii_case("k") || ans.eq_ignore_ascii_case("keep") {
            return Ok(None);
        }
        if let Ok(num) = ans.parse::<usize>()
            && (1..=detected.len()).contains(&num)
        {
            return Ok(Some(detected[num - 1].0.clone()));
        }
        if let Some((id, _, _)) = detected
            .iter()
            .find(|(id, _, _)| id.eq_ignore_ascii_case(ans))
        {
            return Ok(Some(id.clone()));
        }
        writeln!(
            out,
            "  Please enter a number 1-{}, a provider id, 'k' to keep current, or Enter.",
            detected.len()
        )?;
    }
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
            let how = if already {
                "was already installed"
            } else {
                "installed"
            };
            writeln!(
                out,
                "  [OK] {} {how}; verified at {}",
                tool.name,
                path.display()
            )?;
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
        Some(c) => Err(format!(
            "exited with code {c} (0x{:08X})",
            c.cast_unsigned()
        )),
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
        assert_eq!(
            classify_install_exit(winget, Some(0)),
            Ok(InstallResult::Installed)
        );
        assert_eq!(
            classify_install_exit("scoop install x", Some(0)),
            Ok(InstallResult::Installed)
        );
        for code in [UPDATE_NOT_APPLICABLE, PACKAGE_ALREADY_INSTALLED] {
            assert_eq!(
                classify_install_exit(winget, Some(code)),
                Ok(InstallResult::AlreadyInstalled)
            );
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
        let err = classify_install_exit(winget, Some(0x8A15_0014_u32.cast_signed()))
            .expect_err("winget error");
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
            InstallVerdict::Verified {
                path: path.clone(),
                already: false
            }
        );
        // winget said "already installed" and the tool is there.
        assert_eq!(
            install_and_verify("i", already, || Some(probed(
                "x",
                Some(r"C:\Tools\x.exe"),
                true
            ))),
            InstallVerdict::Verified {
                path: path.clone(),
                already: true
            }
        );
        // Success, but nothing to be found afterwards: not installed.
        assert_eq!(
            install_and_verify("i", ok, || Some(probed("x", None, true))),
            InstallVerdict::NotFound
        );
        assert_eq!(
            install_and_verify("i", already, || None),
            InstallVerdict::NotFound
        );
        // Found, but still too old.
        assert_eq!(
            install_and_verify("i", ok, || Some(probed(
                "x",
                Some(r"C:\Tools\x.exe"),
                false
            ))),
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
        assert_eq!(
            verdict,
            InstallVerdict::Failed("i: exited with code 1".to_owned())
        );
        assert!(!probed_after_failure);
    }

    #[test]
    fn verdicts_land_in_the_right_outcome_list() {
        let mut outcome = SetupOutcome::default();
        let mut out = Vec::new();
        let p = PathBuf::from(r"C:\Tools\t.exe");
        let cases = [
            (
                "a",
                InstallVerdict::Verified {
                    path: p.clone(),
                    already: false,
                },
            ),
            (
                "b",
                InstallVerdict::Verified {
                    path: p.clone(),
                    already: true,
                },
            ),
            ("c", InstallVerdict::BelowMinimum { path: p }),
            ("d", InstallVerdict::NotFound),
            (
                "e",
                InstallVerdict::Failed("exited with code 5 (0x00000005)".to_owned()),
            ),
        ];
        for (id, verdict) in cases {
            record_install_verdict(&mut out, &probed(id, None, false), verdict, &mut outcome)
                .expect("io");
        }
        assert_eq!(outcome.installed, ["a", "b"]);
        assert_eq!(outcome.unverified, ["c", "d"]);
        assert_eq!(
            outcome.failed,
            [("e".to_owned(), "exited with code 5 (0x00000005)".to_owned())]
        );
        assert!(outcome.skipped.is_empty() && outcome.unlocated.is_empty());
        let text = String::from_utf8(out).expect("utf8");
        assert!(
            text.contains(r"[OK] a tool installed; verified at C:\Tools\t.exe"),
            "{text}"
        );
        assert!(text.contains("[OK] b tool was already installed"), "{text}");
        assert!(text.contains("below the minimum version 2.0.0"), "{text}");
        assert!(text.contains("no d tool executable was found"), "{text}");
        assert!(
            text.contains("[ERR] Failed to install e tool: exited with code 5"),
            "{text}"
        );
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
            assert_eq!(
                execute_install_command("exit 0", "sh"),
                Ok(InstallResult::Installed)
            );
            let err = execute_install_command("false || exit 7", "sh").expect_err("exit 7");
            assert!(err.contains("code 7"), "{err}");
            return;
        }
        assert_eq!(
            execute_install_command("exit 0", "cmd"),
            Ok(InstallResult::Installed)
        );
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
            assert_eq!(
                code(r"Get-Item C:\no\such\reforge-path-42 2>$null"),
                1,
                "{shell}"
            );
            // Chains, as the recipes use them, evaluated left to right.
            assert_eq!(
                code("cmd /c exit 3 || cmd /c exit 0 && cmd /c exit 7"),
                7,
                "{shell}"
            );
            assert_eq!(code("cmd /c exit 3 && cmd /c exit 0"), 3, "{shell}");
            assert_eq!(code("cmd /c exit 0 || cmd /c exit 9"), 0, "{shell}");
            assert_eq!(
                code("cmd /c exit 0 && cmd /c exit 0 && cmd /c exit 4"),
                4,
                "{shell}"
            );
            // The `;` recipes (scoop bucket add ...; scoop install ...) end with the last step.
            assert_eq!(code("cmd /c exit 2; cmd /c exit 6"), 6, "{shell}");
        }
    }

    /// Run `cmd` like [`execute_install_command`] does, with `dir` first on `PATH` and as
    /// the working directory, so a fake `winget.cmd` there answers instead of winget.
    fn run_with_fake_winget(
        cmd: &str,
        shell: &str,
        dir: &std::path::Path,
    ) -> std::result::Result<InstallResult, String> {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let joined = std::env::join_paths(
            std::iter::once(dir.to_path_buf()).chain(std::env::split_paths(&path)),
        )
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
        let fake =
            which::which_in("winget", Some(joined), tmp.path()).expect("fake winget resolves");
        assert!(fake.starts_with(tmp.path()), "{fake:?}");

        let mut shells = vec!["cmd".to_owned()];
        shells.extend(powershells());
        for shell in &shells {
            let run = |id: &str| {
                run_with_fake_winget(
                    &format!("winget install --id {id} -e --source winget"),
                    shell,
                    tmp.path(),
                )
            };
            assert_eq!(
                run("Reforge.Test.Already"),
                Ok(InstallResult::AlreadyInstalled),
                "{shell}"
            );
            assert_eq!(
                run("Reforge.Test.Present"),
                Ok(InstallResult::AlreadyInstalled),
                "{shell}"
            );
            assert_eq!(
                run("Reforge.Test.Fresh"),
                Ok(InstallResult::Installed),
                "{shell}"
            );
            assert_eq!(
                run("Reforge.Test.Broken"),
                Err("exited with code 1 (0x00000001)".to_owned()),
                "{shell}"
            );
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
        assert_eq!(
            String::from_utf8_lossy(&out)
                .matches("Please answer")
                .count(),
            2
        );

        let mut empty = io::Cursor::new(Vec::new());
        let choice = ask_install_choice(&mut empty, &mut Vec::new(), "? ").expect("io");
        assert_eq!(choice, InstallChoice::Quit);
    }

    #[test]
    fn provider_setup_section_switches_on_enter_when_active_missing() {
        let mut cfg = AppConfig::default();
        let store = Arc::new(CredentialStore::from_synthetic(
            vec![(
                "GOOGLE_API_KEY".to_owned(),
                "AIzaSySetupTest123456".to_owned(),
            )],
            vec![],
            vec![],
            vec![],
        ));
        cfg.attach_credential_store(store);
        assert_eq!(cfg.active_provider, "openai");

        let mut input = io::Cursor::new(b"\n".to_vec());
        let mut out = Vec::new();
        run_provider_setup_section(&mut input, &mut out, &mut cfg, Path::new("/tmp/reforge"))
            .expect("io");

        assert_eq!(cfg.active_provider, "gemini");
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("GOOGLE_API_KEY [alias, env]"));
        assert!(text.contains("Active provider set to 'gemini'"));
    }

    #[test]
    fn provider_setup_section_allows_selecting_among_multiple_detected() {
        let mut cfg = AppConfig::default();
        let store = Arc::new(CredentialStore::from_synthetic(
            vec![
                (
                    "OPENAI_API_KEY".to_owned(),
                    "sk-openai-setup-123456".to_owned(),
                ),
                (
                    "ANTHROPIC_API_KEY".to_owned(),
                    "sk-ant-setup-123456".to_owned(),
                ),
            ],
            vec![],
            vec![],
            vec![],
        ));
        cfg.attach_credential_store(store);

        let mut input = io::Cursor::new(b"2\n".to_vec());
        let mut out = Vec::new();
        run_provider_setup_section(&mut input, &mut out, &mut cfg, Path::new("/tmp/reforge"))
            .expect("io");

        assert_eq!(cfg.active_provider, "anthropic");
    }

    #[test]
    fn provider_setup_section_shows_guidance_when_no_keys_found() {
        let mut cfg = AppConfig::default();
        let store = Arc::new(CredentialStore::from_synthetic(
            vec![],
            vec![],
            vec![],
            vec![],
        ));
        cfg.attach_credential_store(store);

        let mut input = io::Cursor::new(Vec::new());
        let mut out = Vec::new();
        run_provider_setup_section(&mut input, &mut out, &mut cfg, Path::new("/tmp/reforge"))
            .expect("io");

        assert_eq!(cfg.active_provider, "openai");
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("No cloud LLM API keys were detected"));
        assert!(text.contains("GEMINI_API_KEY/GOOGLE_API_KEY"));
        assert!(text.contains(".env"));
    }
}
