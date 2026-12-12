//! Interactive Pipeline Preflight Gate:
//! - Verifies already-installed tools (resolving non-PATH paths + checking `semver >= min_version`)
//! - Lists **FUNDAMENTAL (REQUIRED)** tools as **LOCKED** (cannot be unchecked / not clickable)
//! - Lists **OPTIONAL** tools as interactive **multi-select** checkboxes
//! - Computes total disk space needed (with safety headroom) and lists EVERY mounted disk
//! - **Hard-blocks** installation if no disk fits or the chosen disk lacks free space,
//!   asking the user to clean space and press `[r]` to **refresh disk space live**
//!   without closing or reopening the terminal!

use super::InstallVerdict;
use crate::error::Result;
use crate::pipeline::classifier::PipelineBlueprint;
use crate::re::{DiskVolume, EnvironmentProbe, StorageSnapshot, format_mb};
use crate::theme::{ThemePalette, select_glyphs};
use crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers, read};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};
use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::Path;

/// Safety headroom added to required install space (10% + 128 MiB minimum buffer).
const SAFETY_BUFFER_MB: u64 = 128;

/// Single tool row inside the Preflight Gate.
#[derive(Debug, Clone)]
pub struct PreflightToolItem {
    pub id: String,
    pub name: String,
    pub category: String,
    pub purpose: String,
    pub fallback: String,
    pub is_visual: bool,
    /// True = fundamental for this pipeline; LOCKED (cannot be toggled off!).
    pub required: bool,
    /// True = already installed on host with `version >= min_version` (0 MB needed).
    pub already_satisfied: bool,
    /// Version / path badge.
    pub status_label: String,
    /// Estimated disk space needed if installed (0 when `already_satisfied`).
    pub needed_mb: u64,
    /// Whether selected for installation (always `true` if `required && !already_satisfied`).
    pub selected: bool,
    /// OS-tailored install command (if resolvable).
    pub install_command: Option<String>,
}

/// Complete live state of a pipeline dependency & storage preflight check.
#[derive(Debug, Clone)]
pub struct PreflightPlan {
    pub blueprint_slug: String,
    pub blueprint_name: String,
    pub items: Vec<PreflightToolItem>,
    pub storage: StorageSnapshot,
    pub selected_disk_idx: usize,
    pub focus_disks: bool,
    pub cursor_tool_idx: usize,
    pub status_banner: Option<String>,
}

/// Result returned when the Preflight Gate finishes.
#[derive(Debug, Clone)]
pub struct PreflightOutcome {
    /// True if user proceeded (either nothing needed or installations succeeded).
    pub approved: bool,
    /// Selected storage volume (used for sandbox/cache/install env hints).
    pub selected_disk: Option<DiskVolume>,
    /// Tool IDs newly installed during preflight.
    pub installed_tools: Vec<String>,
    /// Optional tool IDs explicitly left unchecked by the user (documented in `REFORGE_PIPELINE.md`).
    pub skipped_optional: BTreeSet<String>,
    /// Fresh post-install `EnvironmentProbe` with newly resolved paths & versions!
    pub refreshed_env: EnvironmentProbe,
}

impl PreflightPlan {
    /// Build a live preflight plan for `blueprint` using deep version/path probing
    /// and a fresh mounted-disk snapshot.
    #[must_use]
    pub fn build(blueprint: PipelineBlueprint, env: &EnvironmentProbe, cwd: &Path) -> Self {
        let storage = StorageSnapshot::scan_live();
        let selected_disk_idx = storage.default_index_for_path(cwd);

        let mut items = Vec::new();
        let mut seen = BTreeSet::new();

        for (&id, required) in blueprint
            .required_tools
            .iter()
            .map(|id| (id, true))
            .chain(blueprint.optional_tools.iter().map(|id| (id, false)))
        {
            if !seen.insert(id) {
                continue;
            }
            if let Some(t) = env.tool(id) {
                let satisfied = t.is_installed();
                let needed_mb = if satisfied { 0 } else { t.estimated_disk_mb };
                let status_label = if satisfied {
                    let path_hint = t
                        .installed_path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "PATH".to_owned());
                    format!("OK ({}) @ {path_hint}", t.version_badge())
                } else if t.needs_upgrade() {
                    format!("UPGRADE NEEDED ({})", t.version_badge())
                } else {
                    "NOT INSTALLED".to_owned()
                };

                items.push(PreflightToolItem {
                    id: t.id.clone(),
                    name: t.name.clone(),
                    category: t.category.clone(),
                    purpose: t.purpose.clone(),
                    fallback: t.fallback.clone(),
                    is_visual: t.is_visual,
                    required,
                    already_satisfied: satisfied,
                    status_label,
                    needed_mb,
                    // Required missing tools are LOCKED ON; optional missing tools default OFF
                    // (except recommended lightweight CLI helpers <= 150 MB).
                    selected: if satisfied {
                        false
                    } else if required {
                        true
                    } else {
                        t.recommended && t.estimated_disk_mb <= 150
                    },
                    install_command: t.install_command.clone(),
                });
            }
        }

        Self {
            blueprint_slug: blueprint.slug.to_owned(),
            blueprint_name: blueprint.display_name.to_owned(),
            items,
            storage,
            selected_disk_idx,
            focus_disks: false,
            cursor_tool_idx: 0,
            status_banner: None,
        }
    }

    /// True if ANY required OR optional tool still needs attention / user choice.
    #[must_use]
    pub fn has_missing_tools(&self) -> bool {
        self.items.iter().any(|i| !i.already_satisfied)
    }

    /// Toggle the currently focused item.
    /// **Enforces lock**: fundamental (`required`) items and already-satisfied items CANNOT be toggled!
    pub fn toggle_current_tool(&mut self) -> &'static str {
        let Some(item) = self.items.get_mut(self.cursor_tool_idx) else {
            return "No tool selected.";
        };
        if item.already_satisfied {
            return "Already installed with version >= minimum (no install needed).";
        }
        if item.required {
            item.selected = true;
            return "LOCKED: fundamental tool required by this pipeline cannot be disabled.";
        }
        item.selected = !item.selected;
        if item.selected {
            "Optional tool selected for installation."
        } else {
            "Optional tool unchecked."
        }
    }

    /// Total disk space (in MiB) required for all currently selected missing tools,
    /// including safety buffer when at least one tool will be installed.
    #[must_use]
    pub fn total_required_mb(&self) -> u64 {
        let raw: u64 = self
            .items
            .iter()
            .filter(|i| !i.already_satisfied && i.selected)
            .map(|i| i.needed_mb)
            .sum();
        if raw == 0 {
            0
        } else {
            raw.saturating_add((raw / 10).max(SAFETY_BUFFER_MB))
        }
    }

    /// Currently selected disk volume.
    #[must_use]
    pub fn selected_disk(&self) -> Option<&DiskVolume> {
        self.storage.volumes.get(self.selected_disk_idx)
    }

    /// Returns true ONLY if either 0 MB is needed OR the currently selected disk has enough free space.
    #[must_use]
    pub fn can_proceed_with_install(&self) -> bool {
        let needed = self.total_required_mb();
        if needed == 0 {
            return true;
        }
        self.selected_disk().is_some_and(|d| d.can_fit(needed))
    }

    /// Live-refresh ALL mounted disks' free space right now (without closing the terminal!).
    pub fn refresh_disks_live(&mut self) {
        let prev_mount = self.selected_disk().map(|d| d.mount_point.clone());
        self.storage = StorageSnapshot::scan_live();
        if let Some(m) = prev_mount
            && let Some(idx) = self.storage.volumes.iter().position(|v| v.mount_point == m)
        {
            self.selected_disk_idx = idx;
        } else {
            self.selected_disk_idx = self
                .selected_disk_idx
                .min(self.storage.volumes.len().saturating_sub(1));
        }
    }

    /// Return the list of missing tools the user confirmed for installation.
    #[must_use]
    pub fn tools_to_install(&self) -> Vec<&PreflightToolItem> {
        self.items
            .iter()
            .filter(|i| !i.already_satisfied && i.selected)
            .collect()
    }

    /// Return optional tools the user chose NOT to install (so `REFORGE_PIPELINE.md` records their fallbacks).
    #[must_use]
    pub fn skipped_optional_ids(&self) -> BTreeSet<String> {
        self.items
            .iter()
            .filter(|i| !i.already_satisfied && !i.required && !i.selected)
            .map(|i| i.id.clone())
            .collect()
    }
}

/// Launch the interactive Ratatui Preflight Gate (multi-select optional tools,
/// locked required tools, disk volume selector, hard space block, `[r]` live refresh),
/// execute confirmed installs, and return the fresh post-install `PreflightOutcome`.
///
/// # Errors
/// Returns an error if terminal setup or installation I/O fails.
pub fn run_interactive_preflight(
    blueprint: PipelineBlueprint,
    env: EnvironmentProbe,
    cwd: &Path,
    theme: ThemePalette,
    ascii_only: bool,
) -> Result<PreflightOutcome> {
    let mut plan = PreflightPlan::build(blueprint, &env, cwd);

    // If every required & optional tool is already satisfied (version >= min), proceed cleanly!
    if !plan.has_missing_tools() {
        return Ok(PreflightOutcome {
            approved: true,
            selected_disk: plan.selected_disk().cloned(),
            installed_tools: Vec::new(),
            skipped_optional: BTreeSet::new(),
            refreshed_env: env,
        });
    }

    // If running in non-interactive pipe/CI (not a TTY), validate space deterministically without hanging.
    if !std::io::IsTerminal::is_terminal(&io::stdin()) {
        let can_fit = plan.can_proceed_with_install();
        return Ok(PreflightOutcome {
            approved: can_fit && plan.tools_to_install().is_empty(),
            selected_disk: plan.selected_disk().cloned(),
            installed_tools: Vec::new(),
            skipped_optional: plan.skipped_optional_ids(),
            refreshed_env: env,
        });
    }

    let glyphs = select_glyphs(ascii_only, true);
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let mut needs_redraw = true;
    let user_confirmed: bool = loop {
        if needs_redraw {
            terminal.draw(|f| draw_preflight_ui(f, &plan, theme, glyphs))?;
            needs_redraw = false;
        }

        match read()? {
            Event::Resize(_, _) => {
                needs_redraw = true;
            }
            Event::Key(key) if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) => {
                needs_redraw = true;
                if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                    break false;
                }
                match key.code {
                    KeyCode::Esc | KeyCode::Char('q') => break false,
                    KeyCode::Tab => {
                        plan.focus_disks = !plan.focus_disks;
                        plan.status_banner = None;
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        if plan.focus_disks {
                            plan.selected_disk_idx = plan.selected_disk_idx.saturating_sub(1);
                        } else {
                            plan.cursor_tool_idx = plan.cursor_tool_idx.saturating_sub(1);
                        }
                        plan.status_banner = None;
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        if plan.focus_disks {
                            if !plan.storage.volumes.is_empty() {
                                plan.selected_disk_idx = (plan.selected_disk_idx + 1)
                                    .min(plan.storage.volumes.len() - 1);
                            }
                        } else if !plan.items.is_empty() {
                            plan.cursor_tool_idx =
                                (plan.cursor_tool_idx + 1).min(plan.items.len() - 1);
                        }
                        plan.status_banner = None;
                    }
                    KeyCode::Char(' ') => {
                        if !plan.focus_disks {
                            let msg = plan.toggle_current_tool();
                            plan.status_banner = Some(msg.to_owned());
                        }
                    }
                    KeyCode::Char('r') | KeyCode::Char('R') => {
                        plan.refresh_disks_live();
                        let avail = plan
                            .selected_disk()
                            .map_or_else(|| "n/a".to_owned(), |d| format_mb(d.available_mb));
                        plan.status_banner = Some(format!(
                            "Live disk check refreshed! Selected volume now has {avail} free."
                        ));
                    }
                    KeyCode::Enter => {
                        if plan.can_proceed_with_install() {
                            break true;
                        }
                        let needed = format_mb(plan.total_required_mb());
                        let disk_name = plan.selected_disk().map_or("none", |d| d.name.as_str());
                        let avail = plan.selected_disk().map_or(0, |d| d.available_mb);
                        plan.status_banner = Some(format!(
                            "BLOCKED: Need {needed}, but {disk_name} only has {} free! Clean disk space or select another disk (Tab), then press [r] to re-check live.",
                            format_mb(avail)
                        ));
                    }
                    _ => {
                        needs_redraw = false;
                    }
                }
            }
            _ => {}
        }
    };

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    if !user_confirmed {
        return Ok(PreflightOutcome {
            approved: false,
            selected_disk: plan.selected_disk().cloned(),
            installed_tools: Vec::new(),
            skipped_optional: plan.skipped_optional_ids(),
            refreshed_env: env,
        });
    }

    // Execute confirmed installations transparently with live terminal output!
    let to_install: Vec<PreflightToolItem> = plan.tools_to_install().into_iter().cloned().collect();
    let mut installed_tools = Vec::new();
    if !to_install.is_empty() {
        let mut out = io::stdout();
        writeln!(
            out,
            "\n=== Reforge Preflight Installer ({} tool(s)) ===",
            to_install.len()
        )?;
        if let Some(vol) = plan.selected_disk() {
            writeln!(
                out,
                "Target storage volume: {} ({} free)",
                vol.mount_point.display(),
                format_mb(vol.available_mb)
            )?;
        }
        installed_tools = install_confirmed_tools(
            &mut out,
            &to_install,
            &env.os,
            |cmd| super::execute_install_command(cmd, &env.shell),
            |id| env.reprobe_tool(id),
        )?;
    }

    // Re-scan environment deeply so newly installed binaries & versions are resolved immediately!
    let refreshed_env = EnvironmentProbe::scan_deep(cwd.to_path_buf());

    Ok(PreflightOutcome {
        approved: true,
        selected_disk: plan.selected_disk().cloned(),
        installed_tools,
        skipped_optional: plan.skipped_optional_ids(),
        refreshed_env,
    })
}

fn draw_preflight_ui(
    frame: &mut ratatui::Frame<'_>,
    plan: &PreflightPlan,
    theme: ThemePalette,
    glyphs: crate::theme::GlyphSet,
) {
    let root = frame.area();
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Min(8),
            Constraint::Length(5),
            Constraint::Length(2),
        ])
        .split(root);

    let needed_mb = plan.total_required_mb();
    let any_fits = plan.storage.any_volume_fits(needed_mb);
    let selected_fits = plan.can_proceed_with_install();

    let header_lines = vec![
        Line::from(Span::styled(
            format!(
                " Pipeline Preflight Gate — {} ({}) ",
                plan.blueprint_name, plan.blueprint_slug
            ),
            theme.title(),
        )),
        Line::from(vec![
            Span::styled(" Space Required (incl. buffer): ", theme.muted_style()),
            Span::styled(
                format_mb(needed_mb),
                Style::default()
                    .fg(if selected_fits {
                        theme.success
                    } else {
                        theme.danger
                    })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("  |  Selected Volume: ", theme.muted_style()),
            Span::styled(
                plan.selected_disk().map_or_else(
                    || "none".to_owned(),
                    |d| format!("{} ({})", d.name, d.display_space()),
                ),
                Style::default().fg(if selected_fits {
                    theme.accent
                } else {
                    theme.danger
                }),
            ),
        ]),
    ];
    frame.render_widget(
        Paragraph::new(header_lines).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(theme.border_active()),
        ),
        layout[0],
    );

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
        .split(layout[1]);

    // Left: Tools multi-select list (LOCKED required vs toggleable optional)
    let tool_items: Vec<ListItem<'_>> = plan
        .items
        .iter()
        .enumerate()
        .map(|(idx, item)| {
            let (box_txt, box_color) = if item.already_satisfied {
                (format!(" {} ", glyphs.ok), theme.success)
            } else if item.required {
                ("[LOCKED]".to_owned(), theme.warning)
            } else if item.selected {
                ("[x OPT ]".to_owned(), theme.accent)
            } else {
                ("[  OPT ]".to_owned(), theme.muted)
            };
            let vis = if item.is_visual { "GUI" } else { "CLI" };
            let sz = if item.already_satisfied {
                "0 MB".to_owned()
            } else {
                format_mb(item.needed_mb)
            };
            let line = Line::from(vec![
                Span::styled(
                    format!(" {box_txt:<8} "),
                    Style::default().fg(box_color).add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!("{:<24} ", item.name), theme.text()),
                Span::styled(format!("[{vis}] {:>8}  ", sz), theme.muted_style()),
                Span::styled(
                    item.status_label.clone(),
                    Style::default().fg(if item.already_satisfied {
                        theme.success
                    } else {
                        theme.info
                    }),
                ),
            ]);
            let mut li = ListItem::new(line);
            if !plan.focus_disks && idx == plan.cursor_tool_idx {
                li = li.style(theme.selected());
            }
            li
        })
        .collect();

    frame.render_widget(
        List::new(tool_items).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(if !plan.focus_disks {
                    theme.border_active()
                } else {
                    theme.border_inactive()
                })
                .title(" Toolchain (Fundamental = LOCKED | Optional = Space to toggle) "),
        ),
        cols[0],
    );

    // Right: Mounted disks selector
    let disk_items: Vec<ListItem<'_>> = plan
        .storage
        .volumes
        .iter()
        .enumerate()
        .map(|(idx, vol)| {
            let fits = vol.can_fit(needed_mb);
            let badge = if fits { "FITS" } else { "FULL" };
            let marker = if idx == plan.selected_disk_idx {
                ">"
            } else {
                " "
            };
            let line = Line::from(vec![
                Span::styled(format!(" {marker} "), Style::default().fg(theme.accent)),
                Span::styled(
                    format!("[{badge}] "),
                    Style::default()
                        .fg(if fits { theme.success } else { theme.danger })
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("{} — {}", vol.name, vol.display_space()),
                    theme.text(),
                ),
            ]);
            let mut li = ListItem::new(line);
            if plan.focus_disks && idx == plan.selected_disk_idx {
                li = li.style(theme.selected());
            }
            li
        })
        .collect();

    frame.render_widget(
        List::new(disk_items).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(if plan.focus_disks {
                    theme.border_active()
                } else {
                    theme.border_inactive()
                })
                .title(" Mounted Disks (Tab: focus | r: live refresh) "),
        ),
        cols[1],
    );

    // Bottom detail & space guard banner
    let banner_line = if !any_fits {
        Line::from(Span::styled(
            format!(
                "BLOCKED: No mounted disk has {} free! Clean disk space now, then press [r] to verify LIVE without closing this terminal.",
                format_mb(needed_mb)
            ),
            Style::default()
                .fg(theme.danger)
                .add_modifier(Modifier::BOLD),
        ))
    } else if !selected_fits {
        Line::from(Span::styled(
            format!(
                "BLOCKED: Selected disk lacks {} free. Switch disk (Tab + Up/Down) OR free space and press [r] to refresh LIVE.",
                format_mb(needed_mb)
            ),
            Style::default()
                .fg(theme.danger)
                .add_modifier(Modifier::BOLD),
        ))
    } else if let Some(ref msg) = plan.status_banner {
        Line::from(Span::styled(
            msg.clone(),
            Style::default().fg(theme.warning),
        ))
    } else if let Some(item) = plan.items.get(plan.cursor_tool_idx) {
        Line::from(format!(
            "{} — {} | Fallback: {}",
            item.name, item.purpose, item.fallback
        ))
    } else {
        Line::from("Ready to proceed.")
    };

    frame.render_widget(
        Paragraph::new(banner_line)
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(if selected_fits {
                        theme.border_inactive()
                    } else {
                        Style::default().fg(theme.danger)
                    })
                    .title(" Details & Storage Verification "),
            ),
        layout[2],
    );

    let proceed_label = if selected_fits {
        "Enter: Install Selected & Start Pipeline"
    } else {
        "Enter: [DISABLED - FREE SPACE FIRST]"
    };
    let footer = Paragraph::new(format!(
        " Up/Down: Navigate | Space: Toggle Optional | Tab: Switch Disks | r: Live Disk Refresh | {proceed_label} | q/Esc: Cancel"
    ))
    .style(theme.muted_style());
    frame.render_widget(footer, layout[3]);
}

/// Install every confirmed tool with `run`, verify each one with `reprobe` (by tool ID)
/// and return the IDs that are installed and new enough afterwards.
fn install_confirmed_tools(
    out: &mut impl Write,
    to_install: &[PreflightToolItem],
    os: &str,
    mut run: impl FnMut(&str) -> std::result::Result<super::InstallResult, String>,
    mut reprobe: impl FnMut(&str) -> Option<crate::re::ToolProbeStatus>,
) -> io::Result<Vec<String>> {
    let mut installed_tools = Vec::new();
    for item in to_install {
        let Some(cmd) = &item.install_command else {
            writeln!(
                out,
                "\n-> [MANUAL] {} has no automatic package-manager recipe on {os}. Fallback: {}",
                item.name, item.fallback
            )?;
            continue;
        };
        writeln!(
            out,
            "\n-> Installing {} ({})...",
            item.name,
            format_mb(item.needed_mb)
        )?;
        writeln!(out, "   Command: {cmd}")?;
        out.flush()?;
        match super::install_and_verify(cmd, &mut run, || reprobe(&item.id)) {
            InstallVerdict::Verified { path, .. } => {
                writeln!(
                    out,
                    "   [OK] {} installed and verified at {}.",
                    item.name,
                    path.display()
                )?;
                installed_tools.push(item.id.clone());
            }
            InstallVerdict::BelowMinimum { path } => {
                writeln!(
                    out,
                    "   [WARN] The command finished, but {} at {} is still below the minimum version (fallback: {}).",
                    item.name,
                    path.display(),
                    item.fallback
                )?;
            }
            InstallVerdict::NotFound => {
                writeln!(
                    out,
                    "   [WARN] The command finished, but {} was not found afterwards (fallback: {}).",
                    item.name, item.fallback
                )?;
            }
            InstallVerdict::Failed(err) => {
                writeln!(
                    out,
                    "   [WARN] Installation command failed for {} ({err}; fallback: {}).",
                    item.name, item.fallback
                )?;
            }
        }
    }
    out.flush()?;
    Ok(installed_tools)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::classifier::PipelineKind;
    use tempfile::tempdir;

    #[test]
    fn required_tools_are_locked_and_space_gate_blocks_when_full() {
        let dir = tempdir().expect("tempdir");
        let env = EnvironmentProbe::scan(dir.path().to_path_buf());
        let mut plan = PreflightPlan::build(PipelineKind::GodotGame.blueprint(), &env, dir.path());

        // Force a missing required tool (`gdre-tools`) to test lock and storage block deterministically
        if let Some(req) = plan.items.iter_mut().find(|i| i.required) {
            req.already_satisfied = false;
            req.selected = true;
            req.needed_mb = 500;
            let idx = plan.items.iter().position(|i| i.required).expect("req idx");
            plan.cursor_tool_idx = idx;
            let msg = plan.toggle_current_tool();
            assert!(msg.contains("LOCKED"));
            assert!(
                plan.items[idx].selected,
                "required tool must stay locked selected"
            );
        }

        // Simulate a disk with only 100 MB free -> MUST block installation!
        plan.storage = StorageSnapshot {
            volumes: vec![DiskVolume {
                name: "TestDisk".to_owned(),
                mount_point: dir.path().to_path_buf(),
                file_system: "NTFS".to_owned(),
                total_mb: 10_000,
                available_mb: 100,
                is_removable: false,
            }],
        };
        plan.selected_disk_idx = 0;
        assert!(!plan.can_proceed_with_install());

        // Simulate user freeing disk space -> live check now unlocks proceed!
        plan.storage.volumes[0].available_mb = 5_000;
        assert!(plan.can_proceed_with_install());
    }

    fn item(id: &str, cmd: Option<&str>) -> PreflightToolItem {
        PreflightToolItem {
            id: id.to_owned(),
            name: format!("{id}-name"),
            category: "test".to_owned(),
            purpose: String::new(),
            fallback: format!("{id}-fallback"),
            is_visual: false,
            required: true,
            already_satisfied: false,
            status_label: "NOT INSTALLED".to_owned(),
            needed_mb: 10,
            selected: true,
            install_command: cmd.map(ToOwned::to_owned),
        }
    }

    fn found(id: &str, satisfied: bool) -> crate::re::ToolProbeStatus {
        crate::re::ToolProbeStatus {
            id: id.to_owned(),
            name: id.to_owned(),
            category: String::new(),
            purpose: String::new(),
            fallback: String::new(),
            recommended: false,
            estimated_disk_mb: 0,
            is_visual: false,
            min_version: Some("2.0.0".to_owned()),
            installed_path: Some(std::path::PathBuf::from(format!("/opt/{id}/bin/{id}"))),
            installed_version: Some(if satisfied { "2.1.0" } else { "1.0.0" }.to_owned()),
            version_satisfied: satisfied,
            install_command: None,
        }
    }

    #[test]
    fn preflight_counts_only_tools_found_after_their_install() {
        use super::super::InstallResult;
        let items = [
            item("ok", Some("install ok")),
            item("already", Some("winget install --id Already -e")),
            item("vanished", Some("install vanished")),
            item("old", Some("install old")),
            item("broken", Some("install broken")),
            item("manual", None),
        ];
        let mut ran = Vec::new();
        let mut reprobed = Vec::new();
        let mut out = Vec::new();
        let installed = install_confirmed_tools(
            &mut out,
            &items,
            "linux",
            |cmd| {
                ran.push(cmd.to_owned());
                match cmd {
                    "install broken" => Err("exited with code 2 (0x00000002)".to_owned()),
                    c if c.starts_with("winget") => Ok(InstallResult::AlreadyInstalled),
                    _ => Ok(InstallResult::Installed),
                }
            },
            |id| {
                reprobed.push(id.to_owned());
                match id {
                    "ok" | "already" => Some(found(id, true)),
                    "old" => Some(found(id, false)),
                    _ => None,
                }
            },
        )
        .expect("io");

        assert_eq!(installed, ["ok", "already"]);
        // Every recipe ran once; the manual tool has none.
        assert_eq!(ran.len(), 5);
        // Only tools whose command succeeded are looked for again.
        assert_eq!(reprobed, ["ok", "already", "vanished", "old"]);
        let text = String::from_utf8(out).expect("utf8");
        assert!(
            text.contains("[OK] ok-name installed and verified at /opt/ok/bin/ok."),
            "{text}"
        );
        assert!(
            text.contains("vanished-name was not found afterwards (fallback: vanished-fallback)"),
            "{text}"
        );
        assert!(
            text.contains("old-name at /opt/old/bin/old is still below the minimum version"),
            "{text}"
        );
        assert!(
            text.contains("Installation command failed for broken-name (exited with code 2"),
            "{text}"
        );
        assert!(
            text.contains("[MANUAL] manual-name has no automatic package-manager recipe on linux"),
            "{text}"
        );
    }

    #[test]
    fn preflight_verifies_a_real_command_against_a_real_probe() {
        // A harmless command that succeeds, then a real re-probe of a catalog tool that is
        // certainly present (cargo runs these tests): counted as installed.
        let env = EnvironmentProbe::scan(std::env::current_dir().expect("cwd"));
        let shell = if cfg!(windows) { "cmd" } else { "sh" };
        let mut out = Vec::new();
        let installed = install_confirmed_tools(
            &mut out,
            &[item("cargo", Some("exit 0")), item("cargo", Some("exit 9"))],
            &env.os,
            |cmd| super::super::execute_install_command(cmd, shell),
            |id| env.reprobe_tool(id),
        )
        .expect("io");
        assert_eq!(installed, ["cargo"], "{}", String::from_utf8_lossy(&out));
        assert!(String::from_utf8_lossy(&out).contains("exited with code 9"));
    }
}
