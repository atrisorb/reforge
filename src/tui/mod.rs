//! Interactive full-screen TUI runner, keyboard/mouse dispatch, and slash-command router.

pub mod markdown;
pub mod render;
pub mod state;

use crate::agent::{AgentEvent, ApprovalResponse};
use crate::awareness::format_awareness_summary;
use crate::config::{
    AppConfig, ConfigManager, ConfigScope, ProviderConfig, ProviderProtocol, SecurityProfile,
};
use crate::connectors::{ConnectorRegistry, ConversionAction, normalize_slug};
use crate::error::Result;
use crate::re::{EnvironmentProbe, SandboxManager, triage_file};
use crate::session::ChatMessage;
use crate::theme::{next_theme_id, select_glyphs};
use crate::tui::render::{build_settings_rows, draw};
use crate::tui::state::{
    ActiveTab, CommandPalette, GitSubView, InputModal, LiveToolEntry, PromptPurpose,
    SettingsCategory, TuiApp,
};
use crossterm::event::{
    DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture, Event,
    EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent,
    MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use futures::StreamExt;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Returns `true` only for `Press` and `Repeat` key events.
///
/// On Windows ConPTY / Windows Terminal, `crossterm` emits BOTH `Press` and
/// `Release` events for every keystroke; ignoring `Release` prevents arrows,
/// toggles, and navigation keys from moving 2 steps at a time.
#[must_use]
pub const fn is_actionable_key_event(key: KeyEvent) -> bool {
    matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat)
}

/// RAII guard ensuring terminal modes are cleanly restored even on early return or panic.
struct TerminalCleanupGuard {
    mouse_enabled: bool,
}

impl Drop for TerminalCleanupGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut out = io::stdout();
        let _ = execute!(out, DisableBracketedPaste);
        if self.mouse_enabled {
            let _ = execute!(out, DisableMouseCapture);
        }
        let _ = execute!(out, LeaveAlternateScreen);
    }
}

/// Launch the interactive TUI loop. Returns `true` if the user requested to
/// launch the interactive one-by-one Setup Wizard after leaving alternate screen.
///
/// # Errors
/// Returns an error on terminal setup/restore or I/O failures.
pub async fn run_tui(
    cwd: PathBuf,
    cfg_mgr: ConfigManager,
    cfg: AppConfig,
    env: EnvironmentProbe,
    sandbox: SandboxManager,
    registry: ConnectorRegistry,
) -> Result<(bool, ConfigManager, AppConfig)> {
    let mut app = TuiApp::new(cwd, cfg_mgr, cfg, env, sandbox, registry);
    let mouse_enabled = app.cfg.ui.mouse_enabled;

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableBracketedPaste)?;
    if mouse_enabled {
        execute!(stdout, EnableMouseCapture)?;
    }
    let _cleanup_guard = TerminalCleanupGuard { mouse_enabled };

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let (agent_tx, mut agent_rx) = mpsc::unbounded_channel::<AgentEvent>();
    let (ui_note_tx, mut ui_note_rx) = mpsc::unbounded_channel::<String>();
    let mut term_events = EventStream::new();
    let mut tick = tokio::time::interval(Duration::from_millis(120));
    let mut needs_redraw = true;

    let loop_result: Result<()> = loop {
        if needs_redraw {
            terminal.draw(|f| draw(f, &mut app))?;
            needs_redraw = false;
        }

        if app.should_quit {
            break Ok(());
        }

        tokio::select! {
            _ = tick.tick() => {
                if app.is_busy {
                    app.spinner_tick = app.spinner_tick.wrapping_add(1);
                    needs_redraw = true;
                }
                if app.toast_ticks > 0 {
                    app.toast_ticks -= 1;
                    if app.toast_ticks == 0 {
                        app.status_toast = None;
                        needs_redraw = true;
                    }
                }
            }
            Some(note) = ui_note_rx.recv() => {
                app.notify(note);
                needs_redraw = true;
            }
            Some(ev) = agent_rx.recv() => {
                handle_agent_event(&mut app, ev);
                needs_redraw = true;
            }
            maybe_ev = term_events.next() => {
                match maybe_ev {
                    Some(Ok(Event::Key(key))) => {
                        // CRITICAL (Windows): Ignore KeyEventKind::Release so every arrow / key
                        // moves strictly 1 step instead of 2!
                        if is_actionable_key_event(key) {
                            handle_key_event(&mut app, key, &agent_tx, &ui_note_tx);
                            needs_redraw = true;
                        }
                    }
                    Some(Ok(Event::Paste(text))) => {
                        handle_paste_event(&mut app, &text);
                        needs_redraw = true;
                    }
                    Some(Ok(Event::Mouse(mouse))) if app.cfg.ui.mouse_enabled => {
                        if matches!(
                            mouse.kind,
                            MouseEventKind::ScrollUp
                                | MouseEventKind::ScrollDown
                                | MouseEventKind::Down(MouseButton::Left)
                        ) {
                            handle_mouse_event(&mut app, mouse);
                            needs_redraw = true;
                        }
                    }
                    Some(Ok(Event::Resize(_, _))) => {
                        needs_redraw = true;
                    }
                    Some(Err(e)) => break Err(e.into()),
                    None => break Ok(()),
                    _ => {}
                }
            }
        }
    };

    let save_result = app.session_store.save(&app.session);
    let _ = terminal.show_cursor();
    drop(terminal);
    drop(_cleanup_guard);

    loop_result?;
    save_result?;
    Ok((app.launch_setup_after_exit, app.cfg_mgr, app.cfg))
}

fn handle_paste_event(app: &mut TuiApp, text: &str) {
    if text.is_empty() {
        return;
    }
    if let Some(ref mut modal) = app.input_modal {
        modal.insert_str(text);
        return;
    }
    if let Some(ref mut pal) = app.command_palette {
        let clean: String = text.chars().filter(|c| !c.is_control()).collect();
        pal.query.push_str(&clean);
        pal.selected_idx = 0;
        return;
    }
    if app.active_tab == ActiveTab::Connectors && app.connector_filter_active {
        let clean: String = text.chars().filter(|c| !c.is_control()).collect();
        app.connector_filter.push_str(&clean);
        app.connector_idx = 0;
        return;
    }
    if app.active_tab == ActiveTab::Environment && app.env_filter_active {
        let clean: String = text.chars().filter(|c| !c.is_control()).collect();
        app.env_filter.push_str(&clean);
        app.env_tool_idx = 0;
        return;
    }
    if app.active_tab == ActiveTab::Chat && !app.is_busy {
        app.input_insert_str(text);
    }
}

fn handle_agent_event(app: &mut TuiApp, ev: AgentEvent) {
    match ev {
        AgentEvent::ThinkingDelta(chunk) => {
            app.streaming_thinking.push_str(&chunk);
            app.auto_scroll = true;
        }
        AgentEvent::TextDelta(chunk) => {
            app.streaming_text.push_str(&chunk);
            app.auto_scroll = true;
        }
        AgentEvent::ToolStarted { name, args_summary } => {
            app.live_tools.push(LiveToolEntry {
                name,
                summary: args_summary,
                finished: false,
                ok: true,
            });
            app.auto_scroll = true;
        }
        AgentEvent::ApprovalNeeded(req) => {
            app.pending_approval = Some(req);
        }
        AgentEvent::ToolFinished { name, ok, preview } => {
            if let Some(entry) = app
                .live_tools
                .iter_mut()
                .rev()
                .find(|t| t.name == name && !t.finished)
            {
                entry.finished = true;
                entry.ok = ok;
                entry.summary = preview;
            }
        }
        AgentEvent::SecurityAlert {
            source,
            risk,
            summary,
        } => {
            app.session.push_message(ChatMessage::system(format!(
                "[SECURITY ALERT — {} in `{source}`] {summary}",
                risk.label()
            )));
            app.notify(format!(
                "SECURITY ALERT [{}]: {source} — taint interlock active!",
                risk.label()
            ));
            app.auto_scroll = true;
        }
        AgentEvent::UsageUpdated(usage) => {
            app.session.usage = usage;
        }
        AgentEvent::Notice(msg) => {
            app.notify(msg);
        }
        AgentEvent::TurnComplete(updated_session) => {
            app.session = *updated_session;
            app.is_busy = false;
            app.cancel_token = None;
            app.streaming_text.clear();
            app.streaming_thinking.clear();
            app.live_tools.clear();
            app.persist_session();
            app.refresh_git();
            app.auto_scroll = true;
        }
        AgentEvent::Error(err) => {
            app.is_busy = false;
            app.cancel_token = None;
            app.streaming_text.clear();
            app.streaming_thinking.clear();
            app.live_tools.clear();
            app.session
                .push_message(ChatMessage::system(format!("Error: {err}")));
            app.notify(format!("Agent error: {err}"));
        }
    }
}

fn handle_key_event(
    app: &mut TuiApp,
    key: KeyEvent,
    agent_tx: &mpsc::UnboundedSender<AgentEvent>,
    ui_note_tx: &mpsc::UnboundedSender<String>,
) {
    // 1. Highest priority: Approval modal
    if app.pending_approval.is_some() {
        match key.code {
            KeyCode::Char('y') | KeyCode::Char('Y') => {
                if let Some(req) = app.pending_approval.take() {
                    let _ = req.responder.send(ApprovalResponse::AllowOnce);
                    app.notify("Approved tool execution once.");
                }
            }
            KeyCode::Char('a') | KeyCode::Char('A') => {
                if let Some(req) = app.pending_approval.take() {
                    let _ = req.responder.send(ApprovalResponse::AllowPattern);
                    app.notify("Approved tool pattern for this session.");
                }
            }
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                if let Some(req) = app.pending_approval.take() {
                    let _ = req.responder.send(ApprovalResponse::Deny);
                    app.notify("Denied tool execution.");
                }
            }
            _ => {}
        }
        return;
    }

    // 2. Modal text input dialog
    if app.input_modal.is_some() {
        handle_input_modal_key(app, key);
        return;
    }

    // 2b. Interactive Command Palette (Ctrl+P)
    if app.command_palette.is_some() {
        handle_command_palette_key(app, key, agent_tx);
        return;
    }

    // 2c. Pixel-Perfect Logo Showcase Overlay (/logo)
    if app.show_logo_overlay {
        if matches!(key.code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q')) {
            app.show_logo_overlay = false;
        }
        return;
    }

    // 3. Help overlay (scrollable)
    if app.show_help_overlay {
        match key.code {
            KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => {
                app.show_help_overlay = false;
                app.help_scroll = 0;
            }
            KeyCode::Char('h') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                app.show_help_overlay = false;
                app.help_scroll = 0;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                app.help_scroll = app.help_scroll.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                app.help_scroll = app.help_scroll.saturating_add(1);
            }
            KeyCode::PageUp => {
                app.help_scroll = app.help_scroll.saturating_sub(8);
            }
            KeyCode::PageDown => {
                app.help_scroll = app.help_scroll.saturating_add(8);
            }
            _ => {}
        }
        return;
    }

    // 4. Global shortcuts
    if key.modifiers.contains(KeyModifiers::CONTROL) {
        match key.code {
            KeyCode::Char('q') | KeyCode::Char('c') => {
                if app.is_busy {
                    if let Some(ref cancel) = app.cancel_token {
                        cancel.cancel();
                        app.notify("Cancelling agent turn…");
                    } else {
                        app.notify("Wait for the current operation to finish.");
                    }
                } else {
                    app.should_quit = true;
                }
                return;
            }
            KeyCode::Char('p') => {
                app.command_palette = Some(CommandPalette::default());
                return;
            }
            KeyCode::Char('k') => {
                app.active_tab = ActiveTab::Connectors;
                return;
            }
            KeyCode::Char('o') => {
                app.active_tab = ActiveTab::Settings;
                return;
            }
            KeyCode::Char('e') if app.active_tab != ActiveTab::Chat => {
                app.active_tab = ActiveTab::Environment;
                return;
            }
            KeyCode::Char('s') => {
                app.sessions_cache = app.session_store.list();
                app.active_tab = ActiveTab::Sessions;
                return;
            }
            KeyCode::Char('g') => {
                app.refresh_git();
                app.active_tab = ActiveTab::Git;
                return;
            }
            KeyCode::Char('t') => {
                let next = next_theme_id(&app.cfg.ui.theme);
                app.cfg.ui.theme = next.to_owned();
                app.notify(format!(
                    "Switched theme to '{next}' (save in Settings F3 -> u/p)."
                ));
                return;
            }
            KeyCode::Char('h') => {
                app.show_help_overlay = true;
                app.help_scroll = 0;
                return;
            }
            KeyCode::Char('n') => {
                app.start_new_session();
                app.active_tab = ActiveTab::Chat;
                return;
            }
            _ => {}
        }
    }

    match key.code {
        KeyCode::F(1) => {
            app.active_tab = ActiveTab::Chat;
            return;
        }
        KeyCode::F(2) => {
            app.active_tab = ActiveTab::Connectors;
            return;
        }
        KeyCode::F(3) => {
            app.active_tab = ActiveTab::Settings;
            return;
        }
        KeyCode::F(4) => {
            app.active_tab = ActiveTab::Environment;
            return;
        }
        KeyCode::F(5) => {
            app.sessions_cache = app.session_store.list();
            app.active_tab = ActiveTab::Sessions;
            return;
        }
        KeyCode::F(6) => {
            app.refresh_git();
            app.active_tab = ActiveTab::Git;
            return;
        }
        KeyCode::Esc if app.is_busy => {
            if let Some(ref cancel) = app.cancel_token {
                cancel.cancel();
                app.notify("Cancelling agent turn…");
            } else {
                app.notify("Wait for the current operation to finish.");
            }
            return;
        }
        _ => {}
    }

    // 5. Per-tab keyboard handlers
    match app.active_tab {
        ActiveTab::Chat => handle_chat_key(app, key, agent_tx),
        ActiveTab::Connectors => handle_connectors_key(app, key),
        ActiveTab::Settings => handle_settings_key(app, key, ui_note_tx),
        ActiveTab::Environment => handle_environment_key(app, key),
        ActiveTab::Sessions => handle_sessions_key(app, key),
        ActiveTab::Git => handle_git_key(app, key, agent_tx),
    }
}

fn handle_mouse_event(app: &mut TuiApp, mouse: MouseEvent) {
    // Scroll wheel adapts to active overlay or active tab
    match mouse.kind {
        MouseEventKind::ScrollUp => {
            if app.show_help_overlay {
                app.help_scroll = app.help_scroll.saturating_sub(3);
                return;
            }
            if let Some(ref mut pal) = app.command_palette {
                pal.selected_idx = pal.selected_idx.saturating_sub(1);
                return;
            }
            match app.active_tab {
                ActiveTab::Chat => {
                    app.auto_scroll = false;
                    app.chat_scroll = app.chat_scroll.saturating_sub(3);
                }
                ActiveTab::Connectors => {
                    app.connector_idx = app.connector_idx.saturating_sub(1);
                }
                ActiveTab::Settings => {
                    app.settings_idx = app.settings_idx.saturating_sub(1);
                }
                ActiveTab::Environment => {
                    app.env_tool_idx = app.env_tool_idx.saturating_sub(1);
                }
                ActiveTab::Sessions => {
                    app.session_list_idx = app.session_list_idx.saturating_sub(1);
                }
                ActiveTab::Git => {
                    let list = app.hitboxes.list_inner;
                    if mouse.column >= list.x && mouse.column < list.x + list.width {
                        app.git_item_idx = app.git_item_idx.saturating_sub(1);
                        app.reload_selected_git_diff();
                    } else {
                        app.git_diff_scroll = app.git_diff_scroll.saturating_sub(4);
                    }
                }
            }
        }
        MouseEventKind::ScrollDown => {
            if app.show_help_overlay {
                app.help_scroll = app.help_scroll.saturating_add(3);
                return;
            }
            if app.command_palette.is_some() {
                let len = app.filtered_palette_actions().len();
                if let Some(ref mut pal) = app.command_palette
                    && len > 0
                {
                    pal.selected_idx = (pal.selected_idx + 1).min(len - 1);
                }
                return;
            }
            match app.active_tab {
                ActiveTab::Chat => {
                    let next = app.chat_scroll.saturating_add(3);
                    if next >= app.chat_max_scroll {
                        app.chat_scroll = app.chat_max_scroll;
                        app.auto_scroll = true;
                    } else {
                        app.chat_scroll = next;
                    }
                }
                ActiveTab::Connectors => {
                    let len = app.filtered_connectors().len();
                    if len > 0 {
                        app.connector_idx = (app.connector_idx + 1).min(len - 1);
                    }
                }
                ActiveTab::Settings => {
                    let glyphs = select_glyphs(app.cfg.ui.ascii_only, app.cfg.ui.reduced_motion);
                    let len = build_settings_rows(app, glyphs).len();
                    if len > 0 {
                        app.settings_idx = (app.settings_idx + 1).min(len - 1);
                    }
                }
                ActiveTab::Environment => {
                    let len = app.filtered_env_tools().len();
                    if len > 0 {
                        app.env_tool_idx = (app.env_tool_idx + 1).min(len - 1);
                    }
                }
                ActiveTab::Sessions => {
                    let len = app.sessions_cache.len();
                    if len > 0 {
                        app.session_list_idx = (app.session_list_idx + 1).min(len - 1);
                    }
                }
                ActiveTab::Git => {
                    let list = app.hitboxes.list_inner;
                    if mouse.column >= list.x && mouse.column < list.x + list.width {
                        let len = app.git_active_list_len();
                        if len > 0 {
                            app.git_item_idx = (app.git_item_idx + 1).min(len - 1);
                            app.reload_selected_git_diff();
                        }
                    } else {
                        app.git_diff_scroll = app
                            .git_diff_scroll
                            .saturating_add(4)
                            .min(app.git_diff_max_scroll);
                    }
                }
            }
        }
        MouseEventKind::Down(MouseButton::Left) => {
            if app.pending_approval.is_some()
                || app.input_modal.is_some()
                || app.command_palette.is_some()
            {
                return;
            }
            if app.show_help_overlay {
                app.show_help_overlay = false;
                return;
            }
            if app.show_logo_overlay {
                app.show_logo_overlay = false;
                return;
            }

            let col = mouse.column;
            let row = mouse.row;

            // Click on top tab bar switches tabs using exact dynamic rendered tab hitboxes
            let hdr = app.hitboxes.header;
            if row >= hdr.y && row < hdr.y + hdr.height && hdr.width > 0 {
                if let Some((tab, _, _)) = app
                    .hitboxes
                    .tab_rects
                    .iter()
                    .find(|&&(_, x0, x1)| col >= x0 && col < x1)
                    .copied()
                {
                    if tab == ActiveTab::Sessions {
                        app.sessions_cache = app.session_store.list();
                    } else if tab == ActiveTab::Git {
                        app.refresh_git();
                    }
                    app.active_tab = tab;
                }
                return;
            }

            // Click inside primary list/table area selects (or toggles connector switch)
            let list = app.hitboxes.list_inner;
            if col >= list.x
                && col < list.x + list.width
                && row >= list.y
                && row < list.y + list.height
            {
                let rel_row = (row - list.y) as usize;
                match app.active_tab {
                    ActiveTab::Connectors => {
                        let offset = app.connector_list_state.offset();
                        let target = offset + rel_row;
                        let filtered_ids: Vec<String> = app
                            .filtered_connectors()
                            .into_iter()
                            .map(|c| c.id.clone())
                            .collect();
                        if let Some(id) = filtered_ids.get(target).cloned() {
                            let clicked_switch = col.saturating_sub(list.x) <= 9;
                            if clicked_switch || app.connector_idx == target {
                                let on = app.session.toggle_connector(&id);
                                app.persist_session();
                                app.notify(format!(
                                    "Connector '{id}' turned {} live.",
                                    if on { "ON" } else { "OFF" }
                                ));
                            }
                            app.connector_idx = target;
                        }
                    }
                    ActiveTab::Settings => {
                        let offset = app.settings_list_state.offset();
                        let target = offset + rel_row;
                        let glyphs =
                            select_glyphs(app.cfg.ui.ascii_only, app.cfg.ui.reduced_motion);
                        let len = build_settings_rows(app, glyphs).len();
                        if target < len {
                            if app.settings_idx == target {
                                activate_setting_row(app);
                            } else {
                                app.settings_idx = target;
                            }
                        }
                    }
                    ActiveTab::Environment => {
                        // Account for 1-row table header inside list_inner
                        if rel_row >= 1 {
                            let offset = app.env_table_state.offset();
                            let target = offset + (rel_row - 1);
                            let len = app.filtered_env_tools().len();
                            if target < len {
                                app.env_tool_idx = target;
                            }
                        }
                    }
                    ActiveTab::Sessions => {
                        let offset = app.session_list_state.offset();
                        let target = offset + rel_row;
                        if target < app.sessions_cache.len() {
                            app.session_list_idx = target;
                        }
                    }
                    ActiveTab::Git => {
                        let offset = app.git_list_state.offset();
                        let target = offset + rel_row;
                        if target < app.git_active_list_len() {
                            app.git_item_idx = target;
                            app.reload_selected_git_diff();
                        }
                    }
                    ActiveTab::Chat => {}
                }
            }
        }
        _ => {}
    }
}

fn handle_command_palette_key(
    app: &mut TuiApp,
    key: KeyEvent,
    agent_tx: &mpsc::UnboundedSender<AgentEvent>,
) {
    let matches = app.filtered_palette_actions();
    let count = matches.len();
    match key.code {
        KeyCode::Esc => {
            app.command_palette = None;
        }
        KeyCode::Up => {
            if let Some(ref mut pal) = app.command_palette {
                pal.selected_idx = pal.selected_idx.saturating_sub(1);
            }
        }
        KeyCode::Down => {
            if let Some(ref mut pal) = app.command_palette
                && count > 0
            {
                pal.selected_idx = (pal.selected_idx + 1).min(count - 1);
            }
        }
        KeyCode::Backspace => {
            if let Some(ref mut pal) = app.command_palette {
                pal.query.pop();
                pal.selected_idx = 0;
            }
        }
        KeyCode::Char(c) => {
            if let Some(ref mut pal) = app.command_palette {
                pal.query.push(c);
                pal.selected_idx = 0;
            }
        }
        KeyCode::Enter => {
            let selected = app
                .command_palette
                .as_ref()
                .and_then(|p| matches.get(p.selected_idx).copied());
            app.command_palette = None;
            if let Some(action) = selected {
                match action.slash_cmd {
                    "/env-tab" => app.active_tab = ActiveTab::Environment,
                    "/sessions-tab" => {
                        app.sessions_cache = app.session_store.list();
                        app.active_tab = ActiveTab::Sessions;
                    }
                    "/import-modal" => {
                        app.input_modal = Some(InputModal::new(
                            "Import Foreign Skill / MCP / Plugin",
                            "Path to SKILL.md, mcp_config.json, plugin dir, or .md rules:",
                            "",
                            PromptPurpose::ImportConnector {
                                scope: app.connector_import_scope,
                            },
                        ));
                    }
                    cmd => execute_slash_command(app, cmd, agent_tx),
                }
            }
        }
        _ => {}
    }
}

fn handle_chat_key(app: &mut TuiApp, key: KeyEvent, agent_tx: &mpsc::UnboundedSender<AgentEvent>) {
    // Ctrl editing shortcuts inside chat prompt
    if key.modifiers.contains(KeyModifiers::CONTROL) {
        match key.code {
            KeyCode::Char('a') => {
                app.input_move_home();
                return;
            }
            KeyCode::Char('e') => {
                app.input_move_end();
                return;
            }
            KeyCode::Char('w') => {
                app.input_delete_word();
                return;
            }
            KeyCode::Char('u') => {
                app.input_clear();
                return;
            }
            _ => {}
        }
    }

    let ac_matches = app.slash_autocomplete_matches();
    let ac_active = !ac_matches.is_empty();

    match key.code {
        KeyCode::PageUp => {
            app.auto_scroll = false;
            app.chat_scroll = app.chat_scroll.saturating_sub(8);
        }
        KeyCode::PageDown => {
            let next = app.chat_scroll.saturating_add(8);
            if next >= app.chat_max_scroll {
                app.chat_scroll = app.chat_max_scroll;
                app.auto_scroll = true;
            } else {
                app.chat_scroll = next;
            }
        }
        KeyCode::End if app.input.is_empty() => {
            app.auto_scroll = true;
        }
        KeyCode::Home => app.input_move_home(),
        KeyCode::End => app.input_move_end(),
        KeyCode::Left => app.input_move_left(),
        KeyCode::Right => app.input_move_right(),
        KeyCode::Delete => app.input_delete(),
        KeyCode::Tab if ac_active => {
            let idx = app.autocomplete_idx.min(ac_matches.len() - 1);
            let cmd = ac_matches[idx].0;
            let first_word = cmd.split_whitespace().next().unwrap_or(cmd);
            app.set_input(format!("{first_word} "));
        }
        KeyCode::BackTab if ac_active => {
            app.autocomplete_idx = if app.autocomplete_idx == 0 {
                ac_matches.len() - 1
            } else {
                app.autocomplete_idx - 1
            };
        }
        KeyCode::Up if ac_active => {
            app.autocomplete_idx = app.autocomplete_idx.saturating_sub(1);
        }
        KeyCode::Down if ac_active => {
            app.autocomplete_idx = (app.autocomplete_idx + 1).min(ac_matches.len() - 1);
        }
        KeyCode::Up => {
            if !app.input_history.is_empty() {
                let next_idx = match app.history_idx {
                    None => app.input_history.len() - 1,
                    Some(i) => i.saturating_sub(1),
                };
                app.history_idx = Some(next_idx);
                let val = app.input_history[next_idx].clone();
                app.set_input(val);
            }
        }
        KeyCode::Down => {
            if let Some(i) = app.history_idx {
                if i + 1 < app.input_history.len() {
                    app.history_idx = Some(i + 1);
                    let val = app.input_history[i + 1].clone();
                    app.set_input(val);
                } else {
                    app.history_idx = None;
                    app.input_clear();
                }
            }
        }
        KeyCode::Backspace => app.input_backspace(),
        KeyCode::Enter
            if key.modifiers.contains(KeyModifiers::SHIFT)
                || key.modifiers.contains(KeyModifiers::ALT) =>
        {
            app.input_insert_char('\n');
        }
        KeyCode::Char(c) => app.input_insert_char(c),
        KeyCode::Enter if !app.is_busy => {
            // If autocomplete is highlighted on a partial slash command, accept & run if parameterless
            let raw_text = app.input.trim().to_owned();
            if raw_text.is_empty() {
                return;
            }
            let text = if ac_active
                && let Some((cmd, _)) = ac_matches.get(app.autocomplete_idx)
                && !raw_text.contains(' ')
            {
                let first_word = cmd.split_whitespace().next().unwrap_or(cmd);
                if raw_text != first_word && cmd.contains('<') {
                    // Command needs arguments -> autocomplete into input box instead of failing
                    app.set_input(format!("{first_word} "));
                    return;
                }
                first_word.to_owned()
            } else {
                raw_text
            };

            app.input_history.push(text.clone());
            app.history_idx = None;
            app.input_clear();

            if text.starts_with('/') {
                execute_slash_command(app, &text, agent_tx);
            } else {
                submit_user_prompt(app, text, agent_tx);
            }
        }
        _ => {}
    }
}

fn execute_slash_command(
    app: &mut TuiApp,
    raw: &str,
    agent_tx: &mpsc::UnboundedSender<AgentEvent>,
) {
    let mut parts = raw.splitn(2, char::is_whitespace);
    let cmd = parts.next().unwrap_or("").to_ascii_lowercase();
    let arg = parts.next().unwrap_or("").trim();

    match cmd.as_str() {
        "/help" => {
            app.show_help_overlay = true;
            app.help_scroll = 0;
        }
        "/logo" => {
            app.show_logo_overlay = true;
        }
        "/connectors" => app.active_tab = ActiveTab::Connectors,
        "/settings" => app.active_tab = ActiveTab::Settings,
        "/env" => {
            let summary = format_awareness_summary(
                &app.cfg,
                &app.env,
                &app.sandbox,
                &app.registry,
                &app.session,
            );
            app.session.push_message(ChatMessage::system(summary));
            app.auto_scroll = true;
        }
        "/git" => {
            handle_git_slash_command(app, arg, agent_tx);
        }
        "/diff" => {
            handle_diff_slash_command(app, arg);
        }
        "/commit" => {
            handle_commit_slash_command(app, arg, agent_tx);
        }
        "/review" => {
            handle_review_slash_command(app, arg, agent_tx);
        }
        "/blame" => {
            handle_blame_slash_command(app, arg);
        }
        "/theme" => {
            let target = if arg.is_empty() {
                next_theme_id(&app.cfg.ui.theme).to_owned()
            } else {
                arg.to_owned()
            };
            app.cfg.ui.theme = target.clone();
            app.notify(format!("Theme set to '{target}'."));
        }
        "/profile" => {
            let next = match arg.to_ascii_lowercase().as_str() {
                "read-only" | "readonly" => SecurityProfile::ReadOnly,
                "assisted" => SecurityProfile::Assisted,
                "autonomous" | "auto" => SecurityProfile::Autonomous,
                "" => app.session.security_profile.next(),
                other => {
                    app.notify(format!(
                        "Unknown profile '{other}'. Use read-only | assisted | autonomous."
                    ));
                    return;
                }
            };
            app.session.security_profile = next;
            app.cfg.agent.security_profile = next;
            app.notify(format!("Security profile switched to {}.", next.label()));
        }
        "/provider" => {
            if arg.is_empty() {
                let ids: Vec<String> = app
                    .cfg
                    .providers
                    .values()
                    .map(|p| {
                        let ready = !p.needs_api_key();
                        if ready {
                            format!("*{}", p.id)
                        } else {
                            p.id.clone()
                        }
                    })
                    .collect();
                app.notify(format!("Providers (*ready): {}", ids.join(", ")));
            } else if app.cfg.providers.contains_key(arg) {
                app.cfg.active_provider = arg.to_owned();
                app.cfg.active_model = None;
                app.cfg.auto_selected_provider = None;
                app.session.provider_id = arg.to_owned();
                app.session.model = app.cfg.current_model();
                app.notify(format!(
                    "Switched provider to '{}' (model: {}).",
                    arg, app.session.model
                ));
            } else {
                app.notify(format!("Unknown provider '{arg}'. Open F3 to configure."));
            }
        }
        "/model" => {
            if arg.is_empty() {
                app.notify(format!("Active model: {}", app.session.model));
            } else {
                app.cfg.active_model = Some(arg.to_owned());
                app.session.model = arg.to_owned();
                app.notify(format!("Active model switched to '{arg}'."));
            }
        }
        "/triage" => {
            if arg.is_empty() {
                app.input_modal = Some(InputModal::new(
                    "Quick Native RE Triage",
                    "Enter path to binary/APK/ASAR/WASM/SQLite/PCAP/firmware file:",
                    "",
                    PromptPurpose::QuickTriage,
                ));
            } else {
                run_quick_triage_into_chat(app, Path::new(arg));
            }
        }
        "/pipeline" => {
            if arg.is_empty() {
                app.notify("Usage: /pipeline <file-dir-or-url> (auto-classifies across 14 archetypes + generates REFORGE_PIPELINE.md)");
            } else {
                let target = arg.to_owned();
                let cls = crate::pipeline::classify_target_deterministic(&target, &app.cwd);
                let bp = cls.kind.blueprint();
                let store =
                    crate::pipeline::PipelineStore::new(app.cfg_mgr.project_dir.join("pipelines"));
                let opts = crate::pipeline::PipelineOptions {
                    kind: cls.kind,
                    target: target.clone(),
                    goal: format!("Reverse engineer {target} and synthesize clean-room spec"),
                    mode: crate::pipeline::PipelineMode::CleanRoom,
                    target_stack: bp.default_stack.to_owned(),
                    through: crate::pipeline::PipelineStage::Verify,
                    use_playwright: cls.kind == crate::pipeline::PipelineKind::WebApplication,
                    enable_network_enrichment: true,
                    offline_deterministic_only: true,
                };
                let mut run = store.create_run(&opts);
                let cfg = app.cfg.clone();
                let env = app.env.clone();
                let sandbox = app.sandbox.clone();
                let registry = app.registry.clone();
                let proj_dir = app.cfg_mgr.project_dir.clone();
                let mut sess = app.session.clone();
                let tx = agent_tx.clone();
                app.is_busy = true;
                app.notify(format!(
                    "Running `{}` pipeline ({:?}) for {target}...",
                    bp.slug, cls.confidence
                ));
                tokio::spawn(async move {
                    let _ = crate::pipeline::write_pipeline_handbook(
                        &mut run,
                        &proj_dir,
                        &env,
                        None,
                        &std::collections::BTreeSet::new(),
                    );
                    match crate::pipeline::execute_pipeline(
                        &store,
                        &mut run,
                        opts.through,
                        opts.enable_network_enrichment,
                        opts.offline_deterministic_only,
                        &cfg,
                        &env,
                        &sandbox,
                        &registry,
                    )
                    .await
                    {
                        Ok(()) => {
                            sess.push_message(ChatMessage::system(run.format_status()));
                            let _ = tx.send(AgentEvent::TurnComplete(Box::new(sess)));
                        }
                        Err(e) => {
                            let _ = tx.send(AgentEvent::Error(e.to_string()));
                        }
                    }
                });
            }
        }
        "/web" => {
            if arg.is_empty() {
                app.notify("Usage: /web <https://example.com>");
            } else {
                let url = arg.to_owned();
                let mut sess = app.session.clone();
                let tx = agent_tx.clone();
                app.is_busy = true;
                app.notify(format!("Running static Web RE recon on {url}..."));
                tokio::spawn(async move {
                    match crate::web::web_static_recon(&url).await {
                        Ok(rep) => {
                            sess.push_message(ChatMessage::system(rep.to_markdown()));
                            let _ = tx.send(AgentEvent::TurnComplete(Box::new(sess)));
                        }
                        Err(e) => {
                            let _ = tx.send(AgentEvent::Error(e.to_string()));
                        }
                    }
                });
            }
        }
        "/drift" => {
            let target = if arg.is_empty() {
                app.cwd.clone()
            } else {
                PathBuf::from(arg)
            };
            let mut sess = app.session.clone();
            let tx = agent_tx.clone();
            app.is_busy = true;
            app.notify(format!(
                "Running Driftwatch RE audit on {}...",
                target.display()
            ));
            tokio::spawn(async move {
                let dw = crate::integrations::DriftwatchBridge::discover();
                match dw.audit_target(&target, 15).await {
                    Ok(rep) => {
                        sess.push_message(ChatMessage::system(rep.to_markdown()));
                        let _ = tx.send(AgentEvent::TurnComplete(Box::new(sess)));
                    }
                    Err(e) => {
                        let _ = tx.send(AgentEvent::Error(e.to_string()));
                    }
                }
            });
        }
        "/docs" => {
            let mut split = arg.splitn(2, char::is_whitespace);
            let lib = split.next().unwrap_or("").trim().to_owned();
            let topic = split.next().unwrap_or("API overview").trim().to_owned();
            if lib.is_empty() {
                app.notify("Usage: /docs <library> <concept>");
            } else {
                let sb_root = app.sandbox.root().to_path_buf();
                let mut sess = app.session.clone();
                let tx = agent_tx.clone();
                app.is_busy = true;
                app.notify(format!("Querying Context7 for '{lib}' ({topic})..."));
                tokio::spawn(async move {
                    let c7 = crate::integrations::Context7Client::new(None, &sb_root);
                    match c7.resolve_and_query_re(&lib, &topic, 8000).await {
                        Ok(res) => {
                            sess.push_message(ChatMessage::system(format!(
                                "### Context7 `{}` ({})\n\n{}",
                                res.library_id,
                                if res.from_cache { "cached" } else { "live" },
                                res.content
                            )));
                            let _ = tx.send(AgentEvent::TurnComplete(Box::new(sess)));
                        }
                        Err(e) => {
                            let _ = tx.send(AgentEvent::Error(e.to_string()));
                        }
                    }
                });
            }
        }
        "/import" => {
            if arg.is_empty() {
                app.input_modal = Some(InputModal::new(
                    "Import Foreign Skill / MCP / Plugin",
                    "Path to SKILL.md, mcp_config.json, plugin dir, or .md rules:",
                    "",
                    PromptPurpose::ImportConnector {
                        scope: app.connector_import_scope,
                    },
                ));
            } else {
                run_connector_import(app, Path::new(arg), app.connector_import_scope);
            }
        }
        "/compact" => {
            let focus = (!arg.is_empty()).then_some(arg);
            let msg =
                crate::agent::compact_session_structured_with_focus(&mut app.session, 4, focus);
            app.persist_session();
            app.notify(msg);
        }
        "/pin" => match arg {
            "" | "list" => {
                if app.session.pinned_constraints.is_empty() {
                    app.notify("No pinned constraints yet. Usage: /pin <constraint> | /pin clear");
                } else {
                    let list = app
                        .session
                        .pinned_constraints
                        .iter()
                        .enumerate()
                        .map(|(i, p)| format!("{}. {p}", i + 1))
                        .collect::<Vec<_>>()
                        .join("\n");
                    app.session.push_message(ChatMessage::system(format!(
                        "### Pinned Session Constraints\n{list}"
                    )));
                    app.auto_scroll = true;
                }
            }
            "clear" => {
                app.session.pinned_constraints.clear();
                app.persist_session();
                app.notify("Cleared all pinned session constraints.");
            }
            rule => {
                app.session.pinned_constraints.push(rule.to_owned());
                app.persist_session();
                app.notify(format!(
                    "Pinned constraint #{} (preserved across /compact & /handoff).",
                    app.session.pinned_constraints.len()
                ));
            }
        },
        "/prune" => {
            let rep = crate::agent::prune_stale_tool_outputs(
                &mut app.session,
                &app.sandbox,
                app.cfg.agent.keep_recent_tool_results,
                700,
            );
            app.persist_session();
            if rep.pruned_messages == 0 {
                app.notify("No bulky stale tool outputs to prune (recent outputs kept verbatim).");
            } else {
                app.notify(format!(
                    "Pruned {} stale tool output(s) to sandbox pointers (~{} tokens reclaimed, 0 LLM cost).",
                    rep.pruned_messages, rep.estimated_tokens_saved
                ));
            }
        }
        "/hygiene" => {
            let assembly = crate::awareness::build_prompt_assembly(
                &app.cfg,
                &app.env,
                &app.sandbox,
                &app.registry,
                &app.session,
            );
            let report = crate::agent::evaluate_context_budget(
                &app.session,
                &app.cfg,
                assembly.total_bytes(),
                4_000,
            );
            let md = crate::agent::format_hygiene_report(&report, &app.session, &app.cfg);
            app.session.push_message(ChatMessage::system(md));
            app.auto_scroll = true;
        }
        "/handoff" => {
            let dest = if arg.is_empty() {
                let ts = jiff::Timestamp::now().strftime("%Y%m%d-%H%M%S");
                app.cfg_mgr.project_dir.join(format!("HANDOFF-{ts}.md"))
            } else {
                PathBuf::from(arg)
            };
            let md = crate::agent::generate_handoff_markdown(&app.session, &app.cwd);
            if let Some(parent) = dest.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = std::fs::create_dir_all(parent);
            }
            match std::fs::write(&dest, md) {
                Ok(()) => app.notify(format!("Saved Context Handoff to {}", dest.display())),
                Err(e) => app.notify(format!("Failed to write handoff: {e}")),
            }
        }
        "/defense" => match arg.to_ascii_lowercase().as_str() {
            "" | "status" => {
                let mut info = format!(
                    "### Prompt-Injection Defense & DLP Status\n- **Mode**: `{}`\n- **Secret DLP**: `{}`\n- **Session Shield**: `{}`\n- **Detections**: {} | **Redactions**: {} | **Stealth Unicode Stripped**: {}\n",
                    app.cfg.agent.prompt_injection_defense.label(),
                    app.cfg.agent.secret_redaction.label(),
                    app.session.taint.badge(),
                    app.session.taint.total_detections,
                    app.session.taint.total_redactions,
                    app.session.taint.total_invisible_stripped,
                );
                if !app.session.taint.events.is_empty() {
                    info.push_str("\n**Recent Events**:\n");
                    for ev in app.session.taint.events.iter().rev().take(8) {
                        use std::fmt::Write as _;
                        let _ = writeln!(
                            info,
                            "- [{}] `{}` ({}) — {}",
                            ev.timestamp.strftime("%H:%M:%S UTC"),
                            ev.source,
                            ev.risk.label(),
                            ev.summary
                        );
                    }
                }
                app.session.push_message(ChatMessage::system(info));
                app.auto_scroll = true;
            }
            "clear" => {
                app.session.taint.clear_active_taint();
                app.persist_session();
                app.notify(
                    "Cleared active prompt-injection taint interlock (audit log preserved).",
                );
            }
            "off" => {
                app.cfg.agent.prompt_injection_defense = crate::config::PromptDefenseMode::Off;
                app.notify("Prompt-injection defense set to OFF (not recommended for untrusted RE targets).");
            }
            "standard" => {
                app.cfg.agent.prompt_injection_defense = crate::config::PromptDefenseMode::Standard;
                app.notify("Prompt-injection defense set to STANDARD.");
            }
            "paranoid" | "strict" => {
                app.cfg.agent.prompt_injection_defense = crate::config::PromptDefenseMode::Paranoid;
                app.notify("Prompt-injection defense set to PARANOID.");
            }
            other => {
                app.notify(format!(
                        "Unknown /defense subcommand '{other}'. Use: status | clear | off | standard | paranoid"
                    ));
            }
        },
        "/export" => {
            let dest = if arg.is_empty() {
                app.cwd
                    .join(format!("reforge-report-{}.md", &app.session.id[..8]))
            } else {
                PathBuf::from(arg)
            };
            match app.session_store.export_markdown(&app.session, &dest) {
                Ok(()) => app.notify(format!("Exported Markdown RE report to {}", dest.display())),
                Err(e) => app.notify(format!("Export failed: {e}")),
            }
        }
        "/setup" => {
            app.launch_setup_after_exit = true;
            app.should_quit = true;
        }
        "/new" | "/clear" => app.start_new_session(),
        "/quit" | "/exit" => app.should_quit = true,
        _ => app.notify(format!("Unknown command '{cmd}'. Type /help for list.")),
    }
}

fn submit_user_prompt(
    app: &mut TuiApp,
    prompt: String,
    agent_tx: &mpsc::UnboundedSender<AgentEvent>,
) {
    app.session.push_message(ChatMessage::user(prompt));
    app.persist_session();

    app.is_busy = true;
    app.streaming_text.clear();
    app.streaming_thinking.clear();
    app.live_tools.clear();
    app.auto_scroll = true;

    let cancel = CancellationToken::new();
    app.cancel_token = Some(cancel.clone());

    let engine = app.engine.clone();
    let session = app.session.clone();
    let cfg = app.cfg.clone();
    let env = app.env.clone();
    let sandbox = app.sandbox.clone();
    let registry = app.registry.clone();
    let tx = agent_tx.clone();

    tokio::spawn(async move {
        if let Err(err) = engine
            .run_turn(session, &cfg, &env, &sandbox, &registry, tx.clone(), cancel)
            .await
        {
            let _ = tx.send(AgentEvent::Error(err.to_string()));
        }
    });
}

fn handle_connectors_key(app: &mut TuiApp, key: KeyEvent) {
    if app.connector_filter_active {
        match key.code {
            KeyCode::Esc => {
                app.connector_filter.clear();
                app.connector_filter_active = false;
                app.connector_idx = 0;
            }
            KeyCode::Enter => {
                app.connector_filter_active = false;
            }
            KeyCode::Backspace => {
                app.connector_filter.pop();
                app.connector_idx = 0;
            }
            KeyCode::Char(c) => {
                app.connector_filter.push(c);
                app.connector_idx = 0;
            }
            _ => {}
        }
        return;
    }

    let filtered_ids: Vec<String> = app
        .filtered_connectors()
        .into_iter()
        .map(|c| c.id.clone())
        .collect();
    let count = filtered_ids.len();

    match key.code {
        KeyCode::Char('/') => {
            app.connector_filter_active = true;
        }
        KeyCode::Esc if !app.connector_filter.is_empty() => {
            app.connector_filter.clear();
            app.connector_idx = 0;
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.connector_idx = app.connector_idx.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if count > 0 {
                app.connector_idx = (app.connector_idx + 1).min(count - 1);
            }
        }
        KeyCode::Char(' ') | KeyCode::Enter => {
            if let Some(id) = filtered_ids.get(app.connector_idx).cloned() {
                let on = app.session.toggle_connector(&id);
                app.persist_session();
                app.notify(format!(
                    "Connector '{id}' turned {} for this conversation (takes effect immediately).",
                    if on { "ON" } else { "OFF" }
                ));
            }
        }
        KeyCode::Char('s') => {
            app.connector_import_scope = match app.connector_import_scope {
                ConfigScope::User => ConfigScope::Project,
                ConfigScope::Project => ConfigScope::User,
            };
            app.notify(format!(
                "Connector import scope set to {} Scope.",
                app.connector_import_scope.label()
            ));
        }
        KeyCode::Char('i') => {
            app.input_modal = Some(InputModal::new(
                format!(
                    "Deterministic Connector Import ({} Scope)",
                    app.connector_import_scope.label()
                ),
                "Enter path to SKILL.md, MCP JSON, plugin folder, or rules file:",
                "",
                PromptPurpose::ImportConnector {
                    scope: app.connector_import_scope,
                },
            ));
        }
        KeyCode::Char('d') => {
            if let Some(id) = filtered_ids.get(app.connector_idx).cloned() {
                match app.registry.remove(&id) {
                    Ok(()) => {
                        app.session.enabled_connectors.remove(&id);
                        app.connector_idx = app.connector_idx.saturating_sub(1);
                        app.notify(format!("Removed connector '{id}'."));
                    }
                    Err(e) => app.notify(e.to_string()),
                }
            }
        }
        _ => {}
    }
}

fn handle_settings_key(
    app: &mut TuiApp,
    key: KeyEvent,
    ui_note_tx: &mpsc::UnboundedSender<String>,
) {
    let glyphs = select_glyphs(app.cfg.ui.ascii_only, app.cfg.ui.reduced_motion);
    let rows_len = build_settings_rows(app, glyphs).len();

    match key.code {
        KeyCode::Tab => {
            app.settings_cat = app.settings_cat.next();
            app.settings_idx = 0;
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.settings_idx = app.settings_idx.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if rows_len > 0 {
                app.settings_idx = (app.settings_idx + 1).min(rows_len - 1);
            }
        }
        KeyCode::Left
            if app.settings_cat == SettingsCategory::Providers && app.settings_idx == 0 =>
        {
            let len = app.cfg.providers.len();
            if len > 0 {
                app.selected_provider_idx = (app.selected_provider_idx + len - 1) % len;
            }
        }
        KeyCode::Right
            if app.settings_cat == SettingsCategory::Providers && app.settings_idx == 0 =>
        {
            let len = app.cfg.providers.len();
            if len > 0 {
                app.selected_provider_idx = (app.selected_provider_idx + 1) % len;
            }
        }
        KeyCode::Char('u') => match app.cfg_mgr.save(&app.cfg, ConfigScope::User) {
            Ok(p) => app.notify(format!(
                "Saved configuration to User Scope ({}).",
                p.display()
            )),
            Err(e) => app.notify(format!("Failed saving User config: {e}")),
        },
        KeyCode::Char('p') => match app.cfg_mgr.save(&app.cfg, ConfigScope::Project) {
            Ok(p) => app.notify(format!(
                "Saved configuration to Project Scope ({}).",
                p.display()
            )),
            Err(e) => app.notify(format!("Failed saving Project config: {e}")),
        },
        KeyCode::Char('a') if app.settings_cat == SettingsCategory::Providers => {
            app.input_modal = Some(InputModal::new(
                "Add Custom Provider",
                "Enter new provider ID slug (e.g. my-vllm, claude-proxy):",
                "",
                PromptPurpose::AddCustomProvider,
            ));
        }
        KeyCode::Char('r') if app.settings_cat == SettingsCategory::Providers => {
            let store = std::sync::Arc::new(crate::config::CredentialStore::discover(
                Some(&app.cwd),
                &app.cfg_mgr.project_dir,
                &app.cfg_mgr.user_dir,
            ));
            app.cfg.attach_credential_store(store);
            let detected: Vec<&str> = app
                .cfg
                .detected_cloud_providers()
                .into_iter()
                .map(|(p, _)| p.id.as_str())
                .collect();
            if detected.is_empty() {
                app.notify("Reloaded env/.env/Registry credentials (no cloud keys detected).");
            } else {
                app.notify(format!(
                    "Reloaded env/.env/Registry credentials — ready: {}",
                    detected.join(", ")
                ));
            }
        }
        KeyCode::Char('t') if app.settings_cat == SettingsCategory::Providers => {
            if let Some(pid) = app.focused_provider_id()
                && let Some(prov) = app.cfg.providers.get(&pid).cloned()
            {
                let llm = app.engine.llm().clone();
                let tx = ui_note_tx.clone();
                app.notify(format!("Testing connectivity to {}...", prov.name));
                tokio::spawn(async move {
                    let msg = match llm.test_connection(&prov).await {
                        Ok(ok) => ok,
                        Err(e) => format!("Connection test failed: {e}"),
                    };
                    let _ = tx.send(msg);
                });
            }
        }
        KeyCode::Enter | KeyCode::Char(' ') => activate_setting_row(app),
        _ => {}
    }
}

fn activate_setting_row(app: &mut TuiApp) {
    match app.settings_cat {
        SettingsCategory::Providers => {
            let Some(pid) = app.focused_provider_id() else {
                return;
            };
            match app.settings_idx {
                0 => {
                    app.cfg.active_provider = pid.clone();
                    app.cfg.active_model = None;
                    app.cfg.auto_selected_provider = None;
                    app.session.provider_id = pid.clone();
                    app.session.model = app.cfg.current_model();
                    app.notify(format!(
                        "Activated provider '{pid}' (model: {}).",
                        app.session.model
                    ));
                }
                1 => open_edit_modal(app, "Active Model", "active_model", app.cfg.current_model()),
                2 => {
                    let next_label = app.cfg.providers.get_mut(&pid).map(|p| {
                        p.protocol = p.protocol.next();
                        p.protocol.label()
                    });
                    if let Some(label) = next_label {
                        app.notify(format!("Protocol changed to {label}."));
                    }
                }
                3 => {
                    let cur = app
                        .cfg
                        .providers
                        .get(&pid)
                        .map(|p| p.base_url.clone())
                        .unwrap_or_default();
                    open_edit_modal(
                        app,
                        "Provider Base URL",
                        &format!("providers.{pid}.base_url"),
                        cur,
                    );
                }
                4 => {
                    let cur = app
                        .cfg
                        .providers
                        .get(&pid)
                        .map(|p| p.api_key_env.clone())
                        .unwrap_or_default();
                    open_edit_modal(
                        app,
                        "API Key Env Variable",
                        &format!("providers.{pid}.api_key_env"),
                        cur,
                    );
                }
                5 => {
                    open_edit_modal(
                        app,
                        "Inline API Key (empty clears)",
                        &format!("providers.{pid}.api_key"),
                        String::new(),
                    );
                }
                6 => {
                    let cur = app
                        .cfg
                        .providers
                        .get(&pid)
                        .map_or_else(|| "128000".to_owned(), |p| p.context_window.to_string());
                    open_edit_modal(
                        app,
                        "Context Window Tokens",
                        &format!("providers.{pid}.context_window"),
                        cur,
                    );
                }
                7 => {
                    if let Some(p) = app.cfg.providers.get_mut(&pid) {
                        p.supports_tools = !p.supports_tools;
                    }
                }
                8 => {
                    if let Some(p) = app.cfg.providers.get_mut(&pid) {
                        p.supports_streaming = !p.supports_streaming;
                    }
                }
                9 => {
                    if let Some(p) = app.cfg.providers.get_mut(&pid) {
                        p.supports_prompt_caching = !p.supports_prompt_caching;
                    }
                }
                _ => {}
            }
        }
        SettingsCategory::ThemeAndAccessibility => match app.settings_idx {
            0 => {
                app.cfg.ui.theme = next_theme_id(&app.cfg.ui.theme).to_owned();
            }
            1 => {
                app.cfg.ui.accessibility_mode = app.cfg.ui.accessibility_mode.next();
            }
            2 => app.cfg.ui.ascii_only = !app.cfg.ui.ascii_only,
            3 => app.cfg.ui.reduced_motion = !app.cfg.ui.reduced_motion,
            4 => app.cfg.ui.compact_density = !app.cfg.ui.compact_density,
            5 => app.cfg.ui.mouse_enabled = !app.cfg.ui.mouse_enabled,
            6 => app.cfg.ui.show_token_bar = !app.cfg.ui.show_token_bar,
            7 => app.cfg.ui.show_keybinds = !app.cfg.ui.show_keybinds,
            8 => app.cfg.ui.show_timestamps = !app.cfg.ui.show_timestamps,
            9 => app.cfg.ui.show_thinking = !app.cfg.ui.show_thinking,
            10 => app.cfg.ui.word_wrap = !app.cfg.ui.word_wrap,
            _ => {}
        },
        SettingsCategory::AgentAndSafety => match app.settings_idx {
            0 => {
                let next = app.session.security_profile.next();
                app.session.security_profile = next;
                app.cfg.agent.security_profile = next;
            }
            1 => app.cfg.agent.evidence_strict_mode = !app.cfg.agent.evidence_strict_mode,
            2 => app.cfg.agent.auto_sandbox_copy = !app.cfg.agent.auto_sandbox_copy,
            3 => app.cfg.agent.prompt_caching = !app.cfg.agent.prompt_caching,
            4 => app.cfg.agent.reasoning_effort = app.cfg.agent.reasoning_effort.next(),
            5 => open_edit_modal(
                app,
                "Temperature (0.0 - 2.0)",
                "agent.temperature",
                format!("{:.2}", app.cfg.agent.temperature),
            ),
            6 => open_edit_modal(
                app,
                "Max Steps Per Turn",
                "agent.max_steps_per_turn",
                app.cfg.agent.max_steps_per_turn.to_string(),
            ),
            7 => open_edit_modal(
                app,
                "Max Tool Output Bytes",
                "agent.max_tool_output_bytes",
                app.cfg.agent.max_tool_output_bytes.to_string(),
            ),
            8 => open_edit_modal(
                app,
                "Max Output Tokens",
                "agent.max_output_tokens",
                app.cfg.agent.max_output_tokens.to_string(),
            ),
            9 => open_edit_modal(
                app,
                "Auto-Compact Threshold %",
                "agent.auto_compact_threshold_pct",
                app.cfg.agent.auto_compact_threshold_pct.to_string(),
            ),
            10 => {
                app.cfg.agent.prompt_injection_defense =
                    app.cfg.agent.prompt_injection_defense.next();
            }
            11 => {
                app.cfg.agent.secret_redaction = app.cfg.agent.secret_redaction.next();
            }
            12 => {
                app.cfg.agent.auto_prune_tool_outputs = !app.cfg.agent.auto_prune_tool_outputs;
            }
            13 => {
                app.cfg.agent.duplicate_call_guard = !app.cfg.agent.duplicate_call_guard;
            }
            14 => open_edit_modal(
                app,
                "Keep Recent Tool Results (2-24)",
                "agent.keep_recent_tool_results",
                app.cfg.agent.keep_recent_tool_results.to_string(),
            ),
            _ => {}
        },
        SettingsCategory::ReAndConnectors => match app.settings_idx {
            0 => app.cfg.re.disasm_syntax = app.cfg.re.disasm_syntax.toggle(),
            1 => open_edit_modal(
                app,
                "Min String Length",
                "re.min_string_len",
                app.cfg.re.min_string_len.to_string(),
            ),
            2 => open_edit_modal(
                app,
                "Max Triage Preview Items",
                "re.max_preview_items",
                app.cfg.re.max_preview_items.to_string(),
            ),
            3 => app.cfg.re.parallel_recon = !app.cfg.re.parallel_recon,
            4 => app.cfg.connectors.auto_import_inbox = !app.cfg.connectors.auto_import_inbox,
            5 => app.cfg.connectors.dedup_strategy = app.cfg.connectors.dedup_strategy.next(),
            _ => {}
        },
    }
}

fn open_edit_modal(app: &mut TuiApp, title: &str, field_key: &str, value: String) {
    app.input_modal = Some(InputModal::new(
        format!("Edit {title}"),
        format!("Key: {field_key}"),
        value,
        PromptPurpose::EditSetting {
            field_key: field_key.to_owned(),
        },
    ));
}

fn handle_environment_key(app: &mut TuiApp, key: KeyEvent) {
    if app.env_filter_active {
        match key.code {
            KeyCode::Esc => {
                app.env_filter.clear();
                app.env_filter_active = false;
                app.env_tool_idx = 0;
            }
            KeyCode::Enter => {
                app.env_filter_active = false;
            }
            KeyCode::Backspace => {
                app.env_filter.pop();
                app.env_tool_idx = 0;
            }
            KeyCode::Char(c) => {
                app.env_filter.push(c);
                app.env_tool_idx = 0;
            }
            _ => {}
        }
        return;
    }

    let total = app.filtered_env_tools().len();
    match key.code {
        KeyCode::Char('/') => {
            app.env_filter_active = true;
        }
        KeyCode::Esc if !app.env_filter.is_empty() => {
            app.env_filter.clear();
            app.env_tool_idx = 0;
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.env_tool_idx = app.env_tool_idx.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if total > 0 {
                app.env_tool_idx = (app.env_tool_idx + 1).min(total - 1);
            }
        }
        KeyCode::Char('r') => {
            app.env = EnvironmentProbe::scan(app.cwd.clone());
            app.notify(format!(
                "Re-scanned host: {}/{} RE tools ready.",
                app.env.installed_count(),
                app.env.tools.len()
            ));
        }
        KeyCode::Char('t') => {
            app.input_modal = Some(InputModal::new(
                "Instant Native RE Triage",
                "Enter file path to triage (0 LLM tokens used):",
                "",
                PromptPurpose::QuickTriage,
            ));
        }
        KeyCode::Char('w') => {
            app.launch_setup_after_exit = true;
            app.should_quit = true;
        }
        _ => {}
    }
}

fn handle_sessions_key(app: &mut TuiApp, key: KeyEvent) {
    let total = app.sessions_cache.len();
    match key.code {
        KeyCode::Up | KeyCode::Char('k') => {
            app.session_list_idx = app.session_list_idx.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if total > 0 {
                app.session_list_idx = (app.session_list_idx + 1).min(total - 1);
            }
        }
        KeyCode::Enter => {
            if let Some(summary) = app.sessions_cache.get(app.session_list_idx).cloned() {
                if app.is_busy {
                    app.notify("Wait for the current turn to finish before switching sessions.");
                    return;
                }
                if summary.id == app.session.id {
                    app.active_tab = ActiveTab::Chat;
                    return;
                }
                if !app.persist_session() {
                    return;
                }
                match app.session_store.load(&summary.id) {
                    Ok(loaded) => {
                        app.session = loaded;
                        app.active_tab = ActiveTab::Chat;
                        app.auto_scroll = true;
                        app.notify(format!("Loaded session '{}'.", summary.title));
                    }
                    Err(e) => app.notify(format!("Failed to load session: {e}")),
                }
            }
        }
        KeyCode::Char('n') => {
            app.start_new_session();
            app.active_tab = ActiveTab::Chat;
        }
        KeyCode::Char('e') => {
            let default_path = app
                .cwd
                .join(format!("reforge-report-{}.md", &app.session.id[..8]))
                .display()
                .to_string();
            app.input_modal = Some(InputModal::new(
                "Export Session Markdown RE Report",
                "Destination file path:",
                default_path,
                PromptPurpose::ExportSession,
            ));
        }
        KeyCode::Char('d') => {
            if let Some(summary) = app.sessions_cache.get(app.session_list_idx).cloned() {
                let active = summary.id == app.session.id;
                if active && app.is_busy {
                    app.notify("Wait for the current turn to finish before deleting this session.");
                    return;
                }
                if let Err(err) = app.session_store.delete(&summary.id) {
                    app.notify(format!("Could not delete session: {err}"));
                    return;
                }
                if active {
                    app.reset_session();
                }
                app.sessions_cache.remove(app.session_list_idx);
                app.session_list_idx = app.session_list_idx.saturating_sub(1);
                app.notify(format!("Deleted session '{}'.", summary.title));
            }
        }
        _ => {}
    }
}

fn handle_input_modal_key(app: &mut TuiApp, key: KeyEvent) {
    if key.modifiers.contains(KeyModifiers::CONTROL)
        && let Some(ref mut m) = app.input_modal
    {
        match key.code {
            KeyCode::Char('a') => {
                m.move_home();
                return;
            }
            KeyCode::Char('e') => {
                m.move_end();
                return;
            }
            KeyCode::Char('u') => {
                m.clear();
                return;
            }
            _ => {}
        }
    }

    match key.code {
        KeyCode::Esc => {
            app.input_modal = None;
        }
        KeyCode::Left => {
            if let Some(ref mut m) = app.input_modal {
                m.move_left();
            }
        }
        KeyCode::Right => {
            if let Some(ref mut m) = app.input_modal {
                m.move_right();
            }
        }
        KeyCode::Home => {
            if let Some(ref mut m) = app.input_modal {
                m.move_home();
            }
        }
        KeyCode::End => {
            if let Some(ref mut m) = app.input_modal {
                m.move_end();
            }
        }
        KeyCode::Delete => {
            if let Some(ref mut m) = app.input_modal {
                m.delete();
            }
        }
        KeyCode::Backspace => {
            if let Some(ref mut m) = app.input_modal {
                m.backspace();
            }
        }
        KeyCode::Char(c) => {
            if let Some(ref mut m) = app.input_modal {
                m.insert_char(c);
            }
        }
        KeyCode::Enter => {
            let Some(modal) = app.input_modal.take() else {
                return;
            };
            let val = modal.value.trim().to_owned();
            match modal.purpose {
                PromptPurpose::ImportConnector { scope } => {
                    if !val.is_empty() {
                        run_connector_import(app, Path::new(&val), scope);
                    }
                }
                PromptPurpose::QuickTriage => {
                    if !val.is_empty() {
                        run_quick_triage_into_chat(app, Path::new(&val));
                    }
                }
                PromptPurpose::EditSetting { field_key } => {
                    match app.cfg.set_by_key(&field_key, &val) {
                        Ok(()) => {
                            if field_key == "active_model" {
                                app.session.model = app.cfg.current_model();
                            }
                            app.notify(format!(
                                "Updated '{field_key}'. Press [u] User or [p] Project to save."
                            ));
                        }
                        Err(e) => app.notify(format!("Invalid value: {e}")),
                    }
                }
                PromptPurpose::AddCustomProvider => {
                    let slug = normalize_slug(&val);
                    if !slug.is_empty() && !app.cfg.providers.contains_key(&slug) {
                        app.cfg.providers.insert(
                            slug.clone(),
                            ProviderConfig {
                                id: slug.clone(),
                                name: format!("Custom ({slug})"),
                                protocol: ProviderProtocol::OpenAiChat,
                                base_url: "http://127.0.0.1:8000/v1".to_owned(),
                                api_key_env: format!(
                                    "{}_API_KEY",
                                    slug.replace('-', "_").to_ascii_uppercase()
                                ),
                                api_key_env_aliases: Vec::new(),
                                api_key: None,
                                default_model: "default".to_owned(),
                                models: vec!["default".to_owned()],
                                extra_headers: BTreeMap::new(),
                                timeout_secs: 120,
                                max_retries: 2,
                                supports_tools: true,
                                supports_streaming: true,
                                supports_prompt_caching: false,
                                context_window: 128_000,
                                env_override_api_key: None,
                                credential_store: app.cfg.credential_store.clone(),
                            },
                        );
                        app.selected_provider_idx = app
                            .cfg
                            .providers
                            .keys()
                            .position(|k| k == &slug)
                            .unwrap_or(0);
                        app.notify(format!(
                            "Added provider '{slug}'. Configure Base URL / Protocol and save (u/p)."
                        ));
                    }
                }
                PromptPurpose::ExportSession => {
                    if !val.is_empty() {
                        match app
                            .session_store
                            .export_markdown(&app.session, Path::new(&val))
                        {
                            Ok(()) => app.notify(format!("Exported report to {val}")),
                            Err(e) => app.notify(format!("Export failed: {e}")),
                        }
                    }
                }
                PromptPurpose::GitCommit => {
                    if !val.is_empty() {
                        match crate::git::git_commit(&app.cwd, &val, false, &app.cfg) {
                            Ok(res) => {
                                app.refresh_git();
                                app.notify(format!(
                                    "Committed `{}` cleanly (DLP/Trojan-Source: CLEAN).",
                                    res.commit_hash
                                ));
                            }
                            Err(e) => app.notify(format!("Commit blocked/failed: {e}")),
                        }
                    }
                }
                PromptPurpose::GitNewBranch => {
                    if !val.is_empty() {
                        match crate::git::git_create_branch(&app.cwd, &val, true) {
                            Ok(msg) => {
                                app.refresh_git();
                                app.notify(msg);
                            }
                            Err(e) => app.notify(format!("Branch creation failed: {e}")),
                        }
                    }
                }
                PromptPurpose::GitStashPush => {
                    let label = (!val.is_empty()).then_some(val.as_str());
                    match crate::git::git_stash_push(&app.cwd, label, true) {
                        Ok(msg) => {
                            app.refresh_git();
                            app.notify(if msg.is_empty() {
                                "Pushed working tree to stash.".to_owned()
                            } else {
                                msg
                            });
                        }
                        Err(e) => app.notify(format!("Stash push failed: {e}")),
                    }
                }
                PromptPurpose::GitDiscardConfirm { path } => {
                    if val.eq_ignore_ascii_case("yes") || val.eq_ignore_ascii_case("y") {
                        match crate::git::git_discard_file(&app.cwd, &path) {
                            Ok(msg) => {
                                app.refresh_git();
                                app.notify(msg);
                            }
                            Err(e) => app.notify(format!("Discard failed: {e}")),
                        }
                    } else {
                        app.notify(format!("Cancelled discard for `{path}`."));
                    }
                }
            }
        }
        _ => {}
    }
}

fn run_quick_triage_into_chat(app: &mut TuiApp, path: &Path) {
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        app.cwd.join(path)
    };
    match triage_file(&resolved, app.cfg.re.max_preview_items) {
        Ok(report) => {
            app.session
                .push_message(ChatMessage::system(report.to_compact_markdown()));
            app.active_tab = ActiveTab::Chat;
            app.auto_scroll = true;
            app.notify(format!(
                "Native triage completed for {} (0 LLM tokens).",
                resolved.display()
            ));
        }
        Err(e) => app.notify(format!("Triage failed: {e}")),
    }
}

fn run_connector_import(app: &mut TuiApp, path: &Path, scope: ConfigScope) {
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        app.cwd.join(path)
    };
    match app
        .registry
        .import_path(&resolved, scope, app.cfg.connectors.dedup_strategy)
    {
        Ok(report) => {
            let mut summary = Vec::new();
            for act in &report.actions {
                match act {
                    ConversionAction::Created { id, origin } => {
                        app.session.enabled_connectors.insert(id.clone());
                        summary.push(format!("+{id} ({})", origin.badge()));
                    }
                    ConversionAction::Updated { id, origin } => {
                        summary.push(format!("~{id} ({})", origin.badge()));
                    }
                    ConversionAction::Deduplicated {
                        candidate_id,
                        existing_id,
                        reason,
                    } => {
                        summary.push(format!("={candidate_id} dedup->{existing_id} ({reason})"));
                    }
                }
            }
            app.notify(format!("Import result: {}", summary.join(" | ")));
        }
        Err(e) => app.notify(format!("Import failed: {e}")),
    }
}

fn handle_git_key(app: &mut TuiApp, key: KeyEvent, agent_tx: &mpsc::UnboundedSender<AgentEvent>) {
    match key.code {
        KeyCode::Char('1') => {
            app.git_subview = GitSubView::Changes;
            app.git_item_idx = 0;
            app.reload_selected_git_diff();
        }
        KeyCode::Char('2') => {
            app.git_subview = GitSubView::History;
            app.git_item_idx = 0;
            app.reload_selected_git_diff();
        }
        KeyCode::Char('3') => {
            app.git_subview = GitSubView::Branches;
            app.git_item_idx = 0;
            app.reload_selected_git_diff();
        }
        KeyCode::Up | KeyCode::Char('k') if !key.modifiers.contains(KeyModifiers::SHIFT) => {
            app.git_item_idx = app.git_item_idx.saturating_sub(1);
            app.reload_selected_git_diff();
        }
        KeyCode::Down | KeyCode::Char('j') if !key.modifiers.contains(KeyModifiers::SHIFT) => {
            let len = app.git_active_list_len();
            if len > 0 {
                app.git_item_idx = (app.git_item_idx + 1).min(len - 1);
                app.reload_selected_git_diff();
            }
        }
        KeyCode::PageUp | KeyCode::Char('K') => {
            app.git_diff_scroll = app.git_diff_scroll.saturating_sub(10);
        }
        KeyCode::PageDown | KeyCode::Char('J') => {
            app.git_diff_scroll = app
                .git_diff_scroll
                .saturating_add(10)
                .min(app.git_diff_max_scroll);
        }
        KeyCode::Char('t') => {
            app.git_show_staged = !app.git_show_staged;
            app.reload_selected_git_diff();
            app.notify(format!(
                "Diff preview mode: {}",
                if app.git_show_staged {
                    "STAGED"
                } else {
                    "UNSTAGED"
                }
            ));
        }
        KeyCode::Char('r') => {
            app.refresh_git();
            app.notify("Refreshed live Git status & diff.");
        }
        KeyCode::Char(' ') | KeyCode::Char('s') if app.git_subview == GitSubView::Changes => {
            if let Some(entry) = app.git_snapshot.entries.get(app.git_item_idx).cloned() {
                let res = if entry.staged && !entry.unstaged {
                    crate::git::git_unstage(&app.cwd, std::slice::from_ref(&entry.path))
                } else {
                    crate::git::git_stage(&app.cwd, std::slice::from_ref(&entry.path))
                };
                match res {
                    Ok(msg) => {
                        app.refresh_git();
                        app.notify(msg);
                    }
                    Err(e) => app.notify(format!("Stage/unstage failed: {e}")),
                }
            }
        }
        KeyCode::Char('a') if app.git_subview == GitSubView::Changes => {
            match crate::git::git_stage_all(&app.cwd) {
                Ok(msg) => {
                    app.refresh_git();
                    app.notify(msg);
                }
                Err(e) => app.notify(format!("Stage all failed: {e}")),
            }
        }
        KeyCode::Char('c') => {
            if app.git_snapshot.staged_count == 0 {
                app.notify("Nothing staged yet — press [Space] on files or [a] to stage all.");
            } else {
                app.input_modal = Some(InputModal::new(
                    format!(
                        "Git Commit ({} staged file(s) — Secret-DLP & BiDi gated)",
                        app.git_snapshot.staged_count
                    ),
                    "Enter Conventional Commit message (e.g. feat(git): add diff workbench):",
                    "",
                    PromptPurpose::GitCommit,
                ));
            }
        }
        KeyCode::Char('C') => {
            handle_commit_slash_command(app, "ai", agent_tx);
        }
        KeyCode::Char('R') => match app.git_subview {
            GitSubView::History => {
                if let Some(commit) = app.git_snapshot.recent_commits.get(app.git_item_idx) {
                    let rev = commit.short_hash.clone();
                    handle_review_slash_command(app, &rev, agent_tx);
                }
            }
            _ => {
                let arg = if app.git_show_staged || app.git_snapshot.staged_count > 0 {
                    "staged"
                } else {
                    ""
                };
                handle_review_slash_command(app, arg, agent_tx);
            }
        },
        KeyCode::Char('d') => {
            let staged = app.git_snapshot.staged_count > 0;
            match crate::git::audit_repo_diff(&app.cwd, staged, &app.cfg) {
                Ok(audit) => {
                    app.session.push_message(ChatMessage::system(format!(
                        "```text\n{}```",
                        audit.format_summary()
                    )));
                    app.notify(if audit.should_block_commit() {
                        format!(
                            "SECURITY GATE: {} secret hit(s), BiDi={} — inspect F1 Chat!",
                            audit.secret_hits, audit.has_trojan_source_bidi
                        )
                    } else {
                        format!(
                            "Diff Security Audit CLEAN ({} file(s), {} added line(s)).",
                            audit.files_scanned, audit.added_lines_scanned
                        )
                    });
                }
                Err(e) => app.notify(format!("Diff audit failed: {e}")),
            }
        }
        KeyCode::Char('w') => match crate::git::git_checkpoint(&app.cwd, Some("tui")) {
            Ok(ck) => app.notify(format!(
                "Saved non-destructive checkpoint `{}` ({}).",
                ck.ref_name,
                &ck.commit_hash[..ck.commit_hash.len().min(8)]
            )),
            Err(e) => app.notify(format!("Checkpoint failed: {e}")),
        },
        KeyCode::Char('x') if app.git_subview == GitSubView::Changes => {
            if let Some(entry) = app.git_snapshot.entries.get(app.git_item_idx).cloned() {
                if entry.untracked {
                    app.notify("Untracked file cannot be discarded with `git checkout --`.");
                } else {
                    app.input_modal = Some(InputModal::new(
                        format!("Confirm Discard Unstaged Changes: {}", entry.path),
                        "Type `yes` and press Enter to discard unstaged edits (cannot be undone):",
                        "",
                        PromptPurpose::GitDiscardConfirm { path: entry.path },
                    ));
                }
            }
        }
        KeyCode::Char('n') => {
            app.input_modal = Some(InputModal::new(
                "Create & Checkout New Branch",
                "Enter new branch name (e.g. feat/re-binary-diff):",
                "",
                PromptPurpose::GitNewBranch,
            ));
        }
        KeyCode::Char('p') => {
            app.input_modal = Some(InputModal::new(
                "Push Working Tree to Git Stash",
                "Optional stash message (includes untracked files):",
                "",
                PromptPurpose::GitStashPush,
            ));
        }
        KeyCode::Enter if app.git_subview == GitSubView::Branches => {
            let branch_len = app.git_snapshot.branches.len();
            if let Some(br) = app.git_snapshot.branches.get(app.git_item_idx).cloned() {
                if br.is_current {
                    app.notify(format!("Already on branch `{}`.", br.name));
                } else {
                    match crate::git::git_checkout(&app.cwd, &br.name) {
                        Ok(msg) => {
                            app.refresh_git();
                            app.notify(msg);
                        }
                        Err(e) => app.notify(format!("Checkout failed: {e}")),
                    }
                }
            } else if let Some(st) = app
                .git_snapshot
                .stashes
                .get(app.git_item_idx.saturating_sub(branch_len))
                .cloned()
            {
                match crate::git::git_stash_pop(&app.cwd, Some(&st.reference)) {
                    Ok(msg) => {
                        app.refresh_git();
                        app.notify(format!(
                            "Popped {}: {}",
                            st.reference,
                            msg.lines().next().unwrap_or("ok")
                        ));
                    }
                    Err(e) => app.notify(format!("Stash pop failed: {e}")),
                }
            }
        }
        _ => {}
    }
}

fn handle_git_slash_command(
    app: &mut TuiApp,
    arg: &str,
    agent_tx: &mpsc::UnboundedSender<AgentEvent>,
) {
    if arg.is_empty() {
        app.refresh_git();
        app.active_tab = ActiveTab::Git;
        return;
    }
    let mut parts = arg.splitn(2, char::is_whitespace);
    let sub = parts.next().unwrap_or("").to_ascii_lowercase();
    let rest = parts.next().unwrap_or("").trim();

    match sub.as_str() {
        "status" | "st" => {
            app.refresh_git();
            let rep = app.git_snapshot.format_status_report();
            app.session.push_message(ChatMessage::system(format!(
                "### Git Status\n```text\n{rep}```"
            )));
            app.auto_scroll = true;
        }
        "log" => {
            let limit = rest.parse::<usize>().unwrap_or(15).clamp(1, 50);
            match crate::git::git_log(&app.cwd, limit, None, None, None) {
                Ok(commits) => {
                    let body = commits
                        .into_iter()
                        .map(|c| {
                            format!("{} | {:14} | {}", c.short_hash, c.relative_date, c.subject)
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    app.session.push_message(ChatMessage::system(format!(
                        "### Git Log\n```text\n{body}\n```"
                    )));
                    app.auto_scroll = true;
                }
                Err(e) => app.notify(format!("git log failed: {e}")),
            }
        }
        "scan" | "audit" => {
            let staged = rest != "unstaged";
            match crate::git::audit_repo_diff(&app.cwd, staged, &app.cfg) {
                Ok(audit) => {
                    app.session.push_message(ChatMessage::system(format!(
                        "### Git Pre-Commit Security Audit\n```text\n{}```",
                        audit.format_summary()
                    )));
                    app.auto_scroll = true;
                }
                Err(e) => app.notify(format!("Git security scan failed: {e}")),
            }
        }
        "checkpoint" | "snap" => {
            let label = (!rest.is_empty()).then_some(rest);
            match crate::git::git_checkpoint(&app.cwd, label) {
                Ok(ck) => {
                    app.notify(format!(
                        "Created checkpoint `{}` -> `{}` (working tree untouched).",
                        ck.ref_name,
                        &ck.commit_hash[..ck.commit_hash.len().min(8)]
                    ));
                }
                Err(e) => app.notify(format!("Checkpoint failed: {e}")),
            }
        }
        "stage" | "add" => {
            let res = if rest.is_empty() || rest == "." || rest == "-A" {
                crate::git::git_stage_all(&app.cwd)
            } else {
                let paths: Vec<String> = rest.split_whitespace().map(str::to_owned).collect();
                crate::git::git_stage(&app.cwd, &paths)
            };
            match res {
                Ok(msg) => {
                    app.refresh_git();
                    app.notify(msg);
                }
                Err(e) => app.notify(format!("Stage failed: {e}")),
            }
        }
        "review" => handle_review_slash_command(app, rest, agent_tx),
        _ => {
            app.refresh_git();
            app.active_tab = ActiveTab::Git;
        }
    }
}

fn handle_diff_slash_command(app: &mut TuiApp, arg: &str) {
    let tokens: Vec<&str> = arg.split_whitespace().collect();

    // Two existing file paths -> Universal standalone Text / RE Structural Binary Diff!
    if tokens.len() == 2 {
        let p_a = if Path::new(tokens[0]).is_absolute() {
            PathBuf::from(tokens[0])
        } else {
            app.cwd.join(tokens[0])
        };
        let p_b = if Path::new(tokens[1]).is_absolute() {
            PathBuf::from(tokens[1])
        } else {
            app.cwd.join(tokens[1])
        };
        if p_a.is_file() && p_b.is_file() {
            match crate::git::diff_files_auto(&p_a, &p_b, false, 3) {
                Ok(crate::git::UniversalDiffOutput::Text {
                    path_a,
                    path_b,
                    identical,
                    additions,
                    deletions,
                    unified,
                }) => {
                    let msg = if identical {
                        format!(
                            "### Diff [SEEN]\n`{path_a}` and `{path_b}` are identical (0 changes)."
                        )
                    } else {
                        format!(
                            "### Text Diff (`+{additions} / -{deletions}`)\n```diff\n{unified}```"
                        )
                    };
                    app.session.push_message(ChatMessage::system(msg));
                    app.auto_scroll = true;
                }
                Ok(crate::git::UniversalDiffOutput::Binary(rep)) => {
                    app.session
                        .push_message(ChatMessage::system(rep.format_markdown()));
                    app.auto_scroll = true;
                }
                Err(e) => app.notify(format!("Diff failed: {e}")),
            }
            return;
        }
    }

    let mut opts = crate::git::GitDiffOptions::default();
    if tokens.first().copied() == Some("staged") || tokens.first().copied() == Some("--staged") {
        opts.staged = true;
        if let Some(p) = tokens.get(1) {
            opts.path = Some((*p).to_owned());
        }
    } else if tokens.len() == 1 {
        let t = tokens[0];
        if t.contains("..") || t.starts_with("HEAD") {
            opts.ref_a = Some(t.to_owned());
        } else {
            opts.path = Some(t.to_owned());
        }
    } else if tokens.len() == 2 {
        opts.ref_a = Some(tokens[0].to_owned());
        opts.ref_b = Some(tokens[1].to_owned());
    }

    match crate::git::git_diff(&app.cwd, &opts) {
        Ok(raw) => {
            if raw.trim().is_empty() {
                app.notify("No diff changes for the requested scope.");
            } else {
                let distilled = crate::git::distill_diff_for_llm(&raw, 14_000, true);
                app.session.push_message(ChatMessage::system(format!(
                    "### Git Diff (+{} / -{}, {} file(s))\n```diff\n{}```",
                    distilled.total_additions,
                    distilled.total_deletions,
                    distilled.files_total,
                    distilled.rendered
                )));
                app.auto_scroll = true;
            }
        }
        Err(e) => app.notify(format!("git diff failed: {e}")),
    }
}

fn handle_commit_slash_command(
    app: &mut TuiApp,
    arg: &str,
    agent_tx: &mpsc::UnboundedSender<AgentEvent>,
) {
    if arg.eq_ignore_ascii_case("ai") {
        let raw = match crate::git::git_diff(
            &app.cwd,
            &crate::git::GitDiffOptions {
                staged: true,
                ..crate::git::GitDiffOptions::default()
            },
        ) {
            Ok(d) if !d.trim().is_empty() => d,
            Ok(_) => {
                app.notify(
                    "Nothing staged — stage files first in F6 Git ([Space]/[a]) or `/git stage`.",
                );
                return;
            }
            Err(e) => {
                app.notify(format!("git diff --staged failed: {e}"));
                return;
            }
        };
        let audit = crate::git::scan_diff_security(&raw, &app.cfg);
        if audit.should_block_commit() {
            app.session.push_message(ChatMessage::system(format!(
                "### Pre-Commit Security Gate Alert\n```text\n{}```",
                audit.format_summary()
            )));
            app.active_tab = ActiveTab::Chat;
            app.notify("Secret/BiDi detected in staged diff! Review F1 Chat before committing.");
            return;
        }
        let distilled = crate::git::distill_diff_for_llm(&raw, 12_000, true);
        app.active_tab = ActiveTab::Chat;
        submit_user_prompt(
            app,
            format!(
                "Draft a crisp, accurate Conventional Commit message (title <= 72 chars + concise bullet body) for the following staged diff. Do NOT run git commit yet — present the message cleanly so I can confirm.\n\n```diff\n{}\n```",
                distilled.rendered
            ),
            agent_tx,
        );
        return;
    }

    if arg.is_empty() {
        app.refresh_git();
        app.input_modal = Some(InputModal::new(
            format!(
                "Git Commit ({} staged file(s) — Secret-DLP & BiDi gated)",
                app.git_snapshot.staged_count
            ),
            "Enter commit message:",
            "",
            PromptPurpose::GitCommit,
        ));
    } else {
        match crate::git::git_commit(&app.cwd, arg, false, &app.cfg) {
            Ok(res) => {
                app.refresh_git();
                app.notify(format!(
                    "Committed `{}` cleanly (DLP/Trojan-Source: CLEAN).",
                    res.commit_hash
                ));
            }
            Err(e) => {
                app.session.push_message(ChatMessage::system(format!(
                    "### Commit Blocked / Failed\n{e}"
                )));
                app.notify("Commit blocked or failed — see details in F1 Chat.");
            }
        }
    }
}

fn handle_review_slash_command(
    app: &mut TuiApp,
    arg: &str,
    agent_tx: &mpsc::UnboundedSender<AgentEvent>,
) {
    let raw = if arg.is_empty() {
        match crate::git::git_diff(&app.cwd, &crate::git::GitDiffOptions::default()) {
            Ok(d) if !d.trim().is_empty() => d,
            _ => crate::git::git_diff(
                &app.cwd,
                &crate::git::GitDiffOptions {
                    staged: true,
                    ..crate::git::GitDiffOptions::default()
                },
            )
            .unwrap_or_default(),
        }
    } else if arg == "staged" || arg == "--staged" {
        crate::git::git_diff(
            &app.cwd,
            &crate::git::GitDiffOptions {
                staged: true,
                ..crate::git::GitDiffOptions::default()
            },
        )
        .unwrap_or_default()
    } else {
        crate::git::git_show(&app.cwd, arg, None, false).unwrap_or_default()
    };

    if raw.trim().is_empty() {
        app.notify("No diff found to review (working tree & index are clean).");
        return;
    }
    let distilled = crate::git::distill_diff_for_llm(&raw, 16_000, true);
    let audit = crate::git::scan_diff_security(&raw, &app.cfg);
    app.active_tab = ActiveTab::Chat;
    submit_user_prompt(
        app,
        format!(
            "Perform a rigorous engineering & security review of this diff. Cite exact `file:line` with `[SEEN]` tags, flag correctness bugs, edge cases, security/DLP regressions, and performance issues.\n\nPre-scan: {}\n\n```diff\n{}\n```",
            if audit.should_block_commit() {
                format!(
                    "BLOCKED ({} secret hit(s), BiDi={})",
                    audit.secret_hits, audit.has_trojan_source_bidi
                )
            } else {
                "CLEAN".to_owned()
            },
            distilled.rendered
        ),
        agent_tx,
    );
}

fn handle_blame_slash_command(app: &mut TuiApp, arg: &str) {
    let mut parts = arg.split_whitespace();
    let Some(path) = parts.next() else {
        app.notify("Usage: /blame <path> [start-end]");
        return;
    };
    let (start, end) = if let Some(range) = parts.next() {
        if let Some((a, b)) = range.split_once('-').or_else(|| range.split_once(':')) {
            (a.parse::<usize>().ok(), b.parse::<usize>().ok())
        } else {
            (range.parse::<usize>().ok(), None)
        }
    } else {
        (Some(1), Some(60))
    };

    match crate::git::git_blame(&app.cwd, path, start, end) {
        Ok(out) => {
            app.session.push_message(ChatMessage::system(format!(
                "### Git Blame: `{path}`\n```text\n{out}```"
            )));
            app.auto_scroll = true;
        }
        Err(e) => app.notify(format!("git blame failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_key_release_events_are_ignored_to_prevent_double_arrow_steps() {
        let press = KeyEvent::new_with_kind(KeyCode::Down, KeyModifiers::NONE, KeyEventKind::Press);
        let repeat =
            KeyEvent::new_with_kind(KeyCode::Down, KeyModifiers::NONE, KeyEventKind::Repeat);
        let release =
            KeyEvent::new_with_kind(KeyCode::Down, KeyModifiers::NONE, KeyEventKind::Release);
        assert!(is_actionable_key_event(press));
        assert!(is_actionable_key_event(repeat));
        assert!(
            !is_actionable_key_event(release),
            "KeyEventKind::Release must never trigger navigation or editing"
        );
    }
}
