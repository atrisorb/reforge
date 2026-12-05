//! Interactive full-screen TUI runner, keyboard/mouse dispatch, and slash-command router.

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
    ActiveTab, InputModal, LiveToolEntry, PromptPurpose, SLASH_COMMANDS, SettingsCategory, TuiApp,
};
use crossterm::event::{
    DisableMouseCapture, EnableMouseCapture, Event, EventStream, KeyCode, KeyEvent, KeyModifiers,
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

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    if app.cfg.ui.mouse_enabled {
        execute!(stdout, EnableMouseCapture)?;
    }

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let (agent_tx, mut agent_rx) = mpsc::unbounded_channel::<AgentEvent>();
    let (ui_note_tx, mut ui_note_rx) = mpsc::unbounded_channel::<String>();
    let mut term_events = EventStream::new();
    let mut tick = tokio::time::interval(Duration::from_millis(120));

    let loop_result: Result<()> = loop {
        terminal.draw(|f| draw(f, &app))?;

        if app.should_quit {
            break Ok(());
        }

        tokio::select! {
            _ = tick.tick() => {
                if app.is_busy {
                    app.spinner_tick = app.spinner_tick.wrapping_add(1);
                }
            }
            Some(note) = ui_note_rx.recv() => {
                app.notify(note);
            }
            Some(ev) = agent_rx.recv() => {
                handle_agent_event(&mut app, ev);
            }
            maybe_ev = term_events.next() => {
                match maybe_ev {
                    Some(Ok(Event::Key(key))) => {
                        handle_key_event(&mut app, key, &agent_tx, &ui_note_tx);
                    }
                    Some(Ok(Event::Mouse(mouse))) if app.cfg.ui.mouse_enabled => {
                        match mouse.kind {
                            MouseEventKind::ScrollUp => {
                                app.auto_scroll = false;
                                app.chat_scroll = app.chat_scroll.saturating_sub(3);
                            }
                            MouseEventKind::ScrollDown => {
                                app.chat_scroll = app.chat_scroll.saturating_add(3);
                            }
                            _ => {}
                        }
                    }
                    Some(Err(e)) => break Err(e.into()),
                    None => break Ok(()),
                    _ => {}
                }
            }
        }
    };

    app.persist_session();
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), DisableMouseCapture, LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    loop_result?;
    Ok((app.launch_setup_after_exit, app.cfg_mgr, app.cfg))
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
            app.notify(format!("SECURITY ALERT [{}]: {source} — taint interlock active!", risk.label()));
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

    // 3. Help overlay
    if app.show_help_overlay {
        if matches!(key.code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q'))
            || (key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('h'))
        {
            app.show_help_overlay = false;
        }
        return;
    }

    // Clear stale status toast on normal navigation
    app.status_toast = None;

    // 4. Global shortcuts
    if key.modifiers.contains(KeyModifiers::CONTROL) {
        match key.code {
            KeyCode::Char('q') | KeyCode::Char('c') => {
                if app.is_busy {
                    if let Some(ref cancel) = app.cancel_token {
                        cancel.cancel();
                    }
                    app.is_busy = false;
                    app.notify("Cancelled active agent turn.");
                } else {
                    app.should_quit = true;
                }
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
            KeyCode::Char('e') => {
                app.active_tab = ActiveTab::Environment;
                return;
            }
            KeyCode::Char('s') => {
                app.sessions_cache = app.session_store.list();
                app.active_tab = ActiveTab::Sessions;
                return;
            }
            KeyCode::Char('t') => {
                let next = next_theme_id(&app.cfg.ui.theme);
                app.cfg.ui.theme = next.to_owned();
                app.notify(format!("Switched theme to '{next}' (save in Settings F3 -> u/p)."));
                return;
            }
            KeyCode::Char('h') => {
                app.show_help_overlay = true;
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
        KeyCode::Esc if app.is_busy => {
            if let Some(ref cancel) = app.cancel_token {
                cancel.cancel();
            }
            app.is_busy = false;
            app.notify("Cancelled running agent turn.");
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
    }
}

fn handle_chat_key(
    app: &mut TuiApp,
    key: KeyEvent,
    agent_tx: &mpsc::UnboundedSender<AgentEvent>,
) {
    match key.code {
        KeyCode::PageUp => {
            app.auto_scroll = false;
            app.chat_scroll = app.chat_scroll.saturating_sub(8);
        }
        KeyCode::PageDown => {
            app.chat_scroll = app.chat_scroll.saturating_add(8);
        }
        KeyCode::End => {
            app.auto_scroll = true;
        }
        KeyCode::Tab if app.input.starts_with('/') => {
            let prefix = app.input.split_whitespace().next().unwrap_or("/");
            if let Some((cmd, _)) = SLASH_COMMANDS.iter().find(|(c, _)| c.starts_with(prefix)) {
                let first_word = cmd.split_whitespace().next().unwrap_or(cmd);
                app.input = format!("{first_word} ");
            }
        }
        KeyCode::Up => {
            if !app.input_history.is_empty() {
                let next_idx = match app.history_idx {
                    None => app.input_history.len() - 1,
                    Some(i) => i.saturating_sub(1),
                };
                app.history_idx = Some(next_idx);
                app.input = app.input_history[next_idx].clone();
            }
        }
        KeyCode::Down => {
            if let Some(i) = app.history_idx {
                if i + 1 < app.input_history.len() {
                    app.history_idx = Some(i + 1);
                    app.input = app.input_history[i + 1].clone();
                } else {
                    app.history_idx = None;
                    app.input.clear();
                }
            }
        }
        KeyCode::Backspace => {
            app.input.pop();
        }
        KeyCode::Char(c) => {
            app.input.push(c);
        }
        KeyCode::Enter if !app.is_busy => {
            let text = app.input.trim().to_owned();
            if text.is_empty() {
                return;
            }
            app.input_history.push(text.clone());
            app.history_idx = None;
            app.input.clear();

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
        "/help" => app.show_help_overlay = true,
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
                    app.notify(format!("Unknown profile '{other}'. Use read-only | assisted | autonomous."));
                    return;
                }
            };
            app.session.security_profile = next;
            app.cfg.agent.security_profile = next;
            app.notify(format!("Security profile switched to {}.", next.label()));
        }
        "/provider" => {
            if arg.is_empty() {
                let ids: Vec<String> = app.cfg.providers.keys().cloned().collect();
                app.notify(format!("Providers: {}", ids.join(", ")));
            } else if app.cfg.providers.contains_key(arg) {
                app.cfg.active_provider = arg.to_owned();
                app.cfg.active_model = None;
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
                app.input_modal = Some(InputModal {
                    title: "Quick Native RE Triage".to_owned(),
                    hint: "Enter path to binary/APK/ASAR/WASM/SQLite/PCAP/firmware file:".to_owned(),
                    value: String::new(),
                    purpose: PromptPurpose::QuickTriage,
                });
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
                let store = crate::pipeline::PipelineStore::new(app.cfg_mgr.project_dir.join("pipelines"));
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
            app.notify(format!("Running Driftwatch RE audit on {}...", target.display()));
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
                app.input_modal = Some(InputModal {
                    title: "Import Foreign Skill / MCP / Plugin".to_owned(),
                    hint: "Path to SKILL.md, mcp_config.json, plugin dir, or .md rules:".to_owned(),
                    value: String::new(),
                    purpose: PromptPurpose::ImportConnector {
                        scope: app.connector_import_scope,
                    },
                });
            } else {
                run_connector_import(app, Path::new(arg), app.connector_import_scope);
            }
        }
        "/compact" => {
            let focus = (!arg.is_empty()).then_some(arg);
            let msg = crate::agent::compact_session_structured_with_focus(
                &mut app.session,
                4,
                focus,
            );
            app.persist_session();
            app.notify(msg);
        }
        "/pin" => {
            match arg {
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
            }
        }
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
                let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
                app.cfg_mgr
                    .project_dir
                    .join(format!("HANDOFF-{ts}.md"))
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
        "/defense" => {
            match arg.to_ascii_lowercase().as_str() {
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
                                ev.timestamp.format("%H:%M:%S UTC"),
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
                    app.notify("Cleared active prompt-injection taint interlock (audit log preserved).");
                }
                "off" => {
                    app.cfg.agent.prompt_injection_defense = crate::config::PromptDefenseMode::Off;
                    app.notify("Prompt-injection defense set to OFF (not recommended for untrusted RE targets).");
                }
                "standard" => {
                    app.cfg.agent.prompt_injection_defense =
                        crate::config::PromptDefenseMode::Standard;
                    app.notify("Prompt-injection defense set to STANDARD.");
                }
                "paranoid" | "strict" => {
                    app.cfg.agent.prompt_injection_defense =
                        crate::config::PromptDefenseMode::Paranoid;
                    app.notify("Prompt-injection defense set to PARANOID.");
                }
                other => {
                    app.notify(format!(
                        "Unknown /defense subcommand '{other}'. Use: status | clear | off | standard | paranoid"
                    ));
                }
            }
        }
        "/export" => {
            let dest = if arg.is_empty() {
                app.cwd.join(format!("reforge-report-{}.md", &app.session.id[..8]))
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
    let count = app.registry.all().len();
    match key.code {
        KeyCode::Up | KeyCode::Char('k') => {
            app.connector_idx = app.connector_idx.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if count > 0 {
                app.connector_idx = (app.connector_idx + 1).min(count - 1);
            }
        }
        KeyCode::Char(' ') | KeyCode::Enter => {
            if let Some(id) = app.registry.all().get(app.connector_idx).map(|c| c.id.clone()) {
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
            app.input_modal = Some(InputModal {
                title: format!(
                    "Deterministic Connector Import ({} Scope)",
                    app.connector_import_scope.label()
                ),
                hint: "Enter path to SKILL.md, MCP JSON, plugin folder, or rules file:".to_owned(),
                value: String::new(),
                purpose: PromptPurpose::ImportConnector {
                    scope: app.connector_import_scope,
                },
            });
        }
        KeyCode::Char('d') => {
            if let Some(id) = app.registry.all().get(app.connector_idx).map(|c| c.id.clone()) {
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
        KeyCode::Left if app.settings_cat == SettingsCategory::Providers && app.settings_idx == 0 => {
            let len = app.cfg.providers.len();
            if len > 0 {
                app.selected_provider_idx = (app.selected_provider_idx + len - 1) % len;
            }
        }
        KeyCode::Right if app.settings_cat == SettingsCategory::Providers && app.settings_idx == 0 => {
            let len = app.cfg.providers.len();
            if len > 0 {
                app.selected_provider_idx = (app.selected_provider_idx + 1) % len;
            }
        }
        KeyCode::Char('u') => match app.cfg_mgr.save(&app.cfg, ConfigScope::User) {
            Ok(p) => app.notify(format!("Saved configuration to User Scope ({}).", p.display())),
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
            app.input_modal = Some(InputModal {
                title: "Add Custom Provider".to_owned(),
                hint: "Enter new provider ID slug (e.g. my-vllm, claude-proxy):".to_owned(),
                value: String::new(),
                purpose: PromptPurpose::AddCustomProvider,
            });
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
                    open_edit_modal(app, "Provider Base URL", &format!("providers.{pid}.base_url"), cur);
                }
                4 => {
                    let cur = app
                        .cfg
                        .providers
                        .get(&pid)
                        .map(|p| p.api_key_env.clone())
                        .unwrap_or_default();
                    open_edit_modal(app, "API Key Env Variable", &format!("providers.{pid}.api_key_env"), cur);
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
                    open_edit_modal(app, "Context Window Tokens", &format!("providers.{pid}.context_window"), cur);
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
    app.input_modal = Some(InputModal {
        title: format!("Edit {title}"),
        hint: format!("Key: {field_key}"),
        value,
        purpose: PromptPurpose::EditSetting {
            field_key: field_key.to_owned(),
        },
    });
}

fn handle_environment_key(app: &mut TuiApp, key: KeyEvent) {
    let total = app.env.tools.len();
    match key.code {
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
            app.input_modal = Some(InputModal {
                title: "Instant Native RE Triage".to_owned(),
                hint: "Enter file path to triage (0 LLM tokens used):".to_owned(),
                value: String::new(),
                purpose: PromptPurpose::QuickTriage,
            });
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
            app.input_modal = Some(InputModal {
                title: "Export Session Markdown RE Report".to_owned(),
                hint: "Destination file path:".to_owned(),
                value: default_path,
                purpose: PromptPurpose::ExportSession,
            });
        }
        KeyCode::Char('d') => {
            if let Some(summary) = app.sessions_cache.get(app.session_list_idx).cloned() {
                let _ = app.session_store.delete(&summary.id);
                app.sessions_cache = app.session_store.list();
                app.session_list_idx = app.session_list_idx.saturating_sub(1);
                app.notify(format!("Deleted session '{}'.", summary.title));
            }
        }
        _ => {}
    }
}

fn handle_input_modal_key(app: &mut TuiApp, key: KeyEvent) {
    match key.code {
        KeyCode::Esc => {
            app.input_modal = None;
        }
        KeyCode::Backspace => {
            if let Some(ref mut m) = app.input_modal {
                m.value.pop();
            }
        }
        KeyCode::Char(c) => {
            if let Some(ref mut m) = app.input_modal {
                m.value.push(c);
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
                        match app.session_store.export_markdown(&app.session, Path::new(&val)) {
                            Ok(()) => app.notify(format!("Exported report to {val}")),
                            Err(e) => app.notify(format!("Export failed: {e}")),
                        }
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
                        summary.push(format!(
                            "={candidate_id} dedup->{existing_id} ({reason})"
                        ));
                    }
                }
            }
            app.notify(format!("Import result: {}", summary.join(" | ")));
        }
        Err(e) => app.notify(format!("Import failed: {e}")),
    }
}
