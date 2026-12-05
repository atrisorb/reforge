//! Accessible, high-contrast-ready `ratatui` renderer for all `reforge` views.

use crate::config::ConfigScope;
use crate::theme::{GlyphSet, ThemePalette, resolve_theme, select_glyphs};
use crate::tui::state::{ActiveTab, SLASH_COMMANDS, SettingsCategory, TuiApp};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, List, ListItem, Paragraph, Row, Table, Tabs, Wrap,
};

/// Render the entire `reforge` TUI frame.
pub fn draw(frame: &mut Frame<'_>, app: &TuiApp) {
    let theme = resolve_theme(&app.cfg.ui.theme, app.cfg.ui.accessibility_mode);
    let glyphs = select_glyphs(app.cfg.ui.ascii_only, app.cfg.ui.reduced_motion);

    let root_area = frame.area();
    let mut constraints = vec![Constraint::Length(3)]; // Top bar + Tabs
    constraints.push(Constraint::Min(8)); // Main content
    if app.cfg.ui.show_token_bar {
        constraints.push(Constraint::Length(1));
    }
    if app.cfg.ui.show_keybinds {
        constraints.push(Constraint::Length(1));
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(root_area);

    render_header(frame, chunks[0], app, theme, glyphs);

    match app.active_tab {
        ActiveTab::Chat => render_chat_tab(frame, chunks[1], app, theme, glyphs),
        ActiveTab::Connectors => render_connectors_tab(frame, chunks[1], app, theme, glyphs),
        ActiveTab::Settings => render_settings_tab(frame, chunks[1], app, theme, glyphs),
        ActiveTab::Environment => render_environment_tab(frame, chunks[1], app, theme, glyphs),
        ActiveTab::Sessions => render_sessions_tab(frame, chunks[1], app, theme, glyphs),
    }

    let mut next_chunk = 2usize;
    if app.cfg.ui.show_token_bar && next_chunk < chunks.len() {
        render_status_bar(frame, chunks[next_chunk], app, theme, glyphs);
        next_chunk += 1;
    }
    if app.cfg.ui.show_keybinds && next_chunk < chunks.len() {
        render_keybinds_bar(frame, chunks[next_chunk], app, theme);
    }

    // Overlays / Modals (highest Z-order)
    if app.show_help_overlay {
        render_help_overlay(frame, root_area, theme);
    }
    if let Some(ref modal) = app.input_modal {
        render_input_modal(frame, root_area, modal, theme);
    }
    if let Some(ref approval) = app.pending_approval {
        render_approval_modal(frame, root_area, approval, theme, glyphs);
    }
}

fn render_header(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &TuiApp,
    theme: ThemePalette,
    glyphs: GlyphSet,
) {
    let titles = vec![
        Line::from(" F1 Chat "),
        Line::from(format!(
            " F2 Connectors ({}/{}) ",
            app.session.enabled_connectors.len(),
            app.registry.all().len()
        )),
        Line::from(" F3 Settings "),
        Line::from(format!(
            " F4 RE Env ({}/{}) ",
            app.env.installed_count(),
            app.env.tools.len()
        )),
        Line::from(format!(" F5 Sessions ({}) ", app.sessions_cache.len())),
    ];

    let profile_color = match app.session.security_profile {
        crate::config::SecurityProfile::ReadOnly => theme.info,
        crate::config::SecurityProfile::Assisted => theme.warning,
        crate::config::SecurityProfile::Autonomous => theme.success,
    };

    let busy_badge = if app.is_busy {
        let frame_ch = glyphs.spinner[app.spinner_tick % glyphs.spinner.len()];
        format!(" {frame_ch} WORKING ")
    } else {
        " READY ".to_owned()
    };

    let shield_badge = format!("[SHIELD:{}] ", app.session.taint.badge());
    let shield_color = if app.session.taint.tainted {
        theme.danger
    } else if app.session.taint.total_detections > 0 {
        theme.warning
    } else {
        theme.success
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.border_active())
        .title(Line::from(vec![
            Span::styled(" REFORGE ", theme.title()),
            Span::styled(format!("{} ", glyphs.sep), theme.muted_style()),
            Span::styled(
                format!("{}:{} ", app.session.provider_id, app.session.model),
                Style::default().fg(theme.secondary),
            ),
            Span::styled(format!("{} ", glyphs.sep), theme.muted_style()),
            Span::styled(
                format!("[{}] ", app.session.security_profile.label()),
                Style::default()
                    .fg(profile_color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                shield_badge,
                Style::default()
                    .fg(shield_color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                busy_badge,
                Style::default().fg(if app.is_busy {
                    theme.warning
                } else {
                    theme.success
                }),
            ),
        ]));

    let tabs = Tabs::new(titles)
        .block(block)
        .select(app.active_tab.index())
        .style(theme.muted_style())
        .highlight_style(
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        );

    frame.render_widget(tabs, area);
}

fn render_chat_tab(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &TuiApp,
    theme: ThemePalette,
    glyphs: GlyphSet,
) {
    let show_autocomplete = app.input.starts_with('/') && !app.is_busy;
    let ac_matches: Vec<(&str, &str)> = if show_autocomplete {
        let prefix = app.input.split_whitespace().next().unwrap_or("/");
        SLASH_COMMANDS
            .iter()
            .copied()
            .filter(|(cmd, _)| cmd.starts_with(prefix))
            .take(5)
            .collect()
    } else {
        Vec::new()
    };

    let ac_height = if ac_matches.is_empty() {
        0
    } else {
        (ac_matches.len() as u16) + 2
    };

    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(5),
            Constraint::Length(ac_height),
            Constraint::Length(3),
        ])
        .split(area);

    // 1. Transcript lines
    let mut lines: Vec<Line<'_>> = Vec::new();
    if app.session.messages.is_empty() && app.streaming_text.is_empty() {
        lines.push(Line::from(Span::styled(
            "Welcome to REFORGE — Universal Reverse Engineering CLI Agent",
            theme.title(),
        )));
        lines.push(Line::from(Span::styled(
            format!(
                "Host: {} ({}) | Shell: {} | RE Tools: {}/{} | Theme: {}",
                app.env.os,
                app.env.arch,
                app.env.shell,
                app.env.installed_count(),
                app.env.tools.len(),
                theme.name
            ),
            theme.muted_style(),
        )));
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled(format!("{} ", glyphs.bullet), Style::default().fg(theme.accent)),
            Span::styled("Instant zero-token binary triage: ", theme.text()),
            Span::styled("/triage <path-to-binary>", Style::default().fg(theme.success)),
        ]));
        lines.push(Line::from(vec![
            Span::styled(format!("{} ", glyphs.bullet), Style::default().fg(theme.accent)),
            Span::styled("Toggle Connectors live mid-session: ", theme.text()),
            Span::styled("F2 or Ctrl+K", Style::default().fg(theme.secondary)),
        ]));
        lines.push(Line::from(vec![
            Span::styled(format!("{} ", glyphs.bullet), Style::default().fg(theme.accent)),
            Span::styled("Configure providers, keys, themes, scopes in UI: ", theme.text()),
            Span::styled("F3 or Ctrl+O", Style::default().fg(theme.secondary)),
        ]));
        lines.push(Line::from(vec![
            Span::styled(format!("{} ", glyphs.bullet), Style::default().fg(theme.accent)),
            Span::styled("Import any Skill / MCP JSON / Plugin deterministically: ", theme.text()),
            Span::styled("/import <path>", Style::default().fg(theme.warning)),
        ]));
    } else {
        for msg in &app.session.messages {
            let ts = if app.cfg.ui.show_timestamps {
                format!(" [{}]", msg.timestamp.format("%H:%M:%S"))
            } else {
                String::new()
            };
            match msg.role {
                crate::session::MessageRole::User => {
                    lines.push(Line::from(vec![
                        Span::styled(
                            format!("{} YOU{ts}", glyphs.prompt),
                            Style::default()
                                .fg(theme.accent)
                                .add_modifier(Modifier::BOLD),
                        ),
                    ]));
                    for l in msg.content.lines() {
                        lines.push(Line::from(Span::styled(format!("  {l}"), theme.text())));
                    }
                    lines.push(Line::from(""));
                }
                crate::session::MessageRole::Assistant => {
                    lines.push(Line::from(Span::styled(
                        format!("{} REFORGE{ts}", glyphs.bullet),
                        Style::default()
                            .fg(theme.success)
                            .add_modifier(Modifier::BOLD),
                    )));
                    if app.cfg.ui.show_thinking
                        && let Some(ref th) = msg.thinking
                        && !th.trim().is_empty()
                    {
                        lines.push(Line::from(Span::styled(
                            "  [thinking]",
                            theme.muted_style().add_modifier(Modifier::ITALIC),
                        )));
                        for l in th.lines().take(12) {
                            lines.push(Line::from(Span::styled(
                                format!("    {l}"),
                                theme.muted_style(),
                            )));
                        }
                    }
                    for l in msg.content.lines() {
                        lines.push(style_markdown_line(l, theme));
                    }
                    for tc in &msg.tool_calls {
                        lines.push(Line::from(vec![
                            Span::styled("  [tool] ", Style::default().fg(theme.secondary)),
                            Span::styled(tc.name.clone(), Style::default().fg(theme.info)),
                            Span::styled(
                                format!(" {}", tc.arguments),
                                theme.muted_style(),
                            ),
                        ]));
                    }
                    lines.push(Line::from(""));
                }
                crate::session::MessageRole::Tool => {
                    let tname = msg.tool_name.as_deref().unwrap_or("tool");
                    let preview: String = msg
                        .content
                        .lines()
                        .take(5)
                        .collect::<Vec<_>>()
                        .join("\n");
                    lines.push(Line::from(Span::styled(
                        format!("  <- {tname} ({} bytes)", msg.content.len()),
                        Style::default().fg(theme.info),
                    )));
                    for l in preview.lines() {
                        lines.push(Line::from(Span::styled(
                            format!("     {l}"),
                            theme.muted_style(),
                        )));
                    }
                    lines.push(Line::from(""));
                }
                crate::session::MessageRole::System => {
                    lines.push(Line::from(Span::styled(
                        format!("--- SYSTEM / NOTICE{ts} ---"),
                        Style::default().fg(theme.warning),
                    )));
                    for l in msg.content.lines() {
                        lines.push(style_markdown_line(l, theme));
                    }
                    lines.push(Line::from(""));
                }
            }
        }
    }

    // Live streaming output while busy
    if app.is_busy || !app.streaming_text.is_empty() || !app.live_tools.is_empty() {
        if !app.live_tools.is_empty() {
            for t in &app.live_tools {
                let icon = if !t.finished {
                    glyphs.spinner[app.spinner_tick % glyphs.spinner.len()]
                } else if t.ok {
                    glyphs.ok
                } else {
                    glyphs.fail
                };
                let color = if !t.finished {
                    theme.warning
                } else if t.ok {
                    theme.success
                } else {
                    theme.danger
                };
                lines.push(Line::from(vec![
                    Span::styled(format!("  {icon} {} ", t.name), Style::default().fg(color)),
                    Span::styled(t.summary.clone(), theme.muted_style()),
                ]));
            }
        }
        if app.cfg.ui.show_thinking && !app.streaming_thinking.is_empty() {
            lines.push(Line::from(Span::styled(
                "  [thinking...]",
                theme.muted_style().add_modifier(Modifier::ITALIC),
            )));
            for l in app.streaming_thinking.lines().rev().take(6).collect::<Vec<_>>().into_iter().rev() {
                lines.push(Line::from(Span::styled(format!("    {l}"), theme.muted_style())));
            }
        }
        if !app.streaming_text.is_empty() {
            lines.push(Line::from(Span::styled(
                format!("{} REFORGE (streaming)", glyphs.bullet),
                Style::default()
                    .fg(theme.success)
                    .add_modifier(Modifier::BOLD),
            )));
            for l in app.streaming_text.lines() {
                lines.push(style_markdown_line(l, theme));
            }
        }
    }

    let inner_height = layout[0].height.saturating_sub(2) as usize;
    let total_lines = lines.len();
    let max_scroll = total_lines.saturating_sub(inner_height) as u16;
    let scroll = if app.auto_scroll {
        max_scroll
    } else {
        app.chat_scroll.min(max_scroll)
    };

    let chat_block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.border_inactive())
        .title(Span::styled(
            format!(" Transcript: {} ", app.session.title),
            theme.title(),
        ));

    let mut para = Paragraph::new(lines).block(chat_block).scroll((scroll, 0));
    if app.cfg.ui.word_wrap {
        para = para.wrap(Wrap { trim: false });
    }
    frame.render_widget(para, layout[0]);

    // 2. Slash command autocomplete popup
    if !ac_matches.is_empty() {
        let items: Vec<ListItem<'_>> = ac_matches
            .into_iter()
            .map(|(cmd, desc)| {
                ListItem::new(Line::from(vec![
                    Span::styled(format!(" {cmd:<18} "), Style::default().fg(theme.accent)),
                    Span::styled(desc, theme.muted_style()),
                ]))
            })
            .collect();
        let ac_list = List::new(items).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(theme.border_active())
                .title(" Slash Commands (Tab to complete) "),
        );
        frame.render_widget(ac_list, layout[1]);
    }

    // 3. Prompt Input Box
    let prompt_title = if app.is_busy {
        " Agent Running (Esc to cancel) "
    } else {
        " Prompt (Enter to send, /help for commands, PgUp/PgDn to scroll) "
    };
    let input_box = Paragraph::new(format!("{} {}", glyphs.prompt, app.input))
        .style(theme.text())
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(theme.border_active())
                .title(Span::styled(prompt_title, theme.title())),
        );
    frame.render_widget(input_box, layout[2]);
}

fn render_connectors_tab(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &TuiApp,
    theme: ThemePalette,
    glyphs: GlyphSet,
) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(area);

    let all = app.registry.all();
    let items: Vec<ListItem<'_>> = all
        .iter()
        .enumerate()
        .map(|(idx, c)| {
            let enabled = app.session.enabled_connectors.contains(&c.id);
            let sw = if enabled {
                glyphs.switch_on
            } else {
                glyphs.switch_off
            };
            let sw_style = if enabled {
                Style::default()
                    .fg(theme.success)
                    .add_modifier(Modifier::BOLD)
            } else {
                theme.muted_style()
            };
            let line = Line::from(vec![
                Span::styled(format!(" {sw} "), sw_style),
                Span::styled(
                    format!("{:<22} ", c.id),
                    if idx == app.connector_idx {
                        theme.selected()
                    } else {
                        theme.text()
                    },
                ),
                Span::styled(
                    format!("[{}] ", c.origin.badge()),
                    Style::default().fg(theme.secondary),
                ),
                Span::styled(
                    format!("~{}tok", c.estimated_tokens()),
                    theme.muted_style(),
                ),
            ]);
            let mut item = ListItem::new(line);
            if idx == app.connector_idx {
                item = item.style(theme.selected());
            }
            item
        })
        .collect();

    let scope_lbl = app.connector_import_scope.label();
    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(theme.border_active())
            .title(Span::styled(
                format!(
                    " Unified Connectors Switchboard (Space: toggle | i: import to {scope_lbl} | s: scope) "
                ),
                theme.title(),
            )),
    );
    frame.render_widget(list, cols[0]);

    // Right inspector panel
    let mut detail_lines = Vec::new();
    if let Some(conn) = all.get(app.connector_idx) {
        let enabled = app.session.enabled_connectors.contains(&conn.id);
        detail_lines.push(Line::from(Span::styled(conn.name.clone(), theme.title())));
        detail_lines.push(Line::from(vec![
            Span::styled("Status   : ", theme.muted_style()),
            Span::styled(
                if enabled {
                    "ACTIVE in this conversation"
                } else {
                    "DISABLED (0 tokens used)"
                },
                Style::default().fg(if enabled { theme.success } else { theme.muted }),
            ),
        ]));
        detail_lines.push(Line::from(format!(
            "ID/Ver   : {} v{}",
            conn.id, conn.version
        )));
        detail_lines.push(Line::from(format!(
            "Scope    : {} | Origin: {}",
            conn.scope.label(),
            conn.origin.badge()
        )));
        detail_lines.push(Line::from(format!(
            "Features : {} | Est. Cost: ~{} tokens",
            conn.capability_badges().join(", "),
            conn.estimated_tokens()
        )));
        if let Some(ref src) = conn.source_path {
            detail_lines.push(Line::from(Span::styled(
                format!("Source   : {src}"),
                theme.muted_style(),
            )));
        }
        detail_lines.push(Line::from(""));
        detail_lines.push(Line::from(Span::styled(
            conn.description.clone(),
            theme.text(),
        )));
        detail_lines.push(Line::from(""));
        if let Some(ref mcp) = conn.mcp_bridge {
            detail_lines.push(Line::from(Span::styled(
                format!("MCP Bridge: {}", mcp.endpoint_signature()),
                Style::default().fg(theme.secondary),
            )));
        }
        if !conn.re_routes.is_empty() {
            detail_lines.push(Line::from(Span::styled(
                "RE Format Routes:",
                Style::default().fg(theme.accent),
            )));
            for r in &conn.re_routes {
                detail_lines.push(Line::from(format!("  • {}: {}", r.target, r.fast_path)));
            }
        }
        if let Some(ref instr) = conn.instructions {
            detail_lines.push(Line::from(""));
            detail_lines.push(Line::from(Span::styled(
                "Prompt Preview:",
                Style::default().fg(theme.accent),
            )));
            for l in instr.lines().take(12) {
                detail_lines.push(Line::from(Span::styled(l.to_owned(), theme.muted_style())));
            }
        }
    }

    let inspector = Paragraph::new(detail_lines)
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(theme.border_inactive())
                .title(" Connector Inspector (d: delete user/project) "),
        );
    frame.render_widget(inspector, cols[1]);
}

fn render_settings_tab(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &TuiApp,
    theme: ThemePalette,
    glyphs: GlyphSet,
) {
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(6)])
        .split(area);

    let cat_titles: Vec<Line<'_>> = SettingsCategory::ALL
        .iter()
        .map(|c| Line::from(format!(" {} ", c.label())))
        .collect();
    let cat_idx = SettingsCategory::ALL
        .iter()
        .position(|c| *c == app.settings_cat)
        .unwrap_or(0);
    let cat_tabs = Tabs::new(cat_titles)
        .select(cat_idx)
        .style(theme.muted_style())
        .highlight_style(
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(theme.border_inactive())
                .title(" Universal Settings Studio (Tab: category | u: Save User | p: Save Project) "),
        );
    frame.render_widget(cat_tabs, layout[0]);

    let rows: Vec<(String, String, String)> = build_settings_rows(app, glyphs);
    let items: Vec<ListItem<'_>> = rows
        .iter()
        .enumerate()
        .map(|(idx, (label, val, hint))| {
            let style = if idx == app.settings_idx {
                theme.selected()
            } else {
                theme.text()
            };
            ListItem::new(Line::from(vec![
                Span::styled(format!(" {label:<30} "), style),
                Span::styled(
                    format!("{val:<34} "),
                    if idx == app.settings_idx {
                        style
                    } else {
                        Style::default().fg(theme.accent)
                    },
                ),
                Span::styled(hint.clone(), theme.muted_style()),
            ]))
        })
        .collect();

    let scope_info = format!(
        " User: {} | Project: {} ",
        app.cfg_mgr.config_path(ConfigScope::User).display(),
        app.cfg_mgr.config_path(ConfigScope::Project).display()
    );
    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(theme.border_active())
            .title(" Enter/Space: edit or toggle | a: Add Custom Provider | t: Test Connection ")
            .title_bottom(Line::from(Span::styled(scope_info, theme.muted_style()))),
    );
    frame.render_widget(list, layout[1]);
}

/// Build the flat editable row list for the currently selected Settings category.
#[must_use]
pub fn build_settings_rows(app: &TuiApp, glyphs: GlyphSet) -> Vec<(String, String, String)> {
    let bool_str = |b: bool| {
        if b {
            glyphs.switch_on.to_owned()
        } else {
            glyphs.switch_off.to_owned()
        }
    };

    match app.settings_cat {
        SettingsCategory::Providers => {
            let prov_id = app
                .focused_provider_id()
                .unwrap_or_else(|| app.cfg.active_provider.clone());
            let prov = app.cfg.providers.get(&prov_id);
            let mut rows = vec![
                (
                    "Selected Provider".to_owned(),
                    format!(
                        "{} {}",
                        prov_id,
                        if prov_id == app.cfg.active_provider {
                            "(ACTIVE)"
                        } else {
                            ""
                        }
                    ),
                    "Left/Right: switch | Enter: activate".to_owned(),
                ),
                (
                    "Active Model Override".to_owned(),
                    app.cfg.current_model(),
                    "Enter: edit model name".to_owned(),
                ),
            ];
            if let Some(p) = prov {
                rows.push((
                    "Protocol".to_owned(),
                    p.protocol.label().to_owned(),
                    "Enter/Space: cycle OpenAI/Anthropic/Gemini/Ollama".to_owned(),
                ));
                rows.push((
                    "Base URL".to_owned(),
                    p.base_url.clone(),
                    "Enter: edit endpoint URL".to_owned(),
                ));
                rows.push((
                    "API Key Env Var".to_owned(),
                    p.api_key_env.clone(),
                    "Enter: edit env var name".to_owned(),
                ));
                rows.push((
                    "Inline API Key".to_owned(),
                    p.auth_status_label(),
                    "Enter: set/clear local key (masked)".to_owned(),
                ));
                rows.push((
                    "Context Window".to_owned(),
                    format!("{} tokens", p.context_window),
                    "Enter: edit token window".to_owned(),
                ));
                rows.push((
                    "Supports Tools".to_owned(),
                    bool_str(p.supports_tools),
                    "Space: toggle function calling".to_owned(),
                ));
                rows.push((
                    "Supports Streaming".to_owned(),
                    bool_str(p.supports_streaming),
                    "Space: toggle SSE/NDJSON streaming".to_owned(),
                ));
                rows.push((
                    "Prompt Caching Support".to_owned(),
                    bool_str(p.supports_prompt_caching),
                    "Space: toggle cache_control hints".to_owned(),
                ));
            }
            rows
        }
        SettingsCategory::ThemeAndAccessibility => {
            let t = crate::theme::find_theme(&app.cfg.ui.theme);
            let wcag = match t.contrast_ratio() {
                Some(r) => format!("{} ({r:.1}:1)", t.wcag_grade()),
                None => t.wcag_grade().to_owned(),
            };
            vec![
                (
                    "Color Theme".to_owned(),
                    format!("{} [{}]", t.name, wcag),
                    "Space/Enter: cycle 8 themes (ArtCraft WCAG validator)".to_owned(),
                ),
                (
                    "Accessibility Mode".to_owned(),
                    app.cfg.ui.accessibility_mode.label().to_owned(),
                    "Space: Standard / High Contrast / Screen Reader".to_owned(),
                ),
                (
                    "ASCII-Only Glyphs".to_owned(),
                    bool_str(app.cfg.ui.ascii_only),
                    "Space: pure ASCII symbols for legacy/screen-reader terminals".to_owned(),
                ),
                (
                    "Reduced Motion".to_owned(),
                    bool_str(app.cfg.ui.reduced_motion),
                    "Space: disable animated spinners".to_owned(),
                ),
                (
                    "Compact Density".to_owned(),
                    bool_str(app.cfg.ui.compact_density),
                    "Space: tighter layout spacing".to_owned(),
                ),
                (
                    "Mouse Support".to_owned(),
                    bool_str(app.cfg.ui.mouse_enabled),
                    "Space: enable mouse scroll & clicks".to_owned(),
                ),
                (
                    "Show Token/Cost Bar".to_owned(),
                    bool_str(app.cfg.ui.show_token_bar),
                    "Space: toggle live token & cache meter".to_owned(),
                ),
                (
                    "Show Keybind Footer".to_owned(),
                    bool_str(app.cfg.ui.show_keybinds),
                    "Space: toggle shortcut hints".to_owned(),
                ),
                (
                    "Show Timestamps".to_owned(),
                    bool_str(app.cfg.ui.show_timestamps),
                    "Space: toggle message UTC timestamps".to_owned(),
                ),
                (
                    "Show Thinking Blocks".to_owned(),
                    bool_str(app.cfg.ui.show_thinking),
                    "Space: show model reasoning inline".to_owned(),
                ),
                (
                    "Word Wrap".to_owned(),
                    bool_str(app.cfg.ui.word_wrap),
                    "Space: wrap long lines".to_owned(),
                ),
            ]
        }
        SettingsCategory::AgentAndSafety => vec![
            (
                "Security Profile".to_owned(),
                app.session.security_profile.label().to_owned(),
                "Space: Read-Only / Assisted / Autonomous".to_owned(),
            ),
            (
                "Strict Evidence Mode".to_owned(),
                bool_str(app.cfg.agent.evidence_strict_mode),
                "Space: enforce [SEEN] / [INFERRED] / [UNKNOWN] tags".to_owned(),
            ),
            (
                "Auto-Copy to RE Sandbox".to_owned(),
                bool_str(app.cfg.agent.auto_sandbox_copy),
                "Space: always isolate targets before mutation".to_owned(),
            ),
            (
                "Prompt Caching".to_owned(),
                bool_str(app.cfg.agent.prompt_caching),
                "Space: send provider cache hints to cut token costs".to_owned(),
            ),
            (
                "Reasoning Effort".to_owned(),
                app.cfg.agent.reasoning_effort.label().to_owned(),
                "Space: low / medium / high".to_owned(),
            ),
            (
                "Temperature".to_owned(),
                format!("{:.2}", app.cfg.agent.temperature),
                "Enter: edit (0.0 - 2.0)".to_owned(),
            ),
            (
                "Max Steps Per Turn".to_owned(),
                app.cfg.agent.max_steps_per_turn.to_string(),
                "Enter: edit max agent tool iterations".to_owned(),
            ),
            (
                "Max Tool Output Bytes".to_owned(),
                format!("{} B", app.cfg.agent.max_tool_output_bytes),
                "Enter: token-saving truncation cap (overflow saved to sandbox)".to_owned(),
            ),
            (
                "Max Output Tokens".to_owned(),
                app.cfg.agent.max_output_tokens.to_string(),
                "Enter: max completion tokens".to_owned(),
            ),
            (
                "Auto-Compact Warning %".to_owned(),
                format!("{}%", app.cfg.agent.auto_compact_threshold_pct),
                "Enter: context % alert threshold (30-95)".to_owned(),
            ),
            (
                "Prompt-Injection Defense".to_owned(),
                app.cfg.agent.prompt_injection_defense.label().to_owned(),
                "Space: off / standard / paranoid (cryptographic spotlighting + taint interlock)".to_owned(),
            ),
            (
                "Secret Egress DLP".to_owned(),
                app.cfg.agent.secret_redaction.label().to_owned(),
                "Space: host-only / strict / off-for-local".to_owned(),
            ),
            (
                "Auto-Prune Tool Outputs".to_owned(),
                bool_str(app.cfg.agent.auto_prune_tool_outputs),
                "Space: zero-token observation masking of stale tool outputs".to_owned(),
            ),
            (
                "Duplicate-Read / Loop Guard".to_owned(),
                bool_str(app.cfg.agent.duplicate_call_guard),
                "Space: skip identical re-reads and break stuck error loops".to_owned(),
            ),
            (
                "Keep Recent Tool Results".to_owned(),
                app.cfg.agent.keep_recent_tool_results.to_string(),
                "Enter: recent tool outputs preserved verbatim during pruning (2-24)".to_owned(),
            ),
        ],
        SettingsCategory::ReAndConnectors => vec![
            (
                "Disassembly Syntax".to_owned(),
                app.cfg.re.disasm_syntax.label().to_owned(),
                "Space: intel / att".to_owned(),
            ),
            (
                "Min String Length".to_owned(),
                app.cfg.re.min_string_len.to_string(),
                "Enter: edit default min_len for re_strings".to_owned(),
            ),
            (
                "Max Triage Preview Items".to_owned(),
                app.cfg.re.max_preview_items.to_string(),
                "Enter: cap imports/exports/strings in triage".to_owned(),
            ),
            (
                "Parallel Recon".to_owned(),
                bool_str(app.cfg.re.parallel_recon),
                "Space: prefer batched probes".to_owned(),
            ),
            (
                "Auto-Import Connector Inbox".to_owned(),
                bool_str(app.cfg.connectors.auto_import_inbox),
                "Space: auto-convert files dropped into connectors/inbox/".to_owned(),
            ),
            (
                "Connector Dedup Strategy".to_owned(),
                app.cfg.connectors.dedup_strategy.label().to_owned(),
                "Space: merge-or-skip / update-existing / keep-separate".to_owned(),
            ),
        ],
    }
}

fn render_environment_tab(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &TuiApp,
    theme: ThemePalette,
    glyphs: GlyphSet,
) {
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(7), Constraint::Min(6)])
        .split(area);

    let pms: Vec<&str> = app.env.package_managers.iter().map(|p| p.binary()).collect();
    let dw_detected = crate::integrations::DriftwatchBridge::discover()
        .server_js_path
        .is_some();
    let pipeline_count = crate::pipeline::PipelineStore::new(app.cfg_mgr.project_dir.join("pipelines"))
        .list()
        .len();
    let hb_loaded = crate::awareness::load_active_pipeline_handbook(&app.cwd).is_some();
    let overview_lines = vec![
        Line::from(format!(
            "Host: {} ({}) | Shell: {} | Package Managers: {}",
            app.env.os,
            app.env.arch,
            app.env.shell,
            if pms.is_empty() { "none".to_owned() } else { pms.join(", ") }
        )),
        Line::from(format!("CWD : {}", app.env.cwd.display())),
        Line::from(format!(
            "Sandbox: {} ({} staged) | Pipelines: {} | REFORGE_PIPELINE.md: {} | Driftwatch: {}",
            app.sandbox.root().display(),
            app.sandbox.list_staged_dirs().len(),
            pipeline_count,
            if hb_loaded { "ACTIVE" } else { "none" },
            if dw_detected { "CONNECTED" } else { "Native" }
        )),
        Line::from(format!(
            "Security Profile: {} — {}",
            app.session.security_profile.label(),
            app.session.security_profile.description()
        )),
        Line::from(Span::styled(
            "Actions: [t] Quick Native Triage  [r] Re-Scan Tools  [w] Run One-by-One Setup Wizard",
            Style::default().fg(theme.accent),
        )),
    ];
    let overview = Paragraph::new(overview_lines)
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(theme.border_inactive())
                .title(" Agent Live Self-Awareness Manifest "),
        );
    frame.render_widget(overview, layout[0]);

    let rows: Vec<Row<'_>> = app
        .env
        .tools
        .iter()
        .enumerate()
        .map(|(idx, t)| {
            let status_cell = if t.is_installed() {
                Cell::from(format!("{} INSTALLED", glyphs.ok))
                    .style(Style::default().fg(theme.success))
            } else {
                Cell::from(format!("{} MISSING", glyphs.fail))
                    .style(Style::default().fg(theme.warning))
            };
            let detail = t
                .installed_path
                .as_ref()
                .map(|p| p.display().to_string())
                .or_else(|| t.install_command.clone())
                .unwrap_or_else(|| format!("Fallback: {}", t.fallback));
            let row = Row::new(vec![
                status_cell,
                Cell::from(t.name.clone()),
                Cell::from(t.category.clone()),
                Cell::from(detail),
            ]);
            if idx == app.env_tool_idx {
                row.style(theme.selected())
            } else {
                row
            }
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(14),
            Constraint::Length(24),
            Constraint::Length(16),
            Constraint::Min(20),
        ],
    )
    .header(
        Row::new(vec!["Status", "Tool", "Category", "Path / Install Command"])
            .style(theme.title()),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(theme.border_active())
            .title(format!(
                " RE Toolchain Inventory ({}/{} installed) ",
                app.env.installed_count(),
                app.env.tools.len()
            )),
    );
    frame.render_widget(table, layout[1]);
}

fn render_sessions_tab(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &TuiApp,
    theme: ThemePalette,
    _glyphs: GlyphSet,
) {
    let items: Vec<ListItem<'_>> = app
        .sessions_cache
        .iter()
        .enumerate()
        .map(|(idx, s)| {
            let is_current = s.id == app.session.id;
            let marker = if is_current { "* " } else { "  " };
            let line = Line::from(vec![
                Span::styled(
                    format!("{marker}{:<42} ", s.title),
                    if idx == app.session_list_idx {
                        theme.selected()
                    } else {
                        theme.text()
                    },
                ),
                Span::styled(format!("{:<20} ", s.model), Style::default().fg(theme.secondary)),
                Span::styled(
                    format!("{} msgs  {}", s.message_count, s.updated_at.format("%Y-%m-%d %H:%M")),
                    theme.muted_style(),
                ),
            ]);
            let mut item = ListItem::new(line);
            if idx == app.session_list_idx {
                item = item.style(theme.selected());
            }
            item
        })
        .collect();

    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(theme.border_active())
            .title(" Saved Sessions (Enter: load | n: new | e: export Markdown | d: delete) "),
    );
    frame.render_widget(list, area);
}

fn render_status_bar(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &TuiApp,
    theme: ThemePalette,
    glyphs: GlyphSet,
) {
    let ctx_win = app
        .cfg
        .current_provider()
        .map_or(128_000, |p| p.context_window);
    let est = app.session.estimated_history_tokens();
    let pct = (est.saturating_mul(100)) / ctx_win.max(1);
    let cache_pct = app
        .session
        .usage
        .cache_hit_ratio_pct()
        .map_or_else(|| "n/a".to_owned(), |p| format!("{p}%"));

    let msg = if let Some(ref toast) = app.status_toast {
        toast.clone()
    } else {
        format!(
            "Tokens: in={} out={} cache={} ({}) {} Ctx: ~{est}/{ctx_win} ({pct}%) {} Shield: {} {} Theme: {}",
            app.session.usage.input_tokens,
            app.session.usage.output_tokens,
            app.session.usage.cache_read_tokens,
            cache_pct,
            glyphs.sep,
            glyphs.sep,
            app.session.taint.badge(),
            glyphs.sep,
            theme.id
        )
    };

    let bar_color = if app.session.taint.tainted {
        theme.danger
    } else if app.status_toast.is_some() || pct >= usize::from(app.cfg.agent.auto_compact_threshold_pct) {
        theme.warning
    } else {
        theme.muted
    };

    let bar = Paragraph::new(format!(" {msg}")).style(Style::default().fg(bar_color));
    frame.render_widget(bar, area);
}

fn render_keybinds_bar(frame: &mut Frame<'_>, area: Rect, _app: &TuiApp, theme: ThemePalette) {
    let line = Line::from(vec![
        Span::styled(" F1", Style::default().fg(theme.accent)),
        Span::styled(":Chat ", theme.muted_style()),
        Span::styled("F2/Ctrl+K", Style::default().fg(theme.accent)),
        Span::styled(":Connectors ", theme.muted_style()),
        Span::styled("F3/Ctrl+O", Style::default().fg(theme.accent)),
        Span::styled(":Settings ", theme.muted_style()),
        Span::styled("F4/Ctrl+E", Style::default().fg(theme.accent)),
        Span::styled(":RE Env ", theme.muted_style()),
        Span::styled("F5", Style::default().fg(theme.accent)),
        Span::styled(":Sessions ", theme.muted_style()),
        Span::styled("Ctrl+T", Style::default().fg(theme.accent)),
        Span::styled(":Theme ", theme.muted_style()),
        Span::styled("Ctrl+H", Style::default().fg(theme.accent)),
        Span::styled(":Help ", theme.muted_style()),
        Span::styled("Ctrl+Q", Style::default().fg(theme.accent)),
        Span::styled(":Quit", theme.muted_style()),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

fn render_approval_modal(
    frame: &mut Frame<'_>,
    root: Rect,
    approval: &crate::agent::ApprovalRequest,
    theme: ThemePalette,
    glyphs: GlyphSet,
) {
    let area = centered_rect(72, 46, root);
    frame.render_widget(Clear, area);

    let header_color = if approval.taint_escalated {
        theme.danger
    } else {
        theme.warning
    };
    let mut lines = vec![
        Line::from(Span::styled(
            format!(
                "{} Security Approval Required [{}]{}",
                glyphs.warn,
                approval.risk.label(),
                if approval.taint_escalated {
                    "  !! TAINT INTERLOCK !!"
                } else {
                    ""
                }
            ),
            Style::default()
                .fg(header_color)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(format!("Tool    : {}", approval.tool_name)),
        Line::from(format!("Reason  : {}", approval.reason)),
        Line::from(format!("Pattern : {}", approval.pattern_key)),
        Line::from(""),
        Line::from(Span::styled("Arguments:", Style::default().fg(theme.accent))),
        Line::from(approval.arguments_preview.clone()),
        Line::from(""),
    ];

    if approval.taint_escalated {
        lines.push(Line::from(vec![
            Span::styled("[y] Allow Once (careful!)   ", Style::default().fg(theme.warning).add_modifier(Modifier::BOLD)),
            Span::styled("[n] Deny (recommended)", Style::default().fg(theme.danger).add_modifier(Modifier::BOLD)),
        ]));
    } else {
        lines.push(Line::from(vec![
            Span::styled("[y] Allow Once   ", Style::default().fg(theme.success).add_modifier(Modifier::BOLD)),
            Span::styled("[a] Allow Pattern in Session   ", Style::default().fg(theme.info).add_modifier(Modifier::BOLD)),
            Span::styled("[n] Deny", Style::default().fg(theme.danger).add_modifier(Modifier::BOLD)),
        ]));
    }

    let modal = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(header_color).add_modifier(Modifier::BOLD))
                .title(if approval.taint_escalated {
                    " !! PROMPT-INJECTION TAINT CONFIRMATION !! "
                } else {
                    " Action Confirmation "
                }),
        );
    frame.render_widget(modal, area);
}

fn render_input_modal(
    frame: &mut Frame<'_>,
    root: Rect,
    modal: &crate::tui::state::InputModal,
    theme: ThemePalette,
) {
    let area = centered_rect(68, 28, root);
    frame.render_widget(Clear, area);

    let lines = vec![
        Line::from(Span::styled(modal.hint.clone(), theme.muted_style())),
        Line::from(""),
        Line::from(Span::styled(
            format!("> {}_", modal.value),
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "Enter: Confirm | Esc: Cancel",
            theme.muted_style(),
        )),
    ];

    let widget = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(theme.border_active())
            .title(Span::styled(format!(" {} ", modal.title), theme.title())),
    );
    frame.render_widget(widget, area);
}

fn render_help_overlay(frame: &mut Frame<'_>, root: Rect, theme: ThemePalette) {
    let area = centered_rect(76, 70, root);
    frame.render_widget(Clear, area);

    let mut lines = vec![
        Line::from(Span::styled(
            "REFORGE Quick Reference (Esc or Ctrl+H to close)",
            theme.title(),
        )),
        Line::from(""),
        Line::from(Span::styled("Global Shortcuts:", Style::default().fg(theme.secondary))),
        Line::from("  F1..F5            Switch tabs (Chat, Connectors, Settings, RE Env, Sessions)"),
        Line::from("  Ctrl+K / Ctrl+O   Jump to Connectors Switchboard / Settings Studio"),
        Line::from("  Ctrl+E / Ctrl+T   Jump to RE Environment / Cycle Color & Accessibility Theme"),
        Line::from("  Ctrl+N / Ctrl+Q   New Session / Save & Quit"),
        Line::from(""),
        Line::from(Span::styled("Slash Commands:", Style::default().fg(theme.secondary))),
    ];
    for (cmd, desc) in SLASH_COMMANDS {
        lines.push(Line::from(vec![
            Span::styled(format!("  {cmd:<18} "), Style::default().fg(theme.accent)),
            Span::styled(*desc, theme.text()),
        ]));
    }

    let help = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(theme.border_active())
            .title(" Help & Accessibility "),
    );
    frame.render_widget(help, area);
}

fn style_markdown_line(line: &str, theme: ThemePalette) -> Line<'_> {
    if line.starts_with("### ") || line.starts_with("## ") || line.starts_with("# ") {
        return Line::from(Span::styled(
            format!("  {line}"),
            theme.title(),
        ));
    }
    if line.trim_start().starts_with("```") {
        return Line::from(Span::styled(format!("  {line}"), theme.muted_style()));
    }
    if line.contains("[SEEN]") {
        return Line::from(Span::styled(
            format!("  {line}"),
            Style::default().fg(theme.success),
        ));
    }
    if line.contains("[INFERRED]") {
        return Line::from(Span::styled(
            format!("  {line}"),
            Style::default().fg(theme.warning),
        ));
    }
    if line.contains("[UNKNOWN]") {
        return Line::from(Span::styled(
            format!("  {line}"),
            Style::default().fg(theme.info),
        ));
    }
    Line::from(Span::styled(format!("  {line}"), theme.text()))
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vert[1])[1]
}
