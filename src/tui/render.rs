//! Accessible, high-contrast-ready `ratatui` renderer for all `reforge` views.

use crate::config::ConfigScope;
use crate::git::{DiffLineKind, parse_unified_diff};
use crate::theme::logo::{
    LOGO_TERM_ROWS, LOGO_WIDTH, PALETTE_CYAN_HORIZON, PALETTE_DEEP_COBALT, PALETTE_FORGE_GOLD,
    PALETTE_FURNACE_EMBER, PALETTE_ICE_SPECULAR, PALETTE_MOLTEN_AMBER, PALETTE_MOLTEN_HORIZON,
    PALETTE_OCEAN_STEEL, PALETTE_REFORGE_CYAN, PALETTE_WHITE_HOT_GOLD, render_logo_ratatui,
    render_wordmark_line,
};
use crate::theme::{
    AccessibilityMode, GlyphSet, ThemePalette, format_compact_count, resolve_theme,
    select_border_type, select_glyphs,
};
use crate::tui::markdown::render_markdown_lines;
use crate::tui::state::{
    ActiveTab, CommandPalette, GitSubView, SLASH_COMMANDS, SettingsCategory, TuiApp,
    char_to_byte_idx,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, HorizontalAlignment, Layout, Position, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Clear, List, ListItem, Paragraph, Row, Scrollbar,
    ScrollbarOrientation, ScrollbarState, Table, Tabs, Wrap,
};
use unicode_width::UnicodeWidthStr;

/// Render the entire `reforge` TUI frame.
pub fn draw(frame: &mut Frame<'_>, app: &mut TuiApp) {
    let theme = resolve_theme(&app.cfg.ui.theme, app.cfg.ui.accessibility_mode);
    let glyphs = select_glyphs(app.cfg.ui.ascii_only, app.cfg.ui.reduced_motion);
    let border_type = select_border_type(app.cfg.ui.ascii_only);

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

    app.hitboxes.header = chunks[0];
    app.hitboxes.main_area = chunks[1];
    app.hitboxes.list_inner = Rect::default();

    render_header(frame, chunks[0], app, theme, glyphs, border_type);

    match app.active_tab {
        ActiveTab::Chat => render_chat_tab(frame, chunks[1], app, theme, glyphs, border_type),
        ActiveTab::Connectors => {
            render_connectors_tab(frame, chunks[1], app, theme, glyphs, border_type);
        }
        ActiveTab::Settings => {
            render_settings_tab(frame, chunks[1], app, theme, glyphs, border_type);
        }
        ActiveTab::Environment => {
            render_environment_tab(frame, chunks[1], app, theme, glyphs, border_type);
        }
        ActiveTab::Sessions => {
            render_sessions_tab(frame, chunks[1], app, theme, glyphs, border_type);
        }
        ActiveTab::Git => {
            render_git_tab(frame, chunks[1], app, theme, glyphs, border_type);
        }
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
        render_help_overlay(frame, root_area, app, theme, border_type);
    }
    if app.show_logo_overlay {
        render_logo_overlay(frame, root_area, app, theme, border_type);
    }
    if let Some(pal) = app.command_palette.clone() {
        render_command_palette(frame, root_area, app, &pal, theme, glyphs, border_type);
    }
    if let Some(ref modal) = app.input_modal {
        render_input_modal(frame, root_area, modal, theme, border_type);
    }
    if let Some(ref approval) = app.pending_approval {
        render_approval_modal(frame, root_area, approval, theme, glyphs, border_type);
    }
}

fn no_color_active(app: &TuiApp) -> bool {
    std::env::var_os("NO_COLOR").is_some()
        || app.cfg.ui.accessibility_mode == AccessibilityMode::ScreenReader
        || app.cfg.ui.theme.eq_ignore_ascii_case("monochrome")
}

fn render_header(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &mut TuiApp,
    theme: ThemePalette,
    glyphs: GlyphSet,
    border_type: BorderType,
) {
    let compact = area.width < 112;
    let tab_specs: [(ActiveTab, String); 6] = if compact {
        [
            (ActiveTab::Chat, " F1 Chat ".to_owned()),
            (
                ActiveTab::Connectors,
                format!(" F2 Conn({}) ", app.session.enabled_connectors.len()),
            ),
            (ActiveTab::Settings, " F3 Cfg ".to_owned()),
            (
                ActiveTab::Environment,
                format!(" F4 Env({}) ", app.env.installed_count()),
            ),
            (
                ActiveTab::Sessions,
                format!(" F5 Sess({}) ", app.sessions_cache.len()),
            ),
            (
                ActiveTab::Git,
                if app.git_snapshot.is_repo && app.git_snapshot.dirty_files_count() > 0 {
                    format!(" F6 Git({}) ", app.git_snapshot.dirty_files_count())
                } else {
                    " F6 Git ".to_owned()
                },
            ),
        ]
    } else {
        [
            (ActiveTab::Chat, " F1 Chat ".to_owned()),
            (
                ActiveTab::Connectors,
                format!(
                    " F2 Connectors ({}/{}) ",
                    app.session.enabled_connectors.len(),
                    app.registry.all().len()
                ),
            ),
            (ActiveTab::Settings, " F3 Settings ".to_owned()),
            (
                ActiveTab::Environment,
                format!(
                    " F4 RE Env ({}/{}) ",
                    app.env.installed_count(),
                    app.env.tools.len()
                ),
            ),
            (
                ActiveTab::Sessions,
                format!(" F5 Sessions ({}) ", app.sessions_cache.len()),
            ),
            (
                ActiveTab::Git,
                if app.git_snapshot.is_repo {
                    let dirty = app.git_snapshot.dirty_files_count();
                    let br = truncate_display(&app.git_snapshot.branch, 14, app.cfg.ui.ascii_only);
                    if dirty > 0 {
                        format!(" F6 Git ({br}:{dirty}) ")
                    } else {
                        format!(" F6 Git ({br}) ")
                    }
                } else {
                    " F6 Git ".to_owned()
                },
            ),
        ]
    };

    // Compute exact dynamic mouse hitboxes from rendered tab widths + divider width
    // (Ratatui `Tabs` adds 1-space padding on each side of every tab title plus the divider).
    let div_w = glyphs.sep.width() as u16;
    app.hitboxes.tab_rects.clear();
    let mut cursor_x = area.x.saturating_add(1);
    for (idx, (tab, label)) in tab_specs.iter().enumerate() {
        let w = (label.width() as u16).saturating_add(2);
        let end_x = cursor_x.saturating_add(w);
        app.hitboxes.tab_rects.push((*tab, cursor_x, end_x));
        cursor_x = end_x;
        if idx + 1 < tab_specs.len() {
            cursor_x = cursor_x.saturating_add(div_w);
        }
    }

    let titles: Vec<Line<'_>> = tab_specs
        .into_iter()
        .map(|(_, label)| Line::from(label))
        .collect();

    let profile_color = match app.session.security_profile {
        crate::config::SecurityProfile::ReadOnly => theme.info,
        crate::config::SecurityProfile::Assisted => theme.warning,
        crate::config::SecurityProfile::Autonomous => theme.success,
    };

    let busy_badge = if app.is_busy {
        let frame_ch = glyphs.spinner[app.spinner_tick % glyphs.spinner.len()];
        format!(" {frame_ch} WORKING ")
    } else {
        format!(" {} READY ", glyphs.ok)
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
        .border_type(border_type)
        .border_style(theme.border_active())
        .title(Line::from(vec![
            Span::styled(
                if app.cfg.ui.ascii_only {
                    " * REFORGE "
                } else {
                    " ◆ REFORGE "
                },
                theme.title(),
            ),
            Span::styled(format!("{} ", glyphs.sep), theme.muted_style()),
            Span::styled(
                format!("{}:{} ", app.session.provider_id, app.session.model),
                Style::default()
                    .fg(theme.secondary)
                    .add_modifier(Modifier::BOLD),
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
                Style::default()
                    .fg(if app.is_busy {
                        theme.warning
                    } else {
                        theme.success
                    })
                    .add_modifier(Modifier::BOLD),
            ),
        ]));

    let tabs = Tabs::new(titles)
        .block(block)
        .select(app.active_tab.index())
        .divider(Span::styled(glyphs.sep, theme.muted_style()))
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
    app: &mut TuiApp,
    theme: ThemePalette,
    glyphs: GlyphSet,
    border_type: BorderType,
) {
    let ac_matches = app.slash_autocomplete_matches();

    // Auto-expand input box up to 4 visible text lines for multiline prompts (Shift/Alt+Enter)
    let total_input_lines = app.input.split('\n').count();
    let visible_input_lines = total_input_lines.clamp(1, 4) as u16;
    let input_height = visible_input_lines + 2;

    // Strictly 2 stable panes -> ZERO layout shift when slash autocomplete opens/closes!
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(8), Constraint::Length(input_height)])
        .split(area);

    let is_empty_welcome = app.session.messages.is_empty()
        && app.streaming_text.is_empty()
        && app.live_tools.is_empty();

    if is_empty_welcome {
        render_welcome_hero(frame, layout[0], app, theme, glyphs, border_type);
        app.chat_max_scroll = 0;
        app.chat_scroll = 0;
    } else {
        render_chat_transcript(frame, layout[0], app, theme, glyphs, border_type);
    }

    // 2. Floating Slash Autocomplete Overlay anchored directly above prompt (0 layout shift!)
    if !ac_matches.is_empty() && layout[0].height >= 4 {
        let popup_h = ((ac_matches.len() as u16) + 2).min(layout[0].height);
        let popup_y = layout[1].y.saturating_sub(popup_h);
        let popup_w = layout[1].width.min(92);
        let popup_area = Rect::new(layout[1].x, popup_y, popup_w, popup_h);
        frame.render_widget(Clear, popup_area);

        let sel = app.autocomplete_idx.min(ac_matches.len() - 1);
        let desc_budget = popup_w.saturating_sub(28) as usize;
        let items: Vec<ListItem<'_>> = ac_matches
            .into_iter()
            .enumerate()
            .map(|(i, (cmd, desc))| {
                let row_style = if i == sel {
                    theme.selected()
                } else {
                    Style::default()
                };
                let short_desc = truncate_display(desc, desc_budget, app.cfg.ui.ascii_only);
                ListItem::new(Line::from(vec![
                    Span::styled(
                        if i == sel {
                            format!(" {} ", glyphs.prompt)
                        } else {
                            "   ".to_owned()
                        },
                        if i == sel {
                            row_style
                        } else {
                            Style::default().fg(theme.accent)
                        },
                    ),
                    Span::styled(
                        format!("{cmd:<20} "),
                        if i == sel {
                            row_style
                        } else {
                            Style::default()
                                .fg(theme.accent)
                                .add_modifier(Modifier::BOLD)
                        },
                    ),
                    Span::styled(
                        short_desc,
                        if i == sel {
                            row_style
                        } else {
                            theme.muted_style()
                        },
                    ),
                ]))
                .style(row_style)
            })
            .collect();
        let ac_list = List::new(items).block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(border_type)
                .border_style(theme.border_active())
                .title(" Slash Commands (Up/Down: pick | Tab/Enter: insert) "),
        );
        frame.render_widget(ac_list, popup_area);
    }

    // 3. Prompt Input Box with smooth horizontal & vertical scroll + exact cursor
    let prompt_title = if app.is_busy {
        " Agent Running (Esc / Ctrl+C to cancel) "
    } else {
        " Prompt (Enter: send | Shift+Enter: newline | Ctrl+P: palette | /help) "
    };

    let prefix_width = (glyphs.prompt.width() + 1) as u16;
    let byte_pos = char_to_byte_idx(&app.input, app.input_cursor);
    let before = &app.input[..byte_pos];
    let cursor_row_abs = before.bytes().filter(|&b| b == b'\n').count() as u16;
    let last_line = before.rsplit('\n').next().unwrap_or("");
    let cursor_col_abs = last_line.width() as u16;

    let inner_w = layout[1].width.saturating_sub(2);
    let inner_h = layout[1].height.saturating_sub(2);
    let v_scroll = cursor_row_abs.saturating_sub(inner_h.saturating_sub(1));
    let avail_text_w = inner_w.saturating_sub(prefix_width).max(1);
    let h_scroll = cursor_col_abs.saturating_sub(avail_text_w.saturating_sub(1));

    let input_lines: Vec<Line<'_>> = if app.input.is_empty() && !app.is_busy {
        vec![Line::from(vec![
            Span::styled(
                format!("{} ", glyphs.prompt),
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                truncate_display(
                    "Ask REFORGE anything, or type /triage, /pipeline, /git, /diff, /review...",
                    avail_text_w as usize,
                    app.cfg.ui.ascii_only,
                ),
                theme.muted_style().add_modifier(Modifier::ITALIC),
            ),
        ])]
    } else {
        app.input
            .split('\n')
            .enumerate()
            .map(|(idx, seg)| {
                let prefix = if idx == 0 {
                    format!("{} ", glyphs.prompt)
                } else {
                    "  ".to_owned()
                };
                Line::from(vec![
                    Span::styled(
                        prefix,
                        Style::default()
                            .fg(theme.accent)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(seg.to_owned(), theme.text()),
                ])
            })
            .collect()
    };

    let input_box = Paragraph::new(input_lines)
        .scroll((v_scroll, h_scroll))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(border_type)
                .border_style(if app.is_busy {
                    Style::default().fg(theme.warning)
                } else {
                    theme.border_active()
                })
                .title(Span::styled(prompt_title, theme.title())),
        );
    frame.render_widget(input_box, layout[1]);

    // Position real terminal cursor inside prompt when Chat tab is active and no modal is open
    if !app.is_busy
        && app.pending_approval.is_none()
        && app.input_modal.is_none()
        && app.command_palette.is_none()
        && !app.show_help_overlay
        && !app.show_logo_overlay
    {
        let vis_col = prefix_width
            .saturating_add(cursor_col_abs)
            .saturating_sub(h_scroll);
        let vis_row = cursor_row_abs.saturating_sub(v_scroll);
        let cx = (layout[1].x + 1 + vis_col).min(layout[1].x + layout[1].width.saturating_sub(2));
        let cy = (layout[1].y + 1 + vis_row).min(layout[1].y + layout[1].height.saturating_sub(2));
        frame.set_cursor_position(Position::new(cx, cy));
    }
}

/// Render the startup Session Hero Card featuring the 100% pixel-perfect `REFORGE` emblem.
fn render_welcome_hero(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &TuiApp,
    theme: ThemePalette,
    glyphs: GlyphSet,
    border_type: BorderType,
) {
    let outer = Block::default()
        .borders(Borders::ALL)
        .border_type(border_type)
        .border_style(theme.border_inactive())
        .title(Span::styled(
            format!(" Session: {} ", app.session.title),
            theme.title(),
        ));
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let no_color = no_color_active(app);
    let logo_lines = render_logo_ratatui(app.cfg.ui.ascii_only, no_color);
    let version = env!("CARGO_PKG_VERSION");

    let hb_active = app.pipeline_handbook_active;

    let hero_info_lines = vec![
        render_wordmark_line(version, app.cfg.ui.ascii_only, no_color),
        Line::from(Span::styled(
            "Universal Cross-Platform Reverse Engineering Agent Workbench",
            Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                " Host ",
                Style::default()
                    .fg(theme.bg)
                    .bg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(" {} ({}) · {}   ", app.env.os, app.env.arch, app.env.shell),
                theme.text(),
            ),
            Span::styled(
                " Tools ",
                Style::default()
                    .fg(theme.bg)
                    .bg(theme.success)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    " {}/{} ready",
                    app.env.installed_count(),
                    app.env.tools.len()
                ),
                theme.text(),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                " Model ",
                Style::default()
                    .fg(theme.bg)
                    .bg(theme.secondary)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(" {}:{}   ", app.session.provider_id, app.session.model),
                theme.text(),
            ),
            Span::styled(
                " Theme ",
                Style::default()
                    .fg(theme.bg)
                    .bg(theme.info)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(" {} ({})", theme.name, theme.wcag_grade()),
                theme.muted_style(),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                " Pipeline ",
                Style::default()
                    .fg(theme.bg)
                    .bg(theme.warning)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                if hb_active {
                    " REFORGE_PIPELINE.md ACTIVE   "
                } else {
                    " Ready (/pipeline <target>)   "
                },
                if hb_active {
                    Style::default()
                        .fg(theme.success)
                        .add_modifier(Modifier::BOLD)
                } else {
                    theme.muted_style()
                },
            ),
            Span::styled(
                format!("Shield: {}", app.session.taint.badge()),
                Style::default()
                    .fg(if app.session.taint.tainted {
                        theme.danger
                    } else {
                        theme.success
                    })
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
    ];

    let quick_actions = vec![
        Line::from(Span::styled(
            "Quick-Start Commands & Shortcuts",
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(vec![
            Span::styled(
                format!(" {} ", glyphs.bullet),
                Style::default().fg(theme.success),
            ),
            Span::styled(
                "/triage <file>      ",
                Style::default()
                    .fg(theme.success)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("Zero-token binary/APK/ASAR/WASM/PCAP triage", theme.text()),
        ]),
        Line::from(vec![
            Span::styled(
                format!(" {} ", glyphs.bullet),
                Style::default().fg(theme.accent),
            ),
            Span::styled(
                "/pipeline <target>  ",
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "Auto-classify (14 archetypes) + REFORGE_PIPELINE.md",
                theme.text(),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                format!(" {} ", glyphs.bullet),
                Style::default().fg(theme.info),
            ),
            Span::styled(
                "/web <url> | /drift ",
                Style::default().fg(theme.info).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "Playwright/HTTP Web RE & Driftwatch dependency audit",
                theme.text(),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                format!(" {} ", glyphs.bullet),
                Style::default().fg(theme.secondary),
            ),
            Span::styled(
                "F2 / Ctrl+K         ",
                Style::default()
                    .fg(theme.secondary)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "Live Connectors Switchboard (toggle ON/OFF mid-session)",
                theme.text(),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                format!(" {} ", glyphs.bullet),
                Style::default().fg(theme.warning),
            ),
            Span::styled(
                "F3 / Ctrl+O         ",
                Style::default()
                    .fg(theme.warning)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "Settings Studio (10 themes, WCAG, User/Project scopes)",
                theme.text(),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                format!(" {} ", glyphs.bullet),
                Style::default().fg(theme.accent),
            ),
            Span::styled(
                "Ctrl+P | Ctrl+T     ",
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "Command Palette | Instant Theme Cycle | /logo",
                theme.text(),
            ),
        ]),
    ];

    if inner.width >= (LOGO_WIDTH as u16) + 2 && inner.height >= 13 {
        let vert = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length((LOGO_TERM_ROWS as u16) + 2),
                Constraint::Min(6),
            ])
            .split(inner);

        let logo_card = Paragraph::new(logo_lines)
            .alignment(HorizontalAlignment::Center)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_type(border_type)
                    .border_style(theme.border_inactive())
                    .title_bottom(
                        Line::from(Span::styled(
                            format!(" v{version} · Universal Reverse Engineering Agent "),
                            theme.muted_style(),
                        ))
                        .alignment(HorizontalAlignment::Center),
                    ),
            );
        frame.render_widget(logo_card, vert[0]);

        if inner.width >= 104 {
            let bottom_cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(46), Constraint::Percentage(54)])
                .split(vert[1]);

            let info_para = Paragraph::new(hero_info_lines)
                .wrap(Wrap { trim: false })
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .border_type(border_type)
                        .border_style(theme.border_inactive())
                        .title(Span::styled(
                            " Environment & Telemetry ",
                            theme.muted_style(),
                        )),
                );
            frame.render_widget(info_para, bottom_cols[0]);

            let actions_card = Paragraph::new(quick_actions)
                .wrap(Wrap { trim: false })
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .border_type(border_type)
                        .border_style(theme.border_inactive())
                        .title(Span::styled(" Quick Actions ", theme.muted_style())),
                );
            frame.render_widget(actions_card, bottom_cols[1]);
        } else {
            let mut combined = hero_info_lines;
            combined.push(Line::from(""));
            combined.extend(quick_actions);
            let card = Paragraph::new(combined).wrap(Wrap { trim: false }).block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_type(border_type)
                    .border_style(theme.border_inactive()),
            );
            frame.render_widget(card, vert[1]);
        }
    } else {
        // Compact stacked fallback for narrow terminals (< 72 cols)
        let mut stacked = Vec::new();
        stacked.extend(hero_info_lines);
        stacked.push(Line::from(""));
        stacked.extend(quick_actions);
        let para = Paragraph::new(stacked).wrap(Wrap { trim: false });
        frame.render_widget(para, inner);
    }
}

fn render_chat_transcript(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &mut TuiApp,
    theme: ThemePalette,
    glyphs: GlyphSet,
    border_type: BorderType,
) {
    let mut lines: Vec<Line<'static>> = Vec::new();
    for msg in &app.session.messages {
        let ts = if app.cfg.ui.show_timestamps {
            format!(" {}", msg.timestamp.strftime("%H:%M:%S"))
        } else {
            String::new()
        };
        match msg.role {
            crate::session::MessageRole::User => {
                lines.push(Line::from(vec![
                    Span::styled(
                        format!(" {} YOU ", glyphs.prompt),
                        Style::default()
                            .fg(theme.bg)
                            .bg(theme.accent)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(ts, theme.muted_style()),
                ]));
                for l in msg.content.lines() {
                    lines.push(Line::from(Span::styled(format!("  {l}"), theme.text())));
                }
                lines.push(Line::from(""));
            }
            crate::session::MessageRole::Assistant => {
                lines.push(Line::from(vec![
                    Span::styled(
                        format!(" {} REFORGE ", glyphs.bullet),
                        Style::default()
                            .fg(theme.bg)
                            .bg(theme.success)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(ts, theme.muted_style()),
                ]));
                if app.cfg.ui.show_thinking
                    && let Some(ref th) = msg.thinking
                    && !th.trim().is_empty()
                {
                    lines.push(Line::from(vec![
                        Span::raw("  "),
                        Span::styled(format!("{} ", glyphs.sep), theme.muted_style()),
                        Span::styled(
                            "reasoning",
                            theme.muted_style().add_modifier(Modifier::ITALIC),
                        ),
                    ]));
                    for l in th.lines().take(12) {
                        lines.push(Line::from(vec![
                            Span::raw("  "),
                            Span::styled(format!("{} ", glyphs.sep), theme.muted_style()),
                            Span::styled(l.to_owned(), theme.muted_style()),
                        ]));
                    }
                }
                lines.extend(render_markdown_lines(&msg.content, theme, glyphs));
                for tc in &msg.tool_calls {
                    lines.push(Line::from(vec![
                        Span::raw("  "),
                        Span::styled(
                            " TOOL ",
                            Style::default()
                                .fg(theme.bg)
                                .bg(theme.secondary)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!(" {} ", tc.name),
                            Style::default().fg(theme.info).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(tc.arguments.to_string(), theme.muted_style()),
                    ]));
                }
                lines.push(Line::from(""));
            }
            crate::session::MessageRole::Tool => {
                let tname = msg.tool_name.as_deref().unwrap_or("tool");
                let preview: String = msg.content.lines().take(5).collect::<Vec<_>>().join("\n");
                lines.push(Line::from(vec![
                    Span::raw("  "),
                    Span::styled(format!("{} ", glyphs.sep), Style::default().fg(theme.info)),
                    Span::styled(
                        format!("{tname} ({} bytes)", msg.content.len()),
                        Style::default().fg(theme.info).add_modifier(Modifier::BOLD),
                    ),
                ]));
                for l in preview.lines() {
                    lines.push(Line::from(vec![
                        Span::raw("  "),
                        Span::styled(format!("{} ", glyphs.sep), theme.border_inactive()),
                        Span::styled(l.to_owned(), theme.muted_style()),
                    ]));
                }
                lines.push(Line::from(""));
            }
            crate::session::MessageRole::System => {
                lines.push(Line::from(vec![
                    Span::styled(
                        " NOTICE ",
                        Style::default()
                            .fg(theme.bg)
                            .bg(theme.warning)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(ts, theme.muted_style()),
                ]));
                lines.extend(render_markdown_lines(&msg.content, theme, glyphs));
                lines.push(Line::from(""));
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
                    Span::styled(
                        format!("  {icon} {} ", t.name),
                        Style::default().fg(color).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(t.summary.clone(), theme.muted_style()),
                ]));
            }
        }
        if app.cfg.ui.show_thinking && !app.streaming_thinking.is_empty() {
            lines.push(Line::from(Span::styled(
                "  [reasoning...]",
                theme.muted_style().add_modifier(Modifier::ITALIC),
            )));
            for l in app
                .streaming_thinking
                .lines()
                .rev()
                .take(6)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
            {
                lines.push(Line::from(Span::styled(
                    format!("    {l}"),
                    theme.muted_style(),
                )));
            }
        }
        if !app.streaming_text.is_empty() {
            let spin = glyphs.spinner[app.spinner_tick % glyphs.spinner.len()];
            lines.push(Line::from(Span::styled(
                format!(" {spin} REFORGE (streaming) "),
                Style::default()
                    .fg(theme.bg)
                    .bg(theme.success)
                    .add_modifier(Modifier::BOLD),
            )));
            lines.extend(render_markdown_lines(&app.streaming_text, theme, glyphs));
        }
    }

    let inner_height = area.height.saturating_sub(2) as usize;
    let inner_width = area.width.saturating_sub(2) as usize;
    let total_lines = compute_visual_line_count(&lines, inner_width, app.cfg.ui.word_wrap);
    let max_scroll = total_lines
        .saturating_sub(inner_height)
        .min(usize::from(u16::MAX)) as u16;
    app.chat_max_scroll = max_scroll;
    let scroll = if app.auto_scroll {
        app.chat_scroll = max_scroll;
        max_scroll
    } else {
        let clamped = app.chat_scroll.min(max_scroll);
        app.chat_scroll = clamped;
        clamped
    };

    let mut chat_block = Block::default()
        .borders(Borders::ALL)
        .border_type(border_type)
        .border_style(theme.border_inactive())
        .title(Span::styled(
            format!(" Transcript: {} ", app.session.title),
            theme.title(),
        ));
    if !app.auto_scroll && max_scroll > 0 {
        chat_block = chat_block.title_bottom(
            Line::from(Span::styled(
                " ↓ Scrolled up — press End for latest ",
                Style::default()
                    .fg(theme.warning)
                    .add_modifier(Modifier::BOLD),
            ))
            .alignment(HorizontalAlignment::Right),
        );
    }

    let mut para = Paragraph::new(lines).block(chat_block).scroll((scroll, 0));
    if app.cfg.ui.word_wrap {
        para = para.wrap(Wrap { trim: false });
    }
    frame.render_widget(para, area);

    if max_scroll > 0 {
        let mut sb_state = ScrollbarState::new(total_lines).position(scroll as usize);
        let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
            .begin_symbol(None)
            .end_symbol(None)
            .style(theme.muted_style())
            .thumb_style(Style::default().fg(theme.accent));
        frame.render_stateful_widget(scrollbar, area, &mut sb_state);
    }
}

fn render_connectors_tab(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &mut TuiApp,
    theme: ThemePalette,
    glyphs: GlyphSet,
    border_type: BorderType,
) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(area);

    let total = app.filtered_connectors().len();
    if total > 0 && app.connector_idx >= total {
        app.connector_idx = total - 1;
    }
    app.connector_list_state.select(if total == 0 {
        None
    } else {
        Some(app.connector_idx)
    });

    let (items, detail_lines): (Vec<ListItem<'static>>, Vec<Line<'static>>) = {
        let filtered = app.filtered_connectors();
        let items: Vec<ListItem<'static>> = filtered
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
                    Span::styled(format!("~{}tok", c.estimated_tokens()), theme.muted_style()),
                ]);
                let mut item = ListItem::new(line);
                if idx == app.connector_idx {
                    item = item.style(theme.selected());
                }
                item
            })
            .collect();

        let mut detail_lines = Vec::new();
        if let Some(conn) = filtered.get(app.connector_idx) {
            let enabled = app.session.enabled_connectors.contains(&conn.id);
            detail_lines.push(Line::from(Span::styled(conn.name.clone(), theme.title())));
            detail_lines.push(Line::from(vec![
                Span::styled("Status   : ", theme.muted_style()),
                Span::styled(
                    if enabled {
                        " ACTIVE in this conversation "
                    } else {
                        " DISABLED (0 tokens used) "
                    },
                    if enabled {
                        Style::default()
                            .fg(theme.bg)
                            .bg(theme.success)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        theme.muted_style()
                    },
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
                    detail_lines.push(Line::from(format!(
                        "  {} {}: {}",
                        glyphs.bullet, r.target, r.fast_path
                    )));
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
        } else {
            detail_lines.push(Line::from(Span::styled(
                "No connectors match current filter. Press Esc to clear.",
                theme.muted_style(),
            )));
        }
        (items, detail_lines)
    };

    let scope_lbl = app.connector_import_scope.label();
    let filter_title = if app.connector_filter_active {
        format!(
            " Filter: /{}_ (Enter: apply | Esc: clear) ",
            app.connector_filter
        )
    } else if !app.connector_filter.is_empty() {
        format!(
            " Filter: '{}' (/: edit | Esc: clear) ",
            app.connector_filter
        )
    } else {
        " /: search | Space/Click: toggle | i: import | s: scope ".to_owned()
    };

    let list_block = Block::default()
        .borders(Borders::ALL)
        .border_type(border_type)
        .border_style(theme.border_active())
        .title(Span::styled(
            format!(" Unified Connectors Switchboard ({total} shown · import->{scope_lbl}) "),
            theme.title(),
        ))
        .title_bottom(Line::from(Span::styled(
            filter_title,
            if app.connector_filter_active {
                Style::default()
                    .fg(theme.warning)
                    .add_modifier(Modifier::BOLD)
            } else {
                theme.muted_style()
            },
        )));
    app.hitboxes.list_inner = list_block.inner(cols[0]);
    let list = List::new(items).block(list_block);
    frame.render_stateful_widget(list, cols[0], &mut app.connector_list_state);

    if total > 0 {
        let mut sb = ScrollbarState::new(total).position(app.connector_idx);
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .thumb_style(Style::default().fg(theme.accent)),
            cols[0],
            &mut sb,
        );
    }

    let inspector = Paragraph::new(detail_lines)
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(border_type)
                .border_style(theme.border_inactive())
                .title(" Connector Inspector (d: delete user/project) "),
        );
    frame.render_widget(inspector, cols[1]);
}

fn render_settings_tab(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &mut TuiApp,
    theme: ThemePalette,
    glyphs: GlyphSet,
    border_type: BorderType,
) {
    let show_swatch = app.settings_cat == SettingsCategory::ThemeAndAccessibility;
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints(if show_swatch {
            vec![
                Constraint::Length(3),
                Constraint::Length(4),
                Constraint::Min(6),
            ]
        } else {
            vec![Constraint::Length(3), Constraint::Min(6)]
        })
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
        .divider(Span::styled(glyphs.sep, theme.muted_style()))
        .style(theme.muted_style())
        .highlight_style(
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(border_type)
                .border_style(theme.border_inactive())
                .title(
                    " Universal Settings Studio (Tab: category | u: Save User | p: Save Project) ",
                ),
        );
    frame.render_widget(cat_tabs, layout[0]);

    let list_area = if show_swatch {
        // Live Theme Swatch & WCAG 2.1 Preview Strip
        let contrast_txt = theme.contrast_ratio().map_or_else(
            || "Terminal Native".to_owned(),
            |r| format!("{r:.1}:1 ({})", theme.wcag_grade()),
        );
        let swatch_lines = vec![
            Line::from(vec![
                Span::styled(format!(" {} ", theme.name), theme.title()),
                Span::styled(format!("— {}  ", theme.description), theme.muted_style()),
                Span::styled(
                    format!(" WCAG {contrast_txt} "),
                    Style::default()
                        .fg(theme.bg)
                        .bg(theme.success)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::raw(" "),
                Span::styled(
                    " ACCENT ",
                    Style::default()
                        .fg(theme.bg)
                        .bg(theme.accent)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(" "),
                Span::styled(
                    " SECOND ",
                    Style::default()
                        .fg(theme.bg)
                        .bg(theme.secondary)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(" "),
                Span::styled(
                    " [SEEN] ",
                    Style::default()
                        .fg(theme.bg)
                        .bg(theme.success)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(" "),
                Span::styled(
                    " [INFERRED] ",
                    Style::default()
                        .fg(theme.bg)
                        .bg(theme.warning)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(" "),
                Span::styled(
                    " DANGER ",
                    Style::default()
                        .fg(theme.bg)
                        .bg(theme.danger)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(" "),
                Span::styled(
                    " [UNKNOWN] ",
                    Style::default()
                        .fg(theme.bg)
                        .bg(theme.info)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
        ];
        let swatch = Paragraph::new(swatch_lines).block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(border_type)
                .border_style(theme.border_inactive())
                .title(" Live Theme Swatch & Accessibility Grade "),
        );
        frame.render_widget(swatch, layout[1]);
        layout[2]
    } else {
        layout[1]
    };

    let rows: Vec<(String, String, String)> = build_settings_rows(app, glyphs);
    let total = rows.len();
    if total > 0 && app.settings_idx >= total {
        app.settings_idx = total - 1;
    }
    app.settings_list_state.select(if total == 0 {
        None
    } else {
        Some(app.settings_idx)
    });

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
    let list_block = Block::default()
        .borders(Borders::ALL)
        .border_type(border_type)
        .border_style(theme.border_active())
        .title(" Enter/Space/Click: edit or toggle | a: Add Custom | r: Reload Env/.env | t: Test Connection ")
        .title_bottom(Line::from(Span::styled(scope_info, theme.muted_style())));
    app.hitboxes.list_inner = list_block.inner(list_area);
    let list = List::new(items).block(list_block);
    frame.render_stateful_widget(list, list_area, &mut app.settings_list_state);

    if total > 0 {
        let mut sb = ScrollbarState::new(total).position(app.settings_idx);
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .thumb_style(Style::default().fg(theme.accent)),
            list_area,
            &mut sb,
        );
    }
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
                let aliases = p.fallback_env_aliases();
                let env_hint = if aliases.is_empty() {
                    "Enter: edit env var name (also loads .env / OS env)".to_owned()
                } else {
                    format!("Enter: edit env var (aliases: {})", aliases.join(", "))
                };
                rows.push((
                    "API Key Env Var".to_owned(),
                    p.api_key_env.clone(),
                    env_hint,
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
                    "Space/Enter: cycle themes (craft-ext-core WCAG 2.1 validator)".to_owned(),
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
                "Space: off / standard / paranoid (cryptographic spotlighting + taint interlock)"
                    .to_owned(),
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
    app: &mut TuiApp,
    theme: ThemePalette,
    glyphs: GlyphSet,
    border_type: BorderType,
) {
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(7), Constraint::Min(6)])
        .split(area);

    let pms: Vec<&str> = app
        .env
        .package_managers
        .iter()
        .map(|p| p.binary())
        .collect();
    let dw_detected = crate::integrations::DriftwatchBridge::discover()
        .server_js_path
        .is_some();
    let pipeline_count =
        crate::pipeline::PipelineStore::new(app.cfg_mgr.project_dir.join("pipelines"))
            .list()
            .len();
    let hb_loaded = crate::awareness::load_active_pipeline_handbook(&app.cwd).is_some();
    let overview_lines = vec![
        Line::from(format!(
            "Host: {} ({}) | Shell: {} | Package Managers: {}",
            app.env.os,
            app.env.arch,
            app.env.shell,
            if pms.is_empty() {
                "none".to_owned()
            } else {
                pms.join(", ")
            }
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
            "Actions: [/] Filter Tools (name/category/installed/missing)  [t] Triage  [r] Re-Scan  [w] Setup Wizard",
            Style::default().fg(theme.accent),
        )),
    ];
    let overview = Paragraph::new(overview_lines)
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(border_type)
                .border_style(theme.border_inactive())
                .title(" Agent Live Self-Awareness Manifest "),
        );
    frame.render_widget(overview, layout[0]);

    let total = app.filtered_env_tools().len();
    if total > 0 && app.env_tool_idx >= total {
        app.env_tool_idx = total - 1;
    }
    app.env_table_state.select(if total == 0 {
        None
    } else {
        Some(app.env_tool_idx)
    });

    let rows: Vec<Row<'static>> = app
        .filtered_env_tools()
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

    let filter_bar = if app.env_filter_active {
        format!(" Filter: /{}_ (Enter: apply | Esc: clear) ", app.env_filter)
    } else if !app.env_filter.is_empty() {
        format!(
            " Filter: '{}' ({total}/{} shown · /: edit | Esc: clear) ",
            app.env_filter,
            app.env.tools.len()
        )
    } else {
        " Tip: press / to filter by name, category, 'installed', or 'missing' ".to_owned()
    };

    let table_block = Block::default()
        .borders(Borders::ALL)
        .border_type(border_type)
        .border_style(theme.border_active())
        .title(format!(
            " RE Toolchain Inventory ({}/{} installed · {total} shown) ",
            app.env.installed_count(),
            app.env.tools.len()
        ))
        .title_bottom(Line::from(Span::styled(
            filter_bar,
            if app.env_filter_active {
                Style::default()
                    .fg(theme.warning)
                    .add_modifier(Modifier::BOLD)
            } else {
                theme.muted_style()
            },
        )));
    app.hitboxes.list_inner = table_block.inner(layout[1]);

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
        Row::new(vec!["Status", "Tool", "Category", "Path / Install Command"]).style(theme.title()),
    )
    .row_highlight_style(theme.selected())
    .block(table_block);
    frame.render_stateful_widget(table, layout[1], &mut app.env_table_state);

    if total > 0 {
        let mut sb = ScrollbarState::new(total).position(app.env_tool_idx);
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .thumb_style(Style::default().fg(theme.accent)),
            layout[1],
            &mut sb,
        );
    }
}

fn render_sessions_tab(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &mut TuiApp,
    theme: ThemePalette,
    _glyphs: GlyphSet,
    border_type: BorderType,
) {
    let total = app.sessions_cache.len();
    if total > 0 && app.session_list_idx >= total {
        app.session_list_idx = total - 1;
    }
    app.session_list_state.select(if total == 0 {
        None
    } else {
        Some(app.session_list_idx)
    });

    let items: Vec<ListItem<'_>> = if total == 0 {
        vec![ListItem::new(Line::from(Span::styled(
            "  No saved sessions yet. Start chatting in F1 Chat or press [n] for a new session.",
            theme.muted_style(),
        )))]
    } else {
        app.sessions_cache
            .iter()
            .enumerate()
            .map(|(idx, s)| {
                let is_current = s.id == app.session.id;
                let marker = if is_current { "● " } else { "  " };
                let line = Line::from(vec![
                    Span::styled(
                        format!("{marker}{:<42} ", s.title),
                        if idx == app.session_list_idx {
                            theme.selected()
                        } else {
                            theme.text()
                        },
                    ),
                    Span::styled(
                        format!("{:<20} ", s.model),
                        Style::default().fg(theme.secondary),
                    ),
                    Span::styled(
                        format!(
                            "{} msgs  {}",
                            s.message_count,
                            s.updated_at.strftime("%Y-%m-%d %H:%M")
                        ),
                        theme.muted_style(),
                    ),
                ]);
                let mut item = ListItem::new(line);
                if idx == app.session_list_idx {
                    item = item.style(theme.selected());
                }
                item
            })
            .collect()
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(border_type)
        .border_style(theme.border_active())
        .title(" Saved Sessions (Enter: load | n: new | e: export Markdown | d: delete) ");
    app.hitboxes.list_inner = block.inner(area);
    let list = List::new(items).block(block);
    frame.render_stateful_widget(list, area, &mut app.session_list_state);

    if total > 0 {
        let mut sb = ScrollbarState::new(total).position(app.session_list_idx);
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .thumb_style(Style::default().fg(theme.accent)),
            area,
            &mut sb,
        );
    }
}

fn render_git_tab(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &mut TuiApp,
    theme: ThemePalette,
    glyphs: GlyphSet,
    border_type: BorderType,
) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(8)])
        .split(area);

    // 1. Top Git status + Sub-view bar
    let snap = &app.git_snapshot;
    let subview_bar = if snap.is_repo {
        let sha = snap.head_short.as_deref().unwrap_or("unborn");
        let track = if snap.ahead > 0 || snap.behind > 0 {
            format!(" [↑{} ↓{}]", snap.ahead, snap.behind)
        } else {
            String::new()
        };
        let active_style = Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD | Modifier::UNDERLINED);
        let tab_style = |sv: GitSubView| {
            if app.git_subview == sv {
                active_style
            } else {
                theme.muted_style()
            }
        };
        Line::from(vec![
            Span::styled(" [1] Changes ", tab_style(GitSubView::Changes)),
            Span::styled(format!("{} ", glyphs.sep), theme.muted_style()),
            Span::styled(" [2] History ", tab_style(GitSubView::History)),
            Span::styled(format!("{} ", glyphs.sep), theme.muted_style()),
            Span::styled(" [3] Branches ", tab_style(GitSubView::Branches)),
            Span::styled(format!(" {} ", glyphs.sep), theme.muted_style()),
            Span::styled(
                format!("{} ({sha}){track}", snap.branch),
                Style::default()
                    .fg(theme.secondary)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    "  staged:{} unstaged:{} untracked:{} ",
                    snap.staged_count, snap.unstaged_count, snap.untracked_count
                ),
                theme.text(),
            ),
            Span::styled(
                format!("+{} ", snap.total_additions),
                Style::default()
                    .fg(theme.success)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("-{}", snap.total_deletions),
                Style::default()
                    .fg(theme.danger)
                    .add_modifier(Modifier::BOLD),
            ),
        ])
    } else {
        Line::from(vec![
            Span::styled(
                " Not inside a Git repository — ",
                Style::default()
                    .fg(theme.warning)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "use `/diff <fileA> <fileB>` for standalone text & RE Structural Binary Diff",
                theme.muted_style(),
            ),
        ])
    };

    let header_block = Block::default()
        .borders(Borders::ALL)
        .border_type(border_type)
        .border_style(theme.border_inactive())
        .title(Span::styled(
            " Git & Diff Workbench (1/2/3: view | Space: stage | c: commit | C: AI commit | R: AI review | d: DLP scan | w: checkpoint | r: refresh) ",
            theme.title(),
        ));
    frame.render_widget(Paragraph::new(subview_bar).block(header_block), outer[0]);

    // 2. Main Split Pane: Left Selector List (38%) | Right Colored Diff Viewer (62%)
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(38), Constraint::Percentage(62)])
        .split(outer[1]);

    // Build owned list items before mutating state
    let (list_title, list_items): (String, Vec<ListItem<'static>>) = match app.git_subview {
        GitSubView::Changes => {
            let title = format!(
                " Working Tree ({} file{}) ",
                app.git_snapshot.entries.len(),
                if app.git_snapshot.entries.len() == 1 {
                    ""
                } else {
                    "s"
                }
            );
            let items: Vec<ListItem<'static>> = if app.git_snapshot.entries.is_empty() {
                vec![ListItem::new(Line::from(Span::styled(
                    "  Working tree clean (0 modified files)",
                    Style::default().fg(theme.success),
                )))]
            } else {
                app.git_snapshot
                    .entries
                    .iter()
                    .enumerate()
                    .map(|(idx, e)| {
                        let sel = idx == app.git_item_idx;
                        let badge_color = if e.conflicted {
                            theme.danger
                        } else if e.staged && e.unstaged {
                            theme.warning
                        } else if e.staged {
                            theme.success
                        } else if e.untracked {
                            theme.info
                        } else {
                            theme.accent
                        };
                        let stats = if e.total_additions() > 0 || e.total_deletions() > 0 {
                            format!(" +{} -{}", e.total_additions(), e.total_deletions())
                        } else {
                            String::new()
                        };
                        ListItem::new(Line::from(vec![
                            Span::styled(
                                format!(" [{}] ", e.porcelain_code()),
                                Style::default()
                                    .fg(badge_color)
                                    .add_modifier(Modifier::BOLD),
                            ),
                            Span::styled(
                                e.path.clone(),
                                if sel { theme.selected() } else { theme.text() },
                            ),
                            Span::styled(stats, theme.muted_style()),
                        ]))
                        .style(if sel {
                            theme.selected()
                        } else {
                            Style::default()
                        })
                    })
                    .collect()
            };
            (title, items)
        }
        GitSubView::History => {
            let title = format!(
                " Commit Log ({} recent) ",
                app.git_snapshot.recent_commits.len()
            );
            let items: Vec<ListItem<'static>> = if app.git_snapshot.recent_commits.is_empty() {
                vec![ListItem::new(Line::from(Span::styled(
                    "  No commits yet.",
                    theme.muted_style(),
                )))]
            } else {
                app.git_snapshot
                    .recent_commits
                    .iter()
                    .enumerate()
                    .map(|(idx, c)| {
                        let sel = idx == app.git_item_idx;
                        ListItem::new(Line::from(vec![
                            Span::styled(
                                format!(" {} ", c.short_hash),
                                Style::default()
                                    .fg(theme.accent)
                                    .add_modifier(Modifier::BOLD),
                            ),
                            Span::styled(
                                c.subject.clone(),
                                if sel { theme.selected() } else { theme.text() },
                            ),
                            Span::styled(format!("  ({})", c.relative_date), theme.muted_style()),
                        ]))
                        .style(if sel {
                            theme.selected()
                        } else {
                            Style::default()
                        })
                    })
                    .collect()
            };
            (title, items)
        }
        GitSubView::Branches => {
            let title = format!(
                " Branches ({}) & Stashes ({}) ",
                app.git_snapshot.branches.len(),
                app.git_snapshot.stashes.len()
            );
            let mut items: Vec<ListItem<'static>> = Vec::new();
            let mut row_idx = 0usize;
            for br in &app.git_snapshot.branches {
                let sel = row_idx == app.git_item_idx;
                let mark = if br.is_current { "* " } else { "  " };
                items.push(
                    ListItem::new(Line::from(vec![
                        Span::styled(
                            format!(" {mark}"),
                            Style::default()
                                .fg(theme.success)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            br.name.clone(),
                            if sel {
                                theme.selected()
                            } else if br.is_current {
                                Style::default()
                                    .fg(theme.success)
                                    .add_modifier(Modifier::BOLD)
                            } else {
                                theme.text()
                            },
                        ),
                        Span::styled(
                            if br.track_summary.is_empty() {
                                String::new()
                            } else {
                                format!(" {}", br.track_summary)
                            },
                            theme.muted_style(),
                        ),
                    ]))
                    .style(if sel {
                        theme.selected()
                    } else {
                        Style::default()
                    }),
                );
                row_idx += 1;
            }
            for st in &app.git_snapshot.stashes {
                let sel = row_idx == app.git_item_idx;
                items.push(
                    ListItem::new(Line::from(vec![
                        Span::styled(
                            format!(" [STASH] {} ", st.reference),
                            Style::default()
                                .fg(theme.warning)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            st.message.clone(),
                            if sel { theme.selected() } else { theme.text() },
                        ),
                    ]))
                    .style(if sel {
                        theme.selected()
                    } else {
                        Style::default()
                    }),
                );
                row_idx += 1;
            }
            if items.is_empty() {
                items.push(ListItem::new(Line::from(Span::styled(
                    "  No branches or stashes.",
                    theme.muted_style(),
                ))));
            }
            (title, items)
        }
    };

    let list_len = app.git_active_list_len();
    if list_len == 0 {
        app.git_list_state.select(None);
    } else {
        app.git_item_idx = app.git_item_idx.min(list_len - 1);
        app.git_list_state.select(Some(app.git_item_idx));
    }

    let left_block = Block::default()
        .borders(Borders::ALL)
        .border_type(border_type)
        .border_style(theme.border_active())
        .title(Span::styled(list_title, theme.title()));
    app.hitboxes.list_inner = left_block.inner(cols[0]);
    let list_widget = List::new(list_items).block(left_block);
    frame.render_stateful_widget(list_widget, cols[0], &mut app.git_list_state);

    if list_len > cols[0].height.saturating_sub(2) as usize {
        let mut sb = ScrollbarState::new(list_len).position(app.git_item_idx);
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .thumb_style(Style::default().fg(theme.accent)),
            cols[0],
            &mut sb,
        );
    }

    // Right Pane: Color-Coded Unified Diff Viewer with Old/New Line Numbers
    let diff_lines = render_colorized_diff_lines(&app.git_diff_text, theme, glyphs);
    let total_lines = diff_lines.len();
    let visible_rows = cols[1].height.saturating_sub(2) as usize;
    let max_scroll = total_lines.saturating_sub(visible_rows) as u16;
    app.git_diff_max_scroll = max_scroll;
    app.git_diff_scroll = app.git_diff_scroll.min(max_scroll);

    let diff_title = format!(
        " {} (PgUp/PgDn or J/K to scroll | t: staged/unstaged) ",
        app.git_diff_title
    );
    let diff_block = Block::default()
        .borders(Borders::ALL)
        .border_type(border_type)
        .border_style(theme.border_inactive())
        .title(Span::styled(diff_title, theme.title()));
    let diff_para = Paragraph::new(diff_lines)
        .scroll((app.git_diff_scroll, 0))
        .block(diff_block);
    frame.render_widget(diff_para, cols[1]);

    if max_scroll > 0 {
        let mut sb = ScrollbarState::new(total_lines).position(app.git_diff_scroll as usize);
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .thumb_style(Style::default().fg(theme.secondary)),
            cols[1],
            &mut sb,
        );
    }
}

fn render_colorized_diff_lines(
    raw: &str,
    theme: ThemePalette,
    glyphs: GlyphSet,
) -> Vec<Line<'static>> {
    let parsed = parse_unified_diff(raw);
    let mut out = Vec::new();

    // Preserve commit header metadata above the first `diff --git` (for `git show`)
    if let Some(pos) = raw.find("diff --git ")
        && pos > 0
    {
        for hdr in raw[..pos].lines() {
            let style = if hdr.starts_with("commit ") {
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD)
            } else if hdr.starts_with("Author:") || hdr.starts_with("Date:") {
                theme.muted_style()
            } else {
                theme.text()
            };
            out.push(Line::from(Span::styled(format!(" {hdr}"), style)));
        }
    }

    if parsed.files.is_empty() {
        if out.is_empty() {
            for l in raw.lines() {
                out.push(Line::from(Span::styled(format!(" {l}"), theme.text())));
            }
        }
        return out;
    }

    for file in &parsed.files {
        for dl in &file.lines {
            let old_s = dl
                .old_lineno
                .map_or_else(|| "    ".to_owned(), |n| format!("{n:>4}"));
            let new_s = dl
                .new_lineno
                .map_or_else(|| "    ".to_owned(), |n| format!("{n:>4}"));

            match dl.kind {
                DiffLineKind::FileHeader => out.push(Line::from(Span::styled(
                    format!(" {}", dl.text),
                    Style::default()
                        .fg(theme.warning)
                        .add_modifier(Modifier::BOLD),
                ))),
                DiffLineKind::HunkHeader => out.push(Line::from(Span::styled(
                    format!(" {}", dl.text),
                    Style::default()
                        .fg(theme.secondary)
                        .bg(theme.surface)
                        .add_modifier(Modifier::BOLD),
                ))),
                DiffLineKind::Added => out.push(Line::from(vec![
                    Span::styled(
                        format!(" {old_s} {new_s} {} ", glyphs.sep),
                        theme.muted_style(),
                    ),
                    Span::styled(
                        dl.text.clone(),
                        Style::default().fg(theme.success).bg(theme.surface),
                    ),
                ])),
                DiffLineKind::Removed => out.push(Line::from(vec![
                    Span::styled(
                        format!(" {old_s} {new_s} {} ", glyphs.sep),
                        theme.muted_style(),
                    ),
                    Span::styled(
                        dl.text.clone(),
                        Style::default().fg(theme.danger).bg(theme.surface),
                    ),
                ])),
                DiffLineKind::Context => out.push(Line::from(vec![
                    Span::styled(
                        format!(" {old_s} {new_s} {} ", glyphs.sep),
                        theme.muted_style(),
                    ),
                    Span::styled(dl.text.clone(), theme.text()),
                ])),
                DiffLineKind::Meta => out.push(Line::from(Span::styled(
                    format!(" {}", dl.text),
                    theme.muted_style().add_modifier(Modifier::ITALIC),
                ))),
            }
        }
    }

    out
}

fn render_status_bar(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &TuiApp,
    theme: ThemePalette,
    glyphs: GlyphSet,
) {
    if let Some(ref toast) = app.status_toast {
        let line = Line::from(vec![
            Span::styled(
                format!(" {} ", glyphs.bullet),
                Style::default()
                    .fg(theme.bg)
                    .bg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(" {toast}"),
                Style::default()
                    .fg(theme.warning)
                    .add_modifier(Modifier::BOLD),
            ),
        ]);
        frame.render_widget(Paragraph::new(line), area);
        return;
    }

    let ctx_win = app
        .cfg
        .current_provider()
        .map_or(128_000, |p| p.context_window);
    let est = app.session.estimated_history_tokens();
    let pct = ((est.saturating_mul(100)) / ctx_win.max(1)).min(100);
    let cache_pct = app
        .session
        .usage
        .cache_hit_ratio_pct()
        .map_or_else(|| "n/a".to_owned(), |p| format!("{p}%"));

    // Visual 10-cell Context Budget progress meter
    let filled = (pct / 10).min(10);
    let empty = 10usize.saturating_sub(filled);
    let (fill_ch, empty_ch) = if app.cfg.ui.ascii_only {
        ('#', '-')
    } else {
        ('█', '░')
    };
    let meter = format!(
        "[{}{}]",
        fill_ch.to_string().repeat(filled),
        empty_ch.to_string().repeat(empty)
    );
    let meter_color = if pct >= usize::from(app.cfg.agent.auto_compact_threshold_pct) {
        theme.danger
    } else if pct >= 55 {
        theme.warning
    } else {
        theme.success
    };

    let shield_color = if app.session.taint.tainted {
        theme.danger
    } else {
        theme.success
    };

    let mut spans = vec![
        Span::styled(" Ctx ", theme.muted_style()),
        Span::styled(meter, Style::default().fg(meter_color)),
        Span::styled(
            format!(
                " {pct}% (~{}/{}) ",
                format_compact_count(est),
                format_compact_count(ctx_win)
            ),
            Style::default().fg(meter_color),
        ),
        Span::styled(format!("{} ", glyphs.sep), theme.muted_style()),
        Span::styled(
            format!(
                "Tok in:{} out:{} ",
                format_compact_count(app.session.usage.input_tokens as usize),
                format_compact_count(app.session.usage.output_tokens as usize),
            ),
            theme.text(),
        ),
        Span::styled(
            format!("Cache:{cache_pct} "),
            Style::default().fg(theme.accent),
        ),
    ];

    if let Some(git_badge) = app.git_snapshot.compact_badge(app.cfg.ui.ascii_only) {
        let git_color = if app.git_snapshot.conflict_count > 0 {
            theme.danger
        } else if app.git_snapshot.is_clean() {
            theme.success
        } else {
            theme.warning
        };
        spans.push(Span::styled(
            format!("{} ", glyphs.sep),
            theme.muted_style(),
        ));
        spans.push(Span::styled(
            format!("{git_badge} "),
            Style::default().fg(git_color).add_modifier(Modifier::BOLD),
        ));
    }

    spans.extend([
        Span::styled(format!("{} ", glyphs.sep), theme.muted_style()),
        Span::styled(
            format!("Shield:{} ", app.session.taint.badge()),
            Style::default()
                .fg(shield_color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(format!("{} ", glyphs.sep), theme.muted_style()),
        Span::styled(format!("Theme:{}", theme.id), theme.muted_style()),
    ]);

    let line = Line::from(spans);

    frame.render_widget(Paragraph::new(line), area);
}

fn render_keybinds_bar(frame: &mut Frame<'_>, area: Rect, _app: &TuiApp, theme: ThemePalette) {
    let key_style = Style::default()
        .fg(theme.accent)
        .add_modifier(Modifier::BOLD);
    let line = Line::from(vec![
        Span::styled(" Ctrl+P", key_style),
        Span::styled(":Palette ", theme.muted_style()),
        Span::styled("F1", key_style),
        Span::styled(":Chat ", theme.muted_style()),
        Span::styled("F2/Ctrl+K", key_style),
        Span::styled(":Connectors ", theme.muted_style()),
        Span::styled("F3/Ctrl+O", key_style),
        Span::styled(":Settings ", theme.muted_style()),
        Span::styled("F4", key_style),
        Span::styled(":RE Env ", theme.muted_style()),
        Span::styled("F5", key_style),
        Span::styled(":Sessions ", theme.muted_style()),
        Span::styled("F6/Ctrl+G", key_style),
        Span::styled(":Git ", theme.muted_style()),
        Span::styled("Ctrl+T", key_style),
        Span::styled(":Theme ", theme.muted_style()),
        Span::styled("Ctrl+H", key_style),
        Span::styled(":Help ", theme.muted_style()),
        Span::styled("Ctrl+Q", key_style),
        Span::styled(":Quit", theme.muted_style()),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

fn render_command_palette(
    frame: &mut Frame<'_>,
    root: Rect,
    app: &mut TuiApp,
    pal: &CommandPalette,
    theme: ThemePalette,
    glyphs: GlyphSet,
    border_type: BorderType,
) {
    let area = centered_rect_clamped(72, 64, 58, 14, root);
    frame.render_widget(Clear, area);

    let outer = Block::default()
        .borders(Borders::ALL)
        .border_type(border_type)
        .border_style(theme.border_active())
        .title(Span::styled(
            " Command Palette (Type to filter | Up/Down: select | Enter: run | Esc: close) ",
            theme.title(),
        ));
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(4)])
        .split(inner);

    let search = Paragraph::new(Line::from(vec![
        Span::styled(
            format!(" {} ", glyphs.prompt),
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(pal.query.clone(), theme.text()),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(border_type)
            .border_style(theme.border_inactive())
            .title(" Search Actions "),
    );
    frame.render_widget(search, chunks[0]);

    let cx = (chunks[0].x + 1 + (glyphs.prompt.width() as u16) + 2 + (pal.query.width() as u16))
        .min(chunks[0].x + chunks[0].width.saturating_sub(2));
    frame.set_cursor_position(Position::new(cx, chunks[0].y + 1));

    let matches = app.filtered_palette_actions();
    let match_len = matches.len();
    let sel = if match_len == 0 {
        app.palette_list_state.select(None);
        0
    } else {
        let s = pal.selected_idx.min(match_len - 1);
        app.palette_list_state.select(Some(s));
        s
    };
    let title_budget = (chunks[1].width as usize).saturating_sub(28).max(16);
    let items: Vec<ListItem<'_>> = if match_len == 0 {
        vec![ListItem::new(Line::from(Span::styled(
            "  No matching commands.",
            theme.muted_style(),
        )))]
    } else {
        matches
            .iter()
            .enumerate()
            .map(|(idx, a)| {
                let is_sel = idx == sel;
                let base = if is_sel {
                    theme.selected()
                } else {
                    theme.text()
                };
                let title_str = truncate_display(a.title, title_budget, app.cfg.ui.ascii_only);
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!(" [{:<6}] ", a.category),
                        if is_sel {
                            base
                        } else {
                            Style::default().fg(theme.secondary)
                        },
                    ),
                    Span::styled(format!("{title_str:<title_budget$} "), base),
                    Span::styled(
                        a.shortcut,
                        if is_sel {
                            base
                        } else {
                            Style::default().fg(theme.accent)
                        },
                    ),
                ]))
                .style(if is_sel {
                    theme.selected()
                } else {
                    Style::default()
                })
            })
            .collect()
    };

    let list = List::new(items);
    frame.render_stateful_widget(list, chunks[1], &mut app.palette_list_state);

    if match_len > chunks[1].height as usize {
        let mut sb = ScrollbarState::new(match_len).position(sel);
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .thumb_style(Style::default().fg(theme.accent)),
            chunks[1],
            &mut sb,
        );
    }
}

fn render_logo_overlay(
    frame: &mut Frame<'_>,
    root: Rect,
    app: &TuiApp,
    theme: ThemePalette,
    border_type: BorderType,
) {
    let area = centered_rect(86, 56, root);
    frame.render_widget(Clear, area);

    let no_color = no_color_active(app);
    let mut lines: Vec<Line<'static>> = vec![Line::from("")];
    lines.extend(render_logo_ratatui(app.cfg.ui.ascii_only, no_color));
    lines.push(Line::from(""));
    lines.push(render_wordmark_line(
        env!("CARGO_PKG_VERSION"),
        app.cfg.ui.ascii_only,
        no_color,
    ));
    lines.push(Line::from(Span::styled(
        "100% Pixel-Perfect Full Wordmark (70x12 px -> 70x6 solid half-blocks, anodized dual-forge sheen)",
        theme.muted_style(),
    )));
    lines.push(Line::from(""));

    if !app.cfg.ui.ascii_only && !no_color {
        let light_swatch = |rgb: crate::theme::logo::Rgb, label: &'static str| -> Span<'static> {
            Span::styled(
                format!(" {label} {} ", rgb.to_hex()),
                Style::default()
                    .fg(Color::Rgb(15, 23, 42))
                    .bg(rgb.to_ratatui())
                    .add_modifier(Modifier::BOLD),
            )
        };
        let dark_swatch = |rgb: crate::theme::logo::Rgb, label: &'static str| -> Span<'static> {
            Span::styled(
                format!(" {label} {} ", rgb.to_hex()),
                Style::default()
                    .fg(Color::Rgb(248, 250, 252))
                    .bg(rgb.to_ratatui())
                    .add_modifier(Modifier::BOLD),
            )
        };
        lines.push(Line::from(vec![
            light_swatch(PALETTE_ICE_SPECULAR, "ICE"),
            Span::raw(" "),
            light_swatch(PALETTE_REFORGE_CYAN, "CYAN"),
            Span::raw(" "),
            light_swatch(PALETTE_CYAN_HORIZON, "GLINT"),
            Span::raw(" "),
            dark_swatch(PALETTE_OCEAN_STEEL, "STEEL"),
            Span::raw(" "),
            dark_swatch(PALETTE_DEEP_COBALT, "COBALT"),
        ]));
        lines.push(Line::from(vec![
            light_swatch(PALETTE_WHITE_HOT_GOLD, "SPEC"),
            Span::raw(" "),
            light_swatch(PALETTE_FORGE_GOLD, "GOLD"),
            Span::raw(" "),
            light_swatch(PALETTE_MOLTEN_HORIZON, "GLINT"),
            Span::raw(" "),
            light_swatch(PALETTE_MOLTEN_AMBER, "AMBER"),
            Span::raw(" "),
            dark_swatch(PALETTE_FURNACE_EMBER, "EMBER"),
        ]));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "CLI Export: reforge logo --svg assets/reforge-logo.svg --png assets/reforge-logo.png",
        Style::default().fg(theme.accent),
    )));
    lines.push(Line::from(Span::styled(
        "Press Esc or Enter to close",
        theme.muted_style(),
    )));

    let card = Paragraph::new(lines)
        .alignment(HorizontalAlignment::Center)
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(border_type)
                .border_style(theme.border_active())
                .title(Span::styled(
                    " REFORGE Brand Emblem & Palette ",
                    theme.title(),
                )),
        );
    frame.render_widget(card, area);
}

fn render_approval_modal(
    frame: &mut Frame<'_>,
    root: Rect,
    approval: &crate::agent::ApprovalRequest,
    theme: ThemePalette,
    glyphs: GlyphSet,
    border_type: BorderType,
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
        Line::from(Span::styled(
            "Arguments:",
            Style::default().fg(theme.accent),
        )),
        Line::from(approval.arguments_preview.clone()),
        Line::from(""),
    ];

    if approval.taint_escalated {
        lines.push(Line::from(vec![
            Span::styled(
                "[y] Allow Once (careful!)   ",
                Style::default()
                    .fg(theme.warning)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "[n] Deny (recommended)",
                Style::default()
                    .fg(theme.danger)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
    } else {
        lines.push(Line::from(vec![
            Span::styled(
                "[y] Allow Once   ",
                Style::default()
                    .fg(theme.success)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "[a] Allow Pattern in Session   ",
                Style::default().fg(theme.info).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "[n] Deny",
                Style::default()
                    .fg(theme.danger)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
    }

    let modal = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(border_type)
            .border_style(
                Style::default()
                    .fg(header_color)
                    .add_modifier(Modifier::BOLD),
            )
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
    border_type: BorderType,
) {
    let area = centered_rect_clamped(68, 28, 52, 9, root);
    frame.render_widget(Clear, area);

    let byte_pos = char_to_byte_idx(&modal.value, modal.cursor);
    let col_abs = modal.value[..byte_pos].width() as u16;
    let avail_w = area.width.saturating_sub(5).max(1);
    let h_scroll = col_abs.saturating_sub(avail_w.saturating_sub(1));

    // Slice visible horizontal window of `modal.value` so hint & footer stay fixed while input scrolls cleanly!
    let visible_val = slice_display_window(&modal.value, h_scroll as usize, avail_w as usize);

    let lines = vec![
        Line::from(Span::styled(modal.hint.clone(), theme.muted_style())),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "> ",
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(visible_val, theme.text()),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "Enter: Confirm | Left/Right/Home/End: Edit | Ctrl+U: Clear | Esc: Cancel",
            theme.muted_style(),
        )),
    ];

    let widget = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(border_type)
            .border_style(theme.border_active())
            .title(Span::styled(format!(" {} ", modal.title), theme.title())),
    );
    frame.render_widget(widget, area);

    let vis_col = col_abs.saturating_sub(h_scroll);
    let cx = (area.x + 1 + 2 + vis_col).min(area.x + area.width.saturating_sub(2));
    let cy = (area.y + 1 + 2).min(area.y + area.height.saturating_sub(2));
    frame.set_cursor_position(Position::new(cx, cy));
}

fn render_help_overlay(
    frame: &mut Frame<'_>,
    root: Rect,
    app: &TuiApp,
    theme: ThemePalette,
    border_type: BorderType,
) {
    let area = centered_rect(78, 74, root);
    frame.render_widget(Clear, area);

    let mut lines = vec![
        Line::from(Span::styled(
            "REFORGE Quick Reference (Up/Down/PgUp/PgDn to scroll · Esc/Ctrl+H to close)",
            theme.title(),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "Global Shortcuts & Usability:",
            Style::default()
                .fg(theme.secondary)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from("  Ctrl+P            Open fuzzy Command Palette from any tab"),
        Line::from(
            "  F1..F6            Switch tabs (Chat, Connectors, Settings, RE Env, Sessions, Git & Diff)",
        ),
        Line::from("  Ctrl+G            Jump directly to F6 Git & Diff Workbench (live refresh)"),
        Line::from("  Ctrl+K / Ctrl+O   Jump to Connectors Switchboard / Settings Studio"),
        Line::from("  Ctrl+S / Ctrl+T   Jump to Sessions / Cycle 10 Color & Accessibility Themes"),
        Line::from("  Ctrl+N / Ctrl+Q   New Session / Save & Quit"),
        Line::from(
            "  / (in F2 or F4)   Live filter Connectors or 42+ RE tools (incl. installed/missing)",
        ),
        Line::from("  Shift+Enter       Insert newline in chat prompt | Ctrl+A/E/W/U line editing"),
        Line::from("  Mouse             Click tabs, click rows/switches, wheel-scroll active view"),
        Line::from(""),
        Line::from(Span::styled(
            "Slash Commands:",
            Style::default()
                .fg(theme.secondary)
                .add_modifier(Modifier::BOLD),
        )),
    ];
    for (cmd, desc) in SLASH_COMMANDS {
        lines.push(Line::from(vec![
            Span::styled(format!("  {cmd:<20} "), Style::default().fg(theme.accent)),
            Span::styled(*desc, theme.text()),
        ]));
    }

    let total = lines.len();
    let max_scroll = total.saturating_sub(area.height.saturating_sub(2) as usize) as u16;
    let scroll = app.help_scroll.min(max_scroll);

    let help = Paragraph::new(lines)
        .scroll((scroll, 0))
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(border_type)
                .border_style(theme.border_active())
                .title(" Help, Navigation & Accessibility "),
        );
    frame.render_widget(help, area);

    if max_scroll > 0 {
        let mut sb = ScrollbarState::new(total).position(scroll as usize);
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .thumb_style(Style::default().fg(theme.accent)),
            area,
            &mut sb,
        );
    }
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    centered_rect_clamped(percent_x, percent_y, 36, 10, r)
}

fn centered_rect_clamped(percent_x: u16, percent_y: u16, min_w: u16, min_h: u16, r: Rect) -> Rect {
    let w = ((u32::from(r.width) * u32::from(percent_x)) / 100) as u16;
    let h = ((u32::from(r.height) * u32::from(percent_y)) / 100) as u16;
    let final_w = w.max(min_w).min(r.width.saturating_sub(2).max(1));
    let final_h = h.max(min_h).min(r.height.saturating_sub(2).max(1));
    let x = r.x + r.width.saturating_sub(final_w) / 2;
    let y = r.y + r.height.saturating_sub(final_h) / 2;
    Rect::new(x, y, final_w, final_h)
}

/// Compute exact visual row count after optional word-wrapping inside `inner_width`.
fn compute_visual_line_count(lines: &[Line<'_>], inner_width: usize, wrap: bool) -> usize {
    if !wrap || inner_width == 0 {
        return lines.len();
    }
    lines
        .iter()
        .map(|l| {
            let w = l.width();
            if w == 0 { 1 } else { w.div_ceil(inner_width) }
        })
        .sum()
}

/// Truncate a string cleanly to `max_cols` display columns with `…` (or `..` in ASCII mode)
/// so list items never wrap into multiple lines and break mouse hit-testing.
fn truncate_display(s: &str, max_cols: usize, ascii_only: bool) -> String {
    if max_cols == 0 {
        return String::new();
    }
    if s.width() <= max_cols {
        return s.to_owned();
    }
    let ellipsis = if ascii_only { ".." } else { "…" };
    let ell_w = ellipsis.width();
    if max_cols <= ell_w {
        return ellipsis.chars().take(max_cols).collect();
    }
    let limit = max_cols - ell_w;
    let mut out = String::new();
    let mut cols = 0usize;
    for ch in s.chars() {
        let cw = unicode_width::UnicodeWidthChar::width(ch).unwrap_or(0);
        if cols + cw > limit {
            break;
        }
        out.push(ch);
        cols += cw;
    }
    out.push_str(ellipsis);
    out
}

/// Extract a horizontal viewport slice starting at `skip_cols` display columns for `max_cols` width.
fn slice_display_window(s: &str, skip_cols: usize, max_cols: usize) -> String {
    let mut out = String::new();
    let mut col = 0usize;
    let mut taken = 0usize;
    for ch in s.chars() {
        let cw = unicode_width::UnicodeWidthChar::width(ch).unwrap_or(0);
        if col < skip_cols {
            col += cw;
            continue;
        }
        if taken + cw > max_cols {
            break;
        }
        out.push(ch);
        taken += cw;
    }
    out
}
