//! Stateful Markdown, fenced code-block, inline-code, and RE evidence-badge renderer
//! for the `reforge` TUI transcript.

use crate::theme::{GlyphSet, ThemePalette};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};

/// Render a Markdown document into styled Ratatui `Line<'static>`s.
///
/// Supports:
/// - Headings (`#`, `##`, `###`)
/// - Fenced code blocks (` ```lang ... ``` `) with shaded surface background, gutter, and hex/comment accents
/// - Blockquotes (`> ...`) and horizontal rules (`---`)
/// - Bullet (`- `, `* `) and numbered lists
/// - Inline `` `code` ``, `**bold**`, and RE evidence pills (`[SEEN]`, `[INFERRED]`, `[UNKNOWN]`)
#[must_use]
pub fn render_markdown_lines(
    text: &str,
    theme: ThemePalette,
    glyphs: GlyphSet,
) -> Vec<Line<'static>> {
    let mut out = Vec::new();
    let mut in_code_block = false;
    let mut code_lang = String::new();

    for raw_line in text.lines() {
        let trimmed = raw_line.trim_start();

        // Fenced code-block toggle
        if let Some(after_fence) = trimmed.strip_prefix("```") {
            if !in_code_block {
                in_code_block = true;
                let lang = after_fence.trim();
                code_lang = lang.to_ascii_lowercase();
                let label = if lang.is_empty() {
                    "code".to_owned()
                } else {
                    lang.to_owned()
                };
                out.push(Line::from(vec![
                    Span::raw("  "),
                    Span::styled(
                        format!("{} ", glyphs.sep),
                        Style::default().fg(theme.accent),
                    ),
                    Span::styled(
                        format!(" {label} "),
                        Style::default()
                            .fg(theme.accent)
                            .bg(theme.surface)
                            .add_modifier(Modifier::BOLD),
                    ),
                ]));
            } else {
                in_code_block = false;
                code_lang.clear();
                out.push(Line::from(vec![
                    Span::raw("  "),
                    Span::styled(format!("{} ───", glyphs.sep), theme.muted_style()),
                ]));
            }
            continue;
        }

        if in_code_block {
            if code_lang == "diff" || code_lang == "patch" {
                out.push(render_diff_code_line(raw_line, theme, glyphs));
            } else {
                out.push(render_code_line(raw_line, theme, glyphs));
            }
            continue;
        }

        // Horizontal rule
        if trimmed == "---" || trimmed == "***" || trimmed == "___" {
            out.push(Line::from(Span::styled(
                "  ──────────────────────────────────────────────────",
                theme.border_inactive(),
            )));
            continue;
        }

        // Headings
        if let Some(h) = trimmed.strip_prefix("### ") {
            out.push(Line::from(vec![
                Span::raw("  "),
                Span::styled(
                    h.to_owned(),
                    Style::default()
                        .fg(theme.secondary)
                        .add_modifier(Modifier::BOLD),
                ),
            ]));
            continue;
        }
        if let Some(h) = trimmed.strip_prefix("## ") {
            out.push(Line::from(vec![
                Span::raw("  "),
                Span::styled(format!("{} {h}", glyphs.bullet), theme.title()),
            ]));
            continue;
        }
        if let Some(h) = trimmed.strip_prefix("# ") {
            out.push(Line::from(vec![
                Span::raw("  "),
                Span::styled(
                    h.to_owned(),
                    theme.title().add_modifier(Modifier::UNDERLINED),
                ),
            ]));
            continue;
        }

        // Blockquote
        if let Some(q) = trimmed.strip_prefix("> ") {
            let mut spans = vec![
                Span::raw("  "),
                Span::styled(
                    format!("{} ", glyphs.sep),
                    Style::default().fg(theme.secondary),
                ),
            ];
            spans.extend(parse_inline_spans(
                q,
                theme.muted_style().add_modifier(Modifier::ITALIC),
                theme,
            ));
            out.push(Line::from(spans));
            continue;
        }

        // Unordered list item
        if let Some(rest) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
        {
            let indent_len = raw_line.len().saturating_sub(trimmed.len());
            let indent = " ".repeat(indent_len.min(8));
            let mut spans = vec![
                Span::raw(format!("  {indent}")),
                Span::styled(
                    format!("{} ", glyphs.bullet),
                    Style::default().fg(theme.accent),
                ),
            ];
            spans.extend(parse_inline_spans(rest, theme.text(), theme));
            out.push(Line::from(spans));
            continue;
        }

        // Standard paragraph line with inline styling
        let mut spans = vec![Span::raw("  ")];
        spans.extend(parse_inline_spans(raw_line, theme.text(), theme));
        out.push(Line::from(spans));
    }

    out
}

fn render_diff_code_line(line: &str, theme: ThemePalette, glyphs: GlyphSet) -> Line<'static> {
    let (gutter_color, style) = if line.starts_with("diff --git ")
        || line.starts_with("--- ")
        || line.starts_with("+++ ")
    {
        (
            theme.warning,
            Style::default()
                .fg(theme.warning)
                .bg(theme.surface)
                .add_modifier(Modifier::BOLD),
        )
    } else if line.starts_with("@@ ") {
        (
            theme.secondary,
            Style::default()
                .fg(theme.secondary)
                .bg(theme.surface)
                .add_modifier(Modifier::BOLD),
        )
    } else if line.starts_with('+') {
        (
            theme.success,
            Style::default().fg(theme.success).bg(theme.surface),
        )
    } else if line.starts_with('-') {
        (
            theme.danger,
            Style::default().fg(theme.danger).bg(theme.surface),
        )
    } else if line.starts_with("index ")
        || line.starts_with("new file ")
        || line.starts_with("deleted file ")
        || line.starts_with("Binary files ")
    {
        (
            theme.muted,
            Style::default()
                .fg(theme.muted)
                .bg(theme.surface)
                .add_modifier(Modifier::ITALIC),
        )
    } else {
        (
            theme.accent,
            Style::default().fg(theme.fg).bg(theme.surface),
        )
    };

    Line::from(vec![
        Span::raw("  "),
        Span::styled(
            format!("{} ", glyphs.sep),
            Style::default().fg(gutter_color),
        ),
        Span::styled(format!(" {line} "), style),
    ])
}

fn render_code_line(line: &str, theme: ThemePalette, glyphs: GlyphSet) -> Line<'static> {
    let base_code = Style::default().fg(theme.fg).bg(theme.surface);
    let trimmed = line.trim_start();

    let code_span = if trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with("--")
        || trimmed.starts_with(';')
    {
        Span::styled(
            format!(" {line} "),
            Style::default()
                .fg(theme.muted)
                .bg(theme.surface)
                .add_modifier(Modifier::ITALIC),
        )
    } else if line.contains("0x") || line.contains("0X") {
        // Highlight hex addresses/offsets inside disassembly & binary snippets
        return render_code_line_with_hex(line, theme, glyphs);
    } else {
        Span::styled(format!(" {line} "), base_code)
    };

    Line::from(vec![
        Span::raw("  "),
        Span::styled(
            format!("{} ", glyphs.sep),
            Style::default().fg(theme.accent),
        ),
        code_span,
    ])
}

fn render_code_line_with_hex(line: &str, theme: ThemePalette, glyphs: GlyphSet) -> Line<'static> {
    let base = Style::default().fg(theme.fg).bg(theme.surface);
    let hex_style = Style::default()
        .fg(theme.warning)
        .bg(theme.surface)
        .add_modifier(Modifier::BOLD);

    let mut spans = vec![
        Span::raw("  "),
        Span::styled(
            format!("{} ", glyphs.sep),
            Style::default().fg(theme.accent),
        ),
        Span::styled(" ", base),
    ];

    let mut rest = line;
    while let Some(pos) = rest.find("0x").or_else(|| rest.find("0X")) {
        if pos > 0 {
            spans.push(Span::styled(rest[..pos].to_owned(), base));
        }
        let after = &rest[pos + 2..];
        let hex_len = after.bytes().take_while(u8::is_ascii_hexdigit).count();
        if hex_len > 0 {
            let token_end = pos + 2 + hex_len;
            spans.push(Span::styled(rest[pos..token_end].to_owned(), hex_style));
            rest = &rest[token_end..];
        } else {
            spans.push(Span::styled(rest[pos..pos + 2].to_owned(), base));
            rest = &rest[pos + 2..];
        }
    }
    if !rest.is_empty() {
        spans.push(Span::styled(rest.to_owned(), base));
    }
    spans.push(Span::styled(" ", base));
    Line::from(spans)
}

/// Parse inline `` `code` ``, `**bold**`, and RE evidence pills (`[SEEN]`, `[INFERRED]`, `[UNKNOWN]`).
fn parse_inline_spans(text: &str, base: Style, theme: ThemePalette) -> Vec<Span<'static>> {
    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut buf = String::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;

    let flush = |buf: &mut String, spans: &mut Vec<Span<'static>>, style: Style| {
        if !buf.is_empty() {
            spans.push(Span::styled(std::mem::take(buf), style));
        }
    };

    while i < bytes.len() {
        let slice = &text[i..];

        // Evidence pills
        if slice.starts_with("[SEEN]") {
            flush(&mut buf, &mut spans, base);
            spans.push(Span::styled(
                "[SEEN]".to_owned(),
                Style::default()
                    .fg(theme.success)
                    .add_modifier(Modifier::BOLD),
            ));
            i += 6;
            continue;
        }
        if slice.starts_with("[INFERRED]") {
            flush(&mut buf, &mut spans, base);
            spans.push(Span::styled(
                "[INFERRED]".to_owned(),
                Style::default()
                    .fg(theme.warning)
                    .add_modifier(Modifier::BOLD),
            ));
            i += 10;
            continue;
        }
        if slice.starts_with("[UNKNOWN]") {
            flush(&mut buf, &mut spans, base);
            spans.push(Span::styled(
                "[UNKNOWN]".to_owned(),
                Style::default().fg(theme.info).add_modifier(Modifier::BOLD),
            ));
            i += 9;
            continue;
        }

        // Inline `code`
        if bytes[i] == b'`'
            && let Some(end_rel) = slice[1..].find('`')
            && end_rel > 0
        {
            flush(&mut buf, &mut spans, base);
            let code_txt = &slice[1..1 + end_rel];
            spans.push(Span::styled(
                format!(" {code_txt} "),
                Style::default().fg(theme.accent).bg(theme.surface),
            ));
            i += end_rel + 2;
            continue;
        }

        // Inline **bold**
        if slice.starts_with("**")
            && let Some(end_rel) = slice[2..].find("**")
            && end_rel > 0
        {
            flush(&mut buf, &mut spans, base);
            let bold_txt = &slice[2..2 + end_rel];
            spans.push(Span::styled(
                bold_txt.to_owned(),
                base.add_modifier(Modifier::BOLD),
            ));
            i += end_rel + 4;
            continue;
        }

        // Advance one UTF-8 character safely
        if let Some(ch) = slice.chars().next() {
            buf.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    flush(&mut buf, &mut spans, base);
    spans
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::{GLYPHS_UNICODE, find_theme};

    #[test]
    fn renders_code_blocks_and_inline_evidence_badges() {
        let md = "## Findings\n- [SEEN] Entry at `0x401000` is **PE32+**\n```asm\nmov rax, 0x401000\n```";
        let lines = render_markdown_lines(md, find_theme("obsidian"), GLYPHS_UNICODE);
        assert!(lines.len() >= 5);
        let flat: String = lines
            .iter()
            .flat_map(|l| l.spans.iter().map(|s| s.content.as_ref()))
            .collect();
        assert!(flat.contains("[SEEN]"));
        assert!(flat.contains("0x401000"));
        assert!(flat.contains("PE32+"));
        assert!(flat.contains("asm"));
    }
}
