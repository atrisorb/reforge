//! Single-Source-of-Truth pixel-perfect `REFORGE` brand logo engine.
//!
//! All representations — Ratatui TUI half-blocks (`▀`/`▄`/`█`), CLI 24-bit TrueColor ANSI,
//! canonical SVG (`assets/reforge-logo.svg`), and lossless RGBA PNG (`assets/reforge-logo.png`) —
//! are generated deterministically from the exact same `16x14` pixel matrix and RGB palette,
//! guaranteeing 100% pixel-for-pixel and color-for-color parity across every surface.

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

/// Canonical logo pixel width.
pub const LOGO_WIDTH: usize = 16;
/// Canonical logo pixel height (even, so half-block terminal height is `LOGO_HEIGHT / 2 = 7`).
pub const LOGO_HEIGHT: usize = 14;
/// Terminal row height of the half-block emblem.
pub const LOGO_TERM_ROWS: usize = LOGO_HEIGHT / 2;

/// Exact RGB triplet `(r, g, b)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgb {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Rgb {
    /// Create a new RGB triplet.
    #[must_use]
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    /// Convert to uppercase `#RRGGBB` hex notation.
    #[must_use]
    pub fn to_hex(self) -> String {
        format!("#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
    }

    /// Convert to Ratatui TrueColor.
    #[must_use]
    pub const fn to_ratatui(self) -> Color {
        Color::Rgb(self.r, self.g, self.b)
    }
}

/// Official `REFORGE` brand palette (single source of truth).
pub const PALETTE_STEEL_RIM: Rgb = Rgb::new(71, 85, 105); // #475569
pub const PALETTE_FORGE_SLATE: Rgb = Rgb::new(15, 23, 42); // #0F172A
pub const PALETTE_INNER_BEVEL: Rgb = Rgb::new(30, 41, 59); // #1E293B
pub const PALETTE_REFORGE_CYAN: Rgb = Rgb::new(56, 211, 248); // #38D3F8
pub const PALETTE_ICE_GLINT: Rgb = Rgb::new(186, 230, 253); // #BAE6FD
pub const PALETTE_MOLTEN_AMBER: Rgb = Rgb::new(245, 158, 11); // #F59E0B
pub const PALETTE_WHITE_HOT_GOLD: Rgb = Rgb::new(254, 240, 138); // #FEF08A

/// Canonical `16x14` pixel blueprint for the `REFORGE` emblem:
/// a chamfered forged-steel shield housing a glowing cyan geometric `R`
/// with a molten amber-gold forge spark at the top-right bevel.
///
/// Legend:
/// - `.` Transparent
/// - `B` Steel Rim (`#475569`)
/// - `S` Deep Forge Slate (`#0F172A`)
/// - `D` Inner Top Bevel (`#1E293B`)
/// - `C` Reforge Cyan (`#38D3F8`)
/// - `I` Ice Highlight (`#BAE6FD`)
/// - `A` Molten Amber (`#F59E0B`)
/// - `G` White-Hot Gold (`#FEF08A`)
pub const LOGO_GRID: [&str; LOGO_HEIGHT] = [
    ".............A..",
    "..BBBBBBBBBBAGA.",
    ".BDDDDDDDDDDBA..",
    "BSSIIIIIIISSSB..",
    "BSSCCSSSSCCSSB..",
    "BSSCCSSSSCCSSB..",
    "BSSCCSSSSCCSSB..",
    "BSSCCCCCCCSSSB..",
    "BSSCCSSCCSSSSB..",
    "BSSCCSSSCCSSSB..",
    "BSSCCSSSSCCSSB..",
    "BSSCCSSSSCCSSB..",
    ".BSSSSSSSSSSB...",
    "..BBBBBBBBBB....",
];

/// Map a pixel code character to its exact RGB color (`None` = transparent).
#[must_use]
pub const fn pixel_rgb(code: u8) -> Option<Rgb> {
    match code {
        b'B' => Some(PALETTE_STEEL_RIM),
        b'S' => Some(PALETTE_FORGE_SLATE),
        b'D' => Some(PALETTE_INNER_BEVEL),
        b'C' => Some(PALETTE_REFORGE_CYAN),
        b'I' => Some(PALETTE_ICE_GLINT),
        b'A' => Some(PALETTE_MOLTEN_AMBER),
        b'G' => Some(PALETTE_WHITE_HOT_GOLD),
        _ => None,
    }
}

/// Return the canonical `16x14` RGBA pixel matrix (`Option<Rgb>`).
#[must_use]
pub fn canonical_pixels() -> [[Option<Rgb>; LOGO_WIDTH]; LOGO_HEIGHT] {
    let mut out = [[None; LOGO_WIDTH]; LOGO_HEIGHT];
    for (y, row) in LOGO_GRID.iter().enumerate() {
        let bytes = row.as_bytes();
        for (x, slot) in out[y].iter_mut().enumerate() {
            if let Some(&ch) = bytes.get(x) {
                *slot = pixel_rgb(ch);
            }
        }
    }
    out
}

/// Pure ASCII fallback emblem matching the exact `16x7` terminal cell footprint
/// for screen readers, `NO_COLOR`, or `--ascii` terminals.
const ASCII_FALLBACK_ROWS: [&str; LOGO_TERM_ROWS] = [
    "  +----------+* ",
    " /  ######    \\ ",
    " |  ##  ##    | ",
    " |  #####     | ",
    " |  ##  ##    | ",
    " |  ##   ##   | ",
    "  +----------+  ",
];

/// Render the `REFORGE` logo as Ratatui `Line`s using exact 24-bit TrueColor half-blocks.
///
/// When `ascii_only` or `no_color` is set, returns the accessible ASCII emblem with
/// identical `16x7` dimensions.
#[must_use]
pub fn render_logo_ratatui(ascii_only: bool, no_color: bool) -> Vec<Line<'static>> {
    if ascii_only || no_color {
        return ASCII_FALLBACK_ROWS
            .iter()
            .map(|r| Line::from(Span::raw(*r)))
            .collect();
    }

    let grid = canonical_pixels();
    let mut lines = Vec::with_capacity(LOGO_TERM_ROWS);

    for row_pair in 0..LOGO_TERM_ROWS {
        let top_row = &grid[row_pair * 2];
        let bot_row = &grid[row_pair * 2 + 1];
        let mut spans = Vec::with_capacity(LOGO_WIDTH);

        for x in 0..LOGO_WIDTH {
            let (glyph, style) = match (top_row[x], bot_row[x]) {
                (None, None) => (" ", Style::default()),
                (Some(top), None) => ("▀", Style::default().fg(top.to_ratatui())),
                (None, Some(bot)) => ("▄", Style::default().fg(bot.to_ratatui())),
                (Some(top), Some(bot)) if top == bot => {
                    ("█", Style::default().fg(top.to_ratatui()))
                }
                (Some(top), Some(bot)) => (
                    "▀",
                    Style::default()
                        .fg(top.to_ratatui())
                        .bg(bot.to_ratatui()),
                ),
            };
            spans.push(Span::styled(glyph, style));
        }

        lines.push(Line::from(spans));
    }

    lines
}

/// Render the `REFORGE` logo as a 24-bit TrueColor ANSI string for direct CLI terminal printing.
///
/// Respects `NO_COLOR` and `ascii_only`. Every cell reproduces the exact RGB pixel pair
/// from [`canonical_pixels`].
#[must_use]
pub fn render_logo_ansi(ascii_only: bool) -> String {
    let no_color = std::env::var_os("NO_COLOR").is_some();
    render_logo_ansi_with_color_flag(ascii_only, no_color)
}

/// Internal ANSI renderer with explicit `no_color` control for deterministic testing.
#[must_use]
pub fn render_logo_ansi_with_color_flag(ascii_only: bool, no_color: bool) -> String {
    if ascii_only || no_color {
        return ASCII_FALLBACK_ROWS.join("\n");
    }

    let grid = canonical_pixels();
    let mut out = String::with_capacity(2048);

    for row_pair in 0..LOGO_TERM_ROWS {
        if row_pair > 0 {
            out.push('\n');
        }
        let top_row = &grid[row_pair * 2];
        let bot_row = &grid[row_pair * 2 + 1];

        for x in 0..LOGO_WIDTH {
            match (top_row[x], bot_row[x]) {
                (None, None) => out.push_str("\x1b[0m "),
                (Some(t), None) => {
                    out.push_str(&format!("\x1b[0;38;2;{};{};{}m▀", t.r, t.g, t.b));
                }
                (None, Some(b)) => {
                    out.push_str(&format!("\x1b[0;38;2;{};{};{}m▄", b.r, b.g, b.b));
                }
                (Some(t), Some(b)) if t == b => {
                    out.push_str(&format!("\x1b[0;38;2;{};{};{}m█", t.r, t.g, t.b));
                }
                (Some(t), Some(b)) => {
                    out.push_str(&format!(
                        "\x1b[38;2;{};{};{};48;2;{};{};{}m▀",
                        t.r, t.g, t.b, b.r, b.g, b.b
                    ));
                }
            }
        }
        out.push_str("\x1b[0m");
    }

    out
}

/// Render a complete CLI session startup banner placing the pixel-perfect logo side-by-side
/// with the `REFORGE` brand header and live session metadata.
#[must_use]
pub fn render_cli_session_banner(
    version: &str,
    subtitle: &str,
    meta_lines: &[String],
    ascii_only: bool,
) -> String {
    let no_color = std::env::var_os("NO_COLOR").is_some();
    let logo_str = render_logo_ansi_with_color_flag(ascii_only, no_color);
    let logo_rows: Vec<&str> = logo_str.lines().collect();

    let (title_styled, sub_styled, meta_prefix, reset) = if ascii_only || no_color {
        (
            format!("REFORGE  v{version}"),
            subtitle.to_owned(),
            "",
            "",
        )
    } else {
        (
            format!(
                "\x1b[1;38;2;56;211;248mREFORGE\x1b[0m  \x1b[38;2;245;158;11mv{version}\x1b[0m"
            ),
            format!("\x1b[38;2;186;230;253m{subtitle}\x1b[0m"),
            "\x1b[38;2;148;163;184m",
            "\x1b[0m",
        )
    };

    let mut right_rows: Vec<String> = vec![String::new(), title_styled, sub_styled, String::new()];
    for m in meta_lines.iter().take(3) {
        right_rows.push(format!("{meta_prefix}{m}{reset}"));
    }

    let mut out = String::new();
    let total = logo_rows.len().max(right_rows.len());
    for i in 0..total {
        let left = logo_rows.get(i).copied().unwrap_or("                ");
        let right = right_rows.get(i).map(String::as_str).unwrap_or("");
        out.push_str("  ");
        out.push_str(left);
        if !right.is_empty() {
            out.push_str("   ");
            out.push_str(right);
        }
        out.push('\n');
    }
    out
}

/// Render a stylized brand wordmark `Line` for Ratatui headers/hero cards.
#[must_use]
pub fn render_wordmark_line(version: &str, ascii_only: bool, no_color: bool) -> Line<'static> {
    if ascii_only || no_color {
        return Line::from(Span::styled(
            format!("REFORGE v{version}"),
            Style::default().add_modifier(Modifier::BOLD),
        ));
    }
    Line::from(vec![
        Span::styled(
            "RE",
            Style::default()
                .fg(PALETTE_ICE_GLINT.to_ratatui())
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "FORGE",
            Style::default()
                .fg(PALETTE_REFORGE_CYAN.to_ratatui())
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(
            format!("v{version}"),
            Style::default()
                .fg(PALETTE_MOLTEN_AMBER.to_ratatui())
                .add_modifier(Modifier::BOLD),
        ),
    ])
}

/// Generate the canonical pixel-art SVG (`shape-rendering="crispEdges"`) directly from
/// [`canonical_pixels`], ensuring 100% geometric and RGB color identity with the terminal logo.
#[must_use]
pub fn render_logo_svg(scale: u32) -> String {
    let scale = scale.max(1);
    let w = (LOGO_WIDTH as u32) * scale;
    let h = (LOGO_HEIGHT as u32) * scale;
    let grid = canonical_pixels();

    let mut svg = String::with_capacity(4096);
    svg.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {LOGO_WIDTH} {LOGO_HEIGHT}\" width=\"{w}\" height=\"{h}\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"REFORGE Logo\">\n"
    ));
    svg.push_str("  <title>REFORGE — Universal Reverse Engineering CLI Agent</title>\n");

    for (y, row) in grid.iter().enumerate() {
        for (x, cell) in row.iter().enumerate() {
            if let Some(rgb) = cell {
                svg.push_str(&format!(
                    "  <rect x=\"{x}\" y=\"{y}\" width=\"1\" height=\"1\" fill=\"{}\"/>\n",
                    rgb.to_hex()
                ));
            }
        }
    }

    svg.push_str("</svg>\n");
    svg
}

/// Generate a valid, lossless RGBA PNG directly from [`canonical_pixels`] at integer pixel `scale`
/// (pure safe Rust, zero external image crates, zero `unsafe`).
#[must_use]
pub fn render_logo_png(scale: u32) -> Vec<u8> {
    let scale = scale.clamp(1, 64) as usize;
    let width = LOGO_WIDTH * scale;
    let height = LOGO_HEIGHT * scale;
    let grid = canonical_pixels();

    // Build raw filtered scanlines (filter type 0 = None per row).
    let row_stride = 1 + width * 4;
    let mut raw = Vec::with_capacity(height * row_stride);
    let mut scanline = Vec::with_capacity(row_stride);
    for row in &grid {
        scanline.clear();
        scanline.push(0u8); // Filter: None
        for cell in row {
            let rgba = match cell {
                Some(rgb) => [rgb.r, rgb.g, rgb.b, 255],
                None => [0, 0, 0, 0],
            };
            for _ in 0..scale {
                scanline.extend_from_slice(&rgba);
            }
        }
        for _ in 0..scale {
            raw.extend_from_slice(&scanline);
        }
    }

    // Wrap raw scanlines in an RFC-1950 zlib stream using uncompressed DEFLATE stored blocks.
    let zlib = wrap_zlib_stored(&raw);

    let mut png = Vec::with_capacity(zlib.len() + 64);
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]); // PNG signature

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&(width as u32).to_be_bytes());
    ihdr.extend_from_slice(&(height as u32).to_be_bytes());
    ihdr.push(8); // Bit depth: 8
    ihdr.push(6); // Color type: 6 (RGBA)
    ihdr.push(0); // Compression: Deflate
    ihdr.push(0); // Filter: Adaptive
    ihdr.push(0); // Interlace: None
    write_png_chunk(&mut png, *b"IHDR", &ihdr);
    write_png_chunk(&mut png, *b"IDAT", &zlib);
    write_png_chunk(&mut png, *b"IEND", &[]);
    png
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: [u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(&chunk_type);
    out.extend_from_slice(data);
    let mut crc_input = Vec::with_capacity(4 + data.len());
    crc_input.extend_from_slice(&chunk_type);
    crc_input.extend_from_slice(data);
    let crc = crc32_ieee(&crc_input);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn wrap_zlib_stored(raw: &[u8]) -> Vec<u8> {
    const MAX_BLOCK: usize = 65_535;
    let num_blocks = raw.len().div_ceil(MAX_BLOCK).max(1);
    let mut out = Vec::with_capacity(2 + raw.len() + num_blocks * 5 + 4);
    // Zlib header: CMF=0x78 (Deflate, 32K window), FLG=0x01 (no dict, FCHECK valid: 0x7801 % 31 == 0)
    out.push(0x78);
    out.push(0x01);

    let mut offset = 0usize;
    loop {
        let remaining = raw.len().saturating_sub(offset);
        let chunk_len = remaining.min(MAX_BLOCK);
        let is_final = offset + chunk_len >= raw.len();
        out.push(u8::from(is_final)); // BFINAL | BTYPE=00 (stored)
        let len_u16 = chunk_len as u16;
        let nlen_u16 = !len_u16;
        out.extend_from_slice(&len_u16.to_le_bytes());
        out.extend_from_slice(&nlen_u16.to_le_bytes());
        out.extend_from_slice(&raw[offset..offset + chunk_len]);
        offset += chunk_len;
        if is_final {
            break;
        }
    }

    let adler = adler32(raw);
    out.extend_from_slice(&adler.to_be_bytes());
    out
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_grid_dimensions_are_exact() {
        assert_eq!(LOGO_GRID.len(), LOGO_HEIGHT);
        for (y, row) in LOGO_GRID.iter().enumerate() {
            assert_eq!(row.len(), LOGO_WIDTH, "Row {y} width mismatch");
        }
    }

    #[test]
    fn ratatui_halfblock_reconstructs_100_percent_pixel_and_color_parity() {
        let canonical = canonical_pixels();
        let lines = render_logo_ratatui(false, false);
        assert_eq!(lines.len(), LOGO_TERM_ROWS);

        let mut decoded = [[None; LOGO_WIDTH]; LOGO_HEIGHT];
        for (pair_idx, line) in lines.iter().enumerate() {
            assert_eq!(line.spans.len(), LOGO_WIDTH);
            for (x, span) in line.spans.iter().enumerate() {
                let fg = match span.style.fg {
                    Some(Color::Rgb(r, g, b)) => Some(Rgb::new(r, g, b)),
                    _ => None,
                };
                let bg = match span.style.bg {
                    Some(Color::Rgb(r, g, b)) => Some(Rgb::new(r, g, b)),
                    _ => None,
                };
                let (top, bot) = match span.content.as_ref() {
                    " " => (None, None),
                    "▀" => (fg, bg),
                    "▄" => (None, fg),
                    "█" => (fg, fg),
                    other => panic!("Unexpected logo glyph '{other}'"),
                };
                decoded[pair_idx * 2][x] = top;
                decoded[pair_idx * 2 + 1][x] = bot;
            }
        }

        assert_eq!(
            decoded, canonical,
            "Ratatui half-block logo MUST match canonical pixels 100% pixel-for-pixel and RGB-for-RGB"
        );
    }

    #[test]
    fn svg_and_png_match_canonical_pixels_100_percent() {
        let canonical = canonical_pixels();

        // 1. Verify SVG contains exact <rect> for every non-transparent pixel and exact hex color.
        let svg = render_logo_svg(16);
        assert!(svg.contains("viewBox=\"0 0 16 14\""));
        let mut svg_count = 0usize;
        for (y, row) in canonical.iter().enumerate() {
            for (x, cell) in row.iter().enumerate() {
                if let Some(rgb) = cell {
                    svg_count += 1;
                    let expected_rect = format!(
                        "<rect x=\"{x}\" y=\"{y}\" width=\"1\" height=\"1\" fill=\"{}\"/>",
                        rgb.to_hex()
                    );
                    assert!(svg.contains(&expected_rect), "Missing SVG pixel ({x},{y})");
                }
            }
        }
        assert_eq!(svg.matches("<rect ").count(), svg_count);

        // 2. Verify PNG signature, IHDR dimensions, and 1x lossless RGBA pixel payload.
        let png_1x = render_logo_png(1);
        assert_eq!(&png_1x[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png_1x[12..16], b"IHDR");
        let w = u32::from_be_bytes([png_1x[16], png_1x[17], png_1x[18], png_1x[19]]);
        let h = u32::from_be_bytes([png_1x[20], png_1x[21], png_1x[22], png_1x[23]]);
        assert_eq!((w as usize, h as usize), (LOGO_WIDTH, LOGO_HEIGHT));

        // Locate IDAT payload and verify uncompressed stored block matches every RGBA pixel!
        let idat_pos = png_1x
            .windows(4)
            .position(|win| win == b"IDAT")
            .expect("IDAT chunk present");
        let idat_len = u32::from_be_bytes([
            png_1x[idat_pos - 4],
            png_1x[idat_pos - 3],
            png_1x[idat_pos - 2],
            png_1x[idat_pos - 1],
        ]) as usize;
        let idat_data = &png_1x[idat_pos + 4..idat_pos + 4 + idat_len];
        // Skip 2-byte zlib header + 5-byte stored-block header
        let scanlines = &idat_data[7..idat_data.len() - 4];
        let stride = 1 + LOGO_WIDTH * 4;
        for (y, row) in canonical.iter().enumerate() {
            let line = &scanlines[y * stride..(y + 1) * stride];
            assert_eq!(line[0], 0); // Filter None
            for (x, cell) in row.iter().enumerate() {
                let px = &line[1 + x * 4..1 + (x + 1) * 4];
                let expected = match cell {
                    Some(rgb) => [rgb.r, rgb.g, rgb.b, 255],
                    None => [0, 0, 0, 0],
                };
                assert_eq!(px, expected, "PNG pixel mismatch at ({x},{y})");
            }
        }
    }

    #[test]
    fn ansi_logo_produces_exact_rows_and_respects_ascii_mode() {
        let ansi = render_logo_ansi_with_color_flag(false, false);
        assert_eq!(ansi.lines().count(), LOGO_TERM_ROWS);
        assert!(ansi.contains("38;2;56;211;248")); // Exact Reforge Cyan RGB
        assert!(ansi.contains("38;2;245;158;11")); // Exact Molten Amber RGB

        let ascii = render_logo_ansi_with_color_flag(true, false);
        assert_eq!(ascii.lines().count(), LOGO_TERM_ROWS);
        assert!(!ascii.contains("\x1b["));
    }
}
