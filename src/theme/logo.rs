//! Single-Source-of-Truth pixel-perfect `REFORGE` full-wordmark logo engine.
//!
//! All representations — Ratatui TUI half-blocks (`▀`/`▄`/`█`), CLI 24-bit TrueColor ANSI,
//! canonical SVG (`assets/reforge-logo.svg`), and lossless RGBA PNG (`assets/reforge-logo.png`) —
//! are generated deterministically from the exact same `70x12` solid-block pixel matrix and
//! dual-temperature anodized sheen palette (`RE` titanium-cyan + `FORGE` molten gold-amber-ember),
//! guaranteeing 100% pixel-for-pixel, proportion-for-proportion, and RGB-for-RGB parity across every surface.

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

/// Canonical full-wordmark pixel width (`7 glyphs x 8px + 6 gaps x 2px + 2px margins = 70px`).
pub const LOGO_WIDTH: usize = 70;
/// Canonical full-wordmark pixel height (`10px glyphs + 2px vertical margins = 12px`).
pub const LOGO_HEIGHT: usize = 12;
/// Terminal row height of the solid half-block wordmark (`12 / 2 = 6` rows, `70x6` cells).
pub const LOGO_TERM_ROWS: usize = LOGO_HEIGHT / 2;
/// Default integer pixel export scale (`70*12 = 840px` x `12*12 = 144px` crisp banner).
pub const LOGO_DEFAULT_SCALE: u32 = 12;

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

/// Official `REFORGE` Dual-Temperature Machined Sheen Palette (single source of truth).
///
/// Cold Titanium-Cyan (`RE` — Reverse Engineering):
pub const PALETTE_ICE_SPECULAR: Rgb = Rgb::new(186, 230, 253); // #BAE6FD
pub const PALETTE_REFORGE_CYAN: Rgb = Rgb::new(56, 189, 248); // #38BDF8
pub const PALETTE_CYAN_HORIZON: Rgb = Rgb::new(125, 211, 252); // #7DD3FC
pub const PALETTE_OCEAN_STEEL: Rgb = Rgb::new(14, 165, 233); // #0EA5E9
pub const PALETTE_DEEP_COBALT: Rgb = Rgb::new(3, 105, 161); // #0369A1

/// Molten Forge Gold-Amber-Ember (`FORGE` — Clean-Room Synthesis):
pub const PALETTE_WHITE_HOT_GOLD: Rgb = Rgb::new(254, 240, 138); // #FEF08A
pub const PALETTE_FORGE_GOLD: Rgb = Rgb::new(251, 191, 36); // #FBBF24
pub const PALETTE_MOLTEN_HORIZON: Rgb = Rgb::new(253, 224, 71); // #FDE047
pub const PALETTE_MOLTEN_AMBER: Rgb = Rgb::new(245, 158, 11); // #F59E0B
pub const PALETTE_FURNACE_EMBER: Rgb = Rgb::new(234, 88, 12); // #EA580C

/// Canonical `8x10` solid-block architectural glyphs (`4:5` classic typographic proportion,
/// uniform `2px` strokes, `1px` 45° outer chamfers, and our signature refined split-leg `R`).
const GLYPH_R: [&str; 10] = [
    "#######.",
    "########",
    "##....##",
    "##....##",
    "########",
    "#######.",
    "##......",
    "##.###..",
    "##..###.",
    "##...###",
];

const GLYPH_E: [&str; 10] = [
    "########",
    "########",
    "##......",
    "##......",
    "#######.",
    "#######.",
    "##......",
    "##......",
    "########",
    "########",
];

const GLYPH_F: [&str; 10] = [
    "########",
    "########",
    "##......",
    "##......",
    "#######.",
    "#######.",
    "##......",
    "##......",
    "##......",
    "##......",
];

const GLYPH_O: [&str; 10] = [
    ".######.",
    "########",
    "##....##",
    "##....##",
    "##....##",
    "##....##",
    "##....##",
    "##....##",
    "########",
    ".######.",
];

const GLYPH_G: [&str; 10] = [
    ".######.",
    "########",
    "##......",
    "##......",
    "##..####",
    "##..####",
    "##....##",
    "##....##",
    "########",
    ".######.",
];

/// Ordered 7-letter `REFORGE` glyph sequence with thermal zone flag (`false` = RE cyan, `true` = FORGE molten).
const WORDMARK_GLYPHS: [(&[&str; 10], bool); 7] = [
    (&GLYPH_R, false),
    (&GLYPH_E, false),
    (&GLYPH_F, true),
    (&GLYPH_O, true),
    (&GLYPH_R, true),
    (&GLYPH_G, true),
    (&GLYPH_E, true),
];

/// Anodized vertical sheen band color for glyph row `gy` (`0..10`) and zone (`warm = FORGE`).
///
/// Effect (distinct from line-shadow logos):
/// - Row `0`: Specular top edge catching overhead light
/// - Rows `1..=2`: Bright primary upper facet
/// - Row `3`: Gleaming horizontal brushed-metal reflection glint
/// - Rows `4..=6`: Saturated metallic core
/// - Rows `7..=9`: Deep grounded anodized/furnace base
#[must_use]
const fn sheen_color(gy: usize, warm: bool) -> Rgb {
    if warm {
        match gy {
            0 => PALETTE_WHITE_HOT_GOLD,
            1 | 2 => PALETTE_FORGE_GOLD,
            3 => PALETTE_MOLTEN_HORIZON,
            4..=6 => PALETTE_MOLTEN_AMBER,
            _ => PALETTE_FURNACE_EMBER,
        }
    } else {
        match gy {
            0 => PALETTE_ICE_SPECULAR,
            1 | 2 => PALETTE_REFORGE_CYAN,
            3 => PALETTE_CYAN_HORIZON,
            4..=6 => PALETTE_OCEAN_STEEL,
            _ => PALETTE_DEEP_COBALT,
        }
    }
}

/// Return the canonical `70x12` RGBA pixel matrix (`Option<Rgb>`).
#[must_use]
pub fn canonical_pixels() -> [[Option<Rgb>; LOGO_WIDTH]; LOGO_HEIGHT] {
    let mut out = [[None; LOGO_WIDTH]; LOGO_HEIGHT];
    let mut cursor_x = 1usize; // 1px left breathing margin

    for &(glyph, warm) in &WORDMARK_GLYPHS {
        for (gy, row_str) in glyph.iter().enumerate() {
            let y = gy + 1; // 1px top breathing margin
            let color = sheen_color(gy, warm);
            for (gx, b) in row_str.bytes().enumerate() {
                if b == b'#' {
                    out[y][cursor_x + gx] = Some(color);
                }
            }
        }
        cursor_x += 10; // 8px glyph width + 2px kerning
    }

    out
}

/// Pure ASCII fallback banner matching the exact `70x6` terminal cell footprint
/// for screen readers, `NO_COLOR`, or `--ascii` terminals.
const ASCII_FALLBACK_ROWS: [&str; LOGO_TERM_ROWS] = [
    " #######   ########  ########   ######   #######    ######   ######## ",
    " ##    ##  ##        ##        ##    ##  ##    ##  ##        ##       ",
    " #######   #######   #######   ##    ##  #######   ##  ####  #######  ",
    " ##        ##        ##        ##    ##  ##        ##    ##  ##       ",
    " ##  ###   ########  ##        ##    ##  ##  ###   ##    ##  ######## ",
    " ##    ##  ########  ##         ######   ##    ##   ######   ######## ",
];

/// Render the full `REFORGE` wordmark as Ratatui `Line`s using exact 24-bit TrueColor half-blocks.
///
/// When `ascii_only` or `no_color` is set, returns the accessible ASCII wordmark with
/// identical `70x6` dimensions.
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

/// Render the full `REFORGE` wordmark as a 24-bit TrueColor ANSI string for direct CLI terminal printing.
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
    let mut out = String::with_capacity(8192);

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

/// Render a complete CLI session startup banner showing the full pixel-perfect `REFORGE`
/// wordmark above a crisp subtitle & live session telemetry strip.
#[must_use]
pub fn render_cli_session_banner(
    version: &str,
    subtitle: &str,
    meta_lines: &[String],
    ascii_only: bool,
) -> String {
    let no_color = std::env::var_os("NO_COLOR").is_some();
    let logo_str = render_logo_ansi_with_color_flag(ascii_only, no_color);

    let mut out = String::new();
    for line in logo_str.lines() {
        out.push_str("  ");
        out.push_str(line);
        out.push('\n');
    }

    if ascii_only || no_color {
        out.push_str(&format!("   v{version}  |  {subtitle}\n"));
        for m in meta_lines {
            out.push_str(&format!("   {m}\n"));
        }
    } else {
        out.push_str(&format!(
            "   \x1b[1;38;2;56;189;248mv{version}\x1b[0m  \x1b[38;2;71;85;105m│\x1b[0m  \x1b[38;2;224;242;254m{subtitle}\x1b[0m\n"
        ));
        for m in meta_lines {
            out.push_str(&format!("   \x1b[38;2;148;163;184m{m}\x1b[0m\n"));
        }
    }

    out
}

/// Render a compact stylized brand wordmark `Line` for narrow viewports and TUI headers.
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
                .fg(PALETTE_REFORGE_CYAN.to_ratatui())
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "FORGE",
            Style::default()
                .fg(PALETTE_MOLTEN_AMBER.to_ratatui())
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(
            format!("v{version}"),
            Style::default()
                .fg(PALETTE_ICE_SPECULAR.to_ratatui())
                .add_modifier(Modifier::BOLD),
        ),
    ])
}

/// Generate the canonical pixel-art SVG (`shape-rendering="crispEdges"`) directly from
/// [`canonical_pixels`], ensuring 100% geometric, proportional, and RGB color identity with the terminal logo.
#[must_use]
pub fn render_logo_svg(scale: u32) -> String {
    let scale = scale.max(1);
    let w = (LOGO_WIDTH as u32) * scale;
    let h = (LOGO_HEIGHT as u32) * scale;
    let grid = canonical_pixels();

    let mut svg = String::with_capacity(24_576);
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
    let scale = scale.clamp(1, 32) as usize;
    let width = LOGO_WIDTH * scale;
    let height = LOGO_HEIGHT * scale;
    let grid = canonical_pixels();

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

    let zlib = wrap_zlib_stored(&raw);

    let mut png = Vec::with_capacity(zlib.len() + 64);
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);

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
    out.push(0x78);
    out.push(0x01);

    let mut offset = 0usize;
    loop {
        let remaining = raw.len().saturating_sub(offset);
        let chunk_len = remaining.min(MAX_BLOCK);
        let is_final = offset + chunk_len >= raw.len();
        out.push(u8::from(is_final));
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
    fn canonical_wordmark_dimensions_and_centering_are_exact() {
        for &(glyph, _) in &WORDMARK_GLYPHS {
            assert_eq!(glyph.len(), 10);
            for row in glyph {
                assert_eq!(row.len(), 8);
            }
        }
        let pixels = canonical_pixels();
        let (mut min_x, mut max_x, mut min_y, mut max_y) = (LOGO_WIDTH, 0, LOGO_HEIGHT, 0);
        for (y, row) in pixels.iter().enumerate() {
            for (x, cell) in row.iter().enumerate() {
                if cell.is_some() {
                    min_x = min_x.min(x);
                    max_x = max_x.max(x);
                    min_y = min_y.min(y);
                    max_y = max_y.max(y);
                }
            }
        }
        assert_eq!(min_x, LOGO_WIDTH - 1 - max_x, "Wordmark must be horizontally centered");
        assert_eq!(min_y, LOGO_HEIGHT - 1 - max_y, "Wordmark must be vertically centered");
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
    fn ansi_halfblock_reconstructs_100_percent_pixel_and_color_parity() {
        let canonical = canonical_pixels();
        let ansi = render_logo_ansi_with_color_flag(false, false);
        let rows: Vec<&str> = ansi.lines().collect();
        assert_eq!(rows.len(), LOGO_TERM_ROWS);

        let mut decoded = [[None; LOGO_WIDTH]; LOGO_HEIGHT];
        for (pair_idx, row) in rows.iter().enumerate() {
            let mut rest = *row;
            let mut x = 0usize;
            while !rest.is_empty() {
                if let Some(after_esc) = rest.strip_prefix("\x1b[") {
                    let m_pos = after_esc.find('m').expect("valid SGR terminator");
                    let sgr = &after_esc[..m_pos];
                    rest = &after_esc[m_pos + 1..];
                    if rest.is_empty() {
                        break;
                    }
                    let ch = rest.chars().next().expect("glyph after SGR");
                    rest = &rest[ch.len_utf8()..];

                    let nums: Vec<u8> = sgr
                        .split(';')
                        .filter_map(|p| p.parse::<u8>().ok())
                        .collect();
                    let (fg, bg) = parse_sgr_rgb(&nums);
                    let (top, bot) = match ch {
                        ' ' => (None, None),
                        '▀' => (fg, bg),
                        '▄' => (None, fg),
                        '█' => (fg, fg),
                        other => panic!("Unexpected ANSI glyph '{other}'"),
                    };
                    decoded[pair_idx * 2][x] = top;
                    decoded[pair_idx * 2 + 1][x] = bot;
                    x += 1;
                } else {
                    panic!("Unexpected unescaped ANSI text: {rest}");
                }
            }
            assert_eq!(x, LOGO_WIDTH, "ANSI row {pair_idx} column count mismatch");
        }

        assert_eq!(
            decoded, canonical,
            "ANSI CLI logo MUST match canonical pixels 100% pixel-for-pixel and RGB-for-RGB"
        );
    }

    fn parse_sgr_rgb(nums: &[u8]) -> (Option<Rgb>, Option<Rgb>) {
        let mut fg = None;
        let mut bg = None;
        let mut i = 0;
        while i < nums.len() {
            if nums[i] == 38 && i + 4 < nums.len() && nums[i + 1] == 2 {
                fg = Some(Rgb::new(nums[i + 2], nums[i + 3], nums[i + 4]));
                i += 5;
            } else if nums[i] == 48 && i + 4 < nums.len() && nums[i + 1] == 2 {
                bg = Some(Rgb::new(nums[i + 2], nums[i + 3], nums[i + 4]));
                i += 5;
            } else {
                i += 1;
            }
        }
        (fg, bg)
    }

    #[test]
    fn svg_and_png_match_canonical_pixels_100_percent() {
        let canonical = canonical_pixels();

        let svg = render_logo_svg(LOGO_DEFAULT_SCALE);
        assert!(svg.contains("viewBox=\"0 0 70 12\""));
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

        let png_1x = render_logo_png(1);
        assert_eq!(&png_1x[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png_1x[12..16], b"IHDR");
        let w = u32::from_be_bytes([png_1x[16], png_1x[17], png_1x[18], png_1x[19]]);
        let h = u32::from_be_bytes([png_1x[20], png_1x[21], png_1x[22], png_1x[23]]);
        assert_eq!((w as usize, h as usize), (LOGO_WIDTH, LOGO_HEIGHT));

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
        let scanlines = &idat_data[7..idat_data.len() - 4];
        let stride = 1 + LOGO_WIDTH * 4;
        for (y, row) in canonical.iter().enumerate() {
            let line = &scanlines[y * stride..(y + 1) * stride];
            assert_eq!(line[0], 0);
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
    fn ascii_fallback_matches_exact_terminal_footprint() {
        let ascii = render_logo_ansi_with_color_flag(true, false);
        let rows: Vec<&str> = ascii.lines().collect();
        assert_eq!(rows.len(), LOGO_TERM_ROWS);
        for (i, r) in rows.iter().enumerate() {
            assert_eq!(r.len(), LOGO_WIDTH, "ASCII row {i} width mismatch");
        }
        assert!(!ascii.contains("\x1b["));
    }
}
