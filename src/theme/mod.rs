//! Curated visual themes, pixel-perfect brand logo, and accessibility glyph sets for `reforge`.
//!
//! Includes standard dark themes, Forge Ember, Tokyo Night, WCAG AAA high-contrast dark/light themes,
//! an Okabe-Ito colorblind-safe theme, and a `NO_COLOR`/monochrome ASCII mode.

pub mod logo;

use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::BorderType;
use serde::{Deserialize, Serialize};

/// Semantic color palette used across all TUI widgets.
#[derive(Debug, Clone, Copy)]
pub struct ThemePalette {
    /// Theme slug identifier.
    pub id: &'static str,
    /// Human-readable display name.
    pub name: &'static str,
    /// Short accessibility/style description.
    pub description: &'static str,
    /// Primary background color (`Color::Reset` respects terminal bg).
    pub bg: Color,
    /// Elevated surface (modals, sidebars, cards).
    pub surface: Color,
    /// Primary body text.
    pub fg: Color,
    /// Secondary muted text (metadata, timestamps).
    pub muted: Color,
    /// Primary accent (brand, active focus, headers).
    pub accent: Color,
    /// Secondary accent (keys, badges, connectors).
    pub secondary: Color,
    /// Positive / enabled / `[SEEN]` evidence indicator.
    pub success: Color,
    /// Caution / assisted / `[INFERRED]` evidence indicator.
    pub warning: Color,
    /// Error / denied / high-risk / high-entropy indicator.
    pub danger: Color,
    /// Informational / `[UNKNOWN]` / tool status.
    pub info: Color,
    /// Border color for inactive panes.
    pub border: Color,
    /// Border color for focused pane.
    pub border_focus: Color,
    /// Selection highlight background.
    pub selection_bg: Color,
    /// Selection highlight foreground.
    pub selection_fg: Color,
}

impl ThemePalette {
    /// Style for primary text.
    #[must_use]
    pub fn text(self) -> Style {
        Style::default().fg(self.fg)
    }

    /// Style for muted metadata.
    #[must_use]
    pub fn muted_style(self) -> Style {
        Style::default().fg(self.muted)
    }

    /// Style for bold headings/titles.
    #[must_use]
    pub fn title(self) -> Style {
        Style::default()
            .fg(self.accent)
            .add_modifier(Modifier::BOLD)
    }

    /// Style for focused borders.
    #[must_use]
    pub fn border_active(self) -> Style {
        Style::default()
            .fg(self.border_focus)
            .add_modifier(Modifier::BOLD)
    }

    /// Style for inactive borders.
    #[must_use]
    pub fn border_inactive(self) -> Style {
        Style::default().fg(self.border)
    }

    /// Style for selected list/table items.
    #[must_use]
    pub fn selected(self) -> Style {
        Style::default()
            .bg(self.selection_bg)
            .fg(self.selection_fg)
            .add_modifier(Modifier::BOLD)
    }

    /// Compute WCAG 2.1 contrast ratio between `fg` and `surface` (inspired by
    /// ArtCraft `craft-ext-core` theme validation). Returns `None` for terminal-default colors.
    #[must_use]
    pub fn contrast_ratio(self) -> Option<f64> {
        let fg_rgb = color_to_rgb(self.fg)?;
        let bg_rgb = color_to_rgb(self.surface).or_else(|| color_to_rgb(self.bg))?;
        let l1 = relative_luminance(fg_rgb);
        let l2 = relative_luminance(bg_rgb);
        let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
        Some((hi + 0.05) / (lo + 0.05))
    }

    /// Human-readable WCAG 2.1 grade (`AAA`, `AA`, or `Term-Default`).
    #[must_use]
    pub fn wcag_grade(self) -> &'static str {
        match self.contrast_ratio() {
            Some(r) if r >= 7.0 => "WCAG AAA",
            Some(r) if r >= 4.5 => "WCAG AA",
            Some(_) => "Low Contrast",
            None => "Terminal Native",
        }
    }
}

fn color_to_rgb(c: Color) -> Option<(u8, u8, u8)> {
    match c {
        Color::Rgb(r, g, b) => Some((r, g, b)),
        Color::Black => Some((0, 0, 0)),
        Color::White => Some((255, 255, 255)),
        _ => None,
    }
}

fn relative_luminance((r, g, b): (u8, u8, u8)) -> f64 {
    let lin = |ch: u8| {
        let v = f64::from(ch) / 255.0;
        if v <= 0.03928 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
}

/// Glyph set supporting both rich Unicode terminals and pure ASCII / screen readers.
#[derive(Debug, Clone, Copy)]
pub struct GlyphSet {
    /// Switch ON indicator.
    pub switch_on: &'static str,
    /// Switch OFF indicator.
    pub switch_off: &'static str,
    /// Installed / check icon.
    pub ok: &'static str,
    /// Missing / cross icon.
    pub fail: &'static str,
    /// Warning icon.
    pub warn: &'static str,
    /// Bullet point.
    pub bullet: &'static str,
    /// Prompt chevron.
    pub prompt: &'static str,
    /// Separator bar.
    pub sep: &'static str,
    /// Spinner frames (single frame when reduced motion is active).
    pub spinner: &'static [&'static str],
}

/// Rich Unicode glyph set.
pub const GLYPHS_UNICODE: GlyphSet = GlyphSet {
    switch_on: "[● ON ]",
    switch_off: "[○ OFF]",
    ok: "✓",
    fail: "✗",
    warn: "▲",
    bullet: "•",
    prompt: "❯",
    sep: "│",
    spinner: &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"],
};

/// Pure ASCII glyph set for legacy terminals and screen readers.
pub const GLYPHS_ASCII: GlyphSet = GlyphSet {
    switch_on: "[ON ]",
    switch_off: "[OFF]",
    ok: "[OK]",
    fail: "[NO]",
    warn: "[!]",
    bullet: "*",
    prompt: ">",
    sep: "|",
    spinner: &["-", "\\", "|", "/"],
};

/// Reduced-motion glyph set (static status markers, no rapid animation).
pub const GLYPHS_STATIC_UNICODE: GlyphSet = GlyphSet {
    spinner: &["●"],
    ..GLYPHS_UNICODE
};

/// Reduced-motion pure ASCII glyph set.
pub const GLYPHS_STATIC_ASCII: GlyphSet = GlyphSet {
    spinner: &["*"],
    ..GLYPHS_ASCII
};

/// Select appropriate glyph set for accessibility preferences.
#[must_use]
pub const fn select_glyphs(ascii_only: bool, reduced_motion: bool) -> GlyphSet {
    match (ascii_only, reduced_motion) {
        (true, true) => GLYPHS_STATIC_ASCII,
        (true, false) => GLYPHS_ASCII,
        (false, true) => GLYPHS_STATIC_UNICODE,
        (false, false) => GLYPHS_UNICODE,
    }
}

/// Select appropriate border style (modern rounded borders in Unicode mode, plain in ASCII).
#[must_use]
pub const fn select_border_type(ascii_only: bool) -> BorderType {
    if ascii_only {
        BorderType::Plain
    } else {
        BorderType::Rounded
    }
}

/// Format token counts compactly for status bars (e.g. `842`, `12.4k`, `1.2M`).
#[must_use]
pub fn format_compact_count(n: usize) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", (n as f64) / 1_000_000.0)
    } else if n >= 10_000 {
        format!("{:.1}k", (n as f64) / 1_000.0)
    } else if n >= 1_000 {
        format!("{:.2}k", (n as f64) / 1_000.0)
    } else {
        n.to_string()
    }
}

/// Built-in theme presets.
pub const ALL_THEMES: &[ThemePalette] = &[
    ThemePalette {
        id: "obsidian",
        name: "Obsidian RE",
        description: "Default dark reverse-engineering workbench (cyan/amber/emerald)",
        bg: Color::Reset,
        surface: Color::Rgb(22, 26, 36),
        fg: Color::Rgb(230, 236, 245),
        muted: Color::Rgb(130, 144, 168),
        accent: Color::Rgb(56, 211, 248),
        secondary: Color::Rgb(192, 132, 252),
        success: Color::Rgb(52, 211, 153),
        warning: Color::Rgb(251, 191, 36),
        danger: Color::Rgb(248, 113, 113),
        info: Color::Rgb(96, 165, 250),
        border: Color::Rgb(56, 68, 92),
        border_focus: Color::Rgb(56, 211, 248),
        selection_bg: Color::Rgb(30, 58, 95),
        selection_fg: Color::Rgb(255, 255, 255),
    },
    ThemePalette {
        id: "forge-ember",
        name: "Forge Ember",
        description: "Official REFORGE brand theme (deep forge slate, cyan steel & molten amber)",
        bg: Color::Reset,
        surface: Color::Rgb(15, 23, 42),
        fg: Color::Rgb(241, 245, 249),
        muted: Color::Rgb(148, 163, 184),
        accent: Color::Rgb(56, 211, 248),
        secondary: Color::Rgb(245, 158, 11),
        success: Color::Rgb(52, 211, 153),
        warning: Color::Rgb(254, 240, 138),
        danger: Color::Rgb(251, 113, 133),
        info: Color::Rgb(186, 230, 253),
        border: Color::Rgb(71, 85, 105),
        border_focus: Color::Rgb(245, 158, 11),
        selection_bg: Color::Rgb(30, 41, 59),
        selection_fg: Color::Rgb(186, 230, 253),
    },
    ThemePalette {
        id: "tokyo-night",
        name: "Tokyo Night RE",
        description: "Crisp deep-indigo developer workbench with high-clarity syntax contrast",
        bg: Color::Reset,
        surface: Color::Rgb(26, 27, 38),
        fg: Color::Rgb(192, 202, 245),
        muted: Color::Rgb(120, 128, 164),
        accent: Color::Rgb(122, 162, 247),
        secondary: Color::Rgb(187, 154, 247),
        success: Color::Rgb(158, 206, 106),
        warning: Color::Rgb(224, 175, 104),
        danger: Color::Rgb(247, 118, 142),
        info: Color::Rgb(125, 207, 255),
        border: Color::Rgb(59, 66, 97),
        border_focus: Color::Rgb(125, 207, 255),
        selection_bg: Color::Rgb(40, 52, 87),
        selection_fg: Color::Rgb(235, 240, 255),
    },
    ThemePalette {
        id: "catppuccin",
        name: "Catppuccin Mocha",
        description: "Warm pastel dark palette for long analysis sessions",
        bg: Color::Reset,
        surface: Color::Rgb(30, 30, 46),
        fg: Color::Rgb(205, 214, 244),
        muted: Color::Rgb(147, 153, 178),
        accent: Color::Rgb(137, 180, 250),
        secondary: Color::Rgb(203, 166, 247),
        success: Color::Rgb(166, 227, 161),
        warning: Color::Rgb(249, 226, 175),
        danger: Color::Rgb(243, 139, 168),
        info: Color::Rgb(137, 220, 235),
        border: Color::Rgb(69, 71, 90),
        border_focus: Color::Rgb(137, 180, 250),
        selection_bg: Color::Rgb(49, 50, 68),
        selection_fg: Color::Rgb(245, 224, 220),
    },
    ThemePalette {
        id: "nord",
        name: "Nord Arctic",
        description: "Crisp cool-toned low-glare palette",
        bg: Color::Reset,
        surface: Color::Rgb(46, 52, 64),
        fg: Color::Rgb(236, 239, 244),
        muted: Color::Rgb(140, 152, 174),
        accent: Color::Rgb(136, 192, 208),
        secondary: Color::Rgb(180, 142, 173),
        success: Color::Rgb(163, 190, 140),
        warning: Color::Rgb(235, 203, 139),
        danger: Color::Rgb(191, 97, 106),
        info: Color::Rgb(129, 161, 193),
        border: Color::Rgb(76, 86, 106),
        border_focus: Color::Rgb(136, 192, 208),
        selection_bg: Color::Rgb(67, 76, 94),
        selection_fg: Color::Rgb(236, 239, 244),
    },
    ThemePalette {
        id: "solarized",
        name: "Solarized Dark",
        description: "Classic precision-balanced dark color scheme",
        bg: Color::Reset,
        surface: Color::Rgb(7, 54, 66),
        fg: Color::Rgb(147, 161, 161),
        muted: Color::Rgb(101, 123, 131),
        accent: Color::Rgb(38, 139, 210),
        secondary: Color::Rgb(108, 113, 196),
        success: Color::Rgb(133, 153, 0),
        warning: Color::Rgb(181, 137, 0),
        danger: Color::Rgb(220, 50, 47),
        info: Color::Rgb(42, 161, 152),
        border: Color::Rgb(88, 110, 117),
        border_focus: Color::Rgb(42, 161, 152),
        selection_bg: Color::Rgb(0, 43, 54),
        selection_fg: Color::Rgb(253, 246, 227),
    },
    ThemePalette {
        id: "high-contrast-dark",
        name: "High Contrast Dark (WCAG AAA)",
        description: "Maximum contrast dark palette for low-vision accessibility",
        bg: Color::Black,
        surface: Color::Black,
        fg: Color::White,
        muted: Color::Rgb(210, 210, 210),
        accent: Color::Rgb(0, 255, 255),
        secondary: Color::Rgb(255, 255, 0),
        success: Color::Rgb(0, 255, 128),
        warning: Color::Rgb(255, 215, 0),
        danger: Color::Rgb(255, 90, 90),
        info: Color::Rgb(120, 200, 255),
        border: Color::White,
        border_focus: Color::Rgb(255, 255, 0),
        selection_bg: Color::White,
        selection_fg: Color::Black,
    },
    ThemePalette {
        id: "high-contrast-light",
        name: "High Contrast Light (WCAG AAA)",
        description: "Maximum contrast light palette for bright environments",
        bg: Color::White,
        surface: Color::Rgb(245, 245, 245),
        fg: Color::Black,
        muted: Color::Rgb(60, 60, 60),
        accent: Color::Rgb(0, 60, 160),
        secondary: Color::Rgb(100, 0, 140),
        success: Color::Rgb(0, 100, 0),
        warning: Color::Rgb(140, 80, 0),
        danger: Color::Rgb(180, 0, 0),
        info: Color::Rgb(0, 90, 140),
        border: Color::Black,
        border_focus: Color::Rgb(0, 60, 160),
        selection_bg: Color::Black,
        selection_fg: Color::White,
    },
    ThemePalette {
        id: "colorblind-safe",
        name: "Colorblind Safe (Okabe-Ito)",
        description: "Distinguishable across deuteranopia, protanopia, and tritanopia",
        bg: Color::Reset,
        surface: Color::Rgb(24, 28, 36),
        fg: Color::Rgb(240, 240, 240),
        muted: Color::Rgb(165, 175, 190),
        accent: Color::Rgb(86, 180, 233),     // Sky blue
        secondary: Color::Rgb(204, 121, 167), // Reddish purple
        success: Color::Rgb(0, 158, 115),     // Bluish green
        warning: Color::Rgb(230, 159, 0),     // Orange
        danger: Color::Rgb(213, 94, 0),       // Vermillion
        info: Color::Rgb(240, 228, 66),       // Yellow
        border: Color::Rgb(95, 108, 128),
        border_focus: Color::Rgb(230, 159, 0),
        selection_bg: Color::Rgb(0, 114, 178), // Deep blue
        selection_fg: Color::White,
    },
    ThemePalette {
        id: "monochrome",
        name: "Monochrome / NO_COLOR",
        description: "Colorless high-clarity styling respecting NO_COLOR",
        bg: Color::Reset,
        surface: Color::Reset,
        fg: Color::Reset,
        muted: Color::Reset,
        accent: Color::Reset,
        secondary: Color::Reset,
        success: Color::Reset,
        warning: Color::Reset,
        danger: Color::Reset,
        info: Color::Reset,
        border: Color::Reset,
        border_focus: Color::Reset,
        selection_bg: Color::White,
        selection_fg: Color::Black,
    },
];

/// Accessibility preset level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum AccessibilityMode {
    /// Standard full-color interactive TUI.
    #[default]
    Standard,
    /// Forces high-contrast colors and reduced motion.
    HighContrast,
    /// Plain linear output / ASCII glyphs / reduced motion for screen readers.
    ScreenReader,
}

impl AccessibilityMode {
    /// Cycle to the next accessibility mode.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Standard => Self::HighContrast,
            Self::HighContrast => Self::ScreenReader,
            Self::ScreenReader => Self::Standard,
        }
    }

    /// Display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::HighContrast => "High Contrast",
            Self::ScreenReader => "Screen Reader",
        }
    }
}

/// Resolve a theme by ID, honoring the `NO_COLOR` environment variable and
/// accessibility mode overrides.
#[must_use]
pub fn resolve_theme(theme_id: &str, mode: AccessibilityMode) -> ThemePalette {
    if std::env::var_os("NO_COLOR").is_some() || mode == AccessibilityMode::ScreenReader {
        return find_theme("monochrome");
    }
    if mode == AccessibilityMode::HighContrast
        && theme_id != "high-contrast-dark"
        && theme_id != "high-contrast-light"
    {
        return find_theme("high-contrast-dark");
    }
    find_theme(theme_id)
}

/// Look up a theme palette by slug ID, falling back to `obsidian`.
#[must_use]
pub fn find_theme(theme_id: &str) -> ThemePalette {
    ALL_THEMES
        .iter()
        .copied()
        .find(|t| t.id.eq_ignore_ascii_case(theme_id))
        .unwrap_or(ALL_THEMES[0])
}

/// Return the next theme ID in rotation for quick theme switching.
#[must_use]
pub fn next_theme_id(current: &str) -> &'static str {
    let idx = ALL_THEMES
        .iter()
        .position(|t| t.id.eq_ignore_ascii_case(current))
        .unwrap_or(0);
    ALL_THEMES[(idx + 1) % ALL_THEMES.len()].id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_known_and_fallback_themes() {
        assert_eq!(find_theme("nord").id, "nord");
        assert_eq!(find_theme("colorblind-safe").id, "colorblind-safe");
        assert_eq!(find_theme("nonexistent").id, "obsidian");
    }

    #[test]
    fn theme_cycle_wraps_around() {
        let last = ALL_THEMES[ALL_THEMES.len() - 1].id;
        assert_eq!(next_theme_id(last), ALL_THEMES[0].id);
    }
}
