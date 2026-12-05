//! State structures for the `reforge` interactive TUI.

use crate::agent::{AgentEngine, ApprovalRequest};
use crate::config::{AppConfig, ConfigManager, ConfigScope};
use crate::connectors::{Connector, ConnectorRegistry};
use crate::re::{EnvironmentProbe, SandboxManager, ToolProbeStatus};
use crate::session::{Session, SessionStore, SessionSummary};
use ratatui::layout::Rect;
use ratatui::widgets::{ListState, TableState};
use std::path::PathBuf;
use tokio_util::sync::CancellationToken;

/// Active top-level TUI tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Chat,
    Connectors,
    Settings,
    Environment,
    Sessions,
}

impl ActiveTab {
    /// Tab index (`0..=4`).
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Chat => 0,
            Self::Connectors => 1,
            Self::Settings => 2,
            Self::Environment => 3,
            Self::Sessions => 4,
        }
    }

    /// Cycle next tab.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Chat => Self::Connectors,
            Self::Connectors => Self::Settings,
            Self::Settings => Self::Environment,
            Self::Environment => Self::Sessions,
            Self::Sessions => Self::Chat,
        }
    }
}

/// Settings categories editable directly inside the TUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsCategory {
    Providers,
    ThemeAndAccessibility,
    AgentAndSafety,
    ReAndConnectors,
}

impl SettingsCategory {
    pub const ALL: &'static [Self] = &[
        Self::Providers,
        Self::ThemeAndAccessibility,
        Self::AgentAndSafety,
        Self::ReAndConnectors,
    ];

    /// Display title.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Providers => "1. Providers & Models",
            Self::ThemeAndAccessibility => "2. Themes & Accessibility",
            Self::AgentAndSafety => "3. Agent & Safety",
            Self::ReAndConnectors => "4. RE Engine & Connectors",
        }
    }

    /// Cycle category.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Providers => Self::ThemeAndAccessibility,
            Self::ThemeAndAccessibility => Self::AgentAndSafety,
            Self::AgentAndSafety => Self::ReAndConnectors,
            Self::ReAndConnectors => Self::Providers,
        }
    }
}

/// Purpose of a single-line modal input dialog inside the TUI.
#[derive(Debug, Clone)]
pub enum PromptPurpose {
    /// Import a foreign skill, plugin, or MCP file/directory into a Connector.
    ImportConnector { scope: ConfigScope },
    /// Run instant native RE triage on a file path.
    QuickTriage,
    /// Edit a string/numeric setting field directly from Settings UI.
    EditSetting { field_key: String },
    /// Add a new custom OpenAI/Anthropic compatible provider by ID.
    AddCustomProvider,
    /// Export active session Markdown report to a path.
    ExportSession,
}

/// Modal single-line prompt dialog with UTF-8-safe cursor editing.
#[derive(Debug, Clone)]
pub struct InputModal {
    pub title: String,
    pub hint: String,
    pub value: String,
    pub cursor: usize,
    pub purpose: PromptPurpose,
}

impl InputModal {
    /// Construct a new modal with cursor placed at end of initial value.
    #[must_use]
    pub fn new(
        title: impl Into<String>,
        hint: impl Into<String>,
        value: impl Into<String>,
        purpose: PromptPurpose,
    ) -> Self {
        let value = value.into();
        let cursor = value.chars().count();
        Self {
            title: title.into(),
            hint: hint.into(),
            value,
            cursor,
            purpose,
        }
    }

    pub fn insert_char(&mut self, c: char) {
        let byte_idx = char_to_byte_idx(&self.value, self.cursor);
        self.value.insert(byte_idx, c);
        self.cursor += 1;
    }

    pub fn backspace(&mut self) {
        if self.cursor > 0 {
            let start = char_to_byte_idx(&self.value, self.cursor - 1);
            let end = char_to_byte_idx(&self.value, self.cursor);
            self.value.replace_range(start..end, "");
            self.cursor -= 1;
        }
    }

    pub fn delete(&mut self) {
        let len = self.value.chars().count();
        if self.cursor < len {
            let start = char_to_byte_idx(&self.value, self.cursor);
            let end = char_to_byte_idx(&self.value, self.cursor + 1);
            self.value.replace_range(start..end, "");
        }
    }

    pub fn move_left(&mut self) {
        self.cursor = self.cursor.saturating_sub(1);
    }

    pub fn move_right(&mut self) {
        let len = self.value.chars().count();
        self.cursor = (self.cursor + 1).min(len);
    }

    pub fn move_home(&mut self) {
        self.cursor = 0;
    }

    pub fn move_end(&mut self) {
        self.cursor = self.value.chars().count();
    }

    pub fn clear(&mut self) {
        self.value.clear();
        self.cursor = 0;
    }
}

/// Interactive fuzzy-filterable Command Palette (`Ctrl+P`).
#[derive(Debug, Clone, Default)]
pub struct CommandPalette {
    pub query: String,
    pub selected_idx: usize,
}

/// Action entry shown inside the `Ctrl+P` Command Palette.
#[derive(Debug, Clone, Copy)]
pub struct PaletteAction {
    pub title: &'static str,
    pub category: &'static str,
    pub shortcut: &'static str,
    pub slash_cmd: &'static str,
}

/// Curated Command Palette entries for instant keyboard discovery.
pub const PALETTE_ACTIONS: &[PaletteAction] = &[
    PaletteAction { title: "Quick Native Binary Triage (0 tokens)", category: "RE", shortcut: "/triage", slash_cmd: "/triage" },
    PaletteAction { title: "Open Connectors Switchboard (Live ON/OFF)", category: "View", shortcut: "F2 / Ctrl+K", slash_cmd: "/connectors" },
    PaletteAction { title: "Open Universal Settings Studio", category: "View", shortcut: "F3 / Ctrl+O", slash_cmd: "/settings" },
    PaletteAction { title: "Inspect Host Self-Awareness & RE Toolchain", category: "View", shortcut: "F4 / Ctrl+E", slash_cmd: "/env-tab" },
    PaletteAction { title: "Open Saved Sessions Browser", category: "View", shortcut: "F5 / Ctrl+S", slash_cmd: "/sessions-tab" },
    PaletteAction { title: "Cycle Color & Accessibility Theme", category: "Visual", shortcut: "Ctrl+T", slash_cmd: "/theme" },
    PaletteAction { title: "Switch Theme: Forge Ember (Official Brand)", category: "Visual", shortcut: "/theme", slash_cmd: "/theme forge-ember" },
    PaletteAction { title: "Switch Theme: Obsidian RE", category: "Visual", shortcut: "/theme", slash_cmd: "/theme obsidian" },
    PaletteAction { title: "Switch Theme: Tokyo Night RE", category: "Visual", shortcut: "/theme", slash_cmd: "/theme tokyo-night" },
    PaletteAction { title: "Switch Theme: High Contrast Dark (WCAG AAA)", category: "Access", shortcut: "/theme", slash_cmd: "/theme high-contrast-dark" },
    PaletteAction { title: "Switch Theme: Colorblind Safe (Okabe-Ito)", category: "Access", shortcut: "/theme", slash_cmd: "/theme colorblind-safe" },
    PaletteAction { title: "Show REFORGE Pixel-Perfect Brand Logo & Telemetry", category: "Visual", shortcut: "/logo", slash_cmd: "/logo" },
    PaletteAction { title: "Cycle Security Profile (ReadOnly/Assisted/Autonomous)", category: "Safety", shortcut: "/profile", slash_cmd: "/profile" },
    PaletteAction { title: "Show Context Hygiene, Prompt-Cache & Shield Telemetry", category: "LLM", shortcut: "/hygiene", slash_cmd: "/hygiene" },
    PaletteAction { title: "Micro-Prune Stale Tool Outputs (0 tokens)", category: "LLM", shortcut: "/prune", slash_cmd: "/prune" },
    PaletteAction { title: "Compact Conversation Preserving [SEEN] & Constraints", category: "LLM", shortcut: "/compact", slash_cmd: "/compact" },
    PaletteAction { title: "Export Context Handoff Markdown", category: "LLM", shortcut: "/handoff", slash_cmd: "/handoff" },
    PaletteAction { title: "Defense Shield Status & Prompt-Injection Telemetry", category: "Safety", shortcut: "/defense", slash_cmd: "/defense status" },
    PaletteAction { title: "Run Reforge x Driftwatch Audit on Current Workspace", category: "RE", shortcut: "/drift", slash_cmd: "/drift ." },
    PaletteAction { title: "Import Skill / MCP JSON / Plugin into Connector", category: "Conn", shortcut: "/import", slash_cmd: "/import-modal" },
    PaletteAction { title: "Export Session Markdown RE Report", category: "Session", shortcut: "/export", slash_cmd: "/export" },
    PaletteAction { title: "Start New RE Session", category: "Session", shortcut: "Ctrl+N", slash_cmd: "/new" },
    PaletteAction { title: "Run One-by-One RE Tools Setup Wizard", category: "RE", shortcut: "/setup", slash_cmd: "/setup" },
    PaletteAction { title: "Show Keyboard Shortcuts & Help", category: "Help", shortcut: "Ctrl+H", slash_cmd: "/help" },
];

/// Interactive layout hitboxes captured during render for accurate mouse clicks.
#[derive(Debug, Clone, Default)]
pub struct UiHitboxes {
    pub header: Rect,
    pub main_area: Rect,
    pub list_inner: Rect,
}

/// Convert a UTF-8 character index to its byte offset inside `s`.
#[must_use]
pub fn char_to_byte_idx(s: &str, char_idx: usize) -> usize {
    s.char_indices()
        .nth(char_idx)
        .map_or(s.len(), |(b, _)| b)
}

/// Active tool-execution log entry shown while streaming.
#[derive(Debug, Clone)]
pub struct LiveToolEntry {
    pub name: String,
    pub summary: String,
    pub finished: bool,
    pub ok: bool,
}

/// Complete mutable state of the interactive TUI.
pub struct TuiApp {
    pub cwd: PathBuf,
    pub cfg_mgr: ConfigManager,
    pub cfg: AppConfig,
    pub env: EnvironmentProbe,
    pub sandbox: SandboxManager,
    pub registry: ConnectorRegistry,
    pub session_store: SessionStore,
    pub session: Session,
    pub sessions_cache: Vec<SessionSummary>,
    pub engine: AgentEngine,

    pub active_tab: ActiveTab,
    pub input: String,
    pub input_cursor: usize,
    pub autocomplete_idx: usize,
    pub input_history: Vec<String>,
    pub history_idx: Option<usize>,

    pub chat_scroll: u16,
    pub chat_max_scroll: u16,
    pub auto_scroll: bool,
    pub is_busy: bool,
    pub cancel_token: Option<CancellationToken>,
    pub streaming_text: String,
    pub streaming_thinking: String,
    pub live_tools: Vec<LiveToolEntry>,
    pub spinner_tick: usize,

    pub pending_approval: Option<ApprovalRequest>,
    pub input_modal: Option<InputModal>,
    pub command_palette: Option<CommandPalette>,
    pub show_help_overlay: bool,
    pub help_scroll: u16,
    pub show_logo_overlay: bool,
    pub status_toast: Option<String>,
    pub toast_ticks: u8,

    // Connectors tab state
    pub connector_idx: usize,
    pub connector_list_state: ListState,
    pub connector_import_scope: ConfigScope,
    pub connector_filter: String,
    pub connector_filter_active: bool,

    // Settings tab state
    pub settings_cat: SettingsCategory,
    pub settings_idx: usize,
    pub settings_list_state: ListState,
    pub selected_provider_idx: usize,

    // Environment tab state
    pub env_tool_idx: usize,
    pub env_table_state: TableState,
    pub env_filter: String,
    pub env_filter_active: bool,

    // Sessions tab state
    pub session_list_idx: usize,
    pub session_list_state: ListState,

    // Mouse layout hitboxes updated every frame
    pub hitboxes: UiHitboxes,

    pub should_quit: bool,
    pub launch_setup_after_exit: bool,
}

impl TuiApp {
    /// Construct initial TUI application state from loaded subsystems.
    #[must_use]
    pub fn new(
        cwd: PathBuf,
        cfg_mgr: ConfigManager,
        cfg: AppConfig,
        env: EnvironmentProbe,
        sandbox: SandboxManager,
        registry: ConnectorRegistry,
    ) -> Self {
        let session_store = SessionStore::new(cfg_mgr.sessions_dir(ConfigScope::User));
        let sessions_cache = session_store.list();
        let session = Session::new(
            cfg.active_provider.clone(),
            cfg.current_model(),
            cfg.agent.security_profile,
            cfg.connectors.default_enabled.clone(),
        );
        let selected_provider_idx = cfg
            .providers
            .keys()
            .position(|k| k == &cfg.active_provider)
            .unwrap_or(0);

        let mut toast = None;
        if !registry.inbox_reports.is_empty() {
            let total: usize = registry
                .inbox_reports
                .iter()
                .map(|r| r.connectors_to_save.len())
                .sum();
            toast = Some(format!(
                "Auto-converted {total} connector(s) from inbox into Reforge standard."
            ));
        }

        Self {
            cwd,
            cfg_mgr,
            cfg,
            env,
            sandbox,
            registry,
            session_store,
            session,
            sessions_cache,
            engine: AgentEngine::new(),
            active_tab: ActiveTab::Chat,
            input: String::new(),
            input_cursor: 0,
            autocomplete_idx: 0,
            input_history: Vec::new(),
            history_idx: None,
            chat_scroll: 0,
            chat_max_scroll: 0,
            auto_scroll: true,
            is_busy: false,
            cancel_token: None,
            streaming_text: String::new(),
            streaming_thinking: String::new(),
            live_tools: Vec::new(),
            spinner_tick: 0,
            pending_approval: None,
            input_modal: None,
            command_palette: None,
            show_help_overlay: false,
            help_scroll: 0,
            show_logo_overlay: false,
            toast_ticks: if toast.is_some() { 50 } else { 0 },
            status_toast: toast,
            connector_idx: 0,
            connector_list_state: ListState::default(),
            connector_import_scope: ConfigScope::User,
            connector_filter: String::new(),
            connector_filter_active: false,
            settings_cat: SettingsCategory::Providers,
            settings_idx: 0,
            settings_list_state: ListState::default(),
            selected_provider_idx,
            env_tool_idx: 0,
            env_table_state: TableState::default(),
            env_filter: String::new(),
            env_filter_active: false,
            session_list_idx: 0,
            session_list_state: ListState::default(),
            hitboxes: UiHitboxes::default(),
            should_quit: false,
            launch_setup_after_exit: false,
        }
    }

    /// Return ordered list of provider IDs.
    #[must_use]
    pub fn provider_ids(&self) -> Vec<String> {
        self.cfg.providers.keys().cloned().collect()
    }

    /// Currently highlighted provider ID in the Settings -> Providers view.
    #[must_use]
    pub fn focused_provider_id(&self) -> Option<String> {
        let ids = self.provider_ids();
        ids.get(self.selected_provider_idx)
            .or_else(|| ids.first())
            .cloned()
    }

    /// Set a transient toast message shown in the footer/status area (~6 seconds).
    pub fn notify(&mut self, msg: impl Into<String>) {
        self.status_toast = Some(msg.into());
        self.toast_ticks = 50;
    }

    /// Replace chat prompt text and move cursor to the end.
    pub fn set_input(&mut self, text: String) {
        self.input_cursor = text.chars().count();
        self.input = text;
        self.autocomplete_idx = 0;
    }

    pub fn input_insert_char(&mut self, c: char) {
        let byte_idx = char_to_byte_idx(&self.input, self.input_cursor);
        self.input.insert(byte_idx, c);
        self.input_cursor += 1;
        self.autocomplete_idx = 0;
    }

    pub fn input_backspace(&mut self) {
        if self.input_cursor > 0 {
            let start = char_to_byte_idx(&self.input, self.input_cursor - 1);
            let end = char_to_byte_idx(&self.input, self.input_cursor);
            self.input.replace_range(start..end, "");
            self.input_cursor -= 1;
            self.autocomplete_idx = 0;
        }
    }

    pub fn input_delete(&mut self) {
        let len = self.input.chars().count();
        if self.input_cursor < len {
            let start = char_to_byte_idx(&self.input, self.input_cursor);
            let end = char_to_byte_idx(&self.input, self.input_cursor + 1);
            self.input.replace_range(start..end, "");
            self.autocomplete_idx = 0;
        }
    }

    pub fn input_delete_word(&mut self) {
        if self.input_cursor == 0 {
            return;
        }
        let chars: Vec<char> = self.input.chars().collect();
        let mut target = self.input_cursor;
        while target > 0 && chars[target - 1].is_whitespace() {
            target -= 1;
        }
        while target > 0 && !chars[target - 1].is_whitespace() {
            target -= 1;
        }
        let start = char_to_byte_idx(&self.input, target);
        let end = char_to_byte_idx(&self.input, self.input_cursor);
        self.input.replace_range(start..end, "");
        self.input_cursor = target;
        self.autocomplete_idx = 0;
    }

    pub fn input_clear(&mut self) {
        self.input.clear();
        self.input_cursor = 0;
        self.autocomplete_idx = 0;
    }

    pub fn input_move_left(&mut self) {
        self.input_cursor = self.input_cursor.saturating_sub(1);
    }

    pub fn input_move_right(&mut self) {
        let len = self.input.chars().count();
        self.input_cursor = (self.input_cursor + 1).min(len);
    }

    pub fn input_move_home(&mut self) {
        self.input_cursor = 0;
    }

    pub fn input_move_end(&mut self) {
        self.input_cursor = self.input.chars().count();
    }

    /// Return slash-command autocomplete candidates matching the current chat input.
    #[must_use]
    pub fn slash_autocomplete_matches(&self) -> Vec<(&'static str, &'static str)> {
        if !self.input.starts_with('/') || self.is_busy || self.input.contains(' ') {
            return Vec::new();
        }
        let prefix = self.input.trim();
        SLASH_COMMANDS
            .iter()
            .copied()
            .filter(|(cmd, _)| cmd.starts_with(prefix))
            .take(6)
            .collect()
    }

    /// Filtered connectors matching `connector_filter` (case-insensitive across id/name/description/origin).
    #[must_use]
    pub fn filtered_connectors(&self) -> Vec<&Connector> {
        let q = self.connector_filter.trim().to_ascii_lowercase();
        let all = self.registry.all();
        if q.is_empty() {
            return all;
        }
        all.into_iter()
            .filter(|c| {
                c.id.to_ascii_lowercase().contains(&q)
                    || c.name.to_ascii_lowercase().contains(&q)
                    || c.description.to_ascii_lowercase().contains(&q)
                    || c.origin.badge().to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    /// Filtered RE tools matching `env_filter` (also supports `installed` / `missing` status filter).
    #[must_use]
    pub fn filtered_env_tools(&self) -> Vec<&ToolProbeStatus> {
        let q = self.env_filter.trim().to_ascii_lowercase();
        if q.is_empty() {
            return self.env.tools.iter().collect();
        }
        self.env
            .tools
            .iter()
            .filter(|t| {
                if q == "installed" || q == "ok" {
                    return t.is_installed();
                }
                if q == "missing" || q == "no" {
                    return !t.is_installed();
                }
                t.name.to_ascii_lowercase().contains(&q)
                    || t.id.to_ascii_lowercase().contains(&q)
                    || t.category.to_ascii_lowercase().contains(&q)
                    || t.purpose.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    /// Filtered Command Palette actions matching current query.
    #[must_use]
    pub fn filtered_palette_actions(&self) -> Vec<&'static PaletteAction> {
        let Some(ref pal) = self.command_palette else {
            return Vec::new();
        };
        let q = pal.query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return PALETTE_ACTIONS.iter().collect();
        }
        PALETTE_ACTIONS
            .iter()
            .filter(|a| {
                a.title.to_ascii_lowercase().contains(&q)
                    || a.category.to_ascii_lowercase().contains(&q)
                    || a.slash_cmd.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    /// Persist current session to disk silently.
    pub fn persist_session(&mut self) {
        let _ = self.session_store.save(&self.session);
        self.sessions_cache = self.session_store.list();
    }

    /// Start a fresh conversation inheriting current active provider/model/connectors.
    pub fn start_new_session(&mut self) {
        self.persist_session();
        self.session = Session::new(
            self.cfg.active_provider.clone(),
            self.cfg.current_model(),
            self.cfg.agent.security_profile,
            self.cfg.connectors.default_enabled.clone(),
        );
        self.streaming_text.clear();
        self.streaming_thinking.clear();
        self.live_tools.clear();
        self.chat_scroll = 0;
        self.auto_scroll = true;
        self.notify("Started new RE session.");
    }
}

/// Built-in slash commands for live autocomplete and help display.
pub const SLASH_COMMANDS: &[(&str, &str)] = &[
    ("/help", "Show all keyboard shortcuts and slash commands"),
    ("/triage <path>", "Run instant zero-token native RE triage on a file"),
    ("/pipeline <target>", "Run structured 6-stage RE pipeline (Ingest->Extract->Spec->Verify)"),
    ("/web <url>", "Run instant static Web RE recon on an HTTP/HTTPS URL"),
    ("/drift [path]", "Run Reforge x Driftwatch dependency audit on workspace/binary"),
    ("/docs <lib> <topic>", "Fetch cached Context7 live docs for a library/framework"),
    ("/connectors", "Open Connectors Switchboard (toggle ON/OFF live)"),
    ("/import <path>", "Deterministically convert a skill/MCP/plugin/ArtCraft ext into a Connector"),
    ("/settings", "Open Universal Settings Studio (providers, themes, scopes)"),
    ("/env", "Open Host Self-Awareness & RE Tools Workbench"),
    ("/profile [mode]", "Switch security profile (read-only | assisted | autonomous)"),
    ("/theme [id]", "Cycle or select visual/accessibility theme (incl. forge-ember, tokyo-night)"),
    ("/logo", "Display the pixel-perfect REFORGE brand emblem & palette telemetry"),
    ("/provider <id>", "Switch active LLM provider (incl. tokencraft, openai, anthropic, gemini, ollama)"),
    ("/model <name>", "Switch active model"),
    ("/compact [focus]", "Condense earlier messages preserving [SEEN] evidence & negative constraints"),
    ("/pin <rule|list|clear>", "Pin a mandatory rule/constraint that survives every /compact & /handoff"),
    ("/prune", "Zero-token micro-compaction: mask old tool outputs to sandbox pointers"),
    ("/hygiene", "Show live Context Budget, Prompt-Cache Hit %, and Defense Shield telemetry"),
    ("/handoff [path]", "Export portable Context Handoff Markdown (goals, constraints, [SEEN])"),
    ("/defense [cmd]", "Prompt-injection shield control: status | clear | off | standard | paranoid"),
    ("/export [path]", "Export conversation as Markdown RE Report"),
    ("/setup", "Exit to one-by-one optional RE tools Setup Wizard"),
    ("/new", "Start a fresh conversation session"),
    ("/quit", "Save session and exit Reforge"),
];
