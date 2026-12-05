//! State structures for the `reforge` interactive TUI.

use crate::agent::{AgentEngine, ApprovalRequest};
use crate::config::{AppConfig, ConfigManager, ConfigScope};
use crate::connectors::ConnectorRegistry;
use crate::re::{EnvironmentProbe, SandboxManager};
use crate::session::{Session, SessionStore, SessionSummary};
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

/// Modal single-line prompt dialog.
#[derive(Debug, Clone)]
pub struct InputModal {
    pub title: String,
    pub hint: String,
    pub value: String,
    pub purpose: PromptPurpose,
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
    pub input_history: Vec<String>,
    pub history_idx: Option<usize>,

    pub chat_scroll: u16,
    pub auto_scroll: bool,
    pub is_busy: bool,
    pub cancel_token: Option<CancellationToken>,
    pub streaming_text: String,
    pub streaming_thinking: String,
    pub live_tools: Vec<LiveToolEntry>,
    pub spinner_tick: usize,

    pub pending_approval: Option<ApprovalRequest>,
    pub input_modal: Option<InputModal>,
    pub show_help_overlay: bool,
    pub status_toast: Option<String>,

    // Connectors tab state
    pub connector_idx: usize,
    pub connector_import_scope: ConfigScope,

    // Settings tab state
    pub settings_cat: SettingsCategory,
    pub settings_idx: usize,
    pub selected_provider_idx: usize,

    // Environment tab state
    pub env_tool_idx: usize,

    // Sessions tab state
    pub session_list_idx: usize,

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
            input_history: Vec::new(),
            history_idx: None,
            chat_scroll: 0,
            auto_scroll: true,
            is_busy: false,
            cancel_token: None,
            streaming_text: String::new(),
            streaming_thinking: String::new(),
            live_tools: Vec::new(),
            spinner_tick: 0,
            pending_approval: None,
            input_modal: None,
            show_help_overlay: false,
            status_toast: toast,
            connector_idx: 0,
            connector_import_scope: ConfigScope::User,
            settings_cat: SettingsCategory::Providers,
            settings_idx: 0,
            selected_provider_idx,
            env_tool_idx: 0,
            session_list_idx: 0,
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

    /// Set a transient toast message shown in the footer/status area.
    pub fn notify(&mut self, msg: impl Into<String>) {
        self.status_toast = Some(msg.into());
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
    ("/theme [id]", "Cycle or select visual/accessibility theme"),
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
