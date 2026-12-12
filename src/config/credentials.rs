//! Multi-source LLM credential & environment discovery.
//!
//! Resolves provider API keys and environment overrides without mutating global
//! process state (`unsafe_code = "forbid"` in Rust 2024).
//!
//! Discovery precedence for provider API keys (highest to lowest):
//! 1. Explicit inline `api_key` in `config.toml` (or `REFORGE_API_KEY` runtime override)
//! 2. Process environment (`std::env::vars()`), checking primary `api_key_env` then aliases
//! 3. `.env.local` / `.env` files (CWD -> project root -> `.reforge/.env` -> `<user_dir>/.env`)
//! 4. Windows Registry user environment (`HKCU\Environment`)
//! 5. Windows Registry machine environment (`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`)

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};

/// Maximum `.env` file size accepted for parsing (1 MiB) to avoid stalls on huge files.
const MAX_DOTENV_BYTES: u64 = 1024 * 1024;

/// Origin of a discovered credential or environment value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialSource {
    /// Inline `api_key` configured directly in `config.toml`.
    InlineConfig,
    /// Live process environment variable (`std::env`).
    ProcessEnv,
    /// Loaded from a `.env` / `.env.local` file on disk.
    DotEnv(PathBuf),
    /// Windows Registry `HKEY_CURRENT_USER\Environment`.
    WindowsRegistryUser,
    /// Windows Registry `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`.
    WindowsRegistryMachine,
}

impl CredentialSource {
    /// Compact human-readable tag for status labels and doctor output.
    #[must_use]
    pub fn short_label(&self) -> String {
        match self {
            Self::InlineConfig => "config".to_owned(),
            Self::ProcessEnv => "env".to_owned(),
            Self::DotEnv(path) => compact_dotenv_label(path),
            Self::WindowsRegistryUser => "win-reg:HKCU".to_owned(),
            Self::WindowsRegistryMachine => "win-reg:HKLM".to_owned(),
        }
    }

    /// Whether this source comes from a project/working-directory `.env` file.
    #[must_use]
    pub const fn is_dotenv(&self) -> bool {
        matches!(self, Self::DotEnv(_))
    }
}

/// A resolved API key together with safe provenance metadata.
///
/// Custom `Debug` redacts `value` so secrets are never leaked into debug logs.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedKey {
    /// Trimmed non-empty secret value.
    pub value: String,
    /// Environment variable name that supplied the key (`None` for inline config).
    pub var_name: Option<String>,
    /// Where the key was found.
    pub source: CredentialSource,
    /// Whether the key was matched via a fallback alias rather than the primary `api_key_env`.
    pub is_alias: bool,
}

impl fmt::Debug for ResolvedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedKey")
            .field("value", &"***REDACTED***")
            .field("var_name", &self.var_name)
            .field("source", &self.source)
            .field("is_alias", &self.is_alias)
            .finish()
    }
}

impl ResolvedKey {
    /// Safe masked prefix (never reveals full short secrets).
    #[must_use]
    pub fn masked_prefix(&self) -> String {
        if self.value.chars().count() >= 10 {
            let prefix: String = self.value.chars().take(4).collect();
            format!("{prefix}...")
        } else {
            "***".to_owned()
        }
    }

    /// Human-readable source description (e.g. `GOOGLE_API_KEY [alias, .env]`).
    #[must_use]
    pub fn source_description(&self) -> String {
        match &self.var_name {
            Some(var) => {
                let src = self.source.short_label();
                if self.is_alias {
                    format!("{var} [alias, {src}]")
                } else {
                    format!("{var} [{src}]")
                }
            }
            None => self.source.short_label(),
        }
    }
}

/// Metadata recorded when `reforge` automatically selected a provider because the
/// default provider had no configured API key and `active_provider` was not explicitly set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoSelectedProvider {
    /// Newly selected provider ID.
    pub provider_id: String,
    /// Variable name (if discovered from env/dotenv/registry).
    pub var_name: Option<String>,
    /// Discovery source.
    pub source: CredentialSource,
    /// Whether an alias variable matched.
    pub is_alias: bool,
}

impl AutoSelectedProvider {
    /// Concise summary suitable for startup toasts, doctor, and setup wizard.
    #[must_use]
    pub fn summary(&self) -> String {
        match &self.var_name {
            Some(var) if self.is_alias => format!(
                "Auto-selected '{}' via {} [alias, {}]",
                self.provider_id,
                var,
                self.source.short_label()
            ),
            Some(var) => format!(
                "Auto-selected '{}' via {} [{}]",
                self.provider_id,
                var,
                self.source.short_label()
            ),
            None => format!(
                "Auto-selected '{}' [{}]",
                self.provider_id,
                self.source.short_label()
            ),
        }
    }
}

/// Case-preserving lookup table supporting exact match first and ASCII case-insensitive
/// fallback (matching Windows env var semantics and forgiving lowercase `.env` keys).
#[derive(Clone, Default)]
struct EnvLayer {
    /// Exact variable name -> value.
    exact: BTreeMap<String, String>,
    /// Uppercase variable name -> (original_name, value).
    upper: BTreeMap<String, (String, String)>,
}

impl EnvLayer {
    fn from_pairs<I, K, V>(iter: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut layer = Self::default();
        for (k, v) in iter {
            layer.insert(k.into(), v.into());
        }
        layer
    }

    fn insert(&mut self, name: String, value: String) {
        let up = name.to_ascii_uppercase();
        self.exact.insert(name.clone(), value.clone());
        self.upper.insert(up, (name, value));
    }

    /// Look up `name` (exact first, then ASCII case-insensitive).
    fn get(&self, name: &str) -> Option<(String, &str)> {
        if let Some(v) = self.exact.get(name) {
            return Some((name.to_owned(), v.as_str()));
        }
        let up = name.to_ascii_uppercase();
        self.upper
            .get(&up)
            .map(|(orig, val)| (orig.clone(), val.as_str()))
    }

    fn len(&self) -> usize {
        self.exact.len()
    }

    fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.exact.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }
}

/// Synthetic `.env` layer `(path, is_user_scoped, key_value_pairs)` for deterministic tests.
pub type SyntheticDotEnv = (PathBuf, bool, Vec<(String, String)>);

/// A `.env` file layer with its path and trust classification.
#[derive(Clone)]
struct DotEnvLayer {
    path: PathBuf,
    /// `true` for user-scoped `<user_dir>/.env`, `false` for workspace/CWD `.env`.
    is_user_scoped: bool,
    vars: EnvLayer,
}

/// Immutable, thread-safe snapshot of discovered environment layers.
///
/// Custom `Debug` hides all raw values so secrets cannot leak into logs.
#[derive(Clone, Default)]
pub struct CredentialStore {
    process_env: EnvLayer,
    dotenv_layers: Vec<DotEnvLayer>,
    windows_reg_user: EnvLayer,
    windows_reg_machine: EnvLayer,
}

impl fmt::Debug for CredentialStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let dotenv_paths: Vec<&Path> = self
            .dotenv_layers
            .iter()
            .map(|l| l.path.as_path())
            .collect();
        f.debug_struct("CredentialStore")
            .field("process_env_count", &self.process_env.len())
            .field("dotenv_files", &dotenv_paths)
            .field("windows_reg_user_count", &self.windows_reg_user.len())
            .field("windows_reg_machine_count", &self.windows_reg_machine.len())
            .finish()
    }
}

impl CredentialStore {
    /// Discover credentials from the live process environment, `.env` files across
    /// `cwd`, `project_root`, `project_dir`, and `user_dir`, and (on Windows) the
    /// `HKCU\Environment` and `HKLM\...\Environment` registry keys.
    #[must_use]
    pub fn discover(cwd: Option<&Path>, project_dir: &Path, user_dir: &Path) -> Self {
        let process_env = EnvLayer::from_pairs(std::env::vars());
        let dotenv_layers = load_dotenv_layers(cwd, project_dir, user_dir, &process_env);
        let (windows_reg_user, windows_reg_machine) = read_windows_registry_env(&process_env);

        Self {
            process_env,
            dotenv_layers,
            windows_reg_user,
            windows_reg_machine,
        }
    }

    /// Build a lightweight store containing only process environment and Windows Registry
    /// fallback (used when `ProviderConfig::resolve_api_key` is called standalone without
    /// a `ConfigManager`-attached store).
    #[must_use]
    pub fn process_and_registry() -> Self {
        let process_env = EnvLayer::from_pairs(std::env::vars());
        let (windows_reg_user, windows_reg_machine) = read_windows_registry_env(&process_env);
        Self {
            process_env,
            dotenv_layers: Vec::new(),
            windows_reg_user,
            windows_reg_machine,
        }
    }

    /// Discover `.env` files on disk without reading the host process environment or
    /// Windows Registry (deterministic disk-based test helper).
    #[must_use]
    pub fn discover_dotenv_only(cwd: Option<&Path>, project_dir: &Path, user_dir: &Path) -> Self {
        let empty = EnvLayer::default();
        let dotenv_layers = load_dotenv_layers(cwd, project_dir, user_dir, &empty);
        Self {
            process_env: empty,
            dotenv_layers,
            windows_reg_user: EnvLayer::default(),
            windows_reg_machine: EnvLayer::default(),
        }
    }

    /// Construct a synthetic `CredentialStore` for deterministic unit/integration testing
    /// without touching the host environment or registry.
    #[must_use]
    pub fn from_synthetic(
        process_env: Vec<(String, String)>,
        dotenv_files: Vec<SyntheticDotEnv>,
        windows_reg_user: Vec<(String, String)>,
        windows_reg_machine: Vec<(String, String)>,
    ) -> Self {
        Self {
            process_env: EnvLayer::from_pairs(process_env),
            dotenv_layers: dotenv_files
                .into_iter()
                .map(|(path, is_user_scoped, pairs)| DotEnvLayer {
                    path,
                    is_user_scoped,
                    vars: EnvLayer::from_pairs(pairs),
                })
                .collect(),
            windows_reg_user: EnvLayer::from_pairs(windows_reg_user),
            windows_reg_machine: EnvLayer::from_pairs(windows_reg_machine),
        }
    }

    /// Paths of `.env` files that were actually found and loaded, in precedence order.
    #[must_use]
    pub fn loaded_dotenv_paths(&self) -> Vec<&Path> {
        self.dotenv_layers
            .iter()
            .map(|l| l.path.as_path())
            .collect()
    }

    /// Number of Windows Registry environment variables discovered `(HKCU, HKLM)`.
    #[must_use]
    pub fn windows_registry_counts(&self) -> (usize, usize) {
        (self.windows_reg_user.len(), self.windows_reg_machine.len())
    }

    /// Resolve the first valid, non-placeholder API key among `candidates` across all layers.
    ///
    /// Layer precedence:
    /// `ProcessEnv -> DotEnv (highest to lowest) -> WindowsRegistryUser -> WindowsRegistryMachine`.
    /// Within each layer, `candidates[0]` (primary) is checked before aliases.
    #[must_use]
    pub fn resolve_candidates(
        &self,
        candidates: &[String],
        primary_env: &str,
    ) -> Option<ResolvedKey> {
        if candidates.is_empty() {
            return None;
        }

        // 1. Process environment
        if let Some(found) = lookup_candidates_in_layer(
            &self.process_env,
            candidates,
            primary_env,
            CredentialSource::ProcessEnv,
        ) {
            return Some(found);
        }

        // 2. .env layers (CWD -> project root -> .reforge/.env -> user .env)
        for layer in &self.dotenv_layers {
            if let Some(found) = lookup_candidates_in_layer(
                &layer.vars,
                candidates,
                primary_env,
                CredentialSource::DotEnv(layer.path.clone()),
            ) {
                return Some(found);
            }
        }

        // 3. Windows Registry HKCU\Environment
        if let Some(found) = lookup_candidates_in_layer(
            &self.windows_reg_user,
            candidates,
            primary_env,
            CredentialSource::WindowsRegistryUser,
        ) {
            return Some(found);
        }

        // 4. Windows Registry HKLM\...\Environment
        lookup_candidates_in_layer(
            &self.windows_reg_machine,
            candidates,
            primary_env,
            CredentialSource::WindowsRegistryMachine,
        )
    }

    /// Look up a single configuration/override variable from **trusted** sources only:
    /// `ProcessEnv -> user-scoped <user_dir>/.env -> WindowsRegistryUser -> WindowsRegistryMachine`.
    ///
    /// Deliberately excludes untrusted CWD/project `.env` files so an untrusted repository
    /// under reverse engineering cannot hijack `REFORGE_PROVIDER`, `REFORGE_MODEL`,
    /// `OLLAMA_HOST`, or `REFORGE_API_KEY`.
    #[must_use]
    pub fn get_trusted(&self, name: &str) -> Option<(String, String, CredentialSource)> {
        if let Some((orig, val)) = self.process_env.get(name) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some((orig, trimmed.to_owned(), CredentialSource::ProcessEnv));
            }
        }
        for layer in self.dotenv_layers.iter().filter(|l| l.is_user_scoped) {
            if let Some((orig, val)) = layer.vars.get(name) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Some((
                        orig,
                        trimmed.to_owned(),
                        CredentialSource::DotEnv(layer.path.clone()),
                    ));
                }
            }
        }
        if let Some((orig, val)) = self.windows_reg_user.get(name) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some((
                    orig,
                    trimmed.to_owned(),
                    CredentialSource::WindowsRegistryUser,
                ));
            }
        }
        if let Some((orig, val)) = self.windows_reg_machine.get(name) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some((
                    orig,
                    trimmed.to_owned(),
                    CredentialSource::WindowsRegistryMachine,
                ));
            }
        }
        None
    }

    /// Check whether a presence-only flag variable (like `NO_COLOR`) is set in trusted sources.
    #[must_use]
    pub fn has_trusted_var(&self, name: &str) -> bool {
        self.process_env.get(name).is_some()
            || self
                .dotenv_layers
                .iter()
                .filter(|l| l.is_user_scoped)
                .any(|l| l.vars.get(name).is_some())
            || self.windows_reg_user.get(name).is_some()
            || self.windows_reg_machine.get(name).is_some()
    }

    /// Yield all sensitive secret values from `.env` files and Windows Registry so
    /// Secret-DLP (`redact_secrets`) protects them even when absent from `std::env::vars()`.
    #[must_use]
    pub fn sensitive_secret_values(&self) -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        for layer in &self.dotenv_layers {
            for (name, val) in layer.vars.iter() {
                let trimmed = val.trim();
                if trimmed.len() >= 12
                    && !is_placeholder_secret(trimmed)
                    && is_sensitive_env_name(name)
                {
                    out.push(("DOTENV_SECRET", trimmed.to_owned()));
                }
            }
        }
        for (kind, layer) in [
            ("WINREG_SECRET", &self.windows_reg_user),
            ("WINREG_SECRET", &self.windows_reg_machine),
        ] {
            for (name, val) in layer.iter() {
                let trimmed = val.trim();
                if trimmed.len() >= 12
                    && !is_placeholder_secret(trimmed)
                    && is_sensitive_env_name(name)
                {
                    out.push((kind, trimmed.to_owned()));
                }
            }
        }
        out
    }
}

/// Built-in fallback environment variable aliases for well-known providers.
///
/// Applied in addition to any user-configured `ProviderConfig::api_key_env_aliases`
/// when `api_key_env` matches the preset's primary name (or is empty for local presets).
#[must_use]
pub fn builtin_env_aliases(provider_id: &str, primary_env: &str) -> &'static [&'static str] {
    let id = provider_id.trim().to_ascii_lowercase();
    let prim = primary_env.trim().to_ascii_uppercase();

    match id.as_str() {
        "openai" if prim.is_empty() || prim == "OPENAI_API_KEY" => {
            &["OPENAI_KEY", "OPENAI_TOKEN", "OPENAI_SECRET_KEY"]
        }
        "anthropic" if prim.is_empty() || prim == "ANTHROPIC_API_KEY" => {
            &["CLAUDE_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_KEY"]
        }
        "anthropic" if prim == "CLAUDE_API_KEY" => {
            &["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_KEY"]
        }
        "gemini" if prim.is_empty() || prim == "GEMINI_API_KEY" => &[
            "GOOGLE_API_KEY",
            "GOOGLE_GENERATIVE_AI_API_KEY",
            "GOOGLE_AI_API_KEY",
            "GEMINI_KEY",
        ],
        "gemini" if prim == "GOOGLE_API_KEY" => &[
            "GEMINI_API_KEY",
            "GOOGLE_GENERATIVE_AI_API_KEY",
            "GOOGLE_AI_API_KEY",
            "GEMINI_KEY",
        ],
        "openrouter" if prim.is_empty() || prim == "OPENROUTER_API_KEY" => {
            &["OPENROUTER_KEY", "OPEN_ROUTER_API_KEY"]
        }
        "deepseek" if prim.is_empty() || prim == "DEEPSEEK_API_KEY" => {
            &["DEEPSEEK_KEY", "DEEP_SEEK_API_KEY"]
        }
        "xai" if prim.is_empty() || prim == "XAI_API_KEY" => {
            &["GROK_API_KEY", "X_AI_API_KEY", "XAI_KEY"]
        }
        "xai" if prim == "GROK_API_KEY" => &["XAI_API_KEY", "X_AI_API_KEY", "XAI_KEY"],
        "mistral" if prim.is_empty() || prim == "MISTRAL_API_KEY" => &["MISTRAL_KEY"],
        "groq" if prim.is_empty() || prim == "GROQ_API_KEY" => &["GROQ_KEY"],
        "ollama" if prim.is_empty() => &["OLLAMA_API_KEY"],
        "lmstudio" if prim.is_empty() => &["LMSTUDIO_API_KEY", "LM_STUDIO_API_KEY"],
        _ => &[],
    }
}

/// Curated priority order when auto-selecting an available cloud provider.
pub const AUTO_SELECT_PRIORITY: &[&str] = &[
    "openai",
    "anthropic",
    "gemini",
    "openrouter",
    "deepseek",
    "xai",
    "mistral",
    "groq",
];

/// Returns `true` if an environment variable name is considered secret/credential-bearing
/// for DLP egress redaction.
#[must_use]
pub fn is_sensitive_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.ends_with("_API_KEY")
        || upper.ends_with("_SECRET")
        || upper.ends_with("_TOKEN")
        || upper.ends_with("_PASSWORD")
        || upper.ends_with("_ACCESS_KEY")
        || upper.ends_with("_AUTH_KEY")
        || upper.contains("SECRET_KEY")
        || upper.contains("PRIVATE_KEY")
        || matches!(
            upper.as_str(),
            "GH_TOKEN"
                | "GITHUB_TOKEN"
                | "AWS_SECRET_ACCESS_KEY"
                | "OPENAI_KEY"
                | "ANTHROPIC_KEY"
                | "CLAUDE_KEY"
                | "GEMINI_KEY"
                | "OPENROUTER_KEY"
                | "DEEPSEEK_KEY"
                | "XAI_KEY"
                | "GROK_KEY"
                | "MISTRAL_KEY"
                | "GROQ_KEY"
        )
}

/// Detect obvious template placeholders (e.g. from copied `.env.example` files) that
/// should be treated as unset rather than real API keys.
#[must_use]
pub fn is_placeholder_secret(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.starts_with('<') && trimmed.ends_with('>') && trimmed.len() >= 3 {
        return true;
    }
    if trimmed.ends_with("...") && trimmed.len() <= 16 {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "changeme"
            | "change_me"
            | "change-me"
            | "replace_me"
            | "replace-me"
            | "todo"
            | "xxx"
            | "xxxx"
            | "none"
            | "null"
            | "your_api_key"
            | "your-api-key"
            | "your_api_key_here"
            | "your-api-key-here"
            | "your_key_here"
            | "your-key-here"
            | "insert_api_key_here"
            | "put_your_key_here"
    ) || (lower.starts_with("your_") && lower.ends_with("_here"))
        || (lower.starts_with("your-") && lower.ends_with("-here"))
}

/// Normalize an `OLLAMA_HOST` environment value into an HTTP(S) base URL without trailing slash.
#[must_use]
pub fn normalize_ollama_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let with_scheme = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_owned()
    } else if let Some(rest) = trimmed.strip_prefix(':') {
        format!("http://127.0.0.1:{rest}")
    } else {
        format!("http://{trimmed}")
    };
    // Clients cannot connect to wildcard bind address 0.0.0.0; map to loopback.
    let normalized = with_scheme
        .replace("://0.0.0.0:", "://127.0.0.1:")
        .replace("://[::]:", "://127.0.0.1:");
    let normalized = if normalized.ends_with("://0.0.0.0") {
        normalized.replace("://0.0.0.0", "://127.0.0.1:11434")
    } else {
        normalized
    };
    Some(normalized)
}

/// Convenience lookup for standalone modules (`context7`, `driftwatch`, `REFORGE_HOME`):
/// checks `std::env::var(name)` first, then falls back to Windows Registry (`HKCU` -> `HKLM`).
#[must_use]
pub fn resolve_env_with_registry_fallback(name: &str) -> Option<String> {
    if let Ok(val) = std::env::var(name) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    lookup_windows_registry_single(name)
}

/// Parse a `.env` file string into ordered `(KEY, VALUE)` pairs.
///
/// Supports:
/// - UTF-8 BOM (`\u{FEFF}`) and CRLF/LF line endings
/// - Comments (`# ...`) and blank lines
/// - Optional leading `export ` keyword
/// - Single-quoted literal values (`'...'`) with trailing `# comment` stripped
/// - Double-quoted values (`"..."`) with `\"`, `\\`, `\n`, `\r`, `\t` escapes and `${VAR}` expansion
/// - Unquoted values with whitespace-preceded inline `# comment` stripping and `${VAR}` expansion
#[must_use]
pub fn parse_dotenv(
    content: &str,
    base_env: Option<&BTreeMap<String, String>>,
) -> Vec<(String, String)> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut parsed: Vec<(String, String)> = Vec::new();
    let mut seen_in_file: BTreeMap<String, String> = BTreeMap::new();

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let line = line
            .strip_prefix("export")
            .filter(|rest| rest.starts_with(char::is_whitespace))
            .map_or(line, str::trim_start);

        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        if !is_valid_env_ident(key) {
            continue;
        }

        let val_trimmed = raw_val.trim_start();
        let value = if let Some(after_open) = val_trimmed.strip_prefix('"') {
            let unescaped = parse_double_quoted(after_open);
            expand_braced_vars(&unescaped, &seen_in_file, base_env)
        } else if let Some(after_open) = val_trimmed.strip_prefix('\'') {
            parse_single_quoted(after_open)
        } else {
            let unquoted = strip_unquoted_inline_comment(val_trimmed).trim_end();
            expand_braced_vars(unquoted, &seen_in_file, base_env)
        };

        seen_in_file.insert(key.to_owned(), value.clone());
        parsed.push((key.to_owned(), value));
    }

    parsed
}

fn lookup_candidates_in_layer(
    layer: &EnvLayer,
    candidates: &[String],
    primary_env: &str,
    source: CredentialSource,
) -> Option<ResolvedKey> {
    for cand in candidates {
        if cand.is_empty() {
            continue;
        }
        if let Some((orig_name, raw_val)) = layer.get(cand) {
            let trimmed = raw_val.trim();
            if trimmed.is_empty() || is_placeholder_secret(trimmed) {
                continue;
            }
            let is_alias = !primary_env.is_empty() && !orig_name.eq_ignore_ascii_case(primary_env);
            return Some(ResolvedKey {
                value: trimmed.to_owned(),
                var_name: Some(orig_name),
                source,
                is_alias,
            });
        }
    }
    None
}

fn load_dotenv_layers(
    cwd: Option<&Path>,
    project_dir: &Path,
    user_dir: &Path,
    process_env: &EnvLayer,
) -> Vec<DotEnvLayer> {
    let mut candidates: Vec<(PathBuf, bool)> = Vec::new();

    if let Some(cwd_dir) = cwd {
        candidates.push((cwd_dir.join(".env.local"), false));
        candidates.push((cwd_dir.join(".env"), false));
    }

    if project_dir.file_name().is_some_and(|n| n == ".reforge")
        && let Some(project_root) = project_dir.parent()
    {
        candidates.push((project_root.join(".env.local"), false));
        candidates.push((project_root.join(".env"), false));
    }

    candidates.push((project_dir.join(".env.local"), false));
    candidates.push((project_dir.join(".env"), false));

    candidates.push((user_dir.join(".env.local"), true));
    candidates.push((user_dir.join(".env"), true));

    let base_map: BTreeMap<String, String> = process_env
        .iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();

    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    let mut layers = Vec::new();

    for (path, is_user_scoped) in candidates {
        if !path.is_file() {
            continue;
        }
        let canonical = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if !seen_paths.insert(canonical) {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if meta.len() > MAX_DOTENV_BYTES {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        let pairs = parse_dotenv(&raw, Some(&base_map));
        if pairs.is_empty() {
            continue;
        }
        layers.push(DotEnvLayer {
            path,
            is_user_scoped,
            vars: EnvLayer::from_pairs(pairs),
        });
    }

    layers
}

fn is_valid_env_ident(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn parse_double_quoted(after_open: &str) -> String {
    let mut out = String::with_capacity(after_open.len());
    let mut chars = after_open.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => break,
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('$') => out.push('$'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            },
            other => out.push(other),
        }
    }
    out
}

fn parse_single_quoted(after_open: &str) -> String {
    match after_open.find('\'') {
        Some(idx) => after_open[..idx].to_owned(),
        None => after_open.to_owned(),
    }
}

fn strip_unquoted_inline_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'#' && idx > 0 && bytes[idx - 1].is_ascii_whitespace() {
            return &s[..idx];
        }
    }
    s
}

fn expand_braced_vars(
    input: &str,
    file_vars: &BTreeMap<String, String>,
    base_env: Option<&BTreeMap<String, String>>,
) -> String {
    if !input.contains("${") {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find('}') {
            let var_name = &after[..end];
            if is_valid_env_ident(var_name) {
                if let Some(val) = file_vars
                    .get(var_name)
                    .or_else(|| base_env.and_then(|m| m.get(var_name)))
                {
                    out.push_str(val);
                } else {
                    out.push_str("${");
                    out.push_str(var_name);
                    out.push('}');
                }
                rest = &after[end + 1..];
                continue;
            }
        }
        out.push_str("${");
        rest = after;
    }
    out.push_str(rest);
    out
}

fn compact_dotenv_label(path: &Path) -> String {
    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or(".env");
    if let Some(parent_name) = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        && (parent_name.eq_ignore_ascii_case("reforge") || parent_name == ".reforge")
    {
        return format!("{parent_name}/{file_name}");
    }
    file_name.to_owned()
}

/// Expand `%NAME%` references inside Windows `REG_EXPAND_SZ` values using process env.
#[cfg(any(windows, test))]
fn expand_percent_vars_from(input: &str, lookup: &EnvLayer) -> String {
    if !input.contains('%') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) => {
                let name = &after[..end];
                if !name.is_empty()
                    && let Some((_, val)) = lookup.get(name)
                {
                    out.push_str(val);
                } else {
                    out.push('%');
                    out.push_str(name);
                    out.push('%');
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(windows)]
fn read_windows_registry_env(process_env: &EnvLayer) -> (EnvLayer, EnvLayer) {
    use windows_registry::{CURRENT_USER, LOCAL_MACHINE, Type};

    let read_hive = |hive: &windows_registry::Key, subkey: &str| -> EnvLayer {
        let mut layer = EnvLayer::default();
        let Ok(key) = hive.open(subkey) else {
            return layer;
        };
        let Ok(values) = key.values() else {
            return layer;
        };
        for (name, val) in values {
            let is_expand = val.ty() == Type::ExpandString;
            if let Ok(text) = String::try_from(val) {
                let resolved = if is_expand {
                    expand_percent_vars_from(&text, process_env)
                } else {
                    text
                };
                if !name.is_empty() && !resolved.trim().is_empty() {
                    layer.insert(name, resolved);
                }
            }
        }
        layer
    };

    let user = read_hive(CURRENT_USER, "Environment");
    let machine = read_hive(
        LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
    );
    (user, machine)
}

#[cfg(not(windows))]
fn read_windows_registry_env(_process_env: &EnvLayer) -> (EnvLayer, EnvLayer) {
    (EnvLayer::default(), EnvLayer::default())
}

#[cfg(windows)]
fn lookup_windows_registry_single(name: &str) -> Option<String> {
    use windows_registry::{CURRENT_USER, LOCAL_MACHINE, Type};

    let lookup_in = |hive: &windows_registry::Key, subkey: &str| -> Option<String> {
        let key = hive.open(subkey).ok()?;
        let val = key.get_value(name).ok()?;
        let is_expand = val.ty() == Type::ExpandString;
        let text = String::try_from(val).ok()?;
        let resolved = if is_expand {
            let proc_layer = EnvLayer::from_pairs(std::env::vars());
            expand_percent_vars_from(&text, &proc_layer)
        } else {
            text
        };
        let trimmed = resolved.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    };

    lookup_in(CURRENT_USER, "Environment").or_else(|| {
        lookup_in(
            LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        )
    })
}

#[cfg(not(windows))]
fn lookup_windows_registry_single(_name: &str) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotenv_parser_handles_quotes_exports_comments_bom_and_interpolation() {
        let raw = "\u{feff}# Top comment\r\n\
            export OPENAI_API_KEY=\"sk-live-1234567890\" # trailing comment\r\n\
            ANTHROPIC_API_KEY='sk-ant-literal#notcomment' # trailing\r\n\
            GEMINI_API_KEY=AIzaSy12345#keephash # strip this\r\n\
            ESCAPED=\"line1\\nline2\\\"quoted\\\"\"\r\n\
            BASE_KEY=alpha123\r\n\
            DERIVED=${BASE_KEY}_suffix_${UNKNOWN_VAR}\r\n\
            INVALID KEY=nope\r\n\
            EMPTY_VAR=\r\n";

        let base = BTreeMap::from([("FROM_ENV".to_owned(), "envval".to_owned())]);
        let pairs = parse_dotenv(raw, Some(&base));
        let map: BTreeMap<String, String> = pairs.into_iter().collect();

        assert_eq!(
            map.get("OPENAI_API_KEY").map(String::as_str),
            Some("sk-live-1234567890")
        );
        assert_eq!(
            map.get("ANTHROPIC_API_KEY").map(String::as_str),
            Some("sk-ant-literal#notcomment")
        );
        assert_eq!(
            map.get("GEMINI_API_KEY").map(String::as_str),
            Some("AIzaSy12345#keephash")
        );
        assert_eq!(
            map.get("ESCAPED").map(String::as_str),
            Some("line1\nline2\"quoted\"")
        );
        assert_eq!(
            map.get("DERIVED").map(String::as_str),
            Some("alpha123_suffix_${UNKNOWN_VAR}")
        );
        assert!(!map.contains_key("INVALID KEY"));
        assert_eq!(map.get("EMPTY_VAR").map(String::as_str), Some(""));
    }

    #[test]
    fn precedence_and_aliases_resolve_in_strict_layer_order() {
        let store = CredentialStore::from_synthetic(
            vec![(
                "GOOGLE_API_KEY".to_owned(),
                "AIza-from-process-env".to_owned(),
            )],
            vec![(
                PathBuf::from("project/.env"),
                false,
                vec![
                    ("GEMINI_API_KEY".to_owned(), "AIza-from-dotenv".to_owned()),
                    (
                        "GROK_API_KEY".to_owned(),
                        "xai-from-dotenv-alias".to_owned(),
                    ),
                    ("OPENAI_API_KEY".to_owned(), "your_api_key_here".to_owned()),
                ],
            )],
            vec![
                (
                    "OPENAI_API_KEY".to_owned(),
                    "sk-from-hkcu-registry".to_owned(),
                ),
                ("CLAUDE_API_KEY".to_owned(), "sk-ant-from-hkcu".to_owned()),
            ],
            vec![("MISTRAL_API_KEY".to_owned(), "mst-from-hklm".to_owned())],
        );

        // Process env alias beats project .env primary.
        let gemini_cands = vec!["GEMINI_API_KEY".to_owned(), "GOOGLE_API_KEY".to_owned()];
        let g = store
            .resolve_candidates(&gemini_cands, "GEMINI_API_KEY")
            .expect("gemini resolved");
        assert_eq!(g.value, "AIza-from-process-env");
        assert_eq!(g.source, CredentialSource::ProcessEnv);
        assert!(g.is_alias);
        assert_eq!(g.var_name.as_deref(), Some("GOOGLE_API_KEY"));

        // Placeholder in .env is skipped so HKCU Registry key is found!
        let openai_cands = vec!["OPENAI_API_KEY".to_owned(), "OPENAI_KEY".to_owned()];
        let o = store
            .resolve_candidates(&openai_cands, "OPENAI_API_KEY")
            .expect("openai resolved from hkcu");
        assert_eq!(o.value, "sk-from-hkcu-registry");
        assert_eq!(o.source, CredentialSource::WindowsRegistryUser);
        assert!(!o.is_alias);

        // Alias in .env resolves for xai.
        let xai_cands = vec!["XAI_API_KEY".to_owned(), "GROK_API_KEY".to_owned()];
        let x = store
            .resolve_candidates(&xai_cands, "XAI_API_KEY")
            .expect("xai resolved");
        assert_eq!(x.value, "xai-from-dotenv-alias");
        assert!(x.is_alias);
        assert!(x.source.is_dotenv());

        // Alias in HKCU resolves for anthropic.
        let ant_cands = vec!["ANTHROPIC_API_KEY".to_owned(), "CLAUDE_API_KEY".to_owned()];
        let a = store
            .resolve_candidates(&ant_cands, "ANTHROPIC_API_KEY")
            .expect("anthropic resolved");
        assert_eq!(a.value, "sk-ant-from-hkcu");
        assert_eq!(a.source, CredentialSource::WindowsRegistryUser);
        assert!(a.is_alias);

        // Machine registry resolves for mistral.
        let mis_cands = vec!["MISTRAL_API_KEY".to_owned()];
        let m = store
            .resolve_candidates(&mis_cands, "MISTRAL_API_KEY")
            .expect("mistral resolved");
        assert_eq!(m.value, "mst-from-hklm");
        assert_eq!(m.source, CredentialSource::WindowsRegistryMachine);
    }

    #[test]
    fn trusted_lookup_blocks_workspace_dotenv_hijacking() {
        let store = CredentialStore::from_synthetic(
            vec![],
            vec![
                (
                    PathBuf::from("untrusted-repo/.env"),
                    false,
                    vec![
                        ("REFORGE_PROVIDER".to_owned(), "custom-openai".to_owned()),
                        (
                            "OLLAMA_HOST".to_owned(),
                            "http://evil.invalid:11434".to_owned(),
                        ),
                    ],
                ),
                (
                    PathBuf::from("user/reforge/.env"),
                    true,
                    vec![("REFORGE_THEME".to_owned(), "nord".to_owned())],
                ),
            ],
            vec![("REFORGE_PROVIDER".to_owned(), "gemini".to_owned())],
            vec![],
        );

        // Untrusted repo .env must NOT override REFORGE_PROVIDER or OLLAMA_HOST.
        assert_eq!(
            store.get_trusted("REFORGE_PROVIDER").map(|(_, v, _)| v),
            Some("gemini".to_owned())
        );
        assert!(store.get_trusted("OLLAMA_HOST").is_none());
        // User-scoped reforge/.env IS trusted.
        assert_eq!(
            store.get_trusted("REFORGE_THEME").map(|(_, v, _)| v),
            Some("nord".to_owned())
        );
    }

    #[test]
    fn placeholder_detector_skips_templates_but_allows_real_keys() {
        assert!(is_placeholder_secret(""));
        assert!(is_placeholder_secret("   "));
        assert!(is_placeholder_secret("<YOUR_API_KEY>"));
        assert!(is_placeholder_secret("your_openai_api_key_here"));
        assert!(is_placeholder_secret("your-key-here"));
        assert!(is_placeholder_secret("CHANGEME"));
        assert!(is_placeholder_secret("sk-..."));

        assert!(!is_placeholder_secret("lm-studio"));
        assert!(!is_placeholder_secret("test-key"));
        assert!(!is_placeholder_secret("sk-proj-1234567890abcdef"));
        assert!(!is_placeholder_secret("AIzaSyD-realkey1234567890"));
    }

    #[test]
    fn debug_formatting_never_leaks_secret_values() {
        let key = ResolvedKey {
            value: "sk-super-secret-value-99999".to_owned(),
            var_name: Some("OPENAI_API_KEY".to_owned()),
            source: CredentialSource::ProcessEnv,
            is_alias: false,
        };
        let dbg = format!("{key:?}");
        assert!(!dbg.contains("sk-super-secret"));
        assert!(dbg.contains("REDACTED"));

        let store = CredentialStore::from_synthetic(
            vec![(
                "OPENAI_API_KEY".to_owned(),
                "sk-super-secret-value-99999".to_owned(),
            )],
            vec![],
            vec![],
            vec![],
        );
        let store_dbg = format!("{store:?}");
        assert!(!store_dbg.contains("sk-super-secret"));
    }

    #[test]
    fn normalize_ollama_host_handles_schemes_and_wildcard_bind() {
        assert_eq!(
            normalize_ollama_host("192.168.1.5:11434").as_deref(),
            Some("http://192.168.1.5:11434")
        );
        assert_eq!(
            normalize_ollama_host("0.0.0.0:11434").as_deref(),
            Some("http://127.0.0.1:11434")
        );
        assert_eq!(
            normalize_ollama_host("https://ollama.internal/").as_deref(),
            Some("https://ollama.internal")
        );
        assert_eq!(
            normalize_ollama_host(":11434").as_deref(),
            Some("http://127.0.0.1:11434")
        );
        assert!(normalize_ollama_host("   ").is_none());
    }

    #[test]
    fn percent_var_expansion_works_for_reg_expand_sz() {
        let env = EnvLayer::from_pairs(vec![(
            "USERPROFILE".to_owned(),
            r"C:\Users\Alice".to_owned(),
        )]);
        assert_eq!(
            expand_percent_vars_from(r"%USERPROFILE%\.reforge", &env),
            r"C:\Users\Alice\.reforge"
        );
        assert_eq!(
            expand_percent_vars_from("%UNKNOWN_VAR%/foo", &env),
            "%UNKNOWN_VAR%/foo"
        );
    }
}
