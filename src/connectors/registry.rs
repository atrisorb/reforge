//! Unified Connector Registry managing Built-in, User-scope, and Project-scope
//! connectors, inbox auto-conversion, and per-conversation resolution.

use crate::config::{ConfigManager, ConfigScope, DedupStrategy};
use crate::connectors::builtins::builtin_connectors;
use crate::connectors::converter::{ConversionReport, convert_foreign_path};
use crate::connectors::schema::{Connector, ConnectorScope};
use crate::error::{ReforgeError, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Loaded catalog of all Connectors across Built-in, User, and Project scopes.
#[derive(Debug, Clone)]
pub struct ConnectorRegistry {
    connectors: BTreeMap<String, Connector>,
    user_dir: PathBuf,
    project_dir: PathBuf,
    /// Reports from any automatic inbox conversions performed on startup.
    pub inbox_reports: Vec<ConversionReport>,
}

impl ConnectorRegistry {
    /// Load Built-in -> User -> Project connectors and optionally auto-convert
    /// any foreign skills/plugins/MCP files found in `connectors/inbox/`.
    #[must_use]
    pub fn load(
        cfg_mgr: &ConfigManager,
        auto_import_inbox: bool,
        dedup: DedupStrategy,
    ) -> Self {
        let user_dir = cfg_mgr.connectors_dir(ConfigScope::User);
        let project_dir = cfg_mgr.connectors_dir(ConfigScope::Project);

        let mut connectors = BTreeMap::new();
        for c in builtin_connectors() {
            connectors.insert(c.id.clone(), c);
        }
        load_dir_into(&user_dir, ConnectorScope::User, &mut connectors);
        load_dir_into(&project_dir, ConnectorScope::Project, &mut connectors);

        let mut registry = Self {
            connectors,
            user_dir,
            project_dir,
            inbox_reports: Vec::new(),
        };

        if auto_import_inbox {
            registry.process_inbox(ConfigScope::User, dedup);
            registry.process_inbox(ConfigScope::Project, dedup);
        }

        registry
    }

    /// Return all registered connectors sorted by ID.
    #[must_use]
    pub fn all(&self) -> Vec<&Connector> {
        self.connectors.values().collect()
    }

    /// Look up a connector by ID (with transparent legacy alias `artcraft-ecosystem` -> `craft-app-suite`).
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&Connector> {
        let canonical = match id {
            "artcraft-ecosystem" => "craft-app-suite",
            other => other,
        };
        self.connectors.get(canonical)
    }

    /// Return only the connectors currently toggled ON in `enabled_ids`
    /// (transparently honoring legacy `artcraft-ecosystem` -> `craft-app-suite`).
    #[must_use]
    pub fn active_for_session(&self, enabled_ids: &BTreeSet<String>) -> Vec<&Connector> {
        let legacy_craft = enabled_ids.contains("artcraft-ecosystem");
        self.connectors
            .values()
            .filter(|c| {
                enabled_ids.contains(&c.id)
                    || (legacy_craft && c.id == "craft-app-suite")
            })
            .collect()
    }

    /// Deterministically import and convert a foreign skill/MCP/plugin path into
    /// a canonical Connector saved in `scope`, deduplicating against existing connectors.
    ///
    /// # Errors
    /// Returns an error if parsing or persistence fails.
    pub fn import_path(
        &mut self,
        path: &Path,
        scope: ConfigScope,
        dedup: DedupStrategy,
    ) -> Result<ConversionReport> {
        let conn_scope = match scope {
            ConfigScope::User => ConnectorScope::User,
            ConfigScope::Project => ConnectorScope::Project,
        };
        let existing: Vec<Connector> = self.connectors.values().cloned().collect();
        let report = convert_foreign_path(path, conn_scope, &existing, dedup)?;

        let target_root = match scope {
            ConfigScope::User => &self.user_dir,
            ConfigScope::Project => &self.project_dir,
        };
        for c in &report.connectors_to_save {
            save_connector_toml(target_root, c)?;
            self.connectors.insert(c.id.clone(), c.clone());
        }

        Ok(report)
    }

    /// Remove a User- or Project-scope connector (built-in connectors cannot be deleted, only toggled OFF).
    ///
    /// # Errors
    /// Returns an error if the connector does not exist, is built-in, or cannot be removed.
    pub fn remove(&mut self, id: &str) -> Result<()> {
        let Some(c) = self.connectors.get(id) else {
            return Err(ReforgeError::Connector(format!("connector '{id}' not found")));
        };
        let root = match c.scope {
            ConnectorScope::Builtin => {
                return Err(ReforgeError::Connector(format!(
                    "built-in connector '{id}' cannot be deleted; toggle it OFF instead"
                )));
            }
            ConnectorScope::User => &self.user_dir,
            ConnectorScope::Project => &self.project_dir,
        };
        let dir = root.join(id);
        if dir.is_dir() {
            std::fs::remove_dir_all(&dir)?;
        }
        self.connectors.remove(id);
        Ok(())
    }

    /// Scan `<scope>/connectors/inbox/` and automatically convert any foreign files dropped there.
    fn process_inbox(&mut self, scope: ConfigScope, dedup: DedupStrategy) {
        let root = match scope {
            ConfigScope::User => &self.user_dir,
            ConfigScope::Project => &self.project_dir,
        };
        let inbox = root.join("inbox");
        let Ok(entries) = std::fs::read_dir(&inbox) else {
            return;
        };
        let processed_dir = root.join("inbox_processed");
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(report) = self.import_path(&p, scope, dedup) {
                self.inbox_reports.push(report);
                let _ = std::fs::create_dir_all(&processed_dir);
                if let Some(name) = p.file_name() {
                    let _ = std::fs::rename(&p, processed_dir.join(name));
                }
            }
        }
    }
}

fn load_dir_into(root: &Path, scope: ConnectorScope, map: &mut BTreeMap<String, Connector>) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if fname == "inbox" || fname == "inbox_processed" {
            continue;
        }
        let toml_path = if p.is_dir() {
            p.join("connector.toml")
        } else if p.extension().and_then(|e| e.to_str()) == Some("toml") {
            p
        } else {
            continue;
        };
        if !toml_path.is_file() {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(&toml_path)
            && let Ok(mut c) = toml::from_str::<Connector>(&raw)
        {
            c.scope = scope;
            if c.content_hash.is_empty() {
                c.recompute_hash();
            }
            map.insert(c.id.clone(), c);
        }
    }
}

fn save_connector_toml(root: &Path, connector: &Connector) -> Result<PathBuf> {
    let dir = root.join(&connector.id);
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("connector.toml");
    let raw = toml::to_string_pretty(connector)?;
    std::fs::write(&path, raw)?;
    Ok(path)
}
