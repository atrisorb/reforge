//! Deterministic Auto-Converter & Deduplicator.
//!
//! Converts ANY foreign customization artifact (Agent Skills `SKILL.md`,
//! MCP server configs `mcp_config.json` / `mcpServers`, multi-file Plugins
//! `plugin.json`, or plain Markdown rules) into canonical `reforge` Connectors,
//! eliminating duplicate competencies via deterministic fingerprinting.

use crate::agent::defense::{InjectionRisk, scan_prompt_injection, strip_stealth_unicode};
use crate::config::DedupStrategy;
use crate::connectors::schema::{
    Connector, ConnectorOrigin, ConnectorScope, McpBridgeConfig, McpTransport, normalize_slug,
};
use crate::error::{ReforgeError, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;
use walkdir::WalkDir;

/// Outcome of importing a single normalized Connector against an existing registry.
#[derive(Debug, Clone)]
pub enum ConversionAction {
    /// Newly converted and saved.
    Created { id: String, origin: ConnectorOrigin },
    /// Replaced/updated an existing connector with the same ID.
    Updated { id: String, origin: ConnectorOrigin },
    /// Skipped to avoid duplicating an identical competency or MCP endpoint.
    Deduplicated {
        candidate_id: String,
        existing_id: String,
        reason: String,
    },
}

/// Summary report returned after importing a file or directory.
#[derive(Debug, Clone, Default)]
pub struct ConversionReport {
    /// Source path inspected.
    pub source: String,
    /// Per-connector results.
    pub actions: Vec<ConversionAction>,
    /// Normalized connectors ready to persist (created or updated).
    pub connectors_to_save: Vec<Connector>,
    /// Deterministic prompt-injection / stealth-Unicode warnings detected in imported skills/rules.
    pub security_warnings: Vec<String>,
}

/// Deterministically parse and convert a foreign file or directory at `path`
/// into one or more canonical `Connector` definitions, deduplicating against `existing`.
///
/// # Errors
/// Returns `ReforgeError::Connector` if the path cannot be read or contains no recognizable payload.
pub fn convert_foreign_path(
    path: &Path,
    scope: ConnectorScope,
    existing: &[Connector],
    dedup: DedupStrategy,
) -> Result<ConversionReport> {
    if !path.exists() {
        return Err(ReforgeError::Connector(format!(
            "import path does not exist: {}",
            path.display()
        )));
    }

    let raw_candidates = if path.is_dir() {
        extract_from_directory(path, scope)?
    } else {
        extract_from_file(path, scope)?
    };

    if raw_candidates.is_empty() {
        return Err(ReforgeError::Connector(format!(
            "no convertible skill, MCP config, plugin, or connector found at {}",
            path.display()
        )));
    }

    let mut report = ConversionReport {
        source: path.display().to_string(),
        actions: Vec::new(),
        connectors_to_save: Vec::new(),
        security_warnings: Vec::new(),
    };

    // Keep track of connectors accepted during this batch too so intra-batch duplicates collapse.
    let mut known: Vec<Connector> = existing.to_vec();

    for mut candidate in raw_candidates {
        // Defense-in-depth: strip stealth Unicode & scan imported skill/rule instructions
        // for indirect prompt-injection poisoning before saving as a Connector.
        if let Some(ref instr) = candidate.instructions {
            let scan = scan_prompt_injection(instr, None);
            let (cleaned, stripped, _) = strip_stealth_unicode(instr);
            if stripped > 0 {
                candidate.instructions = Some(cleaned);
                report.security_warnings.push(format!(
                    "Connector `{}`: stripped {stripped} invisible/stealth Unicode char(s) during import.",
                    candidate.id
                ));
            }
            if scan.risk >= InjectionRisk::Suspicious {
                let cats: Vec<&str> = scan.findings.iter().map(|f| f.category.as_str()).collect();
                report.security_warnings.push(format!(
                    "Connector `{}` flagged [{}] by prompt-injection scanner ({}). Review before enabling!",
                    candidate.id,
                    scan.risk.label(),
                    cats.join(", ")
                ));
            }
        }
        candidate.id = normalize_slug(&candidate.id);
        candidate.scope = scope;
        candidate.recompute_hash();

        if let Some((dup_id, reason)) = find_duplicate(&candidate, &known) {
            match dedup {
                DedupStrategy::MergeOrSkip => {
                    if dup_id == candidate.id
                        && known
                            .iter()
                            .any(|c| c.id == dup_id && c.content_hash != candidate.content_hash)
                    {
                        report.actions.push(ConversionAction::Updated {
                            id: candidate.id.clone(),
                            origin: candidate.origin,
                        });
                        known.retain(|c| c.id != candidate.id);
                        known.push(candidate.clone());
                        report.connectors_to_save.push(candidate);
                    } else {
                        report.actions.push(ConversionAction::Deduplicated {
                            candidate_id: candidate.id,
                            existing_id: dup_id,
                            reason,
                        });
                    }
                    continue;
                }
                DedupStrategy::UpdateExisting => {
                    candidate.id = dup_id;
                    report.actions.push(ConversionAction::Updated {
                        id: candidate.id.clone(),
                        origin: candidate.origin,
                    });
                    known.retain(|c| c.id != candidate.id);
                    known.push(candidate.clone());
                    report.connectors_to_save.push(candidate);
                    continue;
                }
                DedupStrategy::KeepSeparate => {
                    if known.iter().any(|c| c.id == candidate.id) {
                        let base = candidate.id.clone();
                        let mut suffix = 2usize;
                        while known.iter().any(|c| c.id == format!("{base}-{suffix}")) {
                            suffix += 1;
                        }
                        candidate.id = format!("{base}-{suffix}");
                    }
                }
            }
        }

        let is_update = known.iter().any(|c| c.id == candidate.id);
        if is_update {
            report.actions.push(ConversionAction::Updated {
                id: candidate.id.clone(),
                origin: candidate.origin,
            });
            known.retain(|c| c.id != candidate.id);
        } else {
            report.actions.push(ConversionAction::Created {
                id: candidate.id.clone(),
                origin: candidate.origin,
            });
        }
        known.push(candidate.clone());
        report.connectors_to_save.push(candidate);
    }

    Ok(report)
}

fn find_duplicate(candidate: &Connector, existing: &[Connector]) -> Option<(String, String)> {
    // 1. Exact capability content hash match (identical instructions/tools/MCP).
    if let Some(m) = existing
        .iter()
        .find(|c| !c.content_hash.is_empty() && c.content_hash == candidate.content_hash)
    {
        return Some((
            m.id.clone(),
            "identical normalized capability hash (zero-duplication guard)".to_owned(),
        ));
    }

    // 2. Identical MCP endpoint signature (same stdio command+args or same HTTP URL).
    if let Some(ref cand_mcp) = candidate.mcp_bridge {
        let sig = cand_mcp.endpoint_signature();
        if let Some(m) = existing.iter().find(|c| {
            c.mcp_bridge
                .as_ref()
                .is_some_and(|em| em.endpoint_signature() == sig)
        }) {
            return Some((
                m.id.clone(),
                format!("duplicate MCP bridge endpoint ({sig})"),
            ));
        }
    }

    // 3. Same canonical slug ID.
    if let Some(m) = existing.iter().find(|c| c.id == candidate.id) {
        return Some((m.id.clone(), format!("same connector ID '{}'", m.id)));
    }

    None
}

fn extract_from_directory(dir: &Path, scope: ConnectorScope) -> Result<Vec<Connector>> {
    // 1. Native connector directory (`connector.toml`) or Craft App Suite extension (`craft-extension.toml`)
    let native_toml = dir.join("connector.toml");
    if native_toml.is_file() {
        return extract_from_file(&native_toml, scope);
    }
    for ext_manifest in ["craft-extension.toml", "extension.toml"] {
        let p = dir.join(ext_manifest);
        if p.is_file() {
            return parse_craft_extension(&p, scope);
        }
    }
    for theme_file in ["craft-theme.json", "theme.json"] {
        let p = dir.join(theme_file);
        if p.is_file() {
            return parse_craft_theme_json(&p, scope);
        }
    }

    // 2. Skill directory (`SKILL.md` at root)
    let root_skill = dir.join("SKILL.md");
    if root_skill.is_file() {
        let mut c = parse_skill_markdown(&root_skill, scope)?;
        // Deterministically index helper scripts/references if present.
        let mut extras = Vec::new();
        for sub in ["references", "rules", "scripts"] {
            let sub_dir = dir.join(sub);
            if sub_dir.is_dir() {
                for entry in WalkDir::new(&sub_dir).max_depth(2).into_iter().flatten() {
                    if entry.file_type().is_file() {
                        extras.push(entry.path().display().to_string());
                    }
                }
            }
        }
        if !extras.is_empty() {
            extras.sort();
            let note = format!(
                "\n\n[Bundled Skill Resources]\n{}",
                extras
                    .iter()
                    .take(40)
                    .map(|p| format!("- {p}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            );
            c.instructions = Some(format!("{}{note}", c.instructions.unwrap_or_default()));
        }
        return Ok(vec![c]);
    }

    // 3. Plugin bundle directory (plugin.json / .claude-plugin / skills/ / mcp configs)
    let mut results = Vec::new();
    let plugin_name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("plugin")
        .to_owned();

    // Check for plugin manifest metadata
    let manifest_candidates = [
        dir.join("plugin.json"),
        dir.join(".claude-plugin").join("plugin.json"),
        dir.join("manifest.json"),
    ];
    let manifest_meta: Option<(String, String, String)> = manifest_candidates
        .iter()
        .find(|p| p.is_file())
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .map(|v| {
            (
                v["name"].as_str().unwrap_or(&plugin_name).to_owned(),
                v["version"].as_str().unwrap_or("1.0.0").to_owned(),
                v["description"]
                    .as_str()
                    .unwrap_or("Converted plugin bundle")
                    .to_owned(),
            )
        });

    let mut collected_instructions = Vec::new();

    for entry in WalkDir::new(dir).max_depth(4).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");

        if fname.eq_ignore_ascii_case("SKILL.md") {
            if let Ok(mut c) = parse_skill_markdown(p, scope) {
                if manifest_meta.is_some() {
                    c.origin = ConnectorOrigin::ConvertedFromPlugin;
                }
                results.push(c);
            }
        } else if fname.ends_with(".json")
            && (fname.contains("mcp") || fname == ".mcp.json" || fname == "mcp_config.json")
        {
            if let Ok(mut mcps) = parse_mcp_json(p, scope) {
                for m in &mut mcps {
                    if manifest_meta.is_some() {
                        m.origin = ConnectorOrigin::ConvertedFromPlugin;
                    }
                }
                results.extend(mcps);
            }
        } else if (fname.ends_with(".md") || fname.ends_with(".mdc"))
            && p.parent()
                .and_then(|par| par.file_name())
                .and_then(|n| n.to_str())
                .is_some_and(|parent| matches!(parent, "rules" | "commands" | "agents"))
            && let Ok(body) = std::fs::read_to_string(p)
            && !body.trim().is_empty()
        {
            collected_instructions.push(format!("### {fname}\n{}", body.trim()));
        }
    }

    if !collected_instructions.is_empty() {
        collected_instructions.sort();
        let (name, version, desc) = manifest_meta.unwrap_or_else(|| {
            (
                plugin_name.clone(),
                "1.0.0".to_owned(),
                format!("Converted rules/commands from plugin '{plugin_name}'"),
            )
        });
        results.push(Connector {
            schema_version: 1,
            id: normalize_slug(&name),
            name,
            version,
            description: desc,
            category: "Converted Plugin".to_owned(),
            tags: vec!["plugin".to_owned(), "converted".to_owned()],
            scope,
            origin: ConnectorOrigin::ConvertedFromPlugin,
            source_path: Some(dir.display().to_string()),
            content_hash: String::new(),
            instructions: Some(collected_instructions.join("\n\n")),
            cli_tools: Vec::new(),
            mcp_bridge: None,
            re_routes: Vec::new(),
        });
    }

    Ok(results)
}

fn extract_from_file(path: &Path, scope: ConnectorScope) -> Result<Vec<Connector>> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("connector");

    if ext == "toml" {
        let meta = std::fs::metadata(path)?;
        if meta.len() > 2 * 1024 * 1024 {
            return Err(ReforgeError::Connector(
                "manifest exceeds 2 MiB hostile-input bound".to_owned(),
            ));
        }
        if fname.eq_ignore_ascii_case("craft-extension.toml")
            || fname.eq_ignore_ascii_case("extension.toml")
        {
            return parse_craft_extension(path, scope);
        }
        let raw = std::fs::read_to_string(path)?;
        let mut c: Connector = toml::from_str(&raw)?;
        c.scope = scope;
        if c.source_path.is_none() {
            c.source_path = Some(path.display().to_string());
        }
        return Ok(vec![c]);
    }

    if ext == "json" {
        if fname.eq_ignore_ascii_case("craft-theme.json")
            || fname.eq_ignore_ascii_case("theme.json")
        {
            return parse_craft_theme_json(path, scope);
        }
        return parse_mcp_json(path, scope);
    }

    if fname.eq_ignore_ascii_case("SKILL.md")
        || ext == "md"
        || ext == "mdc"
        || fname.starts_with('.')
    {
        let raw = std::fs::read_to_string(path)?;
        if raw.trim_start().starts_with("---") {
            return Ok(vec![parse_skill_markdown(path, scope)?]);
        }
        // Plain rules/instructions file (CLAUDE.md, AGENTS.md, .cursorrules, etc.)
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(fname)
            .trim_start_matches('.');
        let id = normalize_slug(stem);
        let first_line = raw
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("Converted instruction connector")
            .trim_start_matches('#')
            .trim();
        return Ok(vec![Connector {
            schema_version: 1,
            id,
            name: stem.to_owned(),
            version: "1.0.0".to_owned(),
            description: first_line.chars().take(160).collect(),
            category: "Converted Rules".to_owned(),
            tags: vec!["rules".to_owned(), "converted".to_owned()],
            scope,
            origin: ConnectorOrigin::ConvertedFromRules,
            source_path: Some(path.display().to_string()),
            content_hash: String::new(),
            instructions: Some(raw.trim().to_owned()),
            cli_tools: Vec::new(),
            mcp_bridge: None,
            re_routes: Vec::new(),
        }]);
    }

    Err(ReforgeError::Connector(format!(
        "unsupported file format for connector conversion: {}",
        path.display()
    )))
}

/// Deterministically parse a `SKILL.md` file with YAML frontmatter + Markdown body.
fn parse_skill_markdown(path: &Path, scope: ConnectorScope) -> Result<Connector> {
    let raw = std::fs::read_to_string(path)?;
    let (frontmatter, body) = split_yaml_frontmatter(&raw);

    let fallback_name = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .filter(|n| !n.eq_ignore_ascii_case("skills"))
        .or_else(|| path.file_stem().and_then(|s| s.to_str()))
        .unwrap_or("skill");

    let mut name = fallback_name.to_owned();
    let mut description = format!("Deterministically converted skill from {fallback_name}");
    let mut version = "1.0.0".to_owned();
    let mut tags = vec!["skill".to_owned(), "converted".to_owned()];

    #[derive(serde::Deserialize, Default)]
    struct SkillFrontmatterMeta {
        version: Option<String>,
    }

    #[derive(serde::Deserialize, Default)]
    struct SkillFrontmatter {
        name: Option<String>,
        description: Option<String>,
        version: Option<String>,
        metadata: Option<SkillFrontmatterMeta>,
        #[serde(default)]
        tags: Vec<String>,
    }

    if let Some(fm_str) = frontmatter
        && let Ok(fm) = serde_saphyr::from_str::<SkillFrontmatter>(fm_str)
    {
        if let Some(n) = fm.name
            && !n.trim().is_empty()
        {
            name = n.trim().to_owned();
        }
        if let Some(d) = fm.description
            && !d.trim().is_empty()
        {
            description = d.trim().to_owned();
        }
        if let Some(v) = fm.metadata.and_then(|m| m.version).or(fm.version)
            && !v.trim().is_empty()
        {
            version = v.trim().to_owned();
        }
        for item in fm.tags {
            if !item.trim().is_empty() {
                tags.push(item);
            }
        }
    }

    Ok(Connector {
        schema_version: 1,
        id: normalize_slug(&name),
        name,
        version,
        description,
        category: "Converted Skill".to_owned(),
        tags,
        scope,
        origin: ConnectorOrigin::ConvertedFromSkill,
        source_path: Some(path.display().to_string()),
        content_hash: String::new(),
        instructions: Some(body.trim().to_owned()),
        cli_tools: Vec::new(),
        mcp_bridge: None,
        re_routes: Vec::new(),
    })
}

/// Deterministically parse MCP server configs (`mcpServers`, `servers`, or single-server JSON).
fn parse_mcp_json(path: &Path, scope: ConnectorScope) -> Result<Vec<Connector>> {
    let raw = std::fs::read_to_string(path)?;
    let root: Value = serde_json::from_str(&raw)?;

    let servers_map = root
        .get("mcpServers")
        .or_else(|| root.get("servers"))
        .and_then(Value::as_object);

    let mut out = Vec::new();

    if let Some(map) = servers_map {
        for (server_name, cfg) in map {
            if let Some(conn) = mcp_entry_to_connector(server_name, cfg, path, scope) {
                out.push(conn);
            }
        }
    } else if root.get("command").is_some() || root.get("url").is_some() {
        let name = root["name"]
            .as_str()
            .or_else(|| path.file_stem().and_then(|s| s.to_str()))
            .unwrap_or("mcp-server");
        if let Some(conn) = mcp_entry_to_connector(name, &root, path, scope) {
            out.push(conn);
        }
    }

    if out.is_empty() {
        return Err(ReforgeError::Connector(format!(
            "JSON file {} did not contain recognizable MCP server entries",
            path.display()
        )));
    }

    Ok(out)
}

fn mcp_entry_to_connector(
    server_name: &str,
    cfg: &Value,
    source: &Path,
    scope: ConnectorScope,
) -> Option<Connector> {
    let command = cfg["command"].as_str().map(ToOwned::to_owned);
    let url = cfg["url"]
        .as_str()
        .or_else(|| cfg["serverUrl"].as_str())
        .map(ToOwned::to_owned);

    if command.is_none() && url.is_none() {
        return None;
    }

    let transport = if url.is_some() && command.is_none() {
        McpTransport::Http
    } else {
        McpTransport::Stdio
    };

    let args: Vec<String> = cfg["args"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default();

    let env = cfg["env"]
        .as_object()
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                .collect::<BTreeMap<_, _>>()
        })
        .unwrap_or_default();

    let headers = cfg["headers"]
        .as_object()
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                .collect::<BTreeMap<_, _>>()
        })
        .unwrap_or_default();

    let endpoint_desc = match transport {
        McpTransport::Stdio => format!(
            "MCP stdio bridge (`{} {}`)",
            command.as_deref().unwrap_or(""),
            args.join(" ")
        ),
        McpTransport::Http => format!("MCP HTTP bridge (`{}`)", url.as_deref().unwrap_or("")),
    };

    Some(Connector {
        schema_version: 1,
        id: normalize_slug(server_name),
        name: format!("MCP: {server_name}"),
        version: "1.0.0".to_owned(),
        description: endpoint_desc,
        category: "MCP Bridge".to_owned(),
        tags: vec!["mcp".to_owned(), "converted".to_owned()],
        scope,
        origin: ConnectorOrigin::ConvertedFromMcp,
        source_path: Some(source.display().to_string()),
        content_hash: String::new(),
        instructions: None,
        cli_tools: Vec::new(),
        mcp_bridge: Some(McpBridgeConfig {
            transport,
            command,
            args,
            env,
            url,
            headers,
        }),
        re_routes: Vec::new(),
    })
}

/// Deterministically convert a Craft App Suite `craft-extensions` manifest
/// (`craft-extension.toml` / `extension.toml`) enforcing strict `craft-ext-core`
/// hostile-input bounds, path-traversal checks, code-free themes, and host-assigned trust.
fn parse_craft_extension(path: &Path, scope: ConnectorScope) -> Result<Vec<Connector>> {
    let raw = std::fs::read_to_string(path)?;
    let ext = crate::integrations::validate_craft_extension_manifest(&raw)?;

    let mut notes = format!(
        "Imported from Craft App Suite `craft-extensions` contract (kind=`{}`, host-assigned scope=`{}`).",
        ext.kind,
        scope.label()
    );
    if !ext.permissions.is_empty() {
        notes.push_str(&format!(
            "\nDeclared permissions (host-enforced): {}",
            ext.permissions.join(", ")
        ));
    }
    if !ext.declared_paths.is_empty() {
        notes.push_str(&format!(
            "\nValidated bounded paths: {}",
            ext.declared_paths.join(", ")
        ));
    }
    if let Some(ref digest) = ext.sha256 {
        notes.push_str(&format!("\nPinned SHA-256: {digest}"));
    }

    Ok(vec![Connector {
        schema_version: 1,
        id: normalize_slug(&ext.id),
        name: ext.name,
        version: ext.version,
        description: ext.description,
        category: "Craft Extension".to_owned(),
        tags: vec!["craft-suite".to_owned(), ext.kind, "converted".to_owned()],
        scope,
        origin: ConnectorOrigin::ConvertedFromPlugin,
        source_path: Some(path.display().to_string()),
        content_hash: String::new(),
        instructions: Some(notes),
        cli_tools: Vec::new(),
        mcp_bridge: None,
        re_routes: Vec::new(),
    }])
}

/// Deterministically import a code-free Craft App Suite `theme.json` / `craft-theme.json`
/// validated for WCAG 2.1 contrast and zero executable keys.
fn parse_craft_theme_json(path: &Path, scope: ConnectorScope) -> Result<Vec<Connector>> {
    let report = crate::integrations::validate_and_inspect_craft_theme(path)?;
    let notes = format!(
        "Imported code-free Craft App Suite `{}` palette (`{}`): {} color token(s), fg={}, bg={}, WCAG={}.",
        report.format,
        report.name,
        report.color_tokens_found,
        report.fg_hex.as_deref().unwrap_or("n/a"),
        report.bg_hex.as_deref().unwrap_or("n/a"),
        report.wcag_grade
    );
    Ok(vec![Connector {
        schema_version: 1,
        id: normalize_slug(&format!("craft-theme-{}", report.name)),
        name: format!("Craft Theme: {}", report.name),
        version: "1.0.0".to_owned(),
        description: format!(
            "Code-free Craft App Suite {} ({})",
            report.format, report.wcag_grade
        ),
        category: "Craft Extension".to_owned(),
        tags: vec![
            "craft-suite".to_owned(),
            "theme".to_owned(),
            "converted".to_owned(),
        ],
        scope,
        origin: ConnectorOrigin::ConvertedFromPlugin,
        source_path: Some(path.display().to_string()),
        content_hash: String::new(),
        instructions: Some(notes),
        cli_tools: Vec::new(),
        mcp_bridge: None,
        re_routes: Vec::new(),
    }])
}

fn split_yaml_frontmatter(raw: &str) -> (Option<&str>, &str) {
    let trimmed = raw.trim_start_matches('\u{feff}');
    let Some(after_start) = trimmed
        .strip_prefix("---\r\n")
        .or_else(|| trimmed.strip_prefix("---\n"))
    else {
        return (None, trimmed);
    };
    if let Some(end_idx) = after_start.find("\n---") {
        let fm = &after_start[..end_idx];
        let rest = &after_start[end_idx + 4..];
        let rest = rest
            .strip_prefix("\r\n")
            .or_else(|| rest.strip_prefix('\n'))
            .unwrap_or(rest);
        return (Some(fm), rest);
    }
    (None, trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn deterministically_converts_skill_and_deduplicates() -> Result<()> {
        let dir = tempdir()?;
        let skill_file = dir.path().join("SKILL.md");
        std::fs::write(
            &skill_file,
            "---\nname: My Custom RE Skill\ndescription: Inspect proprietary protocols\n---\n# Protocol Steps\nAlways check magic bytes.\n",
        )?;

        let report1 = convert_foreign_path(
            &skill_file,
            ConnectorScope::User,
            &[],
            DedupStrategy::MergeOrSkip,
        )?;
        assert_eq!(report1.connectors_to_save.len(), 1);
        assert_eq!(report1.connectors_to_save[0].id, "my-custom-re-skill");
        assert_eq!(
            report1.connectors_to_save[0].origin,
            ConnectorOrigin::ConvertedFromSkill
        );

        // Re-importing the exact same skill from another path deduplicates deterministically!
        let copy_file = dir.path().join("SKILL_COPY.md");
        std::fs::write(
            &copy_file,
            "---\nname: Different Name Same Body\ndescription: Duplicate\n---\n# Protocol Steps\nAlways check magic bytes.\n",
        )?;
        let report2 = convert_foreign_path(
            &copy_file,
            ConnectorScope::User,
            &report1.connectors_to_save,
            DedupStrategy::MergeOrSkip,
        )?;
        assert!(report2.connectors_to_save.is_empty());
        assert!(matches!(
            report2.actions[0],
            ConversionAction::Deduplicated { .. }
        ));
        Ok(())
    }

    #[test]
    fn converts_mcp_servers_json_and_prevents_endpoint_duplication() -> Result<()> {
        let dir = tempdir()?;
        let mcp_file = dir.path().join("mcp_config.json");
        std::fs::write(
            &mcp_file,
            r#"{
              "mcpServers": {
                "sqlite_local": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-sqlite"] },
                "remote_docs": { "url": "https://example.invalid/mcp" }
              }
            }"#,
        )?;

        let report = convert_foreign_path(
            &mcp_file,
            ConnectorScope::Project,
            &[],
            DedupStrategy::MergeOrSkip,
        )?;
        assert_eq!(report.connectors_to_save.len(), 2);

        // Second file with different alias pointing to same MCP endpoint must deduplicate!
        let mcp_dup = dir.path().join("other_mcp.json");
        std::fs::write(
            &mcp_dup,
            r#"{ "mcpServers": { "alias_docs": { "url": "https://example.invalid/mcp" } } }"#,
        )?;
        let report2 = convert_foreign_path(
            &mcp_dup,
            ConnectorScope::Project,
            &report.connectors_to_save,
            DedupStrategy::MergeOrSkip,
        )?;
        assert!(report2.connectors_to_save.is_empty());
        assert!(matches!(
            report2.actions[0],
            ConversionAction::Deduplicated { .. }
        ));
        Ok(())
    }
}
