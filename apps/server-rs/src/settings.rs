//! Server settings persistence, defaults digest computation, patch merging,
//! sparse wire encoding, and secret redaction matching `apps/server/src/serverSettings.ts`,
//! `packages/shared/src/serverSettings.ts`, and `packages/contracts/src/settings.ts`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use serde_json::{json, Map, Value};
use tokio::sync::{broadcast, Mutex};

pub const CONFIG_DEFAULTS_JSON: &str = include_str!("configDefaults.json");
pub const SECRET_REDACTED: &str = "\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}";

const FNV1A_64_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_64_PRIME: u64 = 0x0100_0000_01b3;

const SPARSE_NESTED_KEYS: &[&str] = &[
    "agentFeedback",
    "cloudSpeechCredentials",
    "observability",
    "sourceControlWritingStyle",
    "storageCleanup",
];

const LEGACY_PROJECT_OVERRIDE_KEYS: &[&str] = &[
    "projectAgentBrowserAccessOverrides",
    "projectAutoPullOverrides",
    "projectScriptOverrides",
];

pub fn default_server_settings() -> &'static Value {
    static DEFAULTS: OnceLock<Value> = OnceLock::new();
    DEFAULTS.get_or_init(|| {
        serde_json::from_str(CONFIG_DEFAULTS_JSON).expect("valid configDefaults.json")
    })
}

/// Deterministic canonical JSON representation matching `packages/contracts/src/canonicalDigest.ts`.
pub fn canonicalize_json(value: &Value) -> String {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => {
            serde_json::to_string(value).unwrap_or_else(|_| "null".to_string())
        }
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if f == 0.0 {
                    return "0".to_string();
                }
            }
            serde_json::to_string(n).unwrap_or_else(|_| "null".to_string())
        }
        Value::Array(arr) => {
            let items: Vec<String> = arr.iter().map(canonicalize_json).collect();
            format!("[{}]", items.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            let entries: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    let ks = serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string());
                    let vs = canonicalize_json(&map[k]);
                    format!("{ks}:{vs}")
                })
                .collect();
            format!("{{{}}}", entries.join(","))
        }
    }
}

/// Exact 64-bit FNV-1a digest over UTF-16 code units of canonical JSON,
/// matching `canonicalJsonDigest` in `packages/contracts/src/canonicalDigest.ts`.
pub fn canonical_json_digest(value: &Value) -> String {
    let canonical = canonicalize_json(value);
    let mut hash = FNV1A_64_OFFSET_BASIS;
    for unit in canonical.encode_utf16() {
        hash ^= u64::from(unit & 0xff);
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
        hash ^= u64::from((unit >> 8) & 0xff);
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
    }
    format!("{hash:016x}")
}

pub fn server_settings_defaults_digest() -> &'static str {
    static DIGEST: OnceLock<String> = OnceLock::new();
    DIGEST.get_or_init(|| {
        let mut nested: Vec<&str> = SPARSE_NESTED_KEYS.to_vec();
        nested.sort();
        canonical_json_digest(&json!({
            "defaults": default_server_settings(),
            "nested": nested,
            "legacy": LEGACY_PROJECT_OVERRIDE_KEYS,
        }))
    })
}

/// Strips JSON line/block comments and trailing commas so hand-edited `settings.json`
/// and `keybindings.json` load tolerantly like Effect's `fromLenientJson`.
pub fn strip_lenient_json(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut in_str = false;
    let mut escaped = false;
    while i < chars.len() {
        let c = chars[i];
        if in_str {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_str = true;
            out.push(c);
            i += 1;
            continue;
        }
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }
        out.push(c);
        i += 1;
    }

    // Strip trailing commas before `}` or `]`.
    let out_chars: Vec<char> = out.chars().collect();
    let mut cleaned = String::with_capacity(out.len());
    in_str = false;
    escaped = false;
    let mut j = 0;
    while j < out_chars.len() {
        let c = out_chars[j];
        if in_str {
            cleaned.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
            }
            j += 1;
            continue;
        }
        if c == '"' {
            in_str = true;
            cleaned.push(c);
            j += 1;
            continue;
        }
        if c == ',' {
            let mut k = j + 1;
            while k < out_chars.len() && out_chars[k].is_whitespace() {
                k += 1;
            }
            if k < out_chars.len() && (out_chars[k] == '}' || out_chars[k] == ']') {
                j += 1;
                continue;
            }
        }
        cleaned.push(c);
        j += 1;
    }
    cleaned
}

pub fn deep_merge(base: &Value, patch: &Value) -> Value {
    match (base, patch) {
        (Value::Object(b), Value::Object(p)) => {
            let mut out = b.clone();
            for (k, pv) in p {
                if pv.is_null() && b.get(k).is_some_and(|v| v.is_object()) {
                    out.insert(k.clone(), Value::Null);
                } else if let Some(bv) = b.get(k) {
                    if bv.is_object() && pv.is_object() {
                        out.insert(k.clone(), deep_merge(bv, pv));
                    } else {
                        out.insert(k.clone(), pv.clone());
                    }
                } else {
                    out.insert(k.clone(), pv.clone());
                }
            }
            Value::Object(out)
        }
        _ => patch.clone(),
    }
}

pub fn redact_configured_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let Some(scheme_end) = trimmed.find("://") else {
        return trimmed.to_string();
    };
    let scheme_and_slashes = &trimmed[..scheme_end + 3];
    let rest = &trimmed[scheme_end + 3..];
    let (auth_and_host, suffix) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let host_part = match auth_and_host.rfind('@') {
        Some(at_idx) => format!("<redacted>@{}", &auth_and_host[at_idx + 1..]),
        None => auth_and_host.to_string(),
    };
    let redacted_suffix = if let Some(q_idx) = suffix.find('?') {
        let path_part = &suffix[..q_idx];
        let (query_raw, frag) = match suffix[q_idx + 1..].find('#') {
            Some(f_idx) => (&suffix[q_idx + 1..q_idx + 1 + f_idx], &suffix[q_idx + 1 + f_idx..]),
            None => (&suffix[q_idx + 1..], ""),
        };
        let pairs: Vec<String> = query_raw
            .split('&')
            .filter(|s| !s.is_empty())
            .map(|pair| match pair.split_once('=') {
                Some((k, _)) => format!("{k}=<redacted>"),
                None => pair.to_string(),
            })
            .collect();
        if pairs.is_empty() {
            format!("{path_part}{frag}")
        } else {
            format!("{path_part}?{}{frag}", pairs.join("&"))
        }
    } else {
        suffix.to_string()
    };
    format!("{scheme_and_slashes}{host_part}{redacted_suffix}")
}

fn is_secret_reference(value: &Value) -> bool {
    value
        .as_object()
        .is_some_and(|obj| obj.get("provider").and_then(Value::as_str).is_some())
}

fn redact_string_or_host_map(val: &Value) -> Value {
    if is_secret_reference(val) {
        return val.clone();
    }
    match val {
        Value::String(s) => {
            if s.is_empty() {
                Value::String(String::new())
            } else {
                Value::String(SECRET_REDACTED.to_string())
            }
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (host, entry) in map {
                out.insert(host.clone(), redact_string_or_host_map(entry));
            }
            Value::Object(out)
        }
        _ => val.clone(),
    }
}

fn restore_redacted_string_or_host_map(existing: Option<&Value>, incoming: &Value) -> Value {
    match incoming {
        Value::String(s) if s == SECRET_REDACTED => {
            existing.cloned().unwrap_or_else(|| Value::String(String::new()))
        }
        Value::Object(map) if !is_secret_reference(incoming) => {
            let prev_map = existing.and_then(Value::as_object);
            let mut out = Map::new();
            for (k, v) in map {
                let prev_entry = prev_map.and_then(|pm| {
                    pm.get(k).or_else(|| {
                        let lower = k.trim().to_ascii_lowercase();
                        pm.iter()
                            .find(|(pk, _)| pk.trim().to_ascii_lowercase() == lower)
                            .map(|(_, pv)| pv)
                    })
                });
                out.insert(k.clone(), restore_redacted_string_or_host_map(prev_entry, v));
            }
            Value::Object(out)
        }
        _ => incoming.clone(),
    }
}

fn secret_fields_for_provider_driver(driver: &str) -> &'static [&'static str] {
    match driver {
        "codex" | "claudeAgent" | "antigravity" | "cursor" | "kiro" | "muse" | "opencode"
        | "pi" | "acpRegistry" => &["apiKey", "token", "accessToken", "secretKey", "privateKey"],
        _ => &["apiKey", "token", "accessToken", "secretKey", "privateKey"],
    }
}

/// Redacts sensitive credential fields before sending `ServerSettings` to clients.
pub fn redact_server_settings_for_client(settings: &Value, secret_references: bool) -> Value {
    let mut out = settings.clone();
    let Some(root) = out.as_object_mut() else {
        return out;
    };

    if let Some(Value::Object(speech)) = root.get_mut("cloudSpeechCredentials") {
        for val in speech.values_mut() {
            if !secret_references && is_secret_reference(val) {
                *val = Value::String(SECRET_REDACTED.to_string());
            } else {
                *val = redact_string_or_host_map(val);
            }
        }
    }

    if let Some(Value::Object(hosts)) = root.get_mut("sourceControlHosts") {
        for host_cfg in hosts.values_mut() {
            if let Some(obj) = host_cfg.as_object_mut() {
                for field in ["token", "tokens", "clientSecret", "privateKey"] {
                    if let Some(val) = obj.get_mut(field) {
                        *val = redact_string_or_host_map(val);
                    }
                }
            }
        }
    }

    if let Some(Value::Object(sources)) = root.get_mut("usageLimitSources") {
        for src in sources.values_mut() {
            if let Some(obj) = src.as_object_mut() {
                for field in ["managementKey", "apiKey", "token", "sessionKey"] {
                    if let Some(val) = obj.get_mut(field) {
                        *val = redact_string_or_host_map(val);
                    }
                }
            }
        }
    }

    if let Some(Value::Object(gens)) = root.get_mut("textGenerators") {
        for gen_cfg in gens.values_mut() {
            if let Some(obj) = gen_cfg.as_object_mut() {
                for field in ["apiKey", "token"] {
                    if let Some(val) = obj.get_mut(field) {
                        *val = redact_string_or_host_map(val);
                    }
                }
            }
        }
    }

    if let Some(Value::Object(providers)) = root.get_mut("providerInstances") {
        for inst in providers.values_mut() {
            if let Some(obj) = inst.as_object_mut() {
                let driver = obj
                    .get("driver")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if let Some(Value::Object(cfg)) = obj.get_mut("config") {
                    for field in secret_fields_for_provider_driver(&driver) {
                        if let Some(val) = cfg.get_mut(*field) {
                            *val = redact_string_or_host_map(val);
                        }
                    }
                }
                if let Some(Value::Array(env_vars)) = obj.get_mut("environment") {
                    for var in env_vars.iter_mut() {
                        if let Some(vobj) = var.as_object_mut() {
                            let sensitive = vobj
                                .get("sensitive")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            if sensitive {
                                let has_val = vobj
                                    .get("value")
                                    .and_then(Value::as_str)
                                    .is_some_and(|s| !s.is_empty());
                                if let Some(val) = vobj.get("value") {
                                    if !is_secret_reference(val) {
                                        vobj.insert("value".to_string(), Value::String(String::new()));
                                        if has_val
                                            || vobj
                                                .get("valueRedacted")
                                                .and_then(Value::as_bool)
                                                .unwrap_or(false)
                                        {
                                            vobj.insert(
                                                "valueRedacted".to_string(),
                                                Value::Bool(true),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(Value::Object(obs)) = root.get_mut("observability") {
        for key in ["otlpTracesUrl", "otlpMetricsUrl", "otlpLogsUrl"] {
            if let Some(Value::String(u)) = obs.get_mut(key) {
                if !u.is_empty() {
                    *u = redact_configured_url(u);
                }
            }
        }
    }

    out
}

fn preserve_redacted_secrets(previous: &Value, next: &mut Value) {
    let Some(prev_obj) = previous.as_object() else {
        return;
    };
    let Some(next_obj) = next.as_object_mut() else {
        return;
    };

    if let (Some(Value::Object(prev_speech)), Some(Value::Object(next_speech))) = (
        prev_obj.get("cloudSpeechCredentials"),
        next_obj.get_mut("cloudSpeechCredentials"),
    ) {
        for (k, v) in next_speech.iter_mut() {
            *v = restore_redacted_string_or_host_map(prev_speech.get(k), v);
        }
    }

    if let (Some(Value::Object(prev_hosts)), Some(Value::Object(next_hosts))) = (
        prev_obj.get("sourceControlHosts"),
        next_obj.get_mut("sourceControlHosts"),
    ) {
        for (kind, host_cfg) in next_hosts.iter_mut() {
            if let Some(hobj) = host_cfg.as_object_mut() {
                let prev_host = prev_hosts.get(kind).and_then(Value::as_object);
                for field in ["token", "tokens", "clientSecret", "privateKey"] {
                    if let Some(val) = hobj.get_mut(field) {
                        let prev_val = prev_host.and_then(|ph| ph.get(field));
                        *val = restore_redacted_string_or_host_map(prev_val, val);
                    }
                }
            }
        }
    }

    if let (Some(Value::Object(prev_obs)), Some(Value::Object(next_obs))) = (
        prev_obj.get("observability"),
        next_obj.get_mut("observability"),
    ) {
        for key in ["otlpTracesUrl", "otlpMetricsUrl", "otlpLogsUrl"] {
            if let (Some(Value::String(prev_u)), Some(Value::String(next_u))) =
                (prev_obs.get(key), next_obs.get_mut(key))
            {
                if !prev_u.is_empty() && *next_u == redact_configured_url(prev_u) {
                    *next_u = prev_u.clone();
                }
            }
        }
    }

    if let (Some(Value::Object(prev_prov)), Some(Value::Object(next_prov))) = (
        prev_obj.get("providerInstances"),
        next_obj.get_mut("providerInstances"),
    ) {
        for (inst_id, inst) in next_prov.iter_mut() {
            let Some(prev_inst) = prev_prov.get(inst_id).and_then(Value::as_object) else {
                continue;
            };
            let Some(iobj) = inst.as_object_mut() else {
                continue;
            };
            let driver = iobj
                .get("driver")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if let (Some(Value::Object(prev_cfg)), Some(Value::Object(next_cfg))) =
                (prev_inst.get("config"), iobj.get_mut("config"))
            {
                for field in secret_fields_for_provider_driver(&driver) {
                    if let Some(val) = next_cfg.get_mut(*field) {
                        *val = restore_redacted_string_or_host_map(prev_cfg.get(*field), val);
                    }
                }
            }
            if let (Some(Value::Array(prev_env)), Some(Value::Array(next_env))) =
                (prev_inst.get("environment"), iobj.get_mut("environment"))
            {
                for var in next_env.iter_mut() {
                    let Some(vobj) = var.as_object_mut() else {
                        continue;
                    };
                    let redacted_flag = vobj
                        .get("valueRedacted")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let val_empty = vobj
                        .get("value")
                        .and_then(Value::as_str)
                        .is_some_and(str::is_empty);
                    if redacted_flag && val_empty {
                        if let Some(name) = vobj.get("name").and_then(Value::as_str) {
                            if let Some(prev_var) = prev_env.iter().find(|pv| {
                                pv.get("name").and_then(Value::as_str) == Some(name)
                            }) {
                                if let Some(prev_val) = prev_var.get("value") {
                                    vobj.insert("value".to_string(), prev_val.clone());
                                }
                            }
                        }
                    }
                    vobj.remove("valueRedacted");
                }
            }
        }
    }
}

pub fn derive_legacy_project_overrides(overrides: &Value) -> (Value, Value, Value) {
    let mut browser = Map::new();
    let mut auto_pull = Map::new();
    let mut scripts = Map::new();
    if let Some(map) = overrides.as_object() {
        for (project_id, entry) in map {
            let Some(eobj) = entry.as_object() else {
                continue;
            };
            if let Some(v) = eobj.get("enableAgentBrowserAccess") {
                if !v.is_null() {
                    browser.insert(project_id.clone(), v.clone());
                }
            }
            if let Some(v) = eobj.get("defaultAutoPull") {
                if !v.is_null() {
                    auto_pull.insert(project_id.clone(), v.clone());
                }
            }
            if let Some(v) = eobj.get("defaultProjectScripts") {
                scripts.insert(project_id.clone(), v.clone());
            }
        }
    }
    (
        Value::Object(browser),
        Value::Object(auto_pull),
        Value::Object(scripts),
    )
}

fn global_idle_compaction(settings: &Map<String, Value>) -> &'static str {
    if let Some(mode) = settings.get("idleCompaction").and_then(Value::as_str) {
        return match mode {
            "off" => "off",
            "onReturn" => "onReturn",
            "beforeCacheExpires" => "beforeCacheExpires",
            _ => "off",
        };
    }
    match settings.get("compactIdleThreads") {
        Some(Value::String(s)) => match s.as_str() {
            "onReturn" => "onReturn",
            "beforeCacheExpires" => "beforeCacheExpires",
            _ => "off",
        },
        Some(Value::Bool(true)) => "beforeCacheExpires",
        _ => "off",
    }
}

fn normalize_settings(mut settings: Value) -> Value {
    let defaults = default_server_settings();
    let mut merged = deep_merge(defaults, &settings);
    if let Some(obj) = merged.as_object_mut() {
        if let Some(Value::Object(providers)) = obj.get_mut("providerInstances") {
            for inst in providers.values_mut() {
                if let Some(iobj) = inst.as_object_mut() {
                    if let Some(Value::Object(cfg)) = iobj.get_mut("config") {
                        if let Some(Value::Bool(cfg_enabled)) = cfg.remove("enabled") {
                            let inst_enabled = iobj
                                .get("enabled")
                                .and_then(Value::as_bool)
                                .unwrap_or(cfg_enabled);
                            let resolved = if !inst_enabled || !cfg_enabled {
                                false
                            } else {
                                true
                            };
                            iobj.insert("enabled".to_string(), Value::Bool(resolved));
                        }
                    }
                }
            }
        }

        let idle_mode = global_idle_compaction(obj);
        if idle_mode != "off" {
            obj.insert(
                "compactIdleThreads".to_string(),
                Value::Bool(idle_mode != "off"),
            );
            obj.insert(
                "idleCompaction".to_string(),
                Value::String(idle_mode.to_string()),
            );
        }

        let (browser, auto_pull, scripts) = obj
            .get("projectSettingsOverrides")
            .map(derive_legacy_project_overrides)
            .unwrap_or_else(|| (json!({}), json!({}), json!({})));
        obj.insert("projectAgentBrowserAccessOverrides".to_string(), browser);
        obj.insert("projectAutoPullOverrides".to_string(), auto_pull);
        obj.insert("projectScriptOverrides".to_string(), scripts);
        settings = Value::Object(obj.clone());
    }
    settings
}

pub fn encode_sparse_server_settings(settings: &Value) -> Value {
    let defaults = default_server_settings()
        .as_object()
        .expect("defaults is object");
    let Some(encoded) = settings.as_object() else {
        return json!({});
    };
    let (legacy_browser, legacy_pull, legacy_scripts) = encoded
        .get("projectSettingsOverrides")
        .map(derive_legacy_project_overrides)
        .unwrap_or_else(|| (json!({}), json!({}), json!({})));

    let mut sparse = Map::new();
    for (key, value) in encoded {
        if key == "sparseWire" {
            continue;
        }
        if key == "projectAgentBrowserAccessOverrides" {
            if *value != legacy_browser {
                sparse.insert(key.clone(), value.clone());
            }
            continue;
        }
        if key == "projectAutoPullOverrides" {
            if *value != legacy_pull {
                sparse.insert(key.clone(), value.clone());
            }
            continue;
        }
        if key == "projectScriptOverrides" {
            if *value != legacy_scripts {
                sparse.insert(key.clone(), value.clone());
            }
            continue;
        }
        let default_val = defaults.get(key);
        if SPARSE_NESTED_KEYS.contains(&key.as_str()) {
            if let (Some(vobj), Some(Value::Object(dobj))) = (value.as_object(), default_val) {
                let mut nested = Map::new();
                for (sk, sv) in vobj {
                    if dobj.get(sk) != Some(sv) {
                        nested.insert(sk.clone(), sv.clone());
                    }
                }
                if !nested.is_empty() {
                    sparse.insert(key.clone(), Value::Object(nested));
                }
                continue;
            }
        }
        if default_val != Some(value) {
            sparse.insert(key.clone(), value.clone());
        }
    }
    Value::Object(sparse)
}

pub fn diff_server_settings_wire(previous: &Value, next: &Value) -> Value {
    let prev_sparse = encode_sparse_server_settings(previous);
    let next_sparse = encode_sparse_server_settings(next);
    let prev_map = prev_sparse.as_object().cloned().unwrap_or_default();
    let next_map = next_sparse.as_object().cloned().unwrap_or_default();

    let mut set = Map::new();
    for (key, val) in &next_map {
        if prev_map.get(key) != Some(val) {
            set.insert(key.clone(), val.clone());
        }
    }
    let reset: Vec<Value> = prev_map
        .keys()
        .filter(|k| !next_map.contains_key(*k))
        .map(|k| Value::String(k.clone()))
        .collect();
    if reset.is_empty() {
        json!({ "set": set })
    } else {
        json!({ "set": set, "reset": reset })
    }
}

fn translate_legacy_project_override_patch(
    current: &Map<String, Value>,
    patch: &mut Map<String, Value>,
) {
    let has_legacy = patch.contains_key("projectAgentBrowserAccessOverrides")
        || patch.contains_key("projectAutoPullOverrides")
        || patch.contains_key("projectScriptOverrides");
    if !has_legacy {
        return;
    }
    let mut entries: BTreeMap<String, Value> = patch
        .get("projectSettingsOverrides")
        .and_then(Value::as_object)
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();
    let canonical_ids: BTreeSet<String> = entries.keys().cloned().collect();
    let current_entries = current
        .get("projectSettingsOverrides")
        .and_then(Value::as_object);

    let legacy_pairs = [
        (
            "projectAgentBrowserAccessOverrides",
            "enableAgentBrowserAccess",
        ),
        ("projectAutoPullOverrides", "defaultAutoPull"),
        ("projectScriptOverrides", "defaultProjectScripts"),
    ];
    for (legacy_key, target_key) in legacy_pairs {
        if let Some(Value::Object(map)) = patch.remove(legacy_key) {
            for (project_id, val) in map {
                if canonical_ids.contains(&project_id) {
                    continue;
                }
                let mut entry = entries
                    .get(&project_id)
                    .or_else(|| current_entries.and_then(|c| c.get(&project_id)))
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                if val.is_null() {
                    entry.remove(target_key);
                } else {
                    entry.insert(target_key.to_string(), val);
                }
                if entry.is_empty() {
                    entries.insert(project_id, Value::Null);
                } else {
                    entries.insert(project_id, Value::Object(entry));
                }
            }
        }
    }
    let out: Map<String, Value> = entries.into_iter().collect();
    patch.insert("projectSettingsOverrides".to_string(), Value::Object(out));
}

fn merge_settings_entries(current: Option<&Value>, patch: &Value) -> Value {
    let mut next = current
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if let Some(pmap) = patch.as_object() {
        for (k, v) in pmap {
            if v.is_null() {
                next.remove(k);
            } else {
                next.insert(k.clone(), v.clone());
            }
        }
    }
    Value::Object(next)
}

fn codex_approval_key(val: &Value) -> Option<String> {
    let obj = val.as_object()?;
    Some(format!(
        "{}\0{}\0{}\0{}",
        obj.get("projectId").and_then(Value::as_str)?,
        obj.get("instanceId").and_then(Value::as_str)?,
        obj.get("server").and_then(Value::as_str)?,
        obj.get("tool").and_then(Value::as_str)?,
    ))
}

pub fn apply_server_settings_patch(current: &Value, raw_patch: &Value) -> Value {
    let current_obj = current.as_object().cloned().unwrap_or_default();
    let mut patch = raw_patch.as_object().cloned().unwrap_or_default();
    translate_legacy_project_override_patch(&current_obj, &mut patch);

    // Extract special patch directives before deepMerge.
    let migrate_prefs = patch.remove("migrateModelPreferences");
    let set_model_favorites = patch.remove("setModelFavorites");
    let set_models_hidden = patch.remove("setModelsHidden");
    let set_provider_model_order = patch.remove("setProviderModelOrder");
    let explicit_provider_prefs = patch.remove("providerModelPreferences");
    let auto_git_interval = patch.remove("automaticGitFetchInterval");
    let prov_health_interval = patch.remove("providerHealthRefreshInterval");
    let bg_profile = patch.remove("backgroundActivityProfile");
    let bg_activity = patch.remove("backgroundActivity");
    let worktree_cleanup = patch.remove("worktreeCleanup");
    let usage_limit_sources = patch.remove("usageLimitSources");
    let text_generators = patch.remove("textGenerators");
    let secret_providers = patch.remove("secretProviders");
    let source_control_hosts = patch.remove("sourceControlHosts");
    let usage_price_overrides = patch.remove("usagePriceOverrides");
    let usage_model_aliases = patch.remove("usageModelAliases");
    let mcp_servers = patch.remove("mcpServers");
    let remove_project_mcp = patch.remove("removeProjectMcpServer");
    let remember_codex_approval = patch.remove("rememberCodexMcpToolApproval");
    let revoke_codex_approvals = patch.remove("revokeCodexMcpToolApprovals");
    let set_agent_mcp_off = patch.remove("setAgentMcpServerOff");
    let project_overrides_patch = patch.remove("projectSettingsOverrides");
    let explicit_providers = patch.get("providerInstances").cloned();
    let explicit_sidebar_layout = patch.get("defaultSidebarRowLayout").cloned();

    let mut next_val = deep_merge(current, &Value::Object(patch.clone()));
    preserve_redacted_secrets(current, &mut next_val);

    let Some(next) = next_val.as_object_mut() else {
        return next_val;
    };

    // disabledAgentMcpServers toggle
    if let Some(Value::Object(toggle)) = set_agent_mcp_off {
        if let (Some(name), Some(off)) = (
            toggle.get("name").and_then(Value::as_str),
            toggle.get("off").and_then(Value::as_bool),
        ) {
            let mut list: Vec<Value> = next
                .get("disabledAgentMcpServers")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let exists = list.iter().any(|v| v.as_str() == Some(name));
            if off && !exists {
                list.push(Value::String(name.to_string()));
            } else if !off && exists {
                list.retain(|v| v.as_str() != Some(name));
            }
            next.insert("disabledAgentMcpServers".to_string(), Value::Array(list));
        }
    }

    // codexMcpToolApprovals
    let mut approvals = current_obj
        .get("codexMcpToolApprovals")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if let Some(remember) = remember_codex_approval {
        if let Some(key) = codex_approval_key(&remember) {
            if !approvals
                .iter()
                .any(|a| codex_approval_key(a).as_deref() == Some(&key))
            {
                approvals.push(remember);
            }
        }
    }
    if let Some(Value::Array(revoked)) = revoke_codex_approvals {
        let revoked_keys: BTreeSet<String> =
            revoked.iter().filter_map(codex_approval_key).collect();
        approvals.retain(|a| {
            codex_approval_key(a)
                .map(|k| !revoked_keys.contains(&k))
                .unwrap_or(true)
        });
    }
    next.insert("codexMcpToolApprovals".to_string(), Value::Array(approvals));

    // favorites
    let initial_favorites = patch
        .get("favorites")
        .or_else(|| current_obj.get("favorites"))
        .or_else(|| {
            migrate_prefs
                .as_ref()
                .and_then(|m| m.get("favorites"))
        })
        .cloned()
        .unwrap_or(Value::Null);
    if let Some(Value::Array(changes)) = set_model_favorites {
        let mut favs = initial_favorites.as_array().cloned().unwrap_or_default();
        for ch in changes {
            let (Some(prov), Some(model), Some(fav)) = (
                ch.get("provider").and_then(Value::as_str),
                ch.get("model").and_then(Value::as_str),
                ch.get("favorite").and_then(Value::as_bool),
            ) else {
                continue;
            };
            let matches_entry = |item: &Value| {
                item.get("provider").and_then(Value::as_str) == Some(prov)
                    && item.get("model").and_then(Value::as_str) == Some(model)
            };
            if fav {
                if !favs.iter().any(matches_entry) {
                    favs.push(json!({ "provider": prov, "model": model }));
                }
            } else {
                favs.retain(|item| !matches_entry(item));
            }
        }
        next.insert("favorites".to_string(), Value::Array(favs));
    } else {
        next.insert("favorites".to_string(), initial_favorites);
    }

    // providerModelPreferences
    let mut model_prefs = explicit_provider_prefs
        .or_else(|| current_obj.get("providerModelPreferences").cloned())
        .or_else(|| {
            migrate_prefs
                .as_ref()
                .and_then(|m| m.get("providerModelPreferences").cloned())
        })
        .unwrap_or(Value::Null);
    if let Some(Value::Array(hidden_changes)) = set_models_hidden {
        let mut pmap = model_prefs.as_object().cloned().unwrap_or_default();
        for ch in hidden_changes {
            let (Some(prov), Some(model), Some(hidden)) = (
                ch.get("provider").and_then(Value::as_str),
                ch.get("model").and_then(Value::as_str),
                ch.get("hidden").and_then(Value::as_bool),
            ) else {
                continue;
            };
            let mut pref_obj = pmap
                .get(prov)
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_else(|| {
                    let mut m = Map::new();
                    m.insert("hiddenModels".to_string(), json!([]));
                    m.insert("modelOrder".to_string(), json!([]));
                    m
                });
            let mut hidden_models: Vec<Value> = pref_obj
                .get("hiddenModels")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|v| v.as_str() != Some(model))
                .collect();
            if hidden {
                hidden_models.push(Value::String(model.to_string()));
            }
            pref_obj.insert("hiddenModels".to_string(), Value::Array(hidden_models));
            pmap.insert(prov.to_string(), Value::Object(pref_obj));
        }
        model_prefs = Value::Object(pmap);
    }
    if let Some(Value::Object(order_patch)) = set_provider_model_order {
        if let (Some(prov), Some(order)) = (
            order_patch.get("provider").and_then(Value::as_str),
            order_patch.get("modelOrder"),
        ) {
            let mut pmap = model_prefs.as_object().cloned().unwrap_or_default();
            let mut pref_obj = pmap
                .get(prov)
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_else(|| {
                    let mut m = Map::new();
                    m.insert("hiddenModels".to_string(), json!([]));
                    m.insert("modelOrder".to_string(), json!([]));
                    m
                });
            pref_obj.insert("modelOrder".to_string(), order.clone());
            pmap.insert(prov.to_string(), Value::Object(pref_obj));
            model_prefs = Value::Object(pmap);
        }
    }
    next.insert("providerModelPreferences".to_string(), model_prefs);

    if let Some(wtc) = worktree_cleanup {
        next.insert("worktreeCleanup".to_string(), wtc);
    }
    if let Some(bg) = bg_activity {
        let cur_bg = current_obj
            .get("backgroundActivity")
            .cloned()
            .unwrap_or_else(|| json!({ "schemaVersion": 1, "profile": "balanced", "overrides": {} }));
        let mut merged_bg = deep_merge(&cur_bg, &bg);
        if let (Some(bg_obj), Some(ovr)) = (merged_bg.as_object_mut(), bg.get("overrides")) {
            bg_obj.insert("overrides".to_string(), ovr.clone());
        }
        next.insert("backgroundActivity".to_string(), merged_bg);
    } else if bg_profile.is_some()
        || auto_git_interval.is_some()
        || prov_health_interval.is_some()
    {
        if let Some(p) = &bg_profile {
            next.insert("backgroundActivityProfile".to_string(), p.clone());
        }
        if let Some(a) = &auto_git_interval {
            next.insert("automaticGitFetchInterval".to_string(), a.clone());
        }
        if let Some(h) = &prov_health_interval {
            next.insert("providerHealthRefreshInterval".to_string(), h.clone());
        }
    }

    if let Some(prov) = explicit_providers {
        next.insert("providerInstances".to_string(), prov);
    }
    if let Some(layout) = explicit_sidebar_layout {
        next.insert("defaultSidebarRowLayout".to_string(), layout);
    }

    // Track previousWorktreesDirectories when changing worktreesDirectory
    if let Some(Value::String(new_wt)) = patch.get("worktreesDirectory") {
        let prev_wt = current_obj
            .get("worktreesDirectory")
            .and_then(Value::as_str)
            .unwrap_or("");
        if new_wt != prev_wt {
            let mut prev_list: Vec<Value> = current_obj
                .get("previousWorktreesDirectories")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|v| v.as_str() != Some(new_wt.as_str()))
                .collect();
            if !prev_wt.is_empty()
                && !prev_list.iter().any(|v| v.as_str() == Some(prev_wt))
            {
                prev_list.push(Value::String(prev_wt.to_string()));
            }
            next.insert(
                "previousWorktreesDirectories".to_string(),
                Value::Array(prev_list),
            );
        }
    }

    if let Some(Value::Object(hosts_patch)) = source_control_hosts {
        let mut merged_hosts = current_obj
            .get("sourceControlHosts")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for (kind, fields) in hosts_patch {
            let saved = merged_hosts.get(&kind).and_then(Value::as_object).cloned();
            let mut updated_host = saved.clone().unwrap_or_default();
            if let Some(fobj) = fields.as_object() {
                for (fk, fv) in fobj {
                    if fk == "tokens" {
                        if let Some(tmap) = fv.as_object() {
                            if tmap.is_empty() {
                                updated_host.insert("tokens".to_string(), json!({}));
                            } else {
                                let mut combined_tokens = saved
                                    .as_ref()
                                    .and_then(|s| s.get("tokens"))
                                    .and_then(Value::as_object)
                                    .cloned()
                                    .unwrap_or_default();
                                for (tk, tv) in tmap {
                                    let normalized_host = tk.trim().to_ascii_lowercase();
                                    let restored = restore_redacted_string_or_host_map(
                                        combined_tokens.get(&normalized_host),
                                        tv,
                                    );
                                    combined_tokens.insert(normalized_host, restored);
                                }
                                updated_host
                                    .insert("tokens".to_string(), Value::Object(combined_tokens));
                            }
                        }
                    } else {
                        let restored =
                            restore_redacted_string_or_host_map(updated_host.get(fk), fv);
                        updated_host.insert(fk.clone(), restored);
                    }
                }
            }
            merged_hosts.insert(kind, Value::Object(updated_host));
        }
        next.insert("sourceControlHosts".to_string(), Value::Object(merged_hosts));
    }

    if let Some(Value::Object(ov_patch)) = project_overrides_patch {
        let mut overrides = current_obj
            .get("projectSettingsOverrides")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for (pid, entry) in ov_patch {
            if entry.is_null() {
                overrides.remove(&pid);
                continue;
            }
            let stored_prov = overrides
                .get(&pid)
                .and_then(|v| v.get("providerInstances"))
                .cloned();
            if let Some(mut eobj) = entry.as_object().cloned() {
                if !eobj.contains_key("providerInstances") {
                    if let Some(sp) = stored_prov {
                        eobj.insert("providerInstances".to_string(), sp);
                    }
                }
                if eobj.is_empty() {
                    overrides.remove(&pid);
                } else {
                    overrides.insert(pid, Value::Object(eobj));
                }
            }
        }
        next.insert("projectSettingsOverrides".to_string(), Value::Object(overrides));
    }

    if let Some(Value::Object(rem)) = remove_project_mcp {
        if let (Some(pid), Some(name)) = (
            rem.get("projectId").and_then(Value::as_str),
            rem.get("name").and_then(Value::as_str),
        ) {
            if let Some(Value::Object(overrides)) = next.get_mut("projectSettingsOverrides") {
                if let Some(Value::Object(pentry)) = overrides.get_mut(pid) {
                    if let Some(Value::Object(mcps)) = pentry.get_mut("mcpServers") {
                        mcps.remove(name);
                    }
                }
            }
        }
    }

    if let Some(p) = usage_limit_sources {
        next.insert(
            "usageLimitSources".to_string(),
            merge_settings_entries(current_obj.get("usageLimitSources"), &p),
        );
    }
    if let Some(Value::Object(tp)) = text_generators {
        let mut cur_gens = current_obj
            .get("textGenerators")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for (id, entry) in tp {
            if entry.is_null() {
                cur_gens.remove(&id);
            } else if let Some(upd) = entry.get("update") {
                if cur_gens.contains_key(&id) {
                    cur_gens.insert(id, upd.clone());
                }
            } else {
                cur_gens.insert(id, entry);
            }
        }
        next.insert("textGenerators".to_string(), Value::Object(cur_gens));
    }
    if let Some(p) = secret_providers {
        next.insert(
            "secretProviders".to_string(),
            merge_settings_entries(current_obj.get("secretProviders"), &p),
        );
    }
    if let Some(p) = usage_price_overrides {
        next.insert(
            "usagePriceOverrides".to_string(),
            merge_settings_entries(current_obj.get("usagePriceOverrides"), &p),
        );
    }
    if let Some(p) = usage_model_aliases {
        next.insert(
            "usageModelAliases".to_string(),
            merge_settings_entries(current_obj.get("usageModelAliases"), &p),
        );
    }
    if let Some(p) = mcp_servers {
        next.insert(
            "mcpServers".to_string(),
            merge_settings_entries(current_obj.get("mcpServers"), &p),
        );
    }

    normalize_settings(Value::Object(next.clone()))
}

fn apply_provider_instance_mutation(mut settings: Value, mutation: &Value) -> Value {
    let Some(mobj) = mutation.as_object() else {
        return settings;
    };
    let op = mobj.get("operation").and_then(Value::as_str).unwrap_or("");
    let Some(instance_id) = mobj.get("instanceId").and_then(Value::as_str) else {
        return settings;
    };
    let Some(root) = settings.as_object_mut() else {
        return settings;
    };
    let mut providers = root
        .get("providerInstances")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    if op == "upsert" || op == "create" {
        if let Some(instance) = mobj.get("instance") {
            providers.insert(instance_id.to_string(), instance.clone());
            root.insert("providerInstances".to_string(), Value::Object(providers));
        }
        return settings;
    }

    let removed_driver = providers
        .get(instance_id)
        .and_then(|v| v.get("driver"))
        .and_then(Value::as_str)
        .map(str::to_string);
    providers.remove(instance_id);
    root.insert("providerInstances".to_string(), Value::Object(providers));

    if let Some(driver) = removed_driver {
        if instance_id != driver {
            if let Some(Value::Object(overrides)) = root.get_mut("projectSettingsOverrides") {
                for entry in overrides.values_mut() {
                    if let Some(eobj) = entry.as_object_mut() {
                        if let Some(Value::Object(pinst)) = eobj.get_mut("providerInstances") {
                            pinst.remove(instance_id);
                        }
                    }
                }
            }
        }
    }
    settings
}

pub struct SettingsManager {
    settings_path: PathBuf,
    write_lock: Mutex<()>,
    current: std::sync::RwLock<Value>,
    pub changes_tx: broadcast::Sender<Value>,
}

impl SettingsManager {
    pub fn load(settings_path: PathBuf) -> Result<Arc<Self>, String> {
        let initial = read_settings_file(&settings_path)?;
        let (changes_tx, _) = broadcast::channel(64);
        Ok(Arc::new(Self {
            settings_path,
            write_lock: Mutex::new(()),
            current: std::sync::RwLock::new(initial),
            changes_tx,
        }))
    }

    pub fn get_settings(&self) -> Value {
        self.current
            .read()
            .expect("settings lock")
            .clone()
    }

    pub fn get_redacted_settings(&self, secret_references: bool) -> Value {
        let cur = self.get_settings();
        redact_server_settings_for_client(&cur, secret_references)
    }

    pub fn environment_name_override(&self) -> Option<String> {
        let guard = self.current.read().expect("settings lock");
        guard
            .get("environmentName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }

    pub fn path(&self) -> &Path {
        &self.settings_path
    }

    pub async fn update_settings(
        &self,
        patch: &Value,
        provider_instance_mutation: Option<&Value>,
    ) -> Result<Value, String> {
        let _guard = self.write_lock.lock().await;
        let current = read_settings_file(&self.settings_path).unwrap_or_else(|_| self.get_settings());
        let mut next = apply_server_settings_patch(&current, patch);
        if let Some(mutation) = provider_instance_mutation {
            next = apply_provider_instance_mutation(next, mutation);
        }
        next = normalize_settings(next);
        write_json_atomically(&self.settings_path, &next)?;
        {
            let mut w = self.current.write().expect("settings write lock");
            *w = next.clone();
        }
        let redacted = redact_server_settings_for_client(&next, true);
        let _ = self.changes_tx.send(redacted);
        Ok(next)
    }
}

fn read_settings_file(path: &Path) -> Result<Value, String> {
    if !path.exists() {
        return Ok(normalize_settings(default_server_settings().clone()));
    }
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("Failed to read settings {}: {e}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(normalize_settings(default_server_settings().clone()));
    }
    let stripped = strip_lenient_json(&raw);
    let parsed: Value = serde_json::from_str(&stripped)
        .map_err(|e| format!("Invalid settings JSON in {}: {e}", path.display()))?;
    Ok(normalize_settings(parsed))
}

pub fn write_json_atomically(path: &Path, value: &Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let pretty = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    let content = format!("{pretty}\n");
    let tmp = path.with_extension(format!(
        "tmp.{}",
        uuid::Uuid::new_v4().as_simple()
    ));
    std::fs::write(&tmp, content.as_bytes()).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("rename {}: {e}", path.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_digest_matches_typescript_exact_settings_digest() {
        assert_eq!(server_settings_defaults_digest(), "2bd44d3be6f0d002");
    }

    #[test]
    fn patch_sparse_redaction_and_restore_roundtrip() {
        let base = normalize_settings(default_server_settings().clone());
        let patched = apply_server_settings_patch(
            &base,
            &json!({
                "environmentName": "My Box",
                "cloudSpeechCredentials": { "openai": "sk-secret-123" },
                "projectSettingsOverrides": {
                    "proj-1": { "enableAgentBrowserAccess": false }
                }
            }),
        );
        assert_eq!(patched["environmentName"], json!("My Box"));
        assert_eq!(
            patched["projectAgentBrowserAccessOverrides"]["proj-1"],
            json!(false)
        );

        let sparse = encode_sparse_server_settings(&patched);
        assert!(sparse.get("defaultRuntimeMode").is_none());
        assert_eq!(sparse["environmentName"], json!("My Box"));

        let diff = diff_server_settings_wire(&base, &patched);
        assert_eq!(diff["set"]["environmentName"], json!("My Box"));

        let redacted = redact_server_settings_for_client(&patched, true);
        assert_eq!(
            redacted["cloudSpeechCredentials"]["openai"],
            json!(SECRET_REDACTED)
        );
        assert_eq!(redacted["cloudSpeechCredentials"]["xai"], json!(""));

        // Updating another field while client sends SECRET_REDACTED preserves stored secret
        let after = apply_server_settings_patch(
            &patched,
            &json!({
                "environmentName": "New Box",
                "cloudSpeechCredentials": { "openai": SECRET_REDACTED }
            }),
        );
        assert_eq!(after["cloudSpeechCredentials"]["openai"], json!("sk-secret-123"));
    }
}
