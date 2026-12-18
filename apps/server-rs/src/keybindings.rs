//! Keybinding defaults, shortcut/when-expression parser and compiler, digest
//! computation, and atomic `keybindings.json` persistence matching
//! `apps/server/src/keybindings.ts` and `packages/shared/src/keybindings.ts`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use serde_json::{json, Value};
use tokio::sync::{broadcast, Mutex};

use crate::settings::{canonical_json_digest, strip_lenient_json, write_json_atomically};

pub const MAX_KEYBINDINGS_COUNT: usize = 256;
pub const MAX_WHEN_EXPRESSION_DEPTH: usize = 64;
pub const MAX_KEYBINDING_VALUE_LENGTH: usize = 64;
pub const MAX_KEYBINDING_WHEN_LENGTH: usize = 256;

fn build_default_keybindings() -> Vec<Value> {
    let mut rules: Vec<Value> = vec![
        json!({ "key": "mod+b", "command": "sidebar.toggle" }),
        json!({ "key": "f6", "command": "workspace.focusNext" }),
        json!({ "key": "shift+f6", "command": "workspace.focusPrevious" }),
        json!({ "key": "mod+f6", "command": "workspace.focusNext" }),
        json!({ "key": "mod+shift+f6", "command": "workspace.focusPrevious" }),
        json!({ "key": "mod+[", "command": "navigation.back", "when": "!terminalFocus" }),
        json!({ "key": "mod+]", "command": "navigation.forward", "when": "!terminalFocus" }),
        json!({ "key": "mod+j", "command": "terminal.toggle" }),
        json!({ "key": "mod+alt+b", "command": "rightPanel.toggle" }),
        json!({ "key": "mod+alt+e", "command": "rightPanel.toggleMaximized" }),
        json!({ "key": "mod+shift+b", "command": "threadPanel.toggle", "when": "!terminalFocus" }),
        json!({ "key": "mod+t", "command": "rightPanel.new", "when": "rightPanelOpen && !terminalFocus" }),
        json!({ "key": "mod+d", "command": "terminal.split", "when": "terminalFocus" }),
        json!({ "key": "mod+shift+d", "command": "terminal.splitVertical", "when": "terminalFocus" }),
        json!({ "key": "mod+shift+d", "command": "composer.dictation", "when": "!terminalFocus" }),
        json!({ "key": "mod+n", "command": "terminal.new", "when": "terminalFocus" }),
        json!({ "key": "mod+w", "command": "terminal.close", "when": "terminalFocus" }),
        json!({ "key": "ctrl+alt+[", "command": "terminal.previous", "when": "terminalFocus && !isMac" }),
        json!({ "key": "ctrl+alt+]", "command": "terminal.next", "when": "terminalFocus && !isMac" }),
        json!({ "key": "mod+w", "command": "rightPanel.close", "when": "!terminalFocus" }),
        json!({ "key": "mod+shift+t", "command": "view.reopenClosed" }),
        json!({ "key": "mod+d", "command": "diff.toggle", "when": "!terminalFocus" }),
        json!({ "key": "mod+shift+j", "command": "preview.toggle" }),
        json!({ "key": "mod+r", "command": "preview.refresh", "when": "previewFocus" }),
        json!({ "key": "mod+l", "command": "preview.focusUrl", "when": "previewFocus" }),
        json!({ "key": "mod+=", "command": "preview.zoomIn", "when": "previewFocus" }),
        json!({ "key": "mod++", "command": "preview.zoomIn", "when": "previewFocus" }),
        json!({ "key": "mod+-", "command": "preview.zoomOut", "when": "previewFocus" }),
        json!({ "key": "mod+0", "command": "preview.resetZoom", "when": "previewFocus" }),
        json!({ "key": "mod+f", "command": "preview.find", "when": "previewFocus" }),
        json!({ "key": "mod+k", "command": "commandPalette.toggle", "when": "!terminalFocus" }),
        json!({ "key": "mod+p", "command": "filePicker.toggle", "when": "!terminalFocus" }),
        json!({ "key": "mod+shift+f", "command": "projectSearch.toggle", "when": "!terminalFocus" }),
        json!({ "key": "mod+u", "command": "usage.open", "when": "!terminalFocus" }),
        json!({ "key": "mod+alt+a", "command": "theme.select", "when": "!terminalFocus" }),
        json!({ "key": "mod+alt+shift+a", "command": "appearance.cycle", "when": "!terminalFocus" }),
        json!({ "key": "mod+alt+shift+t", "command": "themeEditor.toggle" }),
        json!({ "key": "mod+s", "command": "composer.stash", "when": "!terminalFocus" }),
        json!({
            "key": "escape",
            "command": "thread.stop",
            "when": "!terminalFocus && !previewFocus && (!editableFocus || (composerFocus && composerEmpty))"
        }),
        json!({ "key": "mod+shift+enter", "command": "thread.steerQueuedMessage", "when": "!terminalFocus" }),
        json!({ "key": "alt+arrowup", "command": "thread.editQueuedMessage", "when": "composerFocus" }),
        json!({ "key": "mod+enter", "command": "composer.sendAlternate", "when": "composerFocus && turnRunning" }),
        json!({ "key": "mod+enter", "command": "composer.sendBackground", "when": "composerFocus && draftThreadRoute" }),
        json!({ "key": "mod+alt+enter", "command": "composer.sendBackground", "when": "composerFocus && draftThreadRoute" }),
        json!({ "key": "mod+alt+enter", "command": "composer.sendAndNewThread", "when": "composerFocus && !draftThreadRoute" }),
        json!({ "key": "mod+enter", "command": "composer.sendAndNextThread", "when": "composerFocus && !draftThreadRoute && !turnRunning" }),
        json!({
            "key": "ctrl+enter",
            "command": "thread.steerQueuedMessage",
            "when": "!terminalFocus && (!editableFocus || composerFocus) && (isMac || !composerFocus || composerEmpty)"
        }),
        json!({ "key": "mod+n", "command": "chat.new", "when": "!terminalFocus" }),
        json!({ "key": "mod+shift+o", "command": "chat.new", "when": "!terminalFocus" }),
        json!({ "key": "mod+shift+n", "command": "chat.newLocal", "when": "!terminalFocus" }),
        json!({ "key": "mod+alt+n", "command": "chat.newWithoutProject", "when": "!terminalFocus" }),
        json!({ "key": "mod+f", "command": "chat.find", "when": "!terminalFocus && !previewFocus" }),
        json!({ "key": "mod+shift+m", "command": "modelPicker.toggle", "when": "!terminalFocus" }),
        json!({ "key": "mod+shift+h", "command": "composer.host", "when": "!terminalFocus" }),
        json!({ "key": "mod+shift+e", "command": "composer.effort", "when": "!terminalFocus" }),
        json!({
            "key": "ctrl+shift+,",
            "command": "composer.decreaseEffort",
            "when": "!terminalFocus && !previewFocus && (!editableFocus || composerFocus)"
        }),
        json!({
            "key": "ctrl+shift+.",
            "command": "composer.increaseEffort",
            "when": "!terminalFocus && !previewFocus && (!editableFocus || composerFocus)"
        }),
        json!({ "key": "mod+shift+a", "command": "composer.mode", "when": "!terminalFocus" }),
        json!({ "key": "mod+shift+x", "command": "composer.workspace", "when": "!terminalFocus" }),
        json!({ "key": "mod+shift+g", "command": "composer.branch", "when": "!terminalFocus" }),
        json!({ "key": "mod+shift+l", "command": "composer.previousWorktree", "when": "!terminalFocus" }),
        json!({ "key": "mod+shift+k", "command": "pullRequest.copyNumber", "when": "!terminalFocus" }),
        json!({ "key": "mod+shift+arrowup", "command": "modelPicker.previousProvider", "when": "modelPickerOpen" }),
        json!({ "key": "mod+shift+arrowdown", "command": "modelPicker.nextProvider", "when": "modelPickerOpen" }),
        json!({ "key": "mod+o", "command": "editor.openFavorite" }),
        json!({ "key": "mod+shift+[", "command": "thread.previous" }),
        json!({ "key": "mod+shift+]", "command": "thread.next" }),
        json!({ "key": "cmd+shift+[", "command": "terminal.previous", "when": "terminalFocus && isMac" }),
        json!({ "key": "cmd+shift+]", "command": "terminal.next", "when": "terminalFocus && isMac" }),
        json!({ "key": "ctrl+tab", "command": "thread.recent.next", "when": "isDesktop" }),
        json!({ "key": "ctrl+shift+tab", "command": "thread.recent.previous", "when": "isDesktop" }),
        json!({ "key": "mod+shift+c", "command": "thread.copyReference", "when": "!terminalFocus" }),
        json!({ "key": "mod+shift+s", "command": "thread.settle", "when": "!terminalFocus" }),
        json!({ "key": "mod+shift+p", "command": "thread.pin", "when": "!terminalFocus" }),
        json!({ "key": "mod+z", "command": "thread.undo", "when": "!terminalFocus && !editableFocus" }),
    ];
    for idx in 1..=9 {
        rules.push(json!({
            "key": format!("mod+{idx}"),
            "command": format!("thread.jump.{idx}"),
            "when": "!modelPickerOpen && isDesktop",
        }));
    }
    for idx in 1..=9 {
        rules.push(json!({
            "key": format!("mod+{idx}"),
            "command": format!("modelPicker.jump.{idx}"),
            "when": "modelPickerOpen && isDesktop",
        }));
    }
    rules.extend([
        json!({ "key": "c", "command": "usage.cost", "when": "usagePageOpen" }),
        json!({ "key": "t", "command": "usage.tokens", "when": "usagePageOpen" }),
        json!({ "key": "l", "command": "usage.limits", "when": "usagePageOpen" }),
        json!({ "key": "mod+shift+1", "command": "usage.period.day", "when": "usagePageOpen" }),
        json!({ "key": "mod+shift+2", "command": "usage.period.week", "when": "usagePageOpen" }),
        json!({ "key": "mod+shift+3", "command": "usage.period.month", "when": "usagePageOpen && !isMac" }),
        json!({ "key": "mod+shift+4", "command": "usage.period.quarter", "when": "usagePageOpen && !isMac" }),
        json!({ "key": "mod+alt+3", "command": "usage.period.month", "when": "usagePageOpen && isMac" }),
        json!({ "key": "mod+alt+4", "command": "usage.period.quarter", "when": "usagePageOpen && isMac" }),
    ]);
    rules
}

pub fn default_keybindings() -> &'static Vec<Value> {
    static RULES: OnceLock<Vec<Value>> = OnceLock::new();
    RULES.get_or_init(build_default_keybindings)
}

pub fn is_valid_keybinding_command(cmd: &str) -> bool {
    if matches!(
        cmd,
        "workspace.focusNext"
            | "workspace.focusPrevious"
            | "sidebar.toggle"
            | "navigation.back"
            | "navigation.forward"
            | "terminal.toggle"
            | "terminal.split"
            | "terminal.splitVertical"
            | "terminal.new"
            | "terminal.close"
            | "terminal.previous"
            | "terminal.next"
            | "rightPanel.toggle"
            | "rightPanel.new"
            | "threadPanel.toggle"
            | "rightPanel.toggleMaximized"
            | "rightPanel.close"
            | "view.reopenClosed"
            | "pullRequest.copyNumber"
            | "diff.toggle"
            | "preview.toggle"
            | "preview.refresh"
            | "preview.focusUrl"
            | "preview.zoomIn"
            | "preview.zoomOut"
            | "preview.resetZoom"
            | "preview.find"
            | "commandPalette.toggle"
            | "filePicker.toggle"
            | "projectSearch.toggle"
            | "usage.open"
            | "theme.select"
            | "appearance.cycle"
            | "themeEditor.toggle"
            | "composer.stash"
            | "composer.sendAlternate"
            | "composer.sendBackground"
            | "composer.sendAndNewThread"
            | "composer.sendAndNextThread"
            | "composer.dictation"
            | "composer.host"
            | "composer.cycleHost"
            | "composer.effort"
            | "composer.increaseEffort"
            | "composer.decreaseEffort"
            | "composer.mode"
            | "composer.workspace"
            | "composer.previousWorktree"
            | "composer.branch"
            | "chat.new"
            | "chat.newLocal"
            | "chat.newWithoutProject"
            | "chat.find"
            | "chat.citeSelection"
            | "editor.openFavorite"
            | "usage.cost"
            | "usage.tokens"
            | "usage.limits"
            | "usage.period.day"
            | "usage.period.week"
            | "usage.period.month"
            | "usage.period.quarter"
            | "modelPicker.toggle"
            | "modelPicker.previousProvider"
            | "modelPicker.nextProvider"
            | "thread.stop"
            | "thread.steerQueuedMessage"
            | "thread.editQueuedMessage"
            | "thread.previous"
            | "thread.next"
            | "thread.previousTurn"
            | "thread.nextTurn"
            | "thread.recent.next"
            | "thread.recent.previous"
            | "thread.copyReference"
            | "thread.toggleRead"
            | "thread.settle"
            | "thread.pin"
            | "thread.popout"
            | "thread.regenerateTitle"
            | "thread.undo"
    ) {
        return true;
    }
    if let Some(rest) = cmd.strip_prefix("thread.jump.") {
        return matches!(rest, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9");
    }
    if let Some(rest) = cmd.strip_prefix("modelPicker.jump.") {
        return matches!(rest, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9");
    }
    if let Some(inner) = cmd.strip_prefix("script.").and_then(|s| s.strip_suffix(".run")) {
        return !inner.is_empty()
            && inner.len() <= 24
            && inner
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && inner
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    }
    false
}

fn normalize_key_token(token: &str) -> String {
    match token {
        "space" => " ".to_string(),
        "esc" => "escape".to_string(),
        other => other.to_string(),
    }
}

pub fn parse_keybinding_shortcut(value: &str) -> Option<Value> {
    let lower = value.to_lowercase();
    let mut tokens: Vec<&str> = lower.split('+').map(str::trim).collect();
    let mut trailing_empty = 0;
    while tokens.last() == Some(&"") {
        trailing_empty += 1;
        tokens.pop();
    }
    if trailing_empty == 2 {
        tokens.push("+");
    } else if trailing_empty != 0 {
        return None;
    }
    if tokens.is_empty() || tokens.iter().any(|t| t.is_empty()) {
        return None;
    }

    let mut key: Option<String> = None;
    let mut meta = false;
    let mut ctrl = false;
    let mut shift = false;
    let mut alt = false;
    let mut mod_k = false;

    for token in tokens {
        match token {
            "cmd" | "meta" => meta = true,
            "ctrl" | "control" => ctrl = true,
            "shift" => shift = true,
            "alt" | "option" => alt = true,
            "mod" => mod_k = true,
            other => {
                if key.is_some() || other.chars().any(char::is_whitespace) {
                    return None;
                }
                key = Some(normalize_key_token(other));
            }
        }
    }

    let key = key?;
    Some(json!({
        "key": key,
        "metaKey": meta,
        "ctrlKey": ctrl,
        "shiftKey": shift,
        "altKey": alt,
        "modKey": mod_k,
    }))
}

#[derive(Debug, Clone)]
enum WhenToken {
    Identifier(String),
    Not,
    And,
    Or,
    LParen,
    RParen,
}

fn tokenize_when(expr: &str) -> Option<Vec<WhenToken>> {
    let mut tokens = Vec::new();
    let mut idx = 0;
    let bytes = expr.as_bytes();
    while idx < bytes.len() {
        let ch = expr[idx..].chars().next()?;
        if ch.is_whitespace() {
            idx += ch.len_utf8();
            continue;
        }
        if expr[idx..].starts_with("&&") {
            tokens.push(WhenToken::And);
            idx += 2;
            continue;
        }
        if expr[idx..].starts_with("||") {
            tokens.push(WhenToken::Or);
            idx += 2;
            continue;
        }
        match ch {
            '!' => {
                tokens.push(WhenToken::Not);
                idx += 1;
            }
            '(' => {
                tokens.push(WhenToken::LParen);
                idx += 1;
            }
            ')' => {
                tokens.push(WhenToken::RParen);
                idx += 1;
            }
            _ => {
                let start = idx;
                while idx < bytes.len() {
                    let b = bytes[idx];
                    if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-') {
                        idx += 1;
                    } else {
                        break;
                    }
                }
                if idx == start {
                    return None;
                }
                tokens.push(WhenToken::Identifier(expr[start..idx].to_string()));
            }
        }
    }
    Some(tokens)
}

fn parse_when_primary(tokens: &[WhenToken], idx: &mut usize, depth: usize) -> Option<Value> {
    if depth > MAX_WHEN_EXPRESSION_DEPTH {
        return None;
    }
    match tokens.get(*idx)? {
        WhenToken::Identifier(name) => {
            *idx += 1;
            Some(json!({ "type": "identifier", "name": name }))
        }
        WhenToken::LParen => {
            *idx += 1;
            let expr = parse_when_or(tokens, idx, depth + 1)?;
            if !matches!(tokens.get(*idx), Some(WhenToken::RParen)) {
                return None;
            }
            *idx += 1;
            Some(expr)
        }
        _ => None,
    }
}

fn parse_when_unary(tokens: &[WhenToken], idx: &mut usize, depth: usize) -> Option<Value> {
    let mut not_count = 0usize;
    while matches!(tokens.get(*idx), Some(WhenToken::Not)) {
        *idx += 1;
        not_count += 1;
        if not_count > MAX_WHEN_EXPRESSION_DEPTH {
            return None;
        }
    }
    let mut node = parse_when_primary(tokens, idx, depth)?;
    while not_count > 0 {
        node = json!({ "type": "not", "node": node });
        not_count -= 1;
    }
    Some(node)
}

fn parse_when_and(tokens: &[WhenToken], idx: &mut usize, depth: usize) -> Option<Value> {
    let mut left = parse_when_unary(tokens, idx, depth)?;
    while matches!(tokens.get(*idx), Some(WhenToken::And)) {
        *idx += 1;
        let right = parse_when_unary(tokens, idx, depth)?;
        left = json!({ "type": "and", "left": left, "right": right });
    }
    Some(left)
}

fn parse_when_or(tokens: &[WhenToken], idx: &mut usize, depth: usize) -> Option<Value> {
    let mut left = parse_when_and(tokens, idx, depth)?;
    while matches!(tokens.get(*idx), Some(WhenToken::Or)) {
        *idx += 1;
        let right = parse_when_and(tokens, idx, depth)?;
        left = json!({ "type": "or", "left": left, "right": right });
    }
    Some(left)
}

pub fn parse_keybinding_when_expression(expr: &str) -> Option<Value> {
    let tokens = tokenize_when(expr)?;
    let mut idx = 0;
    let ast = parse_when_or(&tokens, &mut idx, 0)?;
    if idx != tokens.len() {
        return None;
    }
    Some(ast)
}

pub fn compile_resolved_keybinding_rule(rule: &Value) -> Option<Value> {
    let obj = rule.as_object()?;
    let key = obj.get("key")?.as_str()?.trim();
    if key.is_empty() || key.len() > MAX_KEYBINDING_VALUE_LENGTH {
        return None;
    }
    let command = obj.get("command")?.as_str()?.trim();
    if !is_valid_keybinding_command(command) {
        return None;
    }
    let shortcut = parse_keybinding_shortcut(key)?;
    if let Some(when_val) = obj.get("when") {
        let when_str = when_val.as_str()?.trim();
        if when_str.is_empty() || when_str.len() > MAX_KEYBINDING_WHEN_LENGTH {
            return None;
        }
        let when_ast = parse_keybinding_when_expression(when_str)?;
        Some(json!({
            "command": command,
            "shortcut": shortcut,
            "whenAst": when_ast,
        }))
    } else {
        Some(json!({
            "command": command,
            "shortcut": shortcut,
        }))
    }
}

pub fn compile_resolved_keybindings_config(rules: &[Value]) -> Vec<Value> {
    let mut compiled: Vec<Value> = rules
        .iter()
        .filter_map(compile_resolved_keybinding_rule)
        .collect();
    if compiled.len() > MAX_KEYBINDINGS_COUNT {
        let drain_count = compiled.len() - MAX_KEYBINDINGS_COUNT;
        compiled.drain(0..drain_count);
    }
    compiled
}

pub fn default_resolved_keybindings() -> &'static Vec<Value> {
    static RESOLVED: OnceLock<Vec<Value>> = OnceLock::new();
    RESOLVED.get_or_init(|| compile_resolved_keybindings_config(default_keybindings()))
}

pub fn keybindings_defaults_digest() -> &'static str {
    static DIGEST: OnceLock<String> = OnceLock::new();
    DIGEST.get_or_init(|| {
        canonical_json_digest(&json!({
            "maxCount": MAX_KEYBINDINGS_COUNT,
            "defaults": default_resolved_keybindings(),
        }))
    })
}

fn encode_shortcut(shortcut: &Value) -> Option<String> {
    let obj = shortcut.as_object()?;
    let mut mods = Vec::new();
    if obj.get("modKey").and_then(Value::as_bool) == Some(true) {
        mods.push("mod");
    }
    if obj.get("metaKey").and_then(Value::as_bool) == Some(true) {
        mods.push("meta");
    }
    if obj.get("ctrlKey").and_then(Value::as_bool) == Some(true) {
        mods.push("ctrl");
    }
    if obj.get("altKey").and_then(Value::as_bool) == Some(true) {
        mods.push("alt");
    }
    if obj.get("shiftKey").and_then(Value::as_bool) == Some(true) {
        mods.push("shift");
    }
    let key = obj.get("key")?.as_str()?;
    if key.is_empty() || (key != "+" && key.contains('+')) {
        return None;
    }
    let rendered = if key == " " { "space" } else { key };
    mods.push(rendered);
    Some(mods.join("+"))
}

fn encode_when_ast(ast: &Value) -> String {
    let Some(obj) = ast.as_object() else {
        return String::new();
    };
    match obj.get("type").and_then(Value::as_str).unwrap_or("") {
        "identifier" => obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        "not" => obj
            .get("node")
            .map(|n| format!("!({})", encode_when_ast(n)))
            .unwrap_or_default(),
        "and" => match (obj.get("left"), obj.get("right")) {
            (Some(l), Some(r)) => format!("({} && {})", encode_when_ast(l), encode_when_ast(r)),
            _ => String::new(),
        },
        "or" => match (obj.get("left"), obj.get("right")) {
            (Some(l), Some(r)) => format!("({} || {})", encode_when_ast(l), encode_when_ast(r)),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

fn rule_identity(rule: &Value) -> String {
    let command = rule.get("command").and_then(Value::as_str).unwrap_or("");
    let key_str = rule.get("key").and_then(Value::as_str).unwrap_or("");
    let key = parse_keybinding_shortcut(key_str)
        .and_then(|s| encode_shortcut(&s))
        .unwrap_or_else(|| key_str.to_string());
    if let Some(when_str) = rule.get("when").and_then(Value::as_str) {
        let when_norm = parse_keybinding_when_expression(when_str)
            .map(|ast| encode_when_ast(&ast))
            .unwrap_or_else(|| when_str.to_string());
        json!([command, key, when_norm]).to_string()
    } else {
        json!([command, key, Value::Null]).to_string()
    }
}

fn shortcut_context_identity(rule: &Value) -> Option<String> {
    let key_str = rule.get("key").and_then(Value::as_str)?;
    let parsed = parse_keybinding_shortcut(key_str)?;
    let encoded = encode_shortcut(&parsed)?;
    match rule.get("when").and_then(Value::as_str) {
        None => Some(format!("{encoded}\0")),
        Some(w) => {
            let norm = parse_keybinding_when_expression(w)
                .map(|ast| encode_when_ast(&ast))
                .unwrap_or_else(|| w.to_string());
            Some(format!("{encoded}\0{norm}"))
        }
    }
}

pub fn merge_with_default_keybindings(custom: &[Value]) -> Vec<Value> {
    let defaults = default_resolved_keybindings();
    if custom.is_empty() {
        return defaults.clone();
    }
    let overridden: BTreeSet<&str> = custom
        .iter()
        .filter_map(|b| b.get("command").and_then(Value::as_str))
        .collect();
    let mut merged: Vec<Value> = defaults
        .iter()
        .filter(|b| {
            b.get("command")
                .and_then(Value::as_str)
                .is_none_or(|cmd| !overridden.contains(cmd))
        })
        .cloned()
        .collect();
    merged.extend(custom.iter().cloned());
    if merged.len() > MAX_KEYBINDINGS_COUNT {
        let drain_count = merged.len() - MAX_KEYBINDINGS_COUNT;
        merged.drain(0..drain_count);
    }
    merged
}

fn group_by_command(rules: &[Value]) -> BTreeMap<String, Vec<Value>> {
    let mut grouped: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for b in rules {
        if let Some(cmd) = b.get("command").and_then(Value::as_str) {
            grouped.entry(cmd.to_string()).or_default().push(b.clone());
        }
    }
    grouped
}

fn group_by_shortcut_modifiers(
    rules: &[Value],
    is_mac: bool,
    composer_requires_modifier: bool,
) -> BTreeMap<String, Vec<Value>> {
    let mut grouped: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for b in rules {
        let Some(shortcut) = b.get("shortcut") else {
            continue;
        };
        let cmd = b.get("command").and_then(Value::as_str).unwrap_or("");
        let mod_k = shortcut.get("modKey").and_then(Value::as_bool) == Some(true);
        let mut meta = shortcut.get("metaKey").and_then(Value::as_bool) == Some(true);
        let mut ctrl = shortcut.get("ctrlKey").and_then(Value::as_bool) == Some(true);
        let alt = shortcut.get("altKey").and_then(Value::as_bool) == Some(true);
        let mut shift = shortcut.get("shiftKey").and_then(Value::as_bool) == Some(true);
        let key = shortcut.get("key").and_then(Value::as_str).unwrap_or("");
        if composer_requires_modifier
            && matches!(
                cmd,
                "composer.sendAlternate" | "composer.sendBackground" | "composer.sendAndNextThread"
            )
            && key == "enter"
            && mod_k
            && !meta
            && !ctrl
            && !alt
            && !shift
        {
            shift = true;
        }
        if mod_k {
            if is_mac {
                meta = true;
            } else {
                ctrl = true;
            }
        }
        let mods_key = format!(
            "{}:{}:{}:{}:{}",
            key, meta as u8, ctrl as u8, shift as u8, alt as u8
        );
        grouped.entry(mods_key).or_default().push(b.clone());
    }
    grouped
}

/// Strips commands matching `DEFAULT_RESOLVED_KEYBINDINGS`; returns `(rules, overrides_only)`.
pub fn extract_keybinding_overrides(resolved: &[Value]) -> (Vec<Value>, bool) {
    let defaults = default_resolved_keybindings();
    let defaults_by_cmd = group_by_command(defaults);
    let resolved_by_cmd = group_by_command(resolved);
    let mut overridden = BTreeSet::new();
    for (cmd, bindings) in &resolved_by_cmd {
        if defaults_by_cmd.get(cmd) != Some(bindings) {
            overridden.insert(cmd.clone());
        }
    }
    if overridden.is_empty() && resolved == defaults.as_slice() {
        return (Vec::new(), true);
    }
    let overrides: Vec<Value> = resolved
        .iter()
        .filter(|b| {
            b.get("command")
                .and_then(Value::as_str)
                .is_some_and(|c| overridden.contains(c))
        })
        .cloned()
        .collect();
    if overrides.len() >= resolved.len() {
        return (resolved.to_vec(), false);
    }
    let merged = merge_with_default_keybindings(&overrides);
    if merged.len() == resolved.len()
        && group_by_command(&merged) == resolved_by_cmd
        && group_by_shortcut_modifiers(&merged, true, false)
            == group_by_shortcut_modifiers(resolved, true, false)
        && group_by_shortcut_modifiers(&merged, true, true)
            == group_by_shortcut_modifiers(resolved, true, true)
        && group_by_shortcut_modifiers(&merged, false, false)
            == group_by_shortcut_modifiers(resolved, false, false)
        && group_by_shortcut_modifiers(&merged, false, true)
            == group_by_shortcut_modifiers(resolved, false, true)
    {
        (overrides, true)
    } else {
        (resolved.to_vec(), false)
    }
}

pub fn compact_keybindings_result(
    state: &KeybindingsState,
    overrides_only: bool,
    digest: Option<&str>,
) -> Value {
    if !overrides_only || digest != Some(keybindings_defaults_digest()) {
        return json!({
            "keybindings": state.keybindings,
            "issues": state.issues,
        });
    }
    let (rules, compacted) = extract_keybinding_overrides(&state.keybindings);
    if compacted {
        json!({
            "keybindings": rules,
            "issues": state.issues,
            "overridesOnly": true,
        })
    } else {
        json!({
            "keybindings": state.keybindings,
            "issues": state.issues,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct KeybindingsState {
    pub keybindings: Vec<Value>,
    pub issues: Vec<Value>,
}

pub struct KeybindingsManager {
    config_path: PathBuf,
    write_lock: Mutex<()>,
    current: std::sync::RwLock<KeybindingsState>,
    pub changes_tx: broadcast::Sender<KeybindingsState>,
}

impl KeybindingsManager {
    pub fn load(config_path: PathBuf) -> Arc<Self> {
        let state = read_keybindings_state(&config_path);
        let (changes_tx, _) = broadcast::channel(64);
        Arc::new(Self {
            config_path,
            write_lock: Mutex::new(()),
            current: std::sync::RwLock::new(state),
            changes_tx,
        })
    }

    pub fn snapshot(&self) -> KeybindingsState {
        self.current.read().expect("keybindings lock").clone()
    }

    pub async fn upsert_rule(&self, input: &Value) -> Result<KeybindingsState, String> {
        let _guard = self.write_lock.lock().await;
        let rule = rule_from_input(input).ok_or_else(|| "Invalid keybinding rule.".to_string())?;
        if compile_resolved_keybinding_rule(&rule).is_none() {
            return Err("Invalid keybinding rule.".to_string());
        }
        let replace_target = input.get("replace").and_then(rule_from_input);
        let mut custom = read_custom_rules_for_write(&self.config_path)?;
        let rule_id = rule_identity(&rule);
        let replace_id = replace_target.as_ref().map(rule_identity);

        custom.retain(|existing| {
            let existing_id = rule_identity(existing);
            if existing_id == rule_id || replace_id.as_deref() == Some(existing_id.as_str()) {
                return false;
            }
            if let (Some(a), Some(b)) = (
                shortcut_context_identity(existing),
                shortcut_context_identity(&rule),
            ) {
                if a == b {
                    return false;
                }
            }
            true
        });
        custom.push(rule);
        if custom.len() > MAX_KEYBINDINGS_COUNT {
            let drain = custom.len() - MAX_KEYBINDINGS_COUNT;
            custom.drain(0..drain);
        }
        self.persist_custom_rules(&custom)
    }

    pub async fn remove_rule(&self, input: &Value) -> Result<KeybindingsState, String> {
        let _guard = self.write_lock.lock().await;
        let rule = rule_from_input(input).ok_or_else(|| "Invalid keybinding rule.".to_string())?;
        let target_id = rule_identity(&rule);
        let mut custom = read_custom_rules_for_write(&self.config_path)?;
        custom.retain(|existing| rule_identity(existing) != target_id);
        self.persist_custom_rules(&custom)
    }

    fn persist_custom_rules(&self, custom: &[Value]) -> Result<KeybindingsState, String> {
        write_json_atomically(&self.config_path, &Value::Array(custom.to_vec()))?;
        let next = KeybindingsState {
            keybindings: compile_resolved_keybindings_config(custom).pipe_merge_with_defaults(),
            issues: Vec::new(),
        };
        {
            let mut w = self.current.write().expect("keybindings write lock");
            *w = next.clone();
        }
        let _ = self.changes_tx.send(next.clone());
        Ok(next)
    }
}

trait MergeDefaults {
    fn pipe_merge_with_defaults(self) -> Vec<Value>;
}

impl MergeDefaults for Vec<Value> {
    fn pipe_merge_with_defaults(self) -> Vec<Value> {
        merge_with_default_keybindings(&self)
    }
}

fn rule_from_input(val: &Value) -> Option<Value> {
    let obj = val.as_object()?;
    let key = obj.get("key")?.as_str()?.trim();
    let command = obj.get("command")?.as_str()?.trim();
    if key.is_empty() || !is_valid_keybinding_command(command) {
        return None;
    }
    if let Some(when_val) = obj.get("when") {
        let w = when_val.as_str()?.trim();
        if !w.is_empty() {
            return Some(json!({ "key": key, "command": command, "when": w }));
        }
    }
    Some(json!({ "key": key, "command": command }))
}

fn read_custom_rules_for_write(path: &Path) -> Result<Vec<Value>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let stripped = strip_lenient_json(&raw);
    let arr: Vec<Value> = serde_json::from_str(&stripped)
        .map_err(|e| format!("Invalid keybindings config JSON: {e}"))?;
    Ok(arr
        .into_iter()
        .filter(|entry| compile_resolved_keybinding_rule(entry).is_some())
        .collect())
}

fn read_keybindings_state(path: &Path) -> KeybindingsState {
    if !path.exists() {
        return KeybindingsState {
            keybindings: default_resolved_keybindings().clone(),
            issues: Vec::new(),
        };
    }
    let raw = match std::fs::read_to_string(path) {
        Ok(r) => r,
        Err(e) => {
            return KeybindingsState {
                keybindings: default_resolved_keybindings().clone(),
                issues: vec![json!({
                    "kind": "keybindings.malformed-config",
                    "message": format!("Unable to read keybindings config: {e}"),
                })],
            };
        }
    };
    if raw.trim().is_empty() {
        return KeybindingsState {
            keybindings: default_resolved_keybindings().clone(),
            issues: Vec::new(),
        };
    }
    let stripped = strip_lenient_json(&raw);
    let entries: Vec<Value> = match serde_json::from_str(&stripped) {
        Ok(v) => v,
        Err(e) => {
            return KeybindingsState {
                keybindings: default_resolved_keybindings().clone(),
                issues: vec![json!({
                    "kind": "keybindings.malformed-config",
                    "message": format!("Unable to parse keybindings JSON: {e}"),
                })],
            };
        }
    };
    let mut compiled = Vec::new();
    let mut issues = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        if let Some(resolved) = compile_resolved_keybinding_rule(entry) {
            compiled.push(resolved);
        } else {
            issues.push(json!({
                "kind": "keybindings.invalid-entry",
                "index": index,
                "message": "Invalid keybinding rule.",
            }));
        }
    }
    KeybindingsState {
        keybindings: merge_with_default_keybindings(&compiled),
        issues,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keybindings_defaults_digest_matches_typescript_exact_hash() {
        assert_eq!(default_keybindings().len(), 102);
        assert_eq!(keybindings_defaults_digest(), "bd522867d3a80864");
    }

    #[tokio::test]
    async fn upsert_remove_and_extract_overrides() {
        let dir = std::env::temp_dir().join(format!("t3code-rs-kb-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mgr = KeybindingsManager::load(dir.join("keybindings.json"));

        let snap = mgr.snapshot();
        let (ovr, ok) = extract_keybinding_overrides(&snap.keybindings);
        assert!(ok);
        assert!(ovr.is_empty());

        let upserted = mgr
            .upsert_rule(&json!({
                "key": "mod+k",
                "command": "chat.new",
                "when": "!terminalFocus"
            }))
            .await
            .expect("upsert");
        let (ovr2, ok2) = extract_keybinding_overrides(&upserted.keybindings);
        assert!(ok2);
        assert!(!ovr2.is_empty());

        let compacted = compact_keybindings_result(&upserted, true, Some(keybindings_defaults_digest()));
        assert_eq!(compacted["overridesOnly"], json!(true));

        let removed = mgr
            .remove_rule(&json!({
                "key": "mod+k",
                "command": "chat.new",
                "when": "!terminalFocus"
            }))
            .await
            .expect("remove");
        let (ovr3, ok3) = extract_keybinding_overrides(&removed.keybindings);
        assert!(ok3);
        assert!(ovr3.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
