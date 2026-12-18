//! External editor detection and `shell.openInEditor` launcher matching
//! `packages/contracts/src/editor.ts` and `apps/server/src/process/externalLauncher.ts`.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{json, Value};

use crate::ws::RpcDispatchError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditorLaunchStyle {
    DirectPath,
    Goto,
    LineColumn,
}

#[derive(Debug, Clone, Copy)]
pub struct EditorDef {
    pub id: &'static str,
    pub commands: &'static [&'static str],
    pub base_args: &'static [&'static str],
    pub launch_style: EditorLaunchStyle,
}

pub const EDITORS: &[EditorDef] = &[
    EditorDef {
        id: "cursor",
        commands: &["cursor"],
        base_args: &["--classic"],
        launch_style: EditorLaunchStyle::Goto,
    },
    EditorDef {
        id: "trae",
        commands: &["trae"],
        base_args: &[],
        launch_style: EditorLaunchStyle::Goto,
    },
    EditorDef {
        id: "kiro",
        commands: &["kiro"],
        base_args: &["ide"],
        launch_style: EditorLaunchStyle::Goto,
    },
    EditorDef {
        id: "vscode",
        commands: &["code"],
        base_args: &[],
        launch_style: EditorLaunchStyle::Goto,
    },
    EditorDef {
        id: "vscode-insiders",
        commands: &["code-insiders"],
        base_args: &[],
        launch_style: EditorLaunchStyle::Goto,
    },
    EditorDef {
        id: "vscodium",
        commands: &["codium"],
        base_args: &[],
        launch_style: EditorLaunchStyle::Goto,
    },
    EditorDef {
        id: "zed",
        commands: &["zed", "zeditor"],
        base_args: &[],
        launch_style: EditorLaunchStyle::DirectPath,
    },
    EditorDef {
        id: "antigravity",
        commands: &["antigravity-ide", "agy-ide"],
        base_args: &[],
        launch_style: EditorLaunchStyle::Goto,
    },
    EditorDef {
        id: "idea",
        commands: &["idea"],
        base_args: &[],
        launch_style: EditorLaunchStyle::LineColumn,
    },
    EditorDef {
        id: "aqua",
        commands: &["aqua"],
        base_args: &[],
        launch_style: EditorLaunchStyle::LineColumn,
    },
    EditorDef {
        id: "clion",
        commands: &["clion"],
        base_args: &[],
        launch_style: EditorLaunchStyle::LineColumn,
    },
    EditorDef {
        id: "datagrip",
        commands: &["datagrip"],
        base_args: &[],
        launch_style: EditorLaunchStyle::LineColumn,
    },
    EditorDef {
        id: "dataspell",
        commands: &["dataspell"],
        base_args: &[],
        launch_style: EditorLaunchStyle::LineColumn,
    },
    EditorDef {
        id: "goland",
        commands: &["goland"],
        base_args: &[],
        launch_style: EditorLaunchStyle::LineColumn,
    },
    EditorDef {
        id: "phpstorm",
        commands: &["phpstorm"],
        base_args: &[],
        launch_style: EditorLaunchStyle::LineColumn,
    },
    EditorDef {
        id: "pycharm",
        commands: &["pycharm"],
        base_args: &[],
        launch_style: EditorLaunchStyle::LineColumn,
    },
    EditorDef {
        id: "rider",
        commands: &["rider"],
        base_args: &[],
        launch_style: EditorLaunchStyle::LineColumn,
    },
    EditorDef {
        id: "rubymine",
        commands: &["rubymine"],
        base_args: &[],
        launch_style: EditorLaunchStyle::LineColumn,
    },
    EditorDef {
        id: "rustrover",
        commands: &["rustrover"],
        base_args: &[],
        launch_style: EditorLaunchStyle::LineColumn,
    },
    EditorDef {
        id: "webstorm",
        commands: &["webstorm"],
        base_args: &[],
        launch_style: EditorLaunchStyle::LineColumn,
    },
    EditorDef {
        id: "file-manager",
        commands: &[],
        base_args: &[],
        launch_style: EditorLaunchStyle::DirectPath,
    },
    EditorDef {
        id: "devin",
        commands: &["devin-desktop"],
        base_args: &[],
        launch_style: EditorLaunchStyle::Goto,
    },
];

#[derive(Debug, Default)]
pub struct EditorManager;

impl EditorManager {
    pub fn new() -> Self {
        Self
    }

    pub fn detect_available_editors(&self) -> Vec<Value> {
        let mut out = Vec::new();
        for def in EDITORS {
            if def.id == "file-manager" {
                if resolve_usable_file_manager_command().is_some() {
                    out.push(Value::String(def.id.to_string()));
                }
                continue;
            }
            if def.commands.iter().any(|cmd| find_executable(cmd).is_some()) {
                out.push(Value::String(def.id.to_string()));
            }
        }
        out
    }

    pub fn file_manager_reveal_kind(&self) -> Option<&'static str> {
        if cfg!(target_os = "macos") {
            return Some("finder");
        }
        if cfg!(target_os = "windows") {
            return find_executable("powershell").map(|_| "file-explorer");
        }
        if should_use_wsl_host() {
            if std::env::var_os("WSL_DISTRO_NAME")
                .map(|v| !v.is_empty())
                .unwrap_or(false)
                && find_executable("explorer.exe").is_some()
                && find_executable("powershell.exe").is_some()
            {
                return Some("file-explorer");
            }
            return (has_graphical_linux_session() && has_usable_linux_directory_handler())
                .then_some("files");
        }
        has_graphical_linux_session().then_some("files")
    }

    pub fn open_in_editor(&self, input: &Value) -> Result<(), RpcDispatchError> {
        let editor_id = input
            .get("editor")
            .and_then(Value::as_str)
            .unwrap_or("");
        let cwd = input
            .get("cwd")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                RpcDispatchError::Fail(json!({
                    "_tag": "ExternalLauncherUnknownEditorError",
                    "editor": editor_id,
                }))
            })?;

        let Some(def) = EDITORS.iter().find(|candidate| candidate.id == editor_id) else {
            return Err(RpcDispatchError::Fail(json!({
                "_tag": "ExternalLauncherUnknownEditorError",
                "editor": editor_id,
            })));
        };

        let position = input.get("position").and_then(Value::as_object).map(|obj| {
            (
                obj.get("line").and_then(Value::as_u64),
                obj.get("column").and_then(Value::as_u64),
            )
        });
        let project_root = input
            .get("projectRoot")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let reveal = input.get("reveal").and_then(Value::as_bool).unwrap_or(false);

        if def.id == "file-manager" {
            return self.launch_file_manager(def.id, cwd, position, reveal);
        }

        let Some(command_path) = def.commands.iter().find_map(|cmd| find_executable(cmd)) else {
            return Err(RpcDispatchError::Fail(json!({
                "_tag": "ExternalLauncherCommandNotFoundError",
                "editor": def.id,
                "command": def.commands.first().copied().unwrap_or(def.id),
            })));
        };

        let mut effective_position = position;
        if def.id == "zed" {
            if let Some((Some(line), col)) = effective_position {
                let candidate = match col {
                    Some(c) => format!("{cwd}:{line}:{c}"),
                    None => format!("{cwd}:{line}"),
                };
                if has_trailing_numeric_position_suffix(cwd) || Path::new(&candidate).exists() {
                    effective_position = Some((None, None));
                }
            }
        }

        let is_directory = def.launch_style == EditorLaunchStyle::Goto
            && std::fs::metadata(cwd).map(|m| m.is_dir()).unwrap_or(false);

        let mut args: Vec<String> = def.base_args.iter().map(|s| (*s).to_string()).collect();
        args.extend(resolve_command_editor_args(
            def,
            cwd,
            is_directory,
            project_root,
            effective_position,
        ));

        spawn_detached(def.id, cwd, &command_path, &args)
    }

    fn launch_file_manager(
        &self,
        editor_id: &str,
        cwd: &str,
        position: Option<(Option<u64>, Option<u64>)>,
        reveal: bool,
    ) -> Result<(), RpcDispatchError> {
        let Some(command) = resolve_usable_file_manager_command() else {
            return Err(RpcDispatchError::Fail(json!({
                "_tag": "ExternalLauncherUnsupportedEditorError",
                "editor": editor_id,
            })));
        };

        let target = if position.is_none() && !Path::new(cwd).exists() {
            parse_target_path_and_position(cwd)
                .map(|(p, _, _)| p)
                .unwrap_or_else(|| cwd.to_string())
        } else {
            cwd.to_string()
        };

        if reveal {
            if !Path::new(&target).exists() {
                return Err(RpcDispatchError::Fail(json!({
                    "_tag": "ExternalLauncherRevealTargetMissingError",
                    "editor": editor_id,
                    "target": cwd,
                })));
            }
            if cfg!(target_os = "macos") {
                return spawn_wait(editor_id, &target, Path::new(&command), &["-R".into(), target.clone()]);
            }
            let parent = Path::new(&target)
                .parent()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| target.clone());
            return spawn_detached(editor_id, &target, Path::new(&command), &[parent]);
        }

        spawn_detached(editor_id, &target, Path::new(&command), &[target.clone()])
    }
}

fn spawn_detached(
    editor_id: &str,
    target: &str,
    command: &Path,
    args: &[String],
) -> Result<(), RpcDispatchError> {
    let mut cmd = Command::new(command);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                let _ = libc_setsid_fallback();
                Ok(())
            });
        }
    }
    cmd.spawn().map(|_child| ()).map_err(|err| {
        RpcDispatchError::Fail(json!({
            "_tag": "ExternalLauncherEditorSpawnError",
            "editor": editor_id,
            "target": target,
            "command": command.to_string_lossy(),
            "args": args,
            "cause": err.to_string(),
        }))
    })
}

fn spawn_wait(
    editor_id: &str,
    target: &str,
    command: &Path,
    args: &[String],
) -> Result<(), RpcDispatchError> {
    let status = Command::new(command)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|err| {
            RpcDispatchError::Fail(json!({
                "_tag": "ExternalLauncherEditorSpawnError",
                "editor": editor_id,
                "target": target,
                "command": command.to_string_lossy(),
                "args": args,
                "cause": err.to_string(),
            }))
        })?;
    if !status.success() {
        return Err(RpcDispatchError::Fail(json!({
            "_tag": "ExternalLauncherEditorSpawnError",
            "editor": editor_id,
            "target": target,
            "command": command.to_string_lossy(),
            "args": args,
            "cause": format!("Process exited with status {}", status),
        })));
    }
    Ok(())
}

#[cfg(unix)]
fn libc_setsid_fallback() -> i32 {
    // Avoid requiring libc crate: child detachment with null stdio already avoids TTY retention.
    0
}

pub fn resolve_command_editor_args(
    editor: &EditorDef,
    target: &str,
    is_directory: bool,
    project_root: Option<&str>,
    position: Option<(Option<u64>, Option<u64>)>,
) -> Vec<String> {
    let parsed = match position {
        None => parse_target_path_and_position(target),
        Some((Some(line), col)) => Some((
            target.to_string(),
            line.to_string(),
            col.map(|c| c.to_string()),
        )),
        Some((None, _)) => None,
    };

    let positioned_target = match &parsed {
        None => target.to_string(),
        Some((p, line, Some(col))) => format!("{p}:{line}:{col}"),
        Some((p, line, None)) => format!("{p}:{line}"),
    };

    match editor.launch_style {
        EditorLaunchStyle::DirectPath => vec![positioned_target],
        EditorLaunchStyle::Goto => {
            if is_directory {
                return vec!["--new-window".to_string(), target.to_string()];
            }
            if position.is_some()
                && target
                    .split(':')
                    .any(|segment| !segment.is_empty() && segment.parse::<f64>().is_ok())
            {
                return vec![target.to_string()];
            }
            if parsed.is_some() {
                vec!["--goto".to_string(), positioned_target]
            } else {
                vec![target.to_string()]
            }
        }
        EditorLaunchStyle::LineColumn => match parsed {
            None => vec![target.to_string()],
            Some((path, line, col)) => {
                let mut out = Vec::new();
                if let Some(root) = project_root {
                    out.push(root.to_string());
                }
                out.push("--line".to_string());
                out.push(line);
                if let Some(col_str) = col {
                    let c = col_str.parse::<u64>().unwrap_or(1).saturating_sub(1);
                    out.push("--column".to_string());
                    out.push(c.to_string());
                }
                out.push(path);
                out
            }
        },
    }
}

fn parse_target_path_and_position(target: &str) -> Option<(String, String, Option<String>)> {
    let re = regex::Regex::new(r"^(.*?):(\d+)(?::(\d+))?$").ok()?;
    let caps = re.captures(target)?;
    let path = caps.get(1)?.as_str();
    let line = caps.get(2)?.as_str();
    if path.is_empty() || line.is_empty() {
        return None;
    }
    let col = caps.get(3).map(|m| m.as_str().to_string());
    Some((path.to_string(), line.to_string(), col))
}

fn has_trailing_numeric_position_suffix(target: &str) -> bool {
    let Ok(re) = regex::Regex::new(r":\d+(?::|$)") else {
        return false;
    };
    re.is_match(target)
}

fn has_graphical_linux_session() -> bool {
    ["DISPLAY", "WAYLAND_DISPLAY"].into_iter().any(|key| {
        std::env::var(key)
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
    })
}

fn should_use_wsl_host() -> bool {
    cfg!(target_os = "linux")
        && (std::env::var_os("WSL_DISTRO_NAME").is_some()
            || std::env::var_os("WSL_INTEROP").is_some())
        && std::env::var_os("SSH_CONNECTION").is_none()
        && std::env::var_os("SSH_TTY").is_none()
        && std::env::var_os("container").is_none()
}

fn has_usable_linux_directory_handler() -> bool {
    if find_executable("xdg-mime").is_none() {
        return false;
    }
    let Ok(output) = Command::new("xdg-mime")
        .args(["query", "default", "inode/directory"])
        .env_remove("DISPLAY")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    output.status.success() && !String::from_utf8_lossy(&output.stdout).trim().is_empty()
}

fn resolve_usable_file_manager_command() -> Option<String> {
    let candidate = if cfg!(target_os = "macos") {
        Some("open")
    } else if cfg!(target_os = "windows") {
        Some("explorer")
    } else if should_use_wsl_host() {
        if std::env::var("WSL_DISTRO_NAME")
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
        {
            Some("explorer.exe")
        } else {
            None
        }
    } else if has_graphical_linux_session() {
        Some("xdg-open")
    } else {
        None
    };

    if let Some(cmd) = candidate {
        if find_executable(cmd).is_some() {
            if cmd != "xdg-open" || has_usable_linux_directory_handler() {
                return Some(cmd.to_string());
            }
        }
    }
    None
}

pub fn find_executable(command: &str) -> Option<PathBuf> {
    let cmd_path = Path::new(command);
    if cmd_path.components().count() > 1 {
        return is_executable_file(cmd_path).then(|| cmd_path.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(command);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_args_matches_vscode_jetbrains_and_zed() {
        let vscode = EDITORS.iter().find(|e| e.id == "vscode").unwrap();
        assert_eq!(
            resolve_command_editor_args(vscode, "/tmp/proj", true, None, None),
            vec!["--new-window", "/tmp/proj"]
        );
        assert_eq!(
            resolve_command_editor_args(
                vscode,
                "/tmp/proj/main.rs",
                false,
                None,
                Some((Some(42), Some(7))),
            ),
            vec!["--goto", "/tmp/proj/main.rs:42:7"]
        );
        // Existing numeric colon segment in filename avoids splitting
        assert_eq!(
            resolve_command_editor_args(
                vscode,
                "/tmp/proj/file:10:a.rs",
                false,
                None,
                Some((Some(42), None)),
            ),
            vec!["/tmp/proj/file:10:a.rs"]
        );

        let idea = EDITORS.iter().find(|e| e.id == "idea").unwrap();
        assert_eq!(
            resolve_command_editor_args(
                idea,
                "/tmp/proj/main.rs",
                false,
                Some("/tmp/proj"),
                Some((Some(12), Some(4))),
            ),
            vec!["/tmp/proj", "--line", "12", "--column", "3", "/tmp/proj/main.rs"]
        );

        let zed = EDITORS.iter().find(|e| e.id == "zed").unwrap();
        assert_eq!(
            resolve_command_editor_args(
                zed,
                "/tmp/proj/main.rs",
                false,
                None,
                Some((Some(5), Some(2))),
            ),
            vec!["/tmp/proj/main.rs:5:2"]
        );
    }

    #[test]
    fn open_in_editor_validates_unknown_and_missing_commands() {
        let mgr = EditorManager::new();
        assert_eq!(EDITORS.len(), 22);

        let err = mgr
            .open_in_editor(&json!({ "cwd": "/tmp", "editor": "nonexistent-editor" }))
            .unwrap_err();
        match err {
            RpcDispatchError::Fail(v) => {
                assert_eq!(v["_tag"], "ExternalLauncherUnknownEditorError");
            }
            other => panic!("unexpected err: {other:?}"),
        }

        let err2 = mgr
            .open_in_editor(&json!({ "cwd": "/tmp", "editor": "devin" }))
            .unwrap_err();
        match err2 {
            RpcDispatchError::Fail(v) => {
                assert!(
                    v["_tag"] == "ExternalLauncherCommandNotFoundError"
                        || v["_tag"] == "ExternalLauncherEditorSpawnError"
                );
            }
            other => panic!("unexpected err: {other:?}"),
        }
    }
}
