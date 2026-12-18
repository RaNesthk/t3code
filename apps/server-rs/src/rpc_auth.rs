//! Exact RPC scope authorization matching `apps/server/src/auth/RpcAuthorization.ts`
//! and `packages/contracts/src/clientRpcPermissions.ts`.

use serde_json::{json, Value};

use crate::auth::{legacy_parent_scope, mcp_client_scopes, AuthenticatedSession};

pub fn static_required_scope(method: &str) -> Option<&'static str> {
    Some(match method {
        // Orchestration v2
        "orchestration.dispatchCommand"
        | "orchestration.stopWorkflow"
        | "orchestration.forceStopThread"
        | "orchestration.launchThread" => "orchestration:operate",
        "orchestration.getWorkflowScript"
        | "orchestration.getNativeChildWork"
        | "orchestration.getTurnDiff"
        | "orchestration.getFullThreadDiff"
        | "orchestration.searchThreads"
        | "orchestration.searchThread"
        | "orchestration.searchThreadStream"
        | "orchestration.getArchivedShellSnapshot"
        | "orchestration.getThreadFamily"
        | "orchestration.getThreadTitles"
        | "orchestration.getThreadLinkMetadata"
        | "orchestration.getWorktreeThreadIds"
        | "orchestration.getOlderSettledThreads"
        | "orchestration.getThreadProjection"
        | "orchestration.getTurnItem"
        | "orchestration.subscribeShell"
        | "orchestration.subscribeThread"
        | "orchestration.subscribeCommandOutput"
        | "orchestration.subscribePromptSuggestion" => "orchestration:read",

        // Projects / threads / FS / workspace / editor
        "projects.listEntries"
        | "projects.listIgnoredFiles"
        | "projects.readFile"
        | "projects.searchContents"
        | "projects.searchEntries"
        | "filesystem.browse"
        | "filesystem.getMetadata"
        | "workspace.listFolders"
        | "workspace.layoutCommands"
        | "workspace.scanFolders"
        | "workspace.taskFolder"
        | "review.getBranchCommits"
        | "review.getDiffPreview"
        | "review.getDiffFileContents" => "filesystem:read",
        "projects.writeFile" => "filesystem:write",
        "projects.mutate"
        | "projects.ensureScratch"
        | "projects.createNew"
        | "projects.createFromThread"
        | "threads.moveWorkspace"
        | "shell.openInEditor" => "orchestration:operate",
        "workspace.addTaskFolderRepository" => "source-control:write",
        "workspace.approveLayoutCommands" => "terminal:operate",

        // Agent sessions, assets, attachments, MCP apps
        "agentSessions.scan" => "orchestration:read",
        "agentSessions.import" => "orchestration:operate",
        "assets.createUrl" => "orchestration:read",
        "assets.persistChatAttachments"
        | "attachments.createUploadUrl"
        | "attachments.delete" => "orchestration:operate",
        "mcpApps.toolInfo" | "mcpApps.readResource" => "orchestration:read",
        "mcpApps.callTool" | "mcpApps.updateModelContext" => "orchestration:operate",

        // Providers & MCP gateway
        "provider.uploadFeedback" => "orchestration:operate",
        "provider.install.subscribe"
        | "mcpGateway.servers"
        | "mcpGateway.serverIcons" => "orchestration:read",
        "provider.mcpSignIn.start"
        | "provider.mcpSignIn.complete"
        | "mcpGateway.signIn.start"
        | "mcpGateway.signIn.complete"
        | "mcpGateway.signOut"
        | "provider.auth.start"
        | "provider.consumeResetCredit"
        | "provider.auth.complete"
        | "provider.chatgpt.reconnect-profile"
        | "provider.chatgpt.import-profile"
        | "provider.chatgpt.handoff.subscribe"
        | "provider.auth.respond"
        | "provider.auth.cancel"
        | "provider.auth.removeMethod"
        | "provider.auth.logout"
        | "provider.auth.subscribe"
        | "provider.install.start"
        | "provider.install.cancel"
        | "provider.install.remove" => "providers:manage",

        // VCS / Git
        "subscribeVcsStatus"
        | "subscribeVcsBranch"
        | "vcs.refreshBranch"
        | "vcs.refreshStatus"
        | "vcs.listRefs"
        | "git.resolvePullRequest"
        | "subscribeWorktreeSetup" => "orchestration:read",
        "worktreeSetup.cancel" => "orchestration:operate",
        "vcs.pull"
        | "vcs.createWorktree"
        | "vcs.removeWorktree"
        | "vcs.createRef"
        | "vcs.switchRef"
        | "vcs.init"
        | "git.runStackedAction"
        | "git.preparePullRequestThread" => "source-control:write",

        // Terminals
        "terminal.open"
        | "terminal.attach"
        | "terminal.write"
        | "terminal.resize"
        | "terminal.clear"
        | "terminal.close" => "terminal:operate",
        "terminal.observe" | "subscribeTerminalMetadata" => "terminal:read",

        // Previews
        "preview.open"
        | "preview.resize"
        | "preview.adjust"
        | "preview.close"
        | "preview.clearProfile"
        | "preview.reportProfiles"
        | "preview.reportStatus" => "preview:operate",
        "preview.stopLocalServer" => "terminal:operate",
        "preview.list"
        | "subscribePreviewEvents"
        | "subscribeHtmlPreviewTheme"
        | "subscribeDiscoveredLocalServers" => "orchestration:read",

        // Devices
        "device.configure"
        | "device.testHost"
        | "device.easAccount"
        | "device.simlockIdentity" => "settings:write",
        "device.list" | "device.detail" | "subscribeDeviceState" => "orchestration:read",
        "device.open"
        | "device.close"
        | "device.shutdown"
        | "device.action" => "orchestration:operate",

        // Server / Settings / Keybindings / Diagnostics / Storage
        "server.probe"
        | "server.getConfig"
        | "server.getNpmRelease"
        | "server.refreshProviders"
        | "tools.list"
        | "server.getProviderRuntimeModeLimits"
        | "server.getStorageCleanupReport"
        | "server.getDatabaseStorage"
        | "server.getSettings"
        | "server.discoverSourceControl"
        | "server.searchAcpRegistry"
        | "server.listAcpRegistrySessions"
        | "server.listAcpRegistryProviders"
        | "server.getHostResources"
        | "server.reportClientActivity"
        | "subscribeServerConfig"
        | "subscribeServerLifecycle" => "orchestration:read",
        "server.updateProvider"
        | "tools.agentMcpServers"
        | "server.prepareAcpRegistryAgent"
        | "server.uninstallAcpRegistryManagedBinary"
        | "server.acceptAcpRegistryUrlAuth"
        | "server.setAcpRegistryProvider"
        | "server.disableAcpRegistryProvider"
        | "server.logoutAcpRegistry" => "providers:manage",
        "server.importAcpRegistrySession"
        | "server.deleteAcpRegistrySession"
        | "server.prepareTriage" => "orchestration:operate",
        "server.updateServer"
        | "server.updateServerWithProgress"
        | "server.commitDesktopUpdate"
        | "server.reclaimDatabaseSpace"
        | "server.signalProcess" => "environment:maintain",
        "server.upsertKeybinding"
        | "server.removeKeybinding"
        | "server.runStorageCleanup"
        | "server.updateSettings"
        | "server.checkSecretSource"
        | "server.checkOtlpEndpoint"
        | "server.listTextGeneratorModels" => "settings:write",
        "server.getTraceDiagnostics"
        | "server.getProcessDiagnostics"
        | "server.getProcessResourceHistory"
        | "server.getResourceTelemetryHistory"
        | "server.retryResourceTelemetry"
        | "server.getUsageSummary"
        | "server.refreshUsageRates"
        | "subscribeResourceTelemetry" => "diagnostics:read",
        "subscribeAuthAccess" => "access:read",

        // Cloud
        "cloud.getRelayClientStatus" => "relay:read",
        "cloud.installRelayClient" => "relay:write",

        // Peer links & thread handoff
        "peerLinks.list" => "access:read",
        "peerLinks.names"
        | "peerLinks.subscribeThread"
        | "peerLinks.threadHistoryPage"
        | "peerLinks.threadItem"
        | "threadHandoff.options" => "orchestration:read",
        "threadHandoff.start"
        | "threadHandoff.cancel"
        | "threadHandoff.adopt" => "orchestration:operate",
        "peerLinks.link"
        | "peerLinks.unlink"
        | "peerLinks.answerRequest"
        | "peerLinks.pairClient"
        | "peerLinks.pairLink" => "access:write",

        // Workflows, scheduled tasks, home widgets, secrets, feedback, guest share
        "workflows.subscribe"
        | "workflows.counts"
        | "workflows.get"
        | "workflows.about"
        | "scheduledTasks.subscribe"
        | "homeWidgets.subscribe" => "orchestration:read",
        "workflows.getDefinition" => "filesystem:read",
        "workflows.answer"
        | "workflows.resume"
        | "workflows.cancel"
        | "scheduledTasks.upsert"
        | "scheduledTasks.setEnabled"
        | "scheduledTasks.delete"
        | "scheduledTasks.runNow"
        | "scheduledTasks.rotateWebhookToken"
        | "scheduledTasks.listWebhookDeliveries"
        | "scheduledTasks.getWebhookDelivery"
        | "homeWidgets.delete"
        | "homeWidgets.applyEdits"
        | "secrets.answerRequest"
        | "agentFeedback.answerRequest" => "orchestration:operate",
        "workflows.saveDefinition" | "workflows.deleteDefinition" => "terminal:operate",
        "guestShare.create" => "access:write",

        // Pull requests
        "pullRequests.list"
        | "pullRequests.listStats"
        | "pullRequests.filterOptions"
        | "pullRequests.summary"
        | "pullRequests.routing"
        | "pullRequests.routingIdentity"
        | "pullRequests.stack"
        | "pullRequests.linkedThreads"
        | "pullRequests.detail"
        | "pullRequests.preview"
        | "pullRequests.checks"
        | "pullRequests.activity"
        | "pullRequests.artifacts"
        | "pullRequests.reviewGuide"
        | "pullRequests.threadComments"
        | "pullRequests.diffFileContents"
        | "pullRequests.filesViewed"
        | "pullRequests.changeBreakdown"
        | "pullRequests.invalidate"
        | "pullRequests.reportState"
        | "pullRequests.subscribeRefreshes"
        | "pullRequests.subscribeLinkedThreadRefreshes"
        | "pullRequests.reviewerCandidates"
        | "pullRequests.labelCandidates" => "orchestration:read",
        "pullRequests.generateReviewGuide" => "orchestration:operate",
        "pullRequests.setFilesViewed"
        | "pullRequests.runAction"
        | "pullRequests.update"
        | "pullRequests.comment"
        | "pullRequests.updateComment"
        | "pullRequests.submitReview"
        | "pullRequests.replyToThread"
        | "pullRequests.setThreadResolution"
        | "pullRequests.setReaction"
        | "pullRequests.requestReviewers"
        | "pullRequests.setLabels" => "source-control:write",

        // Issues & Trackers
        "issues.list"
        | "issues.detail"
        | "issues.summaries"
        | "issues.comments"
        | "issues.templates"
        | "issues.candidates"
        | "issues.linkedThreads"
        | "issueTrackers.list" => "orchestration:read",
        "issues.create"
        | "issues.comment"
        | "issues.update"
        | "issues.setState"
        | "issues.react" => "source-control:write",
        "issueTrackers.connect" | "issueTrackers.bindProject" => "settings:write",

        // Source control & projectClone
        "sourceControl.lookupRepository"
        | "sourceControl.publishHost"
        | "sourceControl.appAccess"
        | "sourceControl.starred"
        | "subscribeProjectClones" => "orchestration:read",
        "sourceControl.cloneRepository"
        | "sourceControl.publishRepository"
        | "sourceControl.star"
        | "projectClone.start"
        | "projectClone.cancel"
        | "projectClone.retry" => "source-control:write",
        "sourceControl.signInStart"
        | "sourceControl.signInWait"
        | "sourceControl.signInCancel" => "settings:write",

        _ => return None,
    })
}

fn contains_secret_reference(val: &Value) -> bool {
    match val {
        Value::Object(map) => {
            if map.get("providerId").is_some() && map.get("key").is_some() {
                return true;
            }
            map.values().any(contains_secret_reference)
        }
        Value::Array(arr) => arr.iter().any(contains_secret_reference),
        _ => false,
    }
}

pub fn required_scopes_for_call(method: &str, payload: &Value) -> Result<Vec<String>, String> {
    if method == "server.retryResourceTelemetry" {
        return Ok(vec!["environment:maintain".into(), "diagnostics:read".into()]);
    }
    if method == "assets.createUrl" {
        let tag = payload
            .get("resource")
            .and_then(|r| r.get("_tag"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let is_fs = matches!(
            tag,
            "workspace-file" | "media-file" | "draft-workspace-file"
        ) || (tag == "native-app-icon"
            && payload
                .get("resource")
                .and_then(|r| r.get("app"))
                .and_then(|a| a.get("_tag"))
                .and_then(Value::as_str)
                == Some("app-path"));
        return Ok(vec![if is_fs {
            "filesystem:read".into()
        } else {
            "orchestration:read".into()
        }]);
    }
    if method == "server.updateSettings" {
        let mut scopes: Vec<String> = Vec::new();
        let patch = payload.get("patch").and_then(Value::as_object);
        let has_patch = patch
            .map(|p| p.values().any(|v| !v.is_null()))
            .unwrap_or(false);
        if has_patch || payload.get("providerInstanceMutation").is_none() {
            scopes.push("settings:write".into());
        }
        if payload.get("providerInstanceMutation").is_some()
            || patch.and_then(|p| p.get("providerInstances")).is_some()
            || patch.and_then(|p| p.get("secretProviders")).is_some()
            || patch.and_then(|p| p.get("mcpServers")).is_some()
            || patch.and_then(|p| p.get("textGenerators")).is_some()
            || patch.and_then(|p| p.get("usageLimitSources")).is_some()
            || patch.and_then(|p| p.get("cloudSpeechCredentials")).is_some()
            || contains_secret_reference(payload)
        {
            scopes.push("providers:manage".into());
        }
        if patch
            .and_then(|p| p.get("requireConnectDeviceApproval"))
            .is_some()
        {
            scopes.push("access:write".into());
        }
        if scopes.is_empty() {
            scopes.push("settings:write".into());
        }
        return Ok(scopes);
    }
    if matches!(
        method,
        "device.simlockIdentity" | "device.easAccount" | "server.listTextGeneratorModels"
    ) && contains_secret_reference(payload)
    {
        return Ok(vec!["settings:write".into(), "providers:manage".into()]);
    }
    if method == "secrets.answerRequest"
        && payload
            .get("answer")
            .and_then(|a| a.get("type"))
            .and_then(Value::as_str)
            == Some("reference")
    {
        return Ok(vec!["orchestration:operate".into(), "providers:manage".into()]);
    }
    if method == "projects.mutate" {
        let mut scopes = vec!["orchestration:operate".into()];
        if payload.get("scripts").is_some() {
            scopes.push("settings:write".into());
        }
        return Ok(scopes);
    }
    if method == "git.preparePullRequestThread"
        && payload.get("mode").and_then(Value::as_str) == Some("worktree")
        && payload.get("threadId").is_some()
    {
        return Ok(vec![
            "source-control:write".into(),
            "orchestration:operate".into(),
        ]);
    }
    if method == "git.runStackedAction" && payload.get("threadId").is_some() {
        let action = payload.get("action").and_then(Value::as_str).unwrap_or("");
        if action == "create_pr" || action == "commit_push_pr" {
            return Ok(vec![
                "source-control:write".into(),
                "orchestration:read".into(),
            ]);
        }
    }
    if method == "peerLinks.pairLink" {
        let access = payload
            .get("access")
            .and_then(Value::as_str)
            .unwrap_or("approval-required");
        let mut scopes = vec!["access:write".into()];
        scopes.extend(mcp_client_scopes(access));
        return Ok(scopes);
    }
    if method == "guestShare.create" {
        return Ok(vec!["access:write".into(), "orchestration:read".into()]);
    }
    if method == "server.checkSecretSource" {
        return Ok(vec!["settings:write".into(), "providers:manage".into()]);
    }

    let base = static_required_scope(method)
        .ok_or_else(|| format!("RPC method {method} has no declared authorization scope."))?;
    Ok(vec![base.to_string()])
}

pub fn authorize_rpc_call(
    session: &AuthenticatedSession,
    method: &str,
    payload: &Value,
) -> Result<(), Value> {
    let required = match required_scopes_for_call(method, payload) {
        Ok(s) => s,
        Err(msg) => {
            return Err(json!({
                "_tag": "EnvironmentInternalError",
                "code": "internal_error",
                "reason": "internal_error",
                "detail": msg,
                "traceId": uuid::Uuid::new_v4().to_string(),
            }));
        }
    };
    for perm in required {
        if !session.has_scope(&perm) {
            return Err(json!({
                "_tag": "EnvironmentAuthorizationError",
                "message": format!("The authenticated token is missing required scope: {perm}."),
                "requiredScope": legacy_parent_scope(&perm),
                "requiredPermission": perm,
            }));
        }
    }
    Ok(())
}
