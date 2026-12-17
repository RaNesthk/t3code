// desktopBridge shim for the web app. Every member of the contracts DesktopBridge
// interface gets a safe default here so optional-chained and direct call sites
// alike find a function; the real integrations (menu actions, external links,
// the bearer token) go through the Tauri IPC or an injected token.
(() => {
  const internal = window.__TAURI_INTERNALS__;
  if (!internal) return;
  const invoke = (command, args) => internal.invoke(command, args);

  // Console and uncaught failures travel to the shell's stderr for proof runs.
  const report = (line) => {
    if (window.__T3_LEAN_DEBUG !== true) return;
    try {
      invoke("web_log", { line });
    } catch {
      // The shell may be closing.
    }
    document.title = `T3 ${line.slice(0, 60)}`;
  };
  const nativeFetch = window.fetch;
  window.fetch = (input, init) => {
    const url = typeof input === "string" ? input : String((input && input.url) ?? input);
    if (!url.includes("ipc.localhost")) report(`fetch: ${init?.method ?? "GET"} ${url}`);
    return nativeFetch(input, init);
  };

  const NativeWebSocket = window.WebSocket;
  window.WebSocket = class extends NativeWebSocket {
    constructor(url, protocols) {
      report(`ws: ctor ${url}`);
      super(url, protocols);
      report(`ws: open ${url}`);
      this.addEventListener("close", (event) => report(`ws: close ${event.code} ${event.reason}`));
      this.addEventListener("error", () => report("ws: error"));
    }
  };

  for (const level of ["log", "info", "debug"]) {
    const originalLevel = console[level].bind(console);
    console[level] = (...args) => {
      report(
        `${level}: ` +
          args.map((arg) => (arg instanceof Error ? arg.stack : String(arg))).join(" "),
      );
      originalLevel(...args);
    };
  }
  const fmt = (arg) => {
    if (arg instanceof Error) return arg.stack ?? String(arg);
    if (arg === null || arg === undefined) return String(arg);
    if (typeof arg !== "object") return String(arg);
    let json = null;
    try {
      json = JSON.stringify(arg);
    } catch {
      json = null;
    }
    if (json !== null && json !== "{}") return json;
    let keys = [];
    try {
      keys = Object.keys(arg);
    } catch {
      keys = [];
    }
    return `obj{${keys.join(",")}} name=${String(arg.name)} msg=${String(arg.message)}`;
  };
  const original = console.error.bind(console);
  const originalWarn = console.warn.bind(console);
  console.warn = (...args) => {
    report(args.map(fmt).join(" "));
    originalWarn(...args);
  };
  console.error = (...args) => {
    report(args.map(fmt).join(" "));
    original(...args);
  };
  window.addEventListener("unhandledrejection", (event) => {
    const reason = event.reason;
    report("unhandled: " + (reason instanceof Error ? reason.stack : String(reason)));
  });
  const branding = {
    baseName: "T3 Code (Lean)",
    displayName: "T3 Code (Lean)",
    stageLabel: null,
  };
  const noop = () => Promise.resolve();
  const value = (v) => () => Promise.resolve(v);
  const list = () => Promise.resolve([]);
  const object = () => Promise.resolve({});
  const unsub = () => () => {};
  const bearerToken = () => {
    report("bearer-token invoke");
    return invoke("local_environment_bearer_token").then(
      (v) => {
        report("bearer-token ok " + String(v).slice(0, 8));
        return v;
      },
      (e) => {
        report("bearer-token err " + String(e));
        throw e;
      },
    );
  };
  const bootstraps = () => [
    {
      id: "primary",
      label: "T3 Code (Lean)",
      httpBaseUrl: window.location.origin,
      wsBaseUrl: window.location.origin.replace(/^http/, "ws"),
      bootstrapToken: window.__T3_LEAN_TOKEN ?? "",
    },
  ];

  window.desktopBridge = {
    getAppBranding: () => branding,
    getRelayTelemetryEnabled: () => null,
    getPathForFile: () => "",
    getClientPlatform: () => "win32",
    setNotificationBadge: noop,
    onNotificationBadgeClear: unsub,
    onSystemResume: unsub,
    onTrackpadScrollBegin: unsub,
    onTrackpadScrollEnd: unsub,
    revealWindow: noop,
    allowThreadPopout: noop,
    revealThreadPopout: noop,
    getSystemLocale: () => navigator.language,
    getPreferredSystemLanguages: () => [navigator.language],
    getPrimaryPasteEnabled: () => true,
    getLocalEnvironmentBootstraps: bootstraps,
    getLocalEnvironmentEnabled: () => true,
    setLocalEnvironmentEnabled: noop,
    getHostEnvironmentId: value(null),
    getLocalEnvironmentBearerToken: bearerToken,
    getClientSettings: value(null),
    setClientSettings: noop,
    getConnectionCatalog: value(null),
    setConnectionCatalog: value(false),
    discoverSshHosts: list,
    resolveSshHost: object,
    requestSnapShotPermissions: noop,
    getSnapShotState: object,
    setupSnapShot: noop,
    previewSnapShotConfig: value(null),
    applySnapShotConfig: object,
    checkSnapShotShortcut: object,
    setSnapShotShortcutSuppressed: noop,
    listPendingSnapShots: list,
    readSnapShot: object,
    setSnapShotAnimationDestination: noop,
    dismissSnapShotAnimation: noop,
    acknowledgeSnapShot: noop,
    ensureSshEnvironment: object,
    releaseSshTunnelClaim: noop,
    disconnectSshEnvironment: noop,
    fetchSshEnvironmentDescriptor: object,
    bootstrapSshBearerSession: object,
    fetchSshSessionState: object,
    onSshPasswordPrompt: unsub,
    onSshPasswordPromptSettled: unsub,
    resolveSshPasswordPrompt: noop,
    getServerExposureState: object,
    setServerExposureMode: object,
    setTailscaleServeEnabled: object,
    getAdvertisedEndpoints: list,
    getWslState: object,
    setWslBackendEnabled: object,
    setWslDistro: object,
    setWslOnly: object,
    pickFolder: value(null),
    toLocalBackendPath: value(null),
    pickProjectFavicon: value(null),
    pickThemeFiles: value(null),
    setTheme: noop,
    showContextMenu: value(null),
    receiveProviderAuthCallback: value(""),
    cancelProviderAuthCallback: noop,
    startFileDrag: value(false),
    openExternal: (url) => invoke("open_external", { url }),
    readMedia: value(null),
    writeClipboardPng: noop,
    openSystemSettings: value(false),
    checkSystemPermission: value(false),
    probeRemoteEditors: list,
    pasteAsText: noop,
    onMenuAction: (callback) => {
      let listenerId;
      try {
        const handler = internal.transformCallback(callback);
        listenerId = invoke("plugin:event|listen", {
          event: "menu-action",
          target: { kind: "AnyLabel", label: "main" },
          handler,
        });
      } catch {
        return unsub();
      }
      return () => {
        try {
          invoke("plugin:event|unlisten", { eventId: listenerId });
        } catch {
          // The window may already be gone.
        }
      };
    },
    onSnapShotEvent: unsub,
    onQuitShortcut: unsub,
    getWindowFullscreenState: () => false,
    onWindowFullscreenStateChange: unsub,
    getWindowZoomFactor: () => 1,
    getUpdateState: object,
    setUpdateChannel: object,
    checkForUpdate: object,
    downloadUpdate: object,
    installUpdate: object,
    onUpdateState: unsub,
    cliCommand: {
      getState: object,
      install: object,
      uninstall: object,
      addToPath: object,
    },
    webLinks: { setReady: noop, onOpen: unsub },
    appActivation: { setReady: noop, complete: noop, onRequest: unsub },
  };
})();
