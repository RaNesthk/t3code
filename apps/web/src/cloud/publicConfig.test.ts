import { afterEach, describe, expect, it, vi } from "vite-plus/test";

import { hasCloudPublicConfig, resolveCloudPublicConfig } from "./publicConfig.ts";

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe("hasCloudPublicConfig", () => {
  it("stays false in the lean build even with production credentials and a matching origin", () => {
    const publishableKey = `pk_live_${btoa("clerk.example.com$")}`;
    vi.stubEnv("VITE_CLERK_PUBLISHABLE_KEY", publishableKey);
    vi.stubEnv("VITE_CLERK_JWT_TEMPLATE", "t3-relay");
    vi.stubEnv("VITE_T3CODE_RELAY_URL", "https://relay.example.test");
    vi.stubGlobal("window", { location: new URL("https://example.com"), desktopBridge: {} });

    expect(resolveCloudPublicConfig().clerkPublishableKey).toBe(publishableKey);
    expect(hasCloudPublicConfig()).toBe(false);
  });
});
