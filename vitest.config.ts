import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["src/**/*.test.{ts,tsx}"],
    globalSetup: ["@get-bb/plugin-sdk/testing/vitest-global-setup"],
    testTimeout: 15_000,
  },
});
