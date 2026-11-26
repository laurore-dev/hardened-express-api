import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    include: ["test/**/*.test.ts"],
    pool: "forks",
    // node:sqlite is still behind a flag on Node 22.12
    execArgv: ["--experimental-sqlite", "--no-warnings=ExperimentalWarning"],
    env: { NODE_ENV: "test", LOG_LEVEL: "silent" },
  },
});
