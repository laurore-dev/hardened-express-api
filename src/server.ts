import { createServer } from "node:http";
import { loadConfig } from "./config.js";
import { createLogger } from "./logger.js";
import { openDatabase } from "./db/index.js";
import { seedDemoData } from "./db/seed.js";
import { createApp } from "./app.js";
import { attachChat } from "./ws/chat.js";
import { pruneExpiredSessions } from "./auth/sessions.js";

const config = loadConfig();
const logger = createLogger(config.LOG_LEVEL);
const db = openDatabase(config.DATABASE_FILE);

if (config.SEED_DEMO_DATA && (await seedDemoData(db, config.DEMO_PASSWORD))) {
  logger.info("seeded fictional demo data");
}

const { app, ctx } = createApp({ db, config, logger });
const server = createServer(app);
// Slowloris-style protection: cap how long a client may take to send headers/body.
server.headersTimeout = 15_000;
server.requestTimeout = 30_000;
const chat = attachChat(server, ctx);

const prune = setInterval(() => pruneExpiredSessions(db, config), 10 * 60_000);
prune.unref();

server.listen(config.PORT, config.HOST, () => {
  logger.info({ port: config.PORT, host: config.HOST, sso: Boolean(config.sso) }, "api listening");
});

function shutdown(signal: string) {
  logger.info({ signal }, "shutting down");
  chat.close();
  server.close(() => {
    db.close();
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 5000).unref();
}
process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
