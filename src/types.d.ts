import type { Logger } from "./logger.js";
import type { SessionUser } from "./auth/sessions.js";

declare global {
  namespace Express {
    interface Request {
      id: string;
      log: Logger;
      user?: SessionUser;
      sessionHash?: string;
    }
  }
}

export {};
