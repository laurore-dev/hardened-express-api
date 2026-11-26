import type { ErrorRequestHandler, RequestHandler } from "express";
import { ZodError } from "zod";

export class HttpError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
    public readonly details?: unknown,
  ) {
    super(message);
  }
}

export const notFound: RequestHandler = (_req, _res, next) => {
  next(new HttpError(404, "not_found", "Route not found."));
};

/**
 * Last-resort error handler. Clients get a stable `code` and the request id;
 * stack traces and internal messages only go to the server log.
 */
export const errorHandler: ErrorRequestHandler = (err, req, res, _next) => {
  if (err instanceof ZodError) {
    res.status(400).json({
      error: {
        code: "validation_failed",
        message: "Request did not pass validation.",
        fields: err.issues.map((i) => ({ path: i.path.join("."), message: i.message })),
        requestId: req.id,
      },
    });
    return;
  }

  // body-parser errors (bad JSON, too large) carry a status of their own
  const status = err instanceof HttpError ? err.status : Number(err?.status) || 500;
  const isClientError = status >= 400 && status < 500;

  if (!isClientError) req.log?.error({ err }, "unhandled error");

  res.status(status).json({
    error: {
      code: err instanceof HttpError ? err.code : isClientError ? "bad_request" : "internal_error",
      message: isClientError ? String(err.message || "Bad request.") : "Something went wrong.",
      ...(err instanceof HttpError && err.details ? { details: err.details } : {}),
      requestId: req.id,
    },
  });
};
