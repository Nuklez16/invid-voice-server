// Small helpers shared by the two HTTP servers.

import type { IncomingMessage, ServerResponse } from "node:http";
import { Refusal } from "./refusal.ts";
import { PassError } from "./auth.ts";
import { log } from "./log.ts";

export class HttpError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const STATUS: Record<string, number> = {
  forbidden: 403,
  banned: 403,
  wrong_password: 403,
  password_required: 403,
  not_found: 404,
  full: 503,
  voice_offline: 503,
  slow_down: 429,
  slow_mode: 429,
  timed_out: 403,
  too_many_devices: 409,
  signed_out: 401,
  too_large: 413,
  files_off: 403,
  stale: 409,
};

export function sendJson(response: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  const data = JSON.stringify(body);
  response.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(data),
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...headers,
  });
  response.end(data);
}

/** Turns anything thrown by a handler into `{ ok: false, error, message }`. */
export function sendFailure(response: ServerResponse, failure: unknown, headers: Record<string, string> = {}): void {
  if (failure instanceof HttpError) return sendJson(response, failure.status, { ok: false, error: failure.code, message: failure.message }, headers);
  if (failure instanceof Refusal) return sendJson(response, STATUS[failure.code] ?? 400, { ok: false, ...failure.extra, error: failure.code, message: failure.message }, headers);
  if (failure instanceof PassError) return sendJson(response, 401, { ok: false, error: "bad_pass", message: failure.message }, headers);
  log.error("http", (failure as Error)?.stack ?? String(failure));
  return sendJson(response, 500, { ok: false, error: "server_error", message: "The server ran into a problem." }, headers);
}

/** Reads a JSON object body of at most `limit` bytes. */
export async function readJson(request: IncomingMessage, limit = 64 * 1024): Promise<Record<string, unknown>> {
  if (!/^application\/json\b/i.test(request.headers["content-type"] ?? "")) {
    throw new HttpError(415, "invalid", "Send JSON.");
  }
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > limit) throw new HttpError(413, "invalid", "That request is too large.");
    chunks.push(chunk);
  }
  try {
    const value: unknown = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("not an object");
    return value as Record<string, unknown>;
  } catch {
    throw new HttpError(400, "invalid", "That request is not valid JSON.");
  }
}

export function remoteAddress(request: IncomingMessage): string {
  return request.socket.remoteAddress ?? "unknown";
}
