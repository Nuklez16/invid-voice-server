// The port the desktop app connects to, always over TLS:
//   GET  /api/info      what this server is
//   POST /api/session   trade a voice pass for a session
//   WS   /api/ws        live state and requests (docs/protocol.md)
//   /rtc…               LiveKit signalling, passed through to the voice service

import { createReadStream } from "node:fs";
import { request as httpRequest, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer, type Server } from "node:https";
import { connect } from "node:net";
import type { Duplex } from "node:stream";
import { WebSocketServer, type WebSocket } from "ws";
import { Attempts, PassError, verifyPass, type PassKeys } from "./auth.ts";
import { HttpError, readJson, remoteAddress, sendFailure, sendJson } from "./http.ts";
import { Refusal, type Hub } from "./hub.ts";
import { log } from "./log.ts";
import type { Voice } from "./livekit.ts";
import type { Certificate } from "./tls.ts";
import { tlsPolicy } from "./tlsPolicy.ts";

// The app's pages are served from its own origin and reach this server
// through a loopback tunnel, so every answer has to allow cross-origin use.
// Nothing here relies on cookies.
const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, Range, X-Invid-Meta",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Expose-Headers": "Content-Disposition, Content-Length, Content-Range, Accept-Ranges",
  "Access-Control-Max-Age": "600",
};
/** Also how fresh the ping shown in client info is. */
const PING_MS = 10_000;
/** Large enough for a text commit wrapped for many devices (about 1.6 KB a device). */
const MAX_FRAME = 2 * 1024 * 1024;
/** A channel file's sealed record, as base64url in the X-Invid-Meta header. */
const META_HEADER_MAX = 4096;

/** The session token of an HTTP request: `Authorization: Bearer`, or `?token=` for plain links. */
export function requestToken(request: IncomingMessage, url: URL): string | null {
  const bearer = /^Bearer\s+(\S+)$/i.exec(String(request.headers.authorization ?? ""));
  return bearer ? bearer[1] : url.searchParams.get("token");
}

/** The sealed record a channel file upload carries in X-Invid-Meta, if any. */
function fileMeta(request: IncomingMessage): unknown {
  const header = request.headers["x-invid-meta"];
  if (header === undefined) return undefined;
  if (typeof header !== "string" || header.length > META_HEADER_MAX) throw new HttpError(400, "invalid", "The file record is too large.");
  try {
    return JSON.parse(Buffer.from(header, "base64url").toString("utf8"));
  } catch {
    throw new HttpError(400, "invalid", "The file record is not valid.");
  }
}

export interface ClientServer {
  server: Server;
  setCertificate(certificate: Certificate): void;
  close(): Promise<void>;
}

export function startClientServer(options: {
  port: number;
  certificate: Certificate;
  hub: Hub;
  voice: Voice;
  keys: PassKeys;
  serverId: string;
}): Promise<ClientServer> {
  const { hub, voice, keys, serverId } = options;
  const attempts = new Attempts();
  const sockets = new WebSocketServer({ noServer: true, maxPayload: MAX_FRAME });
  const alive = new WeakSet<WebSocket>();
  /** When each socket's outstanding ping was sent. */
  const pinged = new WeakMap<WebSocket, number>();

  async function route(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const { pathname } = new URL(request.url ?? "/", "https://server");
    if (request.method === "OPTIONS") {
      response.writeHead(204, CORS).end();
      return;
    }
    if (pathname.startsWith("/rtc")) return proxyHttp(request, response);
    if (request.method === "GET" && pathname === "/api/info") return sendJson(response, 200, hub.info(), CORS);
    if (request.method === "POST" && pathname === "/api/session") {
      const who = remoteAddress(request);
      if (attempts.blocked(who)) throw new HttpError(429, "slow_down", "Too many failed attempts. Try again in a few minutes.");
      const body = await readJson(request);
      try {
        const identity = await verifyPass(body.pass, serverId, keys);
        const session = hub.createSession(identity, body.password);
        return sendJson(response, 200, { ok: true, ...session }, CORS);
      } catch (failure) {
        if (failure instanceof PassError || (failure instanceof Refusal && failure.code === "wrong_password")) attempts.fail(who);
        throw failure;
      }
    }
    // Channel files. The session token comes as `Authorization: Bearer`, or in
    // the query as on the WebSocket so a plain link can download.
    if (pathname === "/api/files" && request.method === "POST") {
      const url = new URL(request.url ?? "/", "https://server");
      const connection = hub.sessionConnection(requestToken(request, url));
      const size = Number(request.headers["content-length"]);
      try {
        const file = await hub.addFile(connection, url.searchParams.get("channel"), url.searchParams.get("name"), size, request, fileMeta(request));
        return sendJson(response, 200, { ok: true, file }, CORS);
      } catch (failure) {
        // Refused before the body was read: stop the upload rather than swallow it.
        if (!request.complete) response.setHeader("Connection", "close");
        throw failure;
      }
    }
    // Chat attachments: uploaded, encrypted, before the message that carries them is sent.
    if (pathname === "/api/attachments" && request.method === "POST") {
      const url = new URL(request.url ?? "/", "https://server");
      const connection = hub.sessionConnection(requestToken(request, url));
      const size = Number(request.headers["content-length"]);
      const type = String(request.headers["content-type"] ?? "").split(";")[0].trim().toLowerCase();
      try {
        // Anything else is an app that would upload a readable file.
        if (type !== "application/octet-stream") throw new HttpError(415, "invalid", "Attachments are sent encrypted, as application/octet-stream.");
        const attachment = await hub.addAttachment(connection, url.searchParams.get("channel"), url.searchParams.get("kind"), size, request);
        return sendJson(response, 200, { ok: true, attachment }, CORS);
      } catch (failure) {
        if (!request.complete) response.setHeader("Connection", "close");
        throw failure;
      }
    }
    const media = /^\/api\/(attachments|emojis|category-icons)\/([\w-]+)$/.exec(pathname);
    if (media && (request.method === "GET" || request.method === "HEAD")) {
      const url = new URL(request.url ?? "/", "https://server");
      const connection = hub.sessionConnection(requestToken(request, url));
      // Emoji and category icons are server assets, shown as the image their
      // bytes proved. Attachments are ciphertext, only ever handed over to be decrypted.
      if (media[1] === "category-icons") {
        // A new upload changes the ?v= of the path the app is given, so a cached copy is never stale.
        const { image, path } = hub.openCategoryImage(media[2], connection);
        return sendMedia(request, response, { path, size: image.size }, {
          "Content-Type": image.type,
          "Content-Disposition": "inline",
          "Cache-Control": "private, max-age=86400, immutable",
        });
      }
      if (media[1] === "emojis") {
        const { emoji, path } = hub.openEmoji(media[2]);
        return sendMedia(request, response, { path, size: emoji.size }, {
          "Content-Type": emoji.type,
          "Content-Disposition": `inline; filename*=UTF-8''${encodeURIComponent(emoji.name)}`,
          "Cache-Control": "private, max-age=86400, immutable",
        });
      }
      const { attachment, path } = hub.openAttachment(media[2], connection);
      return sendMedia(request, response, { path, size: attachment.size }, {
        "Content-Type": "application/octet-stream",
        "Content-Disposition": `attachment; filename*=UTF-8''${encodeURIComponent(attachment.name)}`,
        "Cache-Control": "no-store",
      });
    }
    if (pathname.startsWith("/api/files/") && request.method === "GET") {
      const url = new URL(request.url ?? "/", "https://server");
      const connection = hub.sessionConnection(requestToken(request, url));
      const { file, stream } = hub.openFile(decodeURIComponent(pathname.slice("/api/files/".length)), connection);
      response.writeHead(200, {
        ...CORS,
        // Never rendered by the app or a browser: always saved.
        "Content-Type": "application/octet-stream",
        "Content-Length": file.size,
        "Content-Disposition": `attachment; filename*=UTF-8''${encodeURIComponent(file.name)}`,
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
      });
      stream.on("error", () => response.destroy());
      stream.pipe(response);
      return;
    }
    throw new HttpError(404, "not_found", "Not found.");
  }

  /** LiveKit's HTTP checks (/rtc/validate) go to the voice service as they are. */
  function proxyHttp(request: IncomingMessage, response: ServerResponse): void {
    const upstream = httpRequest({
      host: "127.0.0.1",
      port: voice.apiPort,
      method: request.method,
      path: request.url,
      headers: { ...request.headers, host: `127.0.0.1:${voice.apiPort}` },
    }, (answer) => {
      response.writeHead(answer.statusCode ?? 502, { ...answer.headers, ...CORS });
      answer.pipe(response);
    });
    upstream.on("error", () => {
      if (!response.headersSent) sendJson(response, 503, { ok: false, error: "voice_offline", message: "Voice is offline on this server right now." }, CORS);
      else response.destroy();
    });
    request.pipe(upstream);
  }

  /** The signalling WebSocket: replay the handshake to LiveKit, then pipe. */
  function proxyUpgrade(request: IncomingMessage, socket: Duplex, head: Buffer): void {
    const upstream = connect(voice.apiPort, "127.0.0.1", () => {
      const lines = [`${request.method} ${request.url} HTTP/1.1`];
      for (let index = 0; index < request.rawHeaders.length; index += 2) {
        const name = request.rawHeaders[index];
        lines.push(`${name}: ${name.toLowerCase() === "host" ? `127.0.0.1:${voice.apiPort}` : request.rawHeaders[index + 1]}`);
      }
      upstream.write(`${lines.join("\r\n")}\r\n\r\n`);
      if (head.length) upstream.write(head);
      upstream.pipe(socket);
      socket.pipe(upstream);
    });
    const end = () => {
      upstream.destroy();
      socket.destroy();
    };
    upstream.on("error", end);
    socket.on("error", end);
    upstream.on("close", end);
    socket.on("close", end);
  }

  function serve(socket: WebSocket, token: string | null): void {
    const connection = hub.attach(token, {
      send: (data) => {
        if (socket.readyState === socket.OPEN) socket.send(data);
      },
      close: (code, reason) => socket.close(code, reason),
    });
    if (!connection) {
      socket.close(4003, "Session expired");
      return;
    }
    alive.add(socket);
    socket.on("pong", () => {
      alive.add(socket);
      const sent = pinged.get(socket);
      if (sent !== undefined) hub.pinged(connection, performance.now() - sent);
    });
    // A first measurement straight away, for client info.
    pinged.set(socket, performance.now());
    socket.ping();
    socket.on("close", (code) => hub.detach(connection, code));
    socket.on("error", () => socket.terminate());
    socket.on("message", (data, binary) => {
      if (binary) return;
      let request: Record<string, unknown>;
      try {
        request = JSON.parse(String(data)) as Record<string, unknown>;
        if (!request || typeof request !== "object") throw new Error("not an object");
      } catch {
        socket.close(1003, "Bad frame");
        return;
      }
      const re = request.id;
      hub.handle(connection, request).then(
        (result) => socket.send(JSON.stringify({ re, ok: true, ...result })),
        (failure) => {
          if (failure instanceof Refusal) {
            socket.send(JSON.stringify({ re, ok: false, ...failure.extra, error: failure.code, message: failure.message }));
          } else {
            log.error("hub", (failure as Error)?.stack ?? String(failure));
            socket.send(JSON.stringify({ re, ok: false, error: "server_error", message: "The server ran into a problem." }));
          }
        },
      ).catch(() => undefined);
    });
  }

  const server = createServer({ ...tlsPolicy, cert: options.certificate.cert, key: options.certificate.key }, (request, response) => {
    route(request, response).catch((failure) => sendFailure(response, failure, CORS));
  });
  server.on("upgrade", (request: IncomingMessage, socket: Duplex, head: Buffer) => {
    const url = new URL(request.url ?? "/", "https://server");
    if (url.pathname.startsWith("/rtc")) return proxyUpgrade(request, socket, head);
    if (url.pathname !== "/api/ws") return socket.destroy();
    sockets.handleUpgrade(request, socket, head, (ws) => serve(ws, url.searchParams.get("token")));
  });
  server.on("tlsClientError", () => undefined);

  const pinger = setInterval(() => {
    for (const socket of sockets.clients) {
      if (!alive.has(socket)) {
        socket.terminate();
        continue;
      }
      alive.delete(socket);
      pinged.set(socket, performance.now());
      socket.ping();
    }
  }, PING_MS);

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port, () => {
      server.off("error", reject);
      resolve({
        server,
        setCertificate: (certificate) => server.setSecureContext({ ...tlsPolicy, cert: certificate.cert, key: certificate.key }),
        close: () => new Promise((done) => {
          clearInterval(pinger);
          for (const socket of sockets.clients) socket.terminate();
          server.close(() => done());
          server.closeAllConnections();
        }),
      });
    });
  });
}

/**
 * Sends an attachment, emoji or category icon with `typed` (its type, disposition and
 * caching): never as anything a browser would run, and in ranges.
 */
function sendMedia(request: IncomingMessage, response: ServerResponse, file: { path: string; size: number }, typed: Record<string, string>): void {
  const headers: Record<string, string | number> = {
    ...CORS,
    ...typed,
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; sandbox",
    "Accept-Ranges": "bytes",
  };
  const range = /^bytes=(\d*)-(\d*)$/.exec(String(request.headers.range ?? ""));
  let start = 0;
  let end = file.size - 1;
  if (range && (range[1] || range[2])) {
    if (range[1]) {
      start = Number(range[1]);
      if (range[2]) end = Math.min(Number(range[2]), end);
    } else {
      start = Math.max(0, file.size - Number(range[2]));
    }
    if (start > end || start >= file.size) {
      response.writeHead(416, { ...headers, "Content-Range": `bytes */${file.size}` }).end();
      return;
    }
    response.writeHead(206, { ...headers, "Content-Range": `bytes ${start}-${end}/${file.size}`, "Content-Length": end - start + 1 });
  } else {
    response.writeHead(200, { ...headers, "Content-Length": file.size });
  }
  if (request.method === "HEAD") return void response.end();
  const stream = createReadStream(file.path, { start, end });
  stream.on("error", () => response.destroy());
  stream.pipe(response);
}
