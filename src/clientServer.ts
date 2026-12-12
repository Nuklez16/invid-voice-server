// The port the desktop app connects to, always over TLS:
//   GET  /api/info      what this server is
//   POST /api/session   trade a voice pass for a session
//   WS   /api/ws        live state and requests (docs/protocol.md)
//   /rtc…               LiveKit signalling, passed through to the voice service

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

// The app's pages are served from its own origin and reach this server
// through a loopback tunnel, so every answer has to allow cross-origin use.
// Nothing here relies on cookies.
const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Expose-Headers": "Content-Disposition, Content-Length",
  "Access-Control-Max-Age": "600",
};
/** Also how fresh the ping shown in client info is. */
const PING_MS = 10_000;
const MAX_FRAME = 64 * 1024;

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
    // Channel files. The session token rides in the query, as on the WebSocket,
    // so a plain link can download.
    if (pathname === "/api/files" && request.method === "POST") {
      const url = new URL(request.url ?? "/", "https://server");
      const connection = hub.sessionConnection(url.searchParams.get("token"));
      const size = Number(request.headers["content-length"]);
      try {
        const file = await hub.addFile(connection, url.searchParams.get("channel"), url.searchParams.get("name"), size, request);
        return sendJson(response, 200, { ok: true, file }, CORS);
      } catch (failure) {
        // Refused before the body was read: stop the upload rather than swallow it.
        if (!request.complete) response.setHeader("Connection", "close");
        throw failure;
      }
    }
    if (pathname.startsWith("/api/files/") && request.method === "GET") {
      const url = new URL(request.url ?? "/", "https://server");
      hub.sessionConnection(url.searchParams.get("token"));
      const { file, stream } = hub.openFile(decodeURIComponent(pathname.slice("/api/files/".length)));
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
    socket.on("close", () => hub.detach(connection));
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
            socket.send(JSON.stringify({ re, ok: false, error: failure.code, message: failure.message }));
          } else {
            log.error("hub", (failure as Error)?.stack ?? String(failure));
            socket.send(JSON.stringify({ re, ok: false, error: "server_error", message: "The server ran into a problem." }));
          }
        },
      ).catch(() => undefined);
    });
  }

  const server = createServer({ cert: options.certificate.cert, key: options.certificate.key, minVersion: "TLSv1.2" }, (request, response) => {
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
        setCertificate: (certificate) => server.setSecureContext({ cert: certificate.cert, key: certificate.key }),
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
