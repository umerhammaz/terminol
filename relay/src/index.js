import { connect } from "cloudflare:sockets";

const PAIR_CODE_RE = /^[A-HJ-NP-Z2-9]{6}$/;
const MAX_FAILED_ATTEMPTS = 5;
const PAIR_TTL_MS = 5 * 60 * 1000;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.headers.get("Upgrade") !== "websocket") {
      return new Response("webterm-tower ok", { status: 200 });
    }

    if (url.pathname === "/ssh") {
      return handleSshBridge(url);
    }

    if (url.pathname === "/relay") {
      const code = (url.searchParams.get("code") || "").toUpperCase();
      const role = url.searchParams.get("role");
      if (!PAIR_CODE_RE.test(code) || (role !== "agent" && role !== "client")) {
        return new Response("invalid relay params", { status: 400 });
      }
      const id = env.ROOMS.idFromName(code);
      return env.ROOMS.get(id).fetch(request);
    }

    return new Response("not found", { status: 404 });
  },
};

// BlindRoom routes opaque E2EE frames without decrypting or inspecting payloads.
export class BlindRoom {
  constructor(ctx) {
    this.ctx = ctx;
    this.failedAttempts = 0;
    this.createdAt = Date.now();
  }

  async fetch(request) {
    const url = new URL(request.url);
    const role = url.searchParams.get("role");

    if (role === "client") {
      const agents = this.ctx.getWebSockets("agent");
      if (Date.now() - this.createdAt > PAIR_TTL_MS && agents.length === 0) {
        return new Response("pair code expired", { status: 410 });
      }
      if (this.failedAttempts >= MAX_FAILED_ATTEMPTS) {
        return new Response("too many attempts", { status: 429 });
      }
      if (agents.length === 0) {
        this.failedAttempts++;
        return new Response("agent offline", { status: 404 });
      }
    }

    if (role === "agent") {
      this.createdAt = Date.now();
      this.failedAttempts = 0;
      for (const old of this.ctx.getWebSockets("agent")) {
        old.close(1000, "replaced");
      }
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    this.ctx.acceptWebSocket(server, [role]);
    return new Response(null, { status: 101, webSocket: client });
  }

  webSocketMessage(ws, message) {
    const tags = this.ctx.getTags(ws);
    const targetTag = tags.includes("agent") ? "client" : "agent";
    for (const peer of this.ctx.getWebSockets(targetTag)) {
      try {
        peer.send(message);
      } catch {
        peer.close(1011, "peer send failed");
      }
    }
  }

  webSocketClose(ws) {
    try {
      ws.close();
    } catch {
      // already closed
    }
  }
}

async function handleSshBridge(url) {
  const host = (url.searchParams.get("host") || "").trim();
  const port = Number(url.searchParams.get("port") || 22);
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535 || isBlockedHost(host)) {
    return new Response("blocked or invalid SSH target", { status: 400 });
  }

  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();

  const tcp = connect({ hostname: host, port });
  const writer = tcp.writable.getWriter();

  server.addEventListener("message", async (ev) => {
    const data = ev.data instanceof ArrayBuffer ? new Uint8Array(ev.data) : new TextEncoder().encode(ev.data);
    try {
      await writer.write(data);
    } catch {
      server.close(1011, "tcp write closed");
    }
  });

  server.addEventListener("close", () => {
    tcp.close().catch(() => {});
  });

  (async () => {
    try {
      const reader = tcp.readable.getReader();
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        server.send(value);
      }
    } catch {
      // socket ended
    } finally {
      server.close(1000, "tcp closed");
    }
  })();

  return new Response(null, { status: 101, webSocket: client });
}

function isBlockedHost(host) {
  const lower = host.toLowerCase();
  return (
    lower === "localhost" ||
    lower.startsWith("127.") ||
    lower.startsWith("10.") ||
    lower.startsWith("192.168.") ||
    lower.startsWith("169.254.") ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(lower) ||
    lower === "::1" ||
    lower.startsWith("fc") ||
    lower.startsWith("fd") ||
    lower.startsWith("fe80")
  );
}
