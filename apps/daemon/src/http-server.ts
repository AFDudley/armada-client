import { createServer } from "node:http";
import type { IncomingMessage, Server as HttpServer, ServerResponse } from "node:http";
import { Relay, RelayError, StaticFeeSchedule } from "../../../packages/relay/dist/index.js";
import type { Addr } from "../../../packages/relay/dist/types.js";

/**
 * HTTP dependencies (stratum_1 interface): the relay pipeline, the fee
 * schedule, the chain the relayer serves, and the relayer's on-chain address.
 * The server is pure `node:http` (no Express) (AC-012).
 */
export interface HttpServerOptions {
  readonly relay: Relay;
  readonly feeSchedule: StaticFeeSchedule;
  readonly chainId: number;
  readonly relayerAddress: string;
  /** Returns the current chain head (block number or hash). */
  readonly getChainHead: () => Promise<string | number>;
}

export interface HttpServerHandle {
  /** Listen on a loopback `port`; pass 0 for an ephemeral port. */
  start(port: number): Promise<number>;
  stop(): Promise<void>;
  /** The actual bound port (when port 0 was requested). */
  getPort(): number;
}

/**
 * Create the relayer-v2 HTTP server. Routes:
 *   GET /fees[?chainId=]   -> fee schedule JSON (404 + supported for unknown)
 *   POST /relay             -> {txHash, status:"pending"} or RelayError {error, code}
 *   GET /status/:txHash     -> {status, blockNumber?}
 *   GET /health             -> {status:"healthy", chainHead, relayerAddress}
 *   OPTIONS                 -> 204 + CORS headers
 */
export function createHttpServer(opts: HttpServerOptions): HttpServerHandle {
  const idempotency = new Map<string, string>();
  const statuses = new Map<string, { status: string; blockNumber?: number }>();
  const server: HttpServer = createServer((req, res) => void dispatch(req, res));

  let boundPort = 0;

  return {
    async start(port: number): Promise<number> {
      await new Promise<void>((resolve, reject) => {
        const s = server.listen(port, "127.0.0.1", () => resolve());
        s.once("error", reject);
      });
      const addr = server.address();
      if (addr && typeof addr === "object") {
        boundPort = addr.port;
      }
      return boundPort;
    },
    async stop(): Promise<void> {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
    },
    getPort(): number {
      return boundPort;
    },
  };

  async function dispatch(req: IncomingMessage, res: ServerResponse<IncomingMessage>): Promise<void> {
    // node:http response: set CORS headers on every response (stratum_3).
    setCors(res);
    const raw = req.url ?? "/";
    const url = new URL(raw, "http://localhost");
    const path = url.pathname;

    if (req.method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    if (req.method === "GET" && path === "/fees") {
      const q = url.searchParams.get("chainId");
      const supported = [opts.chainId];
      if (q !== null) {
        const cid = parseInt(q, 10);
        if (!supported.includes(cid)) {
          res.writeHead(404, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "unknown chainId", supported }));
          return;
        }
      }
      const schedule = opts.feeSchedule.issue();
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(schedule));
      return;
    }

    if (req.method === "GET" && path === "/health") {
      let chainHead: string | number;
      try {
        chainHead = await opts.getChainHead();
      } catch {
        chainHead = 0;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ status: "healthy", chainHead, relayerAddress: opts.relayerAddress }));
      return;
    }

    if (req.method === "GET" && (path === "/status" || path.startsWith("/status/"))) {
      const segs = path.split("/");
      const txHash = segs[segs.length - 1] ?? "";
      const known = statuses.get(txHash);
      if (known) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(known));
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ status: "pending" }));
      return;
    }

    if (req.method === "POST" && path === "/relay") {
      const body = await readBody(req);
      let json: Record<string, unknown>;
      try {
        json = JSON.parse(body) as Record<string, unknown>;
      } catch {
        json = {};
      }
      const required = ["chainId", "to", "data", "feesCacheId"];
      const trulyMissing = required.filter((k) => !(k in json) || json[k] === undefined || json[k] === "");
      if (trulyMissing.length > 0) {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "Missing required fields: " + required.join(", ") }));
        return;
      }
      const request = {
        chainId: json["chainId"],
        to: json["to"],
        data: json["data"],
        feesCacheId: json["feesCacheId"],
      };
      const idempotencyKey = json["idempotencyKey"] as string | undefined;

      if (idempotencyKey !== undefined && idempotency.has(idempotencyKey)) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ txHash: idempotency.get(idempotencyKey), status: "pending" }));
        return;
      }

      try {
        const result = await opts.relay.relay(
          {
            chainId: Number(request["chainId"]),
            to: request["to"] as Addr,
            data: request["data"] as Addr,
            feesCacheId: request["feesCacheId"] as string,
          },
        );
        if (idempotencyKey) {
          idempotency.set(idempotencyKey, result.txHash);
        }
        statuses.set(result.txHash, { status: "pending" });
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ txHash: result.txHash, status: "pending" }));
      } catch (e) {
        if (e instanceof RelayError) {
          res.writeHead(e.status, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: e.message, code: e.code }));
          return;
        }
        res.writeHead(500, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "relay failed" }));
      }
      return;
    }

    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "not found" }));
  }
}

function setCors(res: ServerResponse<IncomingMessage>): void {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve) => {
    let data = "";
    req.on("data", (c) => (data += c));
    req.on("end", () => resolve(data));
  });
}
