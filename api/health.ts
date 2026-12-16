import type { IncomingMessage, ServerResponse } from "node:http";
import { API_KEY_HEADER, checkApiKey, readEnvApiKey } from "../server/security.ts";

export default function handler(req: IncomingMessage, res: ServerResponse) {
  res.setHeader("Content-Type", "application/json");
  // Defense in depth: middleware.ts already enforces this at the edge.
  const raw = req.headers[API_KEY_HEADER];
  const auth = checkApiKey(Array.isArray(raw) ? raw[0] : raw, readEnvApiKey());
  if (!auth.ok) {
    res.statusCode = auth.status;
    res.end(JSON.stringify({ error: auth.error }));
    return;
  }
  res.statusCode = 200;
  res.end(JSON.stringify({ ok: true, name: "WOLF DEFENDER", mode: "defensive" }));
}
