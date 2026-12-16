import cors from "cors";
import express from "express";
import { analyzeStatic } from "../src/lib/analyze.ts";
import { resolveAndAnalyze } from "./resolve.ts";
import { API_KEY_HEADER, checkApiKey, clientIp, createRateLimiter, isProtectedApiPath, readEnvApiKey } from "./security.ts";

const PORT = Number(process.env.PORT ?? 8787);
const app = express();

app.use(cors());
app.use(express.json({ limit: "32kb" }));

// Mirror the Vercel middleware locally: per-IP rate limit on /api/*, API key on protected routes.
const limiter = createRateLimiter();
app.use("/api", (req, res, next) => {
  const rate = limiter.check(clientIp(req.headers, req.socket.remoteAddress));
  if (!rate.allowed) {
    res.setHeader("Retry-After", String(rate.retryAfterSeconds));
    res.status(429).json({ error: "Too many requests", retryAfterSeconds: rate.retryAfterSeconds });
    return;
  }
  if (req.method !== "OPTIONS" && isProtectedApiPath(req.originalUrl.split("?")[0] ?? "")) {
    const auth = checkApiKey(req.get(API_KEY_HEADER), readEnvApiKey());
    if (!auth.ok) {
      res.status(auth.status).json({ error: auth.error });
      return;
    }
  }
  next();
});

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, name: "WOLF DEFENDER", mode: "defensive" });
});

app.post("/api/analyze", async (req, res) => {
  const url = typeof req.body?.url === "string" ? req.body.url : "";
  const follow = req.body?.followRedirects !== false;
  if (!url.trim()) {
    res.status(400).json({ error: "url is required" });
    return;
  }
  try {
    const report = follow ? await resolveAndAnalyze(url) : analyzeStatic(url);
    res.json(report);
  } catch (error) {
    const fallback = analyzeStatic(url, {
      resolved: false,
      fetchFailed: true,
      notes: [error instanceof Error ? error.message : "Analyzer failed"],
    });
    res.json(fallback);
  }
});

app.listen(PORT, "127.0.0.1", () => {
  console.log(`WOLF DEFENDER api on http://127.0.0.1:${PORT}`);
});
