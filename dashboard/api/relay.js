import { allowedOrigins, handleRelay } from "../relay-handler.js";

export default async function handler(req, res) {
  if (req.method !== "POST") {
    res.status(405).json({ error: "POST only" });
    return;
  }
  const body = typeof req.body === "string" ? JSON.parse(req.body) : req.body;
  const out = await handleRelay(body, req.headers.origin, allowedOrigins());
  res.status(out.status).json(out.json);
}
