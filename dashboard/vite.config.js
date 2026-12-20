import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";
import { allowedOrigins, handleRelay } from "./relay-handler.js";

/** Serves POST /api/relay in `vite dev`, the same contract as the Vercel function. */
function relayPlugin() {
  return {
    name: "astral-relay",
    configureServer(server) {
      server.middlewares.use("/api/relay", (req, res) => {
        if (req.method !== "POST") {
          res.statusCode = 405;
          res.end();
          return;
        }
        let raw = "";
        req.on("data", (c) => (raw += c));
        req.on("end", async () => {
          let out;
          try {
            out = await handleRelay(JSON.parse(raw || "{}"), req.headers.origin, allowedOrigins());
          } catch (err) {
            out = { status: 500, json: { error: String(err.message || err) } };
          }
          res.statusCode = out.status;
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify(out.json));
        });
      });
    },
  };
}

export default defineConfig(({ mode }) => {
  // Load CHANNELS_API_KEY from dashboard/.env.local into process.env for the dev relay.
  Object.assign(process.env, loadEnv(mode, process.cwd(), ""));
  return {
    plugins: [react(), relayPlugin()],
    server: {
      port: 5173,
      fs: { allow: [".."] },
    },
  };
});
