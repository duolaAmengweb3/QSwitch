import http from "node:http";

/**
 * Starts a local HTTP forwarder pointing to `targetUrl` using Node 24 fetch
 * (with `NODE_USE_ENV_PROXY=1`) when an HTTPS proxy is configured, so
 * `stellar-cli` (which ignores HTTPS_PROXY) works transparently.
 * Returns `{ rpcUrl, cliEnv, close }`.
 */
export async function createRpcEndpoint(targetUrl = "https://soroban-testnet.stellar.org") {
  const hasProxy = Boolean(process.env.HTTPS_PROXY || process.env.https_proxy || process.env.ALL_PROXY || process.env.all_proxy);
  if (!hasProxy) {
    return {
      rpcUrl: targetUrl,
      cliEnv: process.env,
      close: async () => {},
    };
  }

  const server = http.createServer(async (req, res) => {
    try {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const body = Buffer.concat(chunks);
      const headers = { "Content-Type": req.headers["content-type"] || "application/json" };
      const upstream = await fetch(targetUrl, {
        method: req.method || "POST",
        headers,
        body: req.method === "GET" || req.method === "HEAD" ? undefined : body,
        signal: AbortSignal.timeout(45000),
      });
      const text = await upstream.text();
      res.writeHead(upstream.status, {
        "Content-Type": upstream.headers.get("content-type") || "application/json",
      });
      res.end(text);
    } catch (err) {
      res.writeHead(502, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: String(err) }));
    }
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const rpcUrl = `http://127.0.0.1:${port}`;
  const cliEnv = {
    ...process.env,
    HTTP_PROXY: "",
    HTTPS_PROXY: "",
    ALL_PROXY: "",
    http_proxy: "",
    https_proxy: "",
    all_proxy: "",
    NO_PROXY: "127.0.0.1,localhost",
    no_proxy: "127.0.0.1,localhost",
  };
  return {
    rpcUrl,
    cliEnv,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}
