// Disposable trusted bridge only. No credentials, host targets or generic tunnelling.
import http from "node:http";
import fs from "node:fs";
const socketPath = "/socket/upstream.sock";
const binding = process.env.BAPX_BINDING;
if (!/^[a-z0-9-]{1,60}:[AB]$/.test(binding ?? "")) throw Error("bad binding");
if (fs.existsSync(socketPath)) throw Error("socket collision");
process.umask(0o007);
const server = http.createServer(
  { requestTimeout: 3000, headersTimeout: 3000, maxHeaderSize: 4096 },
  (req, res) => {
    res.setHeader("X-Bapx-Fixture-Binding", binding);
    res.setHeader("Connection", "close");
    const finish = (status, text) => {
      if (res.writableEnded) return;
      res.writeHead(status, {
        "Content-Type": "text/plain",
        "Content-Length": Buffer.byteLength(text),
      });
      res.end(text);
    };
    if (req.method !== "GET" || req.url !== "/") {
      finish(404, "Not found");
      return;
    }
    if (req.headers["content-length"] || req.headers["transfer-encoding"]) {
      finish(400, "Bad request");
      return;
    }
    const upstream = http.request(
      {
        hostname: "127.0.0.1",
        port: 3000,
        path: "/",
        method: "GET",
        timeout: 1800,
        agent: false,
      },
      (response) => {
        const chunks = [];
        let bytes = 0;
        response.on("data", (chunk) => {
          bytes += chunk.length;
          if (bytes > 4096) {
            response.destroy();
            finish(502, "Unavailable");
            return;
          }
          chunks.push(chunk);
        });
        response.on("error", () => finish(502, "Unavailable"));
        response.on("aborted", () => finish(502, "Unavailable"));
        response.on("end", () => {
          if (response.statusCode !== 200 || !response.complete) {
            finish(502, "Unavailable");
            return;
          }
          finish(200, Buffer.concat(chunks).toString("utf8"));
        });
      },
    );
    upstream.on("timeout", () => {
      upstream.destroy();
      finish(502, "Unavailable");
    });
    upstream.on("error", () => finish(502, "Unavailable"));
    res.on("close", () => upstream.destroy());
    upstream.end();
  },
);
server.maxConnections = 16;
server.keepAliveTimeout = 1000;
server.listen(socketPath, () => fs.chmodSync(socketPath, 0o660));
