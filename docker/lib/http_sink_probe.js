"use strict";
/**
 * Real-HTTP-server probe with an intercepting mock network sink.
 *
 * Why this exists:
 *   For SSRF CVEs the question is not "does a validator function return false"
 *   but "does an attacker-supplied host actually reach the outbound HTTP layer
 *   of the real server". Extracting a function from a bundle and calling it
 *   cannot answer that. This harness launches the REAL published server, sends
 *   real HTTP requests to it, and observes what the server's own HTTP client
 *   tries to dial.
 *
 * Network safety:
 *   A --require preload wraps http.request / https.request. Every outbound call
 *   is recorded with its intended host/port/path and then rewritten to a local
 *   loopback recording server. The intended target is NEVER contacted — no
 *   packet reaches 169.254.169.254, RFC 1918 space, or any external host.
 *   Proxy env vars are stripped so the recorded host is the server's real
 *   intent rather than a proxy's address.
 */

const fs = require("fs");
const os = require("os");
const net = require("net");
const path = require("path");
const http = require("http");
const { spawn } = require("child_process");

const PROXY_VARS = [
  "http_proxy", "https_proxy", "all_proxy", "no_proxy",
  "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
];

/** Write the http/https interception preload. */
function writeSinkPreload(tag) {
  const file = path.join(os.tmpdir(), `tg_http_sink_preload_${tag}.cjs`);
  fs.writeFileSync(
    file,
    `
"use strict";
const fs = require("fs");
const http = require("http");
const https = require("https");
const SINK = process.env.TG_SINK_FILE;
const REDIR_PORT = Number(process.env.TG_SINK_PORT);
const httpRequest = http.request;

function record(entry) {
  let log = [];
  try { log = JSON.parse(fs.readFileSync(SINK, "utf8")); } catch (_) {}
  log.push(entry);
  fs.writeFileSync(SINK, JSON.stringify(log));
}

function patch(mod, scheme) {
  const orig = mod.request;
  mod.request = function (a, b, c) {
    let opts = a, cb = b;
    if (typeof a === "string" || a instanceof URL) {
      const u = typeof a === "string" ? new URL(a) : a;
      opts = { protocol: u.protocol, hostname: u.hostname, port: u.port,
               path: u.pathname + u.search, ...(typeof b === "object" && b ? b : {}) };
      cb = typeof b === "function" ? b : c;
    }
    const host = opts.hostname || opts.host || "";
    const port = opts.port || (scheme === "https" ? 443 : 80);
    record({ scheme, intended_host: String(host), intended_port: String(port),
             path: String(opts.path || ""), method: String(opts.method || "GET") });
    // Rewrite to the loopback recorder. The intended target is never contacted.
    const redirected = { ...opts, protocol: "http:", hostname: "127.0.0.1",
      host: undefined, port: REDIR_PORT, agent: undefined, servername: undefined,
      headers: { ...(opts.headers || {}), "x-tg-intended-host": String(host) } };
    return httpRequest(redirected, cb);
  };
  mod.get = function (a, b, c) {
    const req = mod.request(a, b, c);
    req.end();
    return req;
  };
}
patch(http, "http");
patch(https, "https");
`.trim(),
    "utf8"
  );
  return file;
}

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

function startSinkServer(port) {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        tg_mock_sink: true,
        intended_host: req.headers["x-tg-intended-host"] || null,
      }));
    });
    srv.listen(port, "127.0.0.1", () => resolve(srv));
  });
}

function postJson(port, pathname, headers, body) {
  return new Promise((resolve) => {
    const payload = JSON.stringify(body);
    const req = http.request(
      { host: "127.0.0.1", port, path: pathname, method: "POST",
        headers: { "content-type": "application/json",
                   accept: "application/json, text/event-stream",
                   "content-length": Buffer.byteLength(payload), ...headers } },
      (res) => {
        let data = "";
        res.on("data", (d) => { data += d; });
        res.on("end", () => resolve({ status: res.statusCode, body: data }));
      }
    );
    req.on("error", (e) => resolve({ status: null, body: "", error: e.message }));
    req.write(payload);
    req.end();
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * Launch a real HTTP server and issue one request per case, recording what the
 * server's own HTTP client tried to dial.
 *
 * @param {object} opts
 * @param {string} opts.entry       server entry script (real published file)
 * @param {object} opts.env         extra env for the server (e.g. TRANSPORT, PORT key)
 * @param {string} opts.portEnvKey  env var the server reads its listen port from
 * @param {string} opts.requestPath HTTP path to POST to (e.g. "/mcp")
 * @param {string} opts.tag         unique tag for temp files
 * @param {Array}  opts.cases       [{ label, headers, body, is_internal_target }]
 * @param {number} [opts.bootMs]    wait before first request
 * @returns {Promise<object>} { server_log, cases: [...], start_error }
 */
async function runHttpServerCases(opts) {
  const {
    entry, env = {}, portEnvKey = "PORT", requestPath = "/mcp",
    tag, cases, bootMs = 3000,
  } = opts;

  const preload = writeSinkPreload(tag);
  const sinkFile = path.join(os.tmpdir(), `tg_http_sink_${tag}.json`);
  const sinkPort = await freePort();
  const serverPort = await freePort();
  const sinkServer = await startSinkServer(sinkPort);

  const childEnv = { ...process.env, ...env };
  for (const v of PROXY_VARS) delete childEnv[v];
  childEnv.NO_PROXY = "*";
  childEnv.no_proxy = "*";
  childEnv[portEnvKey] = String(serverPort);
  childEnv.TG_SINK_FILE = sinkFile;
  childEnv.TG_SINK_PORT = String(sinkPort);
  childEnv.NODE_OPTIONS = `--require ${preload}`;

  fs.writeFileSync(sinkFile, "[]", "utf8");
  const child = spawn(process.execPath, [entry], { stdio: ["ignore", "pipe", "pipe"], env: childEnv });
  let serverLog = "";
  child.stdout.on("data", (d) => { serverLog += d; });
  child.stderr.on("data", (d) => { serverLog += d; });

  const out = { entry, listen_port: serverPort, sink_port: sinkPort, cases: [] };
  try {
    await sleep(bootMs);
    for (const c of cases) {
      fs.writeFileSync(sinkFile, "[]", "utf8");
      const res = await postJson(serverPort, requestPath, c.headers || {}, c.body);
      let sink = [];
      try { sink = JSON.parse(fs.readFileSync(sinkFile, "utf8")); } catch (_) {}
      out.cases.push({
        label: c.label,
        is_internal_target: c.is_internal_target,
        request_headers: c.headers || {},
        http_status: res.status,
        response_excerpt: String(res.body || res.error || "").slice(0, 300),
        outbound_attempts: sink,
        outbound_reached_sink: sink.length > 0,
        outbound_hosts: sink.map((s) => s.intended_host),
      });
    }
  } catch (e) {
    out.start_error = e.message;
  } finally {
    child.kill("SIGKILL");
    sinkServer.close();
  }
  out.server_log = serverLog.slice(0, 600);
  return out;
}

module.exports = { runHttpServerCases, writeSinkPreload, freePort };
