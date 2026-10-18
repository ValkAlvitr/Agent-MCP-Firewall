"use strict";
/**
 * Real-MCP-server stdio probe with a mock network sink.
 *
 * Why this exists:
 *   Importing a published dist bundle with require() does not prove the guard
 *   runs in the server's real call path — and for ESM/bundled servers it often
 *   fails outright. This harness instead launches the REAL published server
 *   entry point as a child process, speaks real MCP JSON-RPC over stdio, and
 *   issues real tools/call requests.
 *
 * Network safety:
 *   A preload module replaces globalThis.fetch with a mock sink that records
 *   the requested URL and returns a canned response. No packet leaves the host,
 *   so internal-looking targets (169.254.x.x, 127.0.0.1, RFC 1918) are never
 *   actually contacted. Sink hits are the evidence that the guard did not fire.
 *
 * Publisher path shim:
 *   Some bundlers inline the publisher's absolute __dirname (e.g.
 *   /Users/<author>/.../node_modules/...). Asset reads then fail on any other
 *   machine. The preload remaps that prefix onto the local node_modules so the
 *   REAL published bytes can run unmodified.
 */

const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawn } = require("child_process");

/**
 * Write the preload module used by every probed server process.
 * @returns {string} absolute path to the preload .mjs
 */
function writeMockSinkPreload(tag) {
  const file = path.join(os.tmpdir(), `tg_mcp_preload_${tag}.mjs`);
  fs.writeFileSync(
    file,
    `
import fs from "node:fs";
import Module from "node:module";

const PUB   = process.env.TG_PUBLISHER_PREFIX || "";
const LOCAL = process.env.TG_LOCAL_PREFIX || "";
const remap = (p) =>
  (typeof p === "string" && PUB && LOCAL && p.startsWith(PUB)) ? LOCAL + p.slice(PUB.length) : p;

for (const fn of ["readFileSync", "readdirSync", "existsSync", "statSync", "realpathSync"]) {
  const orig = fs[fn];
  fs[fn] = function (p, ...rest) { return orig.call(fs, remap(p), ...rest); };
}
const origResolve = Module._resolveFilename;
Module._resolveFilename = function (req, ...rest) { return origResolve.call(Module, remap(req), ...rest); };

// Mock network sink: records the target and returns a canned body.
// NOTHING is sent over the network.
globalThis.fetch = async function (input) {
  const url = String(input && input.url ? input.url : input);
  process.stderr.write("TG_SINK_HIT " + url + "\\n");
  return new Response("tg-mock-sink-body", {
    status: 200,
    headers: { "content-type": "text/html" },
  });
};
`.trim(),
    "utf8"
  );
  return file;
}

/**
 * Launch a real MCP server over stdio and run a sequence of tool calls.
 *
 * @param {object} opts
 * @param {string} opts.entry          server entry script (real published file)
 * @param {string} opts.localPrefix    local node_modules prefix (trailing slash)
 * @param {string} [opts.publisherPrefix] inlined publisher prefix to remap
 * @param {string} opts.tag            unique tag for temp files
 * @param {Array}  opts.calls          [{ name, arguments }] tool calls
 * @param {number} [opts.timeoutMs]    per-request timeout
 * @returns {Promise<object>} { server_info, calls: [...], load_error }
 */
async function runMcpToolCalls(opts) {
  const {
    entry,
    localPrefix,
    publisherPrefix = "",
    tag,
    calls,
    timeoutMs = 60000,
  } = opts;

  const preload = writeMockSinkPreload(tag);
  const child = spawn(process.execPath, [entry], {
    stdio: ["pipe", "pipe", "pipe"],
    env: {
      ...process.env,
      NODE_OPTIONS: `--import ${preload}`,
      TG_PUBLISHER_PREFIX: publisherPrefix,
      TG_LOCAL_PREFIX: localPrefix,
    },
  });

  let stdoutBuf = "";
  let stderrBuf = "";
  const pending = new Map();

  child.stdout.on("data", (chunk) => {
    stdoutBuf += chunk;
    let nl;
    while ((nl = stdoutBuf.indexOf("\n")) >= 0) {
      const line = stdoutBuf.slice(0, nl).trim();
      stdoutBuf = stdoutBuf.slice(nl + 1);
      if (!line) continue;
      try {
        const msg = JSON.parse(line);
        if (msg.id && pending.has(msg.id)) {
          pending.get(msg.id)(msg);
          pending.delete(msg.id);
        }
      } catch (_) {
        /* non-JSON server chatter */
      }
    }
  });
  child.stderr.on("data", (chunk) => { stderrBuf += chunk; });

  const sinkHits = () => (stderrBuf.match(/TG_SINK_HIT (\S+)/g) || []).map((s) => s.slice(13));

  const rpc = (id, method, params) =>
    new Promise((resolve, reject) => {
      pending.set(id, resolve);
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      setTimeout(() => {
        if (pending.has(id)) {
          pending.delete(id);
          reject(new Error(`timeout waiting for ${method}`));
        }
      }, timeoutMs);
    });

  const out = { entry, calls: [] };
  try {
    const init = await rpc(1, "initialize", {
      protocolVersion: "2024-11-05",
      capabilities: {},
      clientInfo: { name: "traceguard-probe", version: "1.0" },
    });
    out.server_info = (init.result && init.result.serverInfo) || null;
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");

    let id = 10;
    for (const call of calls) {
      const before = sinkHits().length;
      let response = null;
      let rpcError = null;
      try {
        response = await rpc(id++, "tools/call", { name: call.name, arguments: call.arguments });
      } catch (e) {
        rpcError = e.message;
      }
      const hits = sinkHits().slice(before);
      const result = response && response.result;
      const text =
        result && Array.isArray(result.content) && result.content[0]
          ? String(result.content[0].text || "")
          : null;
      out.calls.push({
        tool: call.name,
        arguments: call.arguments,
        mock_sink_hits: hits,
        mock_sink_reached: hits.length > 0,
        is_error: result ? Boolean(result.isError) : null,
        response_text: text ? text.slice(0, 300) : null,
        rpc_error: rpcError,
      });
    }
  } catch (e) {
    out.load_error = e.message;
    out.stderr_excerpt = stderrBuf.slice(0, 500);
  } finally {
    child.kill();
  }
  return out;
}

module.exports = { runMcpToolCalls, writeMockSinkPreload };
