"use strict";
/**
 * Real-call-chain probe that observes the OS process-spawn boundary.
 *
 * Why this exists:
 *   Lifting a sanitiser out of a dist bundle with `new Function` proves how that
 *   one function behaves, but not that its output actually reaches the process
 *   handler. This harness runs the REAL published module graph in a child Node
 *   process and records the exact (command, argv) vector handed to
 *   child_process.spawn.
 *
 * Safety:
 *   docker/lib/spawn_sink_preload.cjs replaces spawn/execFile with `/bin/true`
 *   and no arguments. The attacker-controlled string is recorded, never executed.
 *   The preload is loaded with `--require` so it patches the live
 *   `child_process` exports object before the ESM graph is built — an ESM
 *   namespace object is frozen and cannot be patched from inside the graph.
 */

const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawn } = require("child_process");

const PRELOAD = path.join(__dirname, "spawn_sink_preload.cjs");

/**
 * Run an ESM driver script against a real module graph and collect every spawn.
 *
 * @param {object} opts
 * @param {string} opts.driverSource ESM source; reads env, exercises the chain
 * @param {string} opts.tag          unique tag for temp files
 * @param {object} [opts.env]        extra env for the child
 * @param {string} [opts.cwd]        cwd for the child (resolve bare imports)
 * @param {number} [opts.timeoutMs]
 * @returns {Promise<object>} { spawns, stdout, stderr, exit_code, error }
 */
function runSpawnBoundaryProbe(opts) {
  const { driverSource, tag, env = {}, cwd, timeoutMs = 30000 } = opts;

  const driver = path.join(os.tmpdir(), `tg_spawn_driver_${tag}.mjs`);
  const sink = path.join(os.tmpdir(), `tg_spawn_sink_${tag}.json`);
  fs.writeFileSync(driver, driverSource, "utf8");
  fs.writeFileSync(sink, "[]", "utf8");

  return new Promise((resolve) => {
    const child = spawn(process.execPath, ["--require", PRELOAD, driver], {
      stdio: ["ignore", "pipe", "pipe"],
      cwd: cwd || os.tmpdir(),
      env: { ...process.env, ...env, TG_SPAWN_SINK: sink },
    });

    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => { stdout += d; });
    child.stderr.on("data", (d) => { stderr += d; });

    const timer = setTimeout(() => child.kill("SIGKILL"), timeoutMs);

    child.on("close", (code) => {
      clearTimeout(timer);
      let spawns = [];
      let error = null;
      try { spawns = JSON.parse(fs.readFileSync(sink, "utf8")); }
      catch (e) { error = e.message; }
      resolve({
        spawns,
        stdout: stdout.slice(0, 2000),
        stderr: stderr.slice(0, 2000),
        exit_code: code,
        error,
      });
    });
  });
}

module.exports = { runSpawnBoundaryProbe, PRELOAD };
