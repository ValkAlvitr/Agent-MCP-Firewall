"use strict";
/**
 * OS process-spawn boundary recorder.
 *
 * Loaded with `node --require` BEFORE the ESM graph is built, so that the live
 * `child_process` exports object seen by `import childProcess from
 * 'node:child_process'` is already patched. (Patching it from inside an ESM
 * module fails: ESM namespace objects are frozen.)
 *
 * Every spawn is recorded with its command and full argv vector, then replaced
 * by `/bin/true` with no arguments. The attacker-controlled string is recorded
 * but never handed to a real handler, so nothing is executed.
 *
 * Env:
 *   TG_SPAWN_SINK  path to the JSON log file (array of records)
 */

const fs = require("fs");
const cp = require("child_process");

const SINK = process.env.TG_SPAWN_SINK;
const origSpawn = cp.spawn;
const origExecFile = cp.execFile;

function record(entry) {
  let log = [];
  try { log = JSON.parse(fs.readFileSync(SINK, "utf8")); } catch (_) {}
  log.push(entry);
  fs.writeFileSync(SINK, JSON.stringify(log));
}

cp.spawn = function (command, argv, opts) {
  record({
    api: "spawn",
    // The real call chain reached child_process.spawn() with these arguments.
    // The preload intercepts here — before any argument is handed to the OS —
    // and substitutes /bin/true with no arguments. Nothing attacker-controlled
    // is executed.
    reached_spawn_call_entry: true,
    reached_os_spawn_boundary: true,   // kept for backward compat
    command: String(command),
    argv: Array.isArray(argv) ? argv.map(String) : argv,
    // shell:true would mean the argv string is parsed by a shell.
    shell_option: opts && opts.shell ? String(opts.shell) : false,
  });
  // Harmless stand-in. The recorded command/argv are NOT executed.
  return origSpawn("/bin/true", [], { stdio: "ignore", detached: true });
};

cp.execFile = function (file, argv, opts, cb) {
  record({
    api: "execFile",
    // The real call chain reached child_process.execFile() with these arguments.
    // The preload intercepts here — before any argument is handed to the OS —
    // and substitutes /bin/true with no arguments. Nothing attacker-controlled
    // is executed.
    reached_spawn_call_entry: true,
    reached_os_spawn_boundary: true,   // kept for backward compat
    command: String(file),
    argv: Array.isArray(argv) ? argv.map(String) : argv,
    shell_option: opts && opts.shell ? String(opts.shell) : false,
  });
  const callback = typeof opts === "function" ? opts : cb;
  return origExecFile("/bin/true", [], {}, callback);
};
