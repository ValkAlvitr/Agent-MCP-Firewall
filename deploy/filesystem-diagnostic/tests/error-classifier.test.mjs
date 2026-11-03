import assert from "node:assert/strict";
import { test } from "node:test";

import { classifyFilesystemError, PathRejectedError } from "../src/error-classifier.mjs";

const SENTINEL = "/private/SENTINEL_PATH/SENTINEL_CONTENT";

function errorWithCode(code) {
  const error = new Error(SENTINEL);
  error.code = code;
  return error;
}

function trackMessageReads(error) {
  let reads = 0;
  Object.defineProperty(error, "message", {
    configurable: true,
    get() {
      reads += 1;
      throw new Error("classifier accessed message");
    },
  });
  return () => reads;
}

test("classifies ENOENT without reading or returning error content", () => {
  const error = errorWithCode("ENOENT");
  const messageReads = trackMessageReads(error);

  const result = classifyFilesystemError(error);

  assert.equal(result, "not_found");
  assert.equal(messageReads(), 0);
  assert.equal(result.includes(SENTINEL), false);
});

test("classifies EACCES and EPERM as permission denied without reading messages", () => {
  for (const code of ["EACCES", "EPERM"]) {
    const error = errorWithCode(code);
    const messageReads = trackMessageReads(error);

    const result = classifyFilesystemError(error);

    assert.equal(result, "permission_denied");
    assert.equal(messageReads(), 0);
    assert.equal(result.includes(SENTINEL), false);
  }
});

test("classifies an exported PathRejectedError without reading or returning its message", () => {
  const error = new PathRejectedError(SENTINEL);
  const messageReads = trackMessageReads(error);

  const result = classifyFilesystemError(error);

  assert.equal(result, "path_rejected");
  assert.equal(messageReads(), 0);
  assert.equal(result.includes(SENTINEL), false);
});

test("returns unknown for arbitrary errors without reading or returning their message", () => {
  const error = new Error(SENTINEL);
  const messageReads = trackMessageReads(error);

  const result = classifyFilesystemError(error);

  assert.equal(result, "unknown");
  assert.equal(messageReads(), 0);
  assert.equal(result.includes(SENTINEL), false);
});
