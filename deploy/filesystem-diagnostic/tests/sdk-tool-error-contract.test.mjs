import assert from "node:assert/strict";
import fs from "node:fs";
import { test } from "node:test";

const sdkPath = new URL(
  "../node_modules/@modelcontextprotocol/sdk/dist/esm/server/mcp.js",
  import.meta.url,
);

test("only URL elicitation McpError escapes the tool-error boundary", () => {
  // The pinned SDK exposes this behavior only in its internal request handler.
  const sdkSource = fs.readFileSync(sdkPath, "utf8");
  const handlerStart = sdkSource.indexOf(
    "this.server.setRequestHandler(CallToolRequestSchema",
  );
  const catchStart = sdkSource.indexOf("catch (error) {", handlerStart);
  const catchEnd = sdkSource.indexOf("\n            }\n        });", catchStart);

  assert.notEqual(handlerStart, -1);
  assert.notEqual(catchStart, -1);
  assert.notEqual(catchEnd, -1);

  const handlerCatch = sdkSource.slice(catchStart, catchEnd);
  assert.match(
    handlerCatch,
    /if \(error instanceof McpError\) \{\s*if \(error\.code === ErrorCode\.UrlElicitationRequired\) \{\s*throw error;/,
  );
  assert.match(
    handlerCatch,
    /return projectFilesystemToolResult\(undefined, error\);/,
  );
  assert.doesNotMatch(
    handlerCatch,
    /if \(error instanceof McpError\) \{\s*throw error;/,
  );
});
