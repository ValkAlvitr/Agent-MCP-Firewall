FROM node@sha256:025b8e975a61d94e33abeafaad1255ef44e4898cf1a1b6446860009c72e6d284

ENV NODE_ENV=production
ENV PATH="/opt/traceguard/node_modules/.bin:${PATH}"
WORKDIR /opt/traceguard

COPY deploy/filesystem-diagnostic/package.json deploy/filesystem-diagnostic/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund

COPY deploy/filesystem-diagnostic/src/error-classifier.mjs ./src/error-classifier.mjs
COPY deploy/filesystem-diagnostic/tests/error-classifier.test.mjs ./tests/error-classifier.test.mjs
COPY deploy/filesystem-diagnostic/tests/sdk-tool-error-contract.test.mjs ./tests/sdk-tool-error-contract.test.mjs
COPY deploy/filesystem-diagnostic/patches/mcp-tool-error.patch ./patches/mcp-tool-error.patch
COPY demo/trusted_agent_host/agent-mcp-support.json ./agent-mcp-support.json

RUN node --input-type=module -e 'import fs from "node:fs"; \
  const manifest = JSON.parse(fs.readFileSync("agent-mcp-support.json", "utf8")); \
  const packageJson = JSON.parse(fs.readFileSync("package.json", "utf8")); \
  const lock = JSON.parse(fs.readFileSync("package-lock.json", "utf8")); \
  const pins = [["@modelcontextprotocol/server-filesystem", manifest.mcp.version, manifest.mcp.npm_integrity], ["supergateway", manifest.mcp.bridge_version, manifest.mcp.bridge_integrity], ["@modelcontextprotocol/sdk", packageJson.dependencies["@modelcontextprotocol/sdk"], null], ["diff", packageJson.dependencies.diff, null]]; \
  for (const [name, expectedVersion, expectedIntegrity] of pins) { \
    const versionParts = expectedVersion.split("."); \
    if (versionParts.length !== 3 || versionParts.some(part => !Number.isSafeInteger(Number(part)) || String(Number(part)) !== part)) throw new Error(`non-exact version for ${name}`); \
    if (packageJson.dependencies[name] !== expectedVersion) throw new Error(`package version mismatch for ${name}`); \
    const locked = lock.packages[`node_modules/${name}`]; \
    if (!locked || locked.version !== expectedVersion) throw new Error(`lock version mismatch for ${name}`); \
    if (!locked.integrity) throw new Error(`missing lock integrity for ${name}`); \
    if (expectedIntegrity && locked.integrity !== expectedIntegrity) throw new Error(`manifest integrity mismatch for ${name}`); \
  }'

RUN node --input-type=module -e 'import fs from "node:fs"; import { applyPatch } from "diff"; \
  const patchText = fs.readFileSync("patches/mcp-tool-error.patch", "utf8"); \
  const sections = patchText.split("\n--- a/").map((section, index) => index ? `--- a/${section}` : section).filter(section => section.startsWith("--- a/")); \
  if (sections.length !== 2) throw new Error("unexpected patch file count"); \
  const updates = sections.map(section => { \
    const path = section.slice(0, section.indexOf("\n")).slice("--- a/".length); \
    if (!path || path === section) throw new Error("patch target missing"); \
    const source = fs.readFileSync(path, "utf8"); \
    const output = applyPatch(source, section.trimEnd(), { fuzzFactor: 0 }); \
    if (output === false) throw new Error(`patch context mismatch for ${path}`); \
    return [path, output]; \
  }); \
  for (const [path, output] of updates) fs.writeFileSync(path, output);' \
 && node --test tests/error-classifier.test.mjs \
 && node --test tests/sdk-tool-error-contract.test.mjs \
 && node --check node_modules/@modelcontextprotocol/sdk/dist/esm/server/mcp.js \
 && node --check node_modules/@modelcontextprotocol/server-filesystem/dist/lib.js \
 && node --input-type=module -e 'import fs from "node:fs"; \
  const sdk = fs.readFileSync("node_modules/@modelcontextprotocol/sdk/dist/esm/server/mcp.js", "utf8"); \
  const server = fs.readFileSync("node_modules/@modelcontextprotocol/server-filesystem/dist/lib.js", "utf8"); \
  if (!sdk.includes("projectFilesystemToolResult(undefined, error)")) throw new Error("SDK projection patch missing"); \
  if (sdk.includes("String(error)")) throw new Error("SDK still stringifies exceptions"); \
  if (!sdk.includes("if (error.code === ErrorCode.UrlElicitationRequired) {")) throw new Error("SDK elicitation protocol error guard missing"); \
  if (!server.includes("throw new PathRejectedError()")) throw new Error("path rejection patch missing");'

RUN addgroup -S -g 10001 mcp \
 && adduser -S -u 10001 -G mcp mcp \
 && command -v supergateway

USER 10001:10001
WORKDIR /workspace
ENTRYPOINT ["supergateway"]
