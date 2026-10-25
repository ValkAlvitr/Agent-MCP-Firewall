# P1-2 official filesystem MCP bridge: digest-pinned Node base with exact
# npm packages. Versions and integrities are frozen in agent-mcp-support.json;
# a floating tag anywhere in this file is a release blocker.
FROM node@sha256:025b8e975a61d94e33abeafaad1255ef44e4898cf1a1b6446860009c72e6d284

RUN npm install -g \
      @modelcontextprotocol/server-filesystem@2026.7.10 \
      supergateway@3.4.3

# Non-root runtime; the workspace volume is mounted read-write at /workspace.
RUN addgroup -S -g 10001 mcp && adduser -S -u 10001 -G mcp mcp
USER 10001:10001
WORKDIR /workspace

EXPOSE 8898
