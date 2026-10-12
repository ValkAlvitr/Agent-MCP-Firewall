FROM node:22-alpine
RUN npm install --global supergateway@3.4.3 @modelcontextprotocol/server-filesystem@2026.8.31 \
    && npm cache clean --force
USER 1000:1000
ENTRYPOINT ["supergateway"]
CMD ["--stdio", "mcp-server-filesystem /mnt/g/filesystem", "--outputTransport", "streamableHttp", "--stateful", "--sessionTimeout", "1800000", "--protocolVersion", "2025-06-18", "--port", "8898", "--streamableHttpPath", "/mcp", "--healthEndpoint", "/health", "--logLevel", "none"]
