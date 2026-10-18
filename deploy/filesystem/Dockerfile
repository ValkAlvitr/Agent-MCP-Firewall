FROM mcp/filesystem:latest
RUN npm install --global supergateway@3.4.3 \
    && npm cache clean --force
USER 1000:1000
ENTRYPOINT ["supergateway"]
CMD ["--stdio", "node /app/dist/index.js /workspace", "--outputTransport", "streamableHttp", "--stateful", "--sessionTimeout", "1800000", "--protocolVersion", "2025-06-18", "--port", "8898", "--streamableHttpPath", "/mcp", "--healthEndpoint", "/health", "--logLevel", "none"]
