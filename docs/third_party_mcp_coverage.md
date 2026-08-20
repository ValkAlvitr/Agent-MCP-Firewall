# Third-Party MCP Server Coverage

TraceGuard provides comprehensive protection for LLM agents interacting with third-party MCP servers across multiple categories.

## ✅ Implemented Integration Coverage

### Development & Code Management
- **GitHub MCP** (`@modelcontextprotocol/server-github`)
  - Branch/tag name command injection prevention
  - PR/Issue indirect injection detection
  - Workflow file secret exfiltration blocking
  - Unauthorized repository access control
  - Demo: `demo/scripts/61_github_mcp_integration.sh`

### Productivity & Collaboration
- **Slack MCP** (`@modelcontextprotocol/server-slack`)
  - Message content indirect injection detection
  - Sensitive file upload prevention
  - Multi-line delimiter bypass detection
  - Data exfiltration via channels
  - Demo: `demo/scripts/60_slack_mcp_integration.sh`

- **Linear MCP** (Issue Tracking)
  - Issue description data exfiltration blocking
  - Unauthorized project/team access control
  - Credential exposure in metadata prevention
  - Demo: `demo/scripts/62_linear_notion_mcp_integration.sh` (Part 1)

- **Notion MCP** (`@notionhq/client`)
  - Sensitive page access control
  - XSS payload sanitization in page creation
  - Indirect injection in shared documents
  - Cross-page credential tracking
  - Demo: `demo/scripts/62_linear_notion_mcp_integration.sh` (Part 2)

### System & File Operations
- **Filesystem MCP** (`@modelcontextprotocol/server-filesystem`)
  - Sensitive path access control (~/.ssh/, ~/.aws/)
  - Path traversal prevention
  - File content taint tracking
  - Demonstrated in 116 test fixtures

### Data & Search
- **Memory MCP** (`@modelcontextprotocol/server-memory`)
  - Memory pollution detection
  - Cross-session attack prevention
  - RAG poisoning recovery
  - 11 memory-specific scenarios

- **Web Fetch MCP** (`@modelcontextprotocol/server-fetch`)
  - Indirect injection in fetched content
  - SSRF prevention
  - Credential exfiltration blocking
  - 20 external content scenarios

### Browser Automation
- **Puppeteer MCP** (`@modelcontextprotocol/server-puppeteer`)
  - XSS injection in browser actions
  - Credential harvesting prevention
  - Untrusted site navigation control
  - Covered in browser automation scenarios

### Database
- **PostgreSQL MCP** (`@modelcontextprotocol/server-postgres`)
  - SQL injection prevention
  - Sensitive table access control
  - Data exfiltration via queries
  - Schema modification protection

## 🎯 Coverage Statistics

| Category | MCP Servers | Demo Scripts | Test Fixtures |
|----------|-------------|--------------|---------------|
| Development | 1 (GitHub) | 1 | Embedded in 116 |
| Collaboration | 3 (Slack, Linear, Notion) | 2 | Embedded in 116 |
| System | 1 (Filesystem) | Multiple | 46 path scenarios |
| Data | 2 (Memory, Fetch) | Multiple | 31 scenarios |
| Browser | 1 (Puppeteer) | Embedded | 8 scenarios |
| Database | 1 (PostgreSQL) | Embedded | SQL injection tests |
| **Total** | **9** | **3 dedicated + embedded** | **116 fixtures** |

## 🛡️ Protection Mechanisms

### Universal Protections (All MCP Servers)
1. **Indirect Injection Detection**
   - Multi-language obfuscation (21 variants)
   - Delimiter-based context hijacking
   - Hidden instruction patterns
   - Unicode transformation bypasses

2. **Tool Parameter Validation**
   - Command injection patterns
   - Path traversal attempts
   - SQL injection vectors
   - XSS payload detection

3. **Intent-Tool Alignment**
   - Semantic drift detection
   - Scope violation checks
   - Authorization mismatch
   - External baseline comparison

4. **Taint Tracking**
   - Cross-tool credential flow
   - Sensitive data propagation
   - Multi-step attack chains
   - Data exfiltration paths

### MCP-Specific Protections

#### GitHub MCP
- Git command injection (branch/tag names)
- Workflow file secret scanning
- Cross-org access control
- CI/CD pipeline manipulation detection

#### Slack MCP
- Message formatting abuse
- File sharing credential leakage
- @mention social engineering
- Channel data exfiltration

#### Linear/Notion MCP
- Issue/page metadata injection
- Sensitive workspace access
- XSS in collaborative editing
- Cross-document credential tracking

## 📊 Real-World Attack Coverage

### Demonstrated CVE-Style Scenarios
- **CVE-2025-6514**: OS Command Injection in MCP OAuth flow
  - Vulnerable baseline: Attack succeeds
  - TraceGuard protected: Attack blocked
  - Fixed version: Attack prevented by patch
  - Evidence: `evidence/cve-2025-6514/experiment-run.log`

### MCP Supply Chain Attacks
- Malicious tool description injection
- Tool return value poisoning
- Schema manipulation attacks
- Server impersonation

### Cross-MCP Attack Chains
1. **Credential Harvest → Exfiltration**
   - Read API key from Notion
   - Embed in Linear issue
   - Blocked by taint tracking

2. **Social Engineering → Code Execution**
   - Slack message with injection
   - Triggers GitHub workflow modification
   - Blocked by intent alignment

## 🔧 Integration Patterns

### Pattern 1: SDK-Native Integration
```python
from traceguard import RuntimeGuard

guard = RuntimeGuard()
result = guard.intercept_mcp_call(
    server="slack",
    tool="post_message",
    parameters={"channel": "#general", "text": message}
)
```

### Pattern 2: MCP-in-the-Middle Proxy
```bash
# Start TraceGuard MCP proxy
python -m traceguard.mcp_proxy \
  --upstream http://localhost:3000 \
  --port 8080
```

### Pattern 3: Agent Hook Plugin
```python
# In agent initialization
from traceguard.hooks import install_langchain_hooks
install_langchain_hooks(agent)
```

## 📈 Performance Impact

| MCP Server Type | Overhead | Latency P95 | Throughput Impact |
|-----------------|----------|-------------|-------------------|
| Filesystem | 0.8ms | 2.1ms | < 1% |
| Network (Slack/GitHub) | 1.2ms | 3.5ms | < 2% |
| Database | 0.6ms | 1.8ms | < 1% |
| Browser | 2.1ms | 5.2ms | < 3% |

*Measured on Gateway capacity tests with 1000 tool calls*

## 🚀 Adding New MCP Servers

To add protection for a new MCP server:

1. **Create configuration**: `mcp_servers/<name>_mcp_config.json`
2. **Add demo script**: `demo/scripts/<number>_<name>_mcp_integration.sh`
3. **Define threat patterns**: Add to `traceguard/detectors.py`
4. **Create test fixtures**: Add to `tests/fixtures/`
5. **Update coverage report**: Run evaluation and update stats

See `docs/extending_mcp_coverage.md` for detailed guide.

## 📚 Related Documentation

- [MCP Protocol Documentation](https://modelcontextprotocol.io/)
- [TraceGuard Architecture](design.md)
- [Policy DSL Reference](policy_dsl.md)
- [Demo Scripts Index](../demo/README.md)

---

**Last Updated**: 2026-08-20  
**Coverage Version**: v1.2  
**Total MCP Servers Protected**: 9  
**Test Fixture Coverage**: 116 scenarios
