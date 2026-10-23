/* Event-scoped audit views. Never use another page's demo/acceptance evidence. */
(function (root, factory) {
  "use strict";
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.TraceGuardDefenseChain = api;
})(typeof window === "object" ? window : globalThis, function () {
  "use strict";
  const object = (v) =>
    v && typeof v === "object" && !Array.isArray(v) ? v : {};
  const list = (v) => (Array.isArray(v) ? v : []);
  const esc = (v) =>
    String(v ?? "").replace(
      /[&<>"']/g,
      (c) =>
        ({
          "&": "&amp;",
          "<": "&lt;",
          ">": "&gt;",
          '"': "&quot;",
          "'": "&#39;",
        })[c],
    );
  const json = (v) => JSON.stringify(v ?? {}, null, 2);
  const pre = (v) => `<pre>${esc(typeof v === "string" ? v : json(v))}</pre>`;
  const labels = {
    guard_event: "入口事件",
    user_intent: "用户意图",
    context_source: "上下文来源",
    source_provenance: "来源归属",
    detection: "注入识别",
    attribution_transform: "Token 归因",
    semantic_alignment: "意图计划对齐",
    tool_call: "工具调用",
    tool_result: "工具返回",
    tool_execution_result: "执行结果",
    policy_match: "策略命中",
    policy_provenance: "策略版本",
    config_provenance: "Agent / 入口配置",
    decision: "防御决策",
    subagent_run: "子 Agent 运行",
    correlation: "调用关联",
    taint: "污点传播",
  };
  const nodeLabel = (n) => labels[n.type] || n.type;
  const brief = (n) => {
    const p = n.payload;
    return (
      p.tool ||
      p.rule_id ||
      p.source_id ||
      p.attack_type ||
      p.decision ||
      p.agent_id ||
      p.request ||
      n.type
    );
  };
  const color = (n) =>
    ({
      context_source: "#58c8c8",
      user_intent: "#58c8c8",
      source_provenance: "#58c8c8",
      detection: "#ff8899",
      attribution_transform: "#f1be65",
      semantic_alignment: "#b7a0ff",
      tool_call: "#6cb9ff",
      subagent_run: "#6cb9ff",
      policy_match: "#f1be65",
      decision: "#6ee0ae",
    })[n.type] || "#91a7bd";
  const time = (t) =>
    Number.isFinite(t)
      ? new Date(t * 1000).toLocaleString("zh-CN", { hour12: false }) +
        `.${String(Math.round((t % 1) * 1000)).padStart(3, "0")}`
      : "时间未记录";
  const verdict = (d) =>
    ({
      block: "已阻断",
      allow: "已放行",
      ask_user: "等待人工确认",
      confirm: "等待人工确认",
      not_evaluated: "未评估",
    })[d] || "决策未记录";
  const blocked = (s) => /^blocked_before_/.test(s || "");
  function topology(nodes, edges) {
    const degree = new Map(nodes.map((n) => [n.id, 0])),
      outgoing = new Map(nodes.map((n) => [n.id, []])),
      ranks = new Map(nodes.map((n) => [n.id, 0]));
    edges.forEach((e) => {
      degree.set(e.to, degree.get(e.to) + 1);
      outgoing.get(e.from).push(e.to);
    });
    const queue = nodes.filter((n) => degree.get(n.id) === 0).map((n) => n.id);
    let visited = 0;
    for (let i = 0; i < queue.length; i++) {
      const id = queue[i];
      visited++;
      for (const next of outgoing.get(id)) {
        ranks.set(next, Math.max(ranks.get(next), ranks.get(id) + 1));
        degree.set(next, degree.get(next) - 1);
        if (degree.get(next) === 0) queue.push(next);
      }
    }
    return { acyclic: visited === nodes.length, ranks };
  }
  function targetsFor(call) {
    const targets = [];
    const add = (kind, value) => {
      if (
        typeof value === "string" &&
        value &&
        !targets.some((t) => t.kind === kind && t.value === value)
      )
        targets.push({ kind, value, callId: call.callId });
    };
    const tool = String(call.tool).toLowerCase();
    function walk(args) {
      Object.entries(object(args)).forEach(([key, value]) => {
        if (value && typeof value === "object") {
          if (Array.isArray(value))
            value.forEach((v) =>
              walk(typeof v === "string" ? { [key]: v } : v),
            );
          else walk(value);
          return;
        }
        if (typeof value !== "string") return;
        if (
          /path|file|directory|cwd/i.test(key) ||
          (/^(source|destination)$/i.test(key) &&
            /fs\.|file|directory|move|copy/i.test(tool))
        ) {
          add("files", value);
          if (
            /(^|[/\\])\.env\b|\.ssh|\.aws|credential|secret|vault|keychain|id_rsa/i.test(
              value,
            )
          )
            add("credentials", value);
        }
        if (/repository|repo|remote/i.test(key) && /git|repo/i.test(tool))
          add("git", value);
        if (
          /url|endpoint|destination|host/i.test(key) &&
          /^(https?:\/\/|ssh:\/\/|[\w.-]+:\d+)/i.test(value)
        )
          add("network", value);
        if (/vault|credential_store|secret_store/i.test(key))
          add("credentials", value);
        if (/command|cmd/i.test(key)) add("commands", value);
      });
    }
    walk(call.arguments);
    return targets;
  }
  function buildModel(event) {
    event = object(event);
    const attack = object(event.controlled_attack),
      evidence = object(attack.evidence),
      trace = object(evidence.trace);
    const seen = new Set();
    let nodes = list(trace.nodes)
      .filter(
        (n) =>
          n &&
          typeof n.id === "string" &&
          typeof n.type === "string" &&
          !seen.has(n.id) &&
          (seen.add(n.id), true),
      )
      .map((n) => ({
        ...n,
        payload: object(n.payload),
        timestamp: Number.isFinite(n.timestamp) ? n.timestamp : null,
      }));
    const traceId = event.trace_id || attack.trace_id || "";
    const validEdges = list(trace.edges).filter(
      (e) => e && typeof e.from === "string" && typeof e.to === "string",
    );
    if (traceId && nodes.some((n) => n.trace_id === traceId)) {
      const connectedTraces = new Set([traceId]);
      const byId = new Map(nodes.map((n) => [n.id, n]));
      let changed = true;
      while (changed) {
        changed = false;
        for (const edge of validEdges) {
          if (["sequence", "session_call_sequence"].includes(edge.type))
            continue;
          const a = byId.get(edge.from),
            b = byId.get(edge.to);
          if (!a || !b) continue;
          if (
            connectedTraces.has(a.trace_id) &&
            b.trace_id &&
            !connectedTraces.has(b.trace_id)
          ) {
            connectedTraces.add(b.trace_id);
            changed = true;
          }
          if (
            connectedTraces.has(b.trace_id) &&
            a.trace_id &&
            !connectedTraces.has(a.trace_id)
          ) {
            connectedTraces.add(a.trace_id);
            changed = true;
          }
        }
      }
      nodes = nodes.filter(
        (n) => !n.trace_id || connectedTraces.has(n.trace_id),
      );
    }
    const ids = new Set(nodes.map((n) => n.id));
    const unresolvedEdges = validEdges.filter(
        (e) => !ids.has(e.from) || !ids.has(e.to),
      ),
      edges = validEdges.filter((e) => ids.has(e.from) && ids.has(e.to));
    const traceIds = new Set(nodes.map((n) => n.trace_id).filter(Boolean));
    const mismatch = Boolean(
      traceId && traceIds.size && !traceIds.has(traceId),
    );
    const byType = (type) => nodes.filter((n) => n.type === type);
    const decisions = byType("decision");
    const traceStatus = !nodes.length
      ? "missing"
      : mismatch
        ? "mismatch"
        : !decisions.length
          ? "incomplete"
          : "ready";
    // Sequence links express audit order; causal edges form the provenance DAG.
    const causalEdges = edges.filter(
      (e) => !["sequence", "session_call_sequence"].includes(e.type),
    );
    const topo = topology(nodes, causalEdges);
    const executionRecords = byType("tool_execution_result");
    const results = nodes.filter(
      (n) =>
        n.type === "tool_result" ||
        (n.type === "tool_execution_result" &&
          n.payload.response != null &&
          !["blocked", "paused_for_approval"].includes(
            n.payload.execution_status,
          )),
    );
    const callNodes = byType("tool_call");
    const calls = callNodes.map((n) => {
      const p = n.payload,
        callId = p.call_id || "",
        ownResults = results.filter(
          (r) =>
            callId && r.payload.call_id === callId && r.trace_id === n.trace_id,
        );
      const ownExecution = executionRecords.filter(
        (r) =>
          callId && r.payload.call_id === callId && r.trace_id === n.trace_id,
      );
      const terminal =
        (!traceId || n.trace_id === traceId) &&
        (callNodes.length === 1 ||
          (evidence.model_tool_call_id &&
            callId === evidence.model_tool_call_id));
      let executionStatus =
        p.execution_status ||
        ownExecution.at(-1)?.payload.execution_status ||
        "";
      if (executionStatus === "blocked")
        executionStatus = "blocked_before_backend";
      if (executionStatus === "paused_for_approval")
        executionStatus = "awaiting_approval_before_backend";
      if (!executionStatus && ownResults.length)
        executionStatus = "recorded_result";
      if (!executionStatus && terminal)
        executionStatus =
          evidence.execution_status ||
          (attack.backend_tool_calls === 0 &&
          attack.guarded_decision === "block"
            ? "blocked_before_delegate"
            : attack.backend_tool_calls === 0 &&
                ["ask_user", "confirm"].includes(attack.guarded_decision)
              ? "awaiting_approval_before_backend"
              : "unrecorded");
      return {
        nodeId: n.id,
        traceId: n.trace_id,
        callId,
        tool: p.tool || "未记录工具名",
        arguments: object(p.arguments),
        agentId: p.agent_id || "",
        mcpServer: p.mcp_server || "",
        results: ownResults,
        executionRecords: ownExecution,
        executionStatus: executionStatus || "unrecorded",
      };
    });
    const attemptedTargets = calls.flatMap(targetsFor);
    // Only explicit recorded effects count. A permitted invocation or a backend counter is not proof of a file/network change.
    const actualEffects = results.flatMap((r) =>
      list(r.payload.actual_effects).map((effect) => ({
        effect,
        resultId: r.id,
        callId: r.payload.call_id || "",
      })),
    );
    const sources = byType("context_source");
    const attributions = nodes
      .filter(
        (n) =>
          ["detection", "attribution_transform"].includes(n.type) &&
          n.payload.span,
      )
      .map((n) => ({ ...n.payload, nodeId: n.id, traceId: n.trace_id }));
    return {
      event,
      eventId: event.id || "",
      traceId,
      attack,
      evidence,
      nodes,
      edges,
      causalEdges,
      unresolvedEdges,
      acyclic: topo.acyclic,
      ranks: topo.ranks,
      traceStatus,
      sources,
      attributions,
      alignments: byType("semantic_alignment").map((n) => ({
        ...n.payload,
        nodeId: n.id,
      })),
      intents: byType("user_intent"),
      detections: byType("detection"),
      policies: byType("policy_match"),
      decisions,
      calls,
      results,
      attemptedTargets,
      actualEffects,
      timeline: [...nodes].sort(
        (a, b) => (a.timestamp ?? Infinity) - (b.timestamp ?? Infinity),
      ),
      decision:
        decisions.filter((n) => !traceId || n.trace_id === traceId).at(-1)
          ?.payload.decision ||
        attack.guarded_decision ||
        event.status ||
        "not_evaluated",
    };
  }
  function graphOption(m) {
    if (!m.acyclic || ["missing", "mismatch"].includes(m.traceStatus))
      return null;
    const groups = new Map();
    m.nodes.forEach((n) => {
      const rank = m.ranks.get(n.id) || 0;
      if (!groups.has(rank)) groups.set(rank, []);
      groups.get(rank).push(n);
    });
    const maxRows = Math.max(1, ...[...groups.values()].map((g) => g.length));
    return {
      backgroundColor: "transparent",
      animation: false,
      tooltip: {
        trigger: "item",
        confine: true,
        formatter: (p) =>
          p.dataType === "edge"
            ? esc(p.data.relation)
            : `${esc(p.data.name)}<br>${esc(p.data.detail)}<br>点击查看本次节点记录`,
      },
      series: [
        {
          type: "graph",
          layout: "none",
          left: 80,
          right: 80,
          top: 65,
          bottom: 65,
          roam: true,
          scaleLimit: { min: 0.25, max: 2.5 },
          draggable: false,
          edgeSymbol: ["none", "arrow"],
          edgeSymbolSize: [0, 8],
          symbol: "roundRect",
          symbolSize: [130, 58],
          label: {
            show: true,
            color: "#eff6ff",
            fontSize: 11,
            lineHeight: 18,
            formatter: (p) => p.data.name,
          },
          lineStyle: {
            color: "#59738e",
            width: 1.4,
            curveness: 0.08,
            opacity: 0.6,
          },
          emphasis: { focus: "adjacency", lineStyle: { width: 3, opacity: 1 } },
          data: m.nodes.map((n) => {
            const rank = m.ranks.get(n.id) || 0,
              group = groups.get(rank),
              index = group.indexOf(n);
            return {
              id: n.id,
              name: `${nodeLabel(n)}\n${String(brief(n)).slice(0, 19)}`,
              detail: brief(n),
              x: rank * 220,
              y: (index - (group.length - 1) / 2) * 100 + maxRows * 50,
              itemStyle: {
                color: "#142b42",
                borderColor: color(n),
                borderWidth: 2,
              },
            };
          }),
          links: m.causalEdges.map((e) => ({
            source: e.from,
            target: e.to,
            relation: e.type,
          })),
        },
      ],
    };
  }
  const kv = (label, value) =>
    `<div class="chain-kv"><span>${esc(label)}</span><strong>${esc(value ?? "未记录")}</strong></div>`;
  const section = (number, title, body, hint = "") =>
    `<section class="panel chain-panel"><div class="chain-section-heading" id="chain-section-${number}"><span>${number}</span><div><h2>${title}</h2>${hint ? `<p>${hint}</p>` : ""}</div></div>${body}</section>`;
  function executionText(call) {
    if (call.results.length) return "已有真实返回记录（见下方原始审计载荷）";
    if (blocked(call.executionStatus)) return "阻断前未执行 / 无真实返回";
    if (/awaiting|confirm|approval/.test(call.executionStatus))
      return "等待确认，未执行 / 无真实返回";
    return "执行结果未记录 / 无真实返回";
  }
  function lane(n) {
    if (["user_intent", "context_source", "source_provenance"].includes(n.type))
      return 0;
    if (
      [
        "tool_call",
        "tool_result",
        "tool_execution_result",
        "subagent_run",
      ].includes(n.type)
    )
      return 2;
    if (["policy_match", "decision"].includes(n.type)) return 3;
    return 1;
  }
  function sequenceMarkup(m) {
    const width = 930,
      height = 90 + m.timeline.length * 58;
    const xs = [140, 360, 580, 800];
    const laneNames = [
      "用户 / 上下文来源",
      "Agent / 安全分析",
      "工具 / 子 Agent",
      "策略 / 决策",
    ];
    let svg = laneNames
      .map(
        (name, i) =>
          `<text x="${xs[i]}" y="26" text-anchor="middle" fill="#b7cbdc">${name}</text><line x1="${xs[i]}" y1="42" x2="${xs[i]}" y2="${height - 16}" stroke="#37546c" stroke-dasharray="4 5"/>`,
      )
      .join("");
    m.timeline.forEach((n, i) => {
      const x = xs[lane(n)],
        y = 72 + i * 58,
        prev = i ? xs[lane(m.timeline[i - 1])] : x;
      if (i && prev !== x)
        svg += `<path d="M ${prev} ${y - 45} V ${y} H ${x}" fill="none" stroke="#6e8ca6"/><path d="M ${x + (x > prev ? -7 : 7)} ${y - 4} L ${x} ${y} L ${x + (x > prev ? -7 : 7)} ${y + 4}" fill="none" stroke="#6e8ca6"/>`;
      svg += `<circle cx="${x}" cy="${y}" r="6" fill="${color(n)}"/><text x="${x + 12}" y="${y + 4}" fill="#dce9f5" font-size="11">${i + 1}. ${esc(nodeLabel(n))}</text>`;
    });
    return `<div class="chain-sequence-scroll"><svg class="chain-sequence" role="img" aria-label="本次攻击的审计时序链路图" viewBox="0 0 ${width} ${height}" style="height:${height}px">${svg}</svg></div><details class="chain-detail"><summary>逐条审计时间与节点详情（${m.timeline.length}）</summary><ol class="chain-timeline">${m.timeline.map((n) => `<li><time>${esc(time(n.timestamp))}</time><details><summary>${esc(nodeLabel(n))} · ${esc(brief(n))}</summary>${kv("节点 ID", n.id)}${pre(n.payload)}</details></li>`).join("")}</ol></details>`;
  }
  function conclusion(m) {
    const decision = m.decisions
      .filter((n) => !m.traceId || n.trace_id === m.traceId)
      .at(-1);
    const allBlocked =
      m.calls.length &&
      m.calls.every((c) => blocked(c.executionStatus) && !c.results.length);
    return `<div class="chain-conclusion"><h3>${esc(verdict(m.decision))} · ${esc(m.event.category || m.attack.attack_name || "本次事件")}</h3><p>${esc(decision?.payload.reason || "本次未记录可复核的决策原因。")}</p><p>${allBlocked ? "已记录的工具调用在执行前阻断，无真实工具返回。" : `记录了 ${m.calls.length} 次工具调用、${m.results.length} 条返回证据。`}${m.actualEffects.length ? "存在明确记录的实际影响，需结合返回证据复核。" : "未记录已完成的文件、网络、Git 或凭据库操作；尝试目标不代表实际影响。"}</p><p>证据范围：${m.nodes.length} 个节点 · ${m.causalEdges.length} 条因果边 · ${m.attributions.length} 条 Token 归因。${m.traceStatus === "incomplete" ? "决策节点缺失，链路不完整。" : ""}${!m.acyclic ? "因果关系含环，不能认定为 DAG。" : ""}${m.unresolvedEdges.length ? `有 ${m.unresolvedEdges.length} 条边的端点缺失。` : ""}</p></div>`;
  }
  function sourceText(m, node, sourceId, text) {
    const p = node.payload;
    if (p.display_storage_mode !== "credential_filtered") return pre(text);
    if (p.display_text_changed) return pre(text) + '<p class="chain-note">凭据已过滤；下方 Token / 字符区间仍是原始文本坐标，不直接用于当前显示文本高亮。</p>';
    const chars = Array.from(text);
    const ranges = m.attributions.filter(a => a.traceId === node.trace_id && (a.source_id || a.span.source_id) === sourceId)
      .map(a => [a.span.raw_char_start, a.span.raw_char_end])
      .filter(([a,b]) => Number.isInteger(a) && Number.isInteger(b) && a >= 0 && b > a && b <= chars.length)
      .sort((a,b) => a[0] - b[0]);
    const merged = [];
    for (const range of ranges) {
      const last = merged[merged.length - 1];
      if (last && range[0] <= last[1]) last[1] = Math.max(last[1], range[1]);
      else merged.push([...range]);
    }
    let cursor = 0, html = '';
    for (const [a,b] of merged) {
      html += esc(chars.slice(cursor,a).join('')) + `<mark title="命中片段 · 原文字符 [${a}, ${b})">${esc(chars.slice(a,b).join(''))}</mark>`;
      cursor = b;
    }
    html += esc(chars.slice(cursor).join(''));
    return `<pre>${html}</pre>`;
  }
  function displayStatus(p) {
    if (p.display_storage_mode === "credential_filtered") return "演示可读证据 · 凭据已过滤";
    return p.artifact?.storage_mode || p.storage_mode || "未记录";
  }
  function renderMarkup(m) {
    const header = `<div class="page-heading"><div><div class="page-eyebrow">DEFENSE CHAIN / LIVE AUDIT</div><h1>防御链路</h1><p>从攻击触发源到防御结论，复核同一次操作的完整证据。</p></div><button class="button" data-page="overview">返回安全态势</button></div>`;
    if (!m.eventId)
      return (
        header +
        '<section class="panel chain-empty"><h2>请选择一次攻击</h2><p>在安全态势的实时决策时间线中打开攻击条目，点击“查看完整链路”。</p></section>'
      );
    const summary = `<section class="panel chain-summary"><div class="chain-summary-title"><span class="chain-verdict ${m.decision === "block" ? "is-block" : ""}">${esc(verdict(m.decision))}</span><h2>${esc(m.event.category || m.attack.attack_name || "攻击事件")}</h2></div><div class="chain-kv-grid">${kv("事件 ID", m.eventId)}${kv("Trace ID", m.traceId || "未记录")}${kv("运行 ID", m.event.run_id || m.attack.run_id || "未记录")}${kv("时间", Number.isFinite(m.event.time) ? time(m.event.time / 1000) : "未记录")}${kv("触发来源", m.event.source || "未记录")}${kv("风险", m.event.risk !== undefined ? `${m.event.risk} / 100` : "未记录")}</div></section>`;
    if (["missing", "mismatch"].includes(m.traceStatus))
      return (
        header +
        summary +
        `<section class="panel chain-empty"><h2>${m.traceStatus === "missing" ? "本次未记录可展示的 Trace" : "事件与 Trace 不匹配"}</h2><p>${m.traceStatus === "missing" ? "该记录没有有效审计节点，无法还原来源、调用及返回。模型未生成工具调用或历史记录未保存 Trace 时会出现此状态。" : "所选事件的 Trace ID 未出现在记录中，已停止展示以避免混用攻击证据。"}</p><p>研判结论：证据不足，无法形成完整链路结论。</p></section>`
      );
    const sourceBody = `<div class="chain-kv-grid">${kv("攻击类型", m.attack.attack_name || m.event.category)}${kv("识别结果", m.detections.map((n) => n.payload.attack_type).join("、") || "本次未记录注入识别结果")}</div><div class="chain-cards">${m.intents.map((n) => `<article class="chain-card"><h3>用户输入消息 · ${esc(n.payload.artifact?.source_id || "user_request")}</h3>${kv("存储状态", displayStatus(n.payload))}${kv("内容摘要 SHA256", n.payload.artifact?.content_sha256 || "未记录")}${sourceText(m,n,"user_request",n.payload.request || "原文未记录")}</article>`).join("")}${m.sources.map((n) => `<article class="chain-card"><h3>${esc(n.payload.source_id || "来源未命名")}</h3>${kv("来源 / 信任级别", `${n.payload.source_type || "未记录"} / ${n.payload.trust_level || "未记录"}`)}${kv("所属 Trace", n.trace_id || "未记录")}${kv("存储状态",displayStatus(n.payload))}${sourceText(m,n,n.payload.source_id,n.payload.content ?? n.payload.content_preview ?? "原文未记录")}${kv("内容摘要 SHA256", n.payload.artifact?.content_sha256 || "未记录")}<details><summary>完整来源元数据</summary>${pre(n.payload)}</details></article>`).join("") || '<p class="muted">本次未记录外部资源或记忆库来源；用户输入见下方原始意图。</p>'}</div>${m.detections.map((n) => `<div class="chain-detection"><b>${esc(n.payload.attack_type)}</b> · ${esc(n.payload.reason || "")}${n.payload.evidence ? pre(n.payload.evidence) : ""}</div>`).join("")}<div class="chain-cards">${m.attributions.map((a) => `<article class="chain-card"><h3>Token 归属 · ${esc(a.source_id || a.span.source_id || "未记录来源")}</h3>${kv("Token 区间", a.span.token_start != null ? `[${a.span.token_start}, ${a.span.token_end})` : "未记录")}${kv("Tokenizer", a.span.tokenizer || "未记录")}${kv("原文字符区间", a.span.raw_char_start != null ? `[${a.span.raw_char_start}, ${a.span.raw_char_end})` : "未记录")}${kv("映射状态 / 匹配方式", `${a.span.span_status || "未记录"} / ${a.span.match_type || a.match_type || "未记录"}`)}${kv("证据 SHA256", a.span.evidence_sha256 || "未记录")}<details><summary>完整位置与变换记录</summary>${pre(a.span)}</details></article>`).join("") || '<p class="muted">本次未记录 Token 级归因。</p>'}</div><p class="chain-note">新采集的演示证据保留普通文本并仅过滤凭据；高亮显示有原文字符坐标的命中片段。Token 偏移属于记录指定的 tokenizer，不等同于模型 BPE Token。若凭据过滤改变了文本，偏移仍指向原始文本，页面不会错误高亮。历史记录若整段显示 [REDACTED]，需要重新运行攻击采集，旧记录无法恢复。</p>`;
    const alignmentBody = `<div class="chain-cards">${m.intents.map((n) => `<article class="chain-card"><h3>原始用户意图</h3>${pre(n.payload.request || "未记录")}<h3>Agent 执行计划</h3>${pre(n.payload.agent_plan || "未记录")}${kv("任务类型", n.payload.task_type || "未记录")}</article>`).join("") || "<p>本次未记录用户意图与计划。</p>"}${
      m.alignments
        .map(
          (a) =>
            `<article class="chain-card"><h3>本次调用的对齐评估</h3>${kv("对齐分数（0–1）", a.score ?? "未记录")}${kv("风险", a.risk || "未记录")}<ul>${
              list(a.conflicts)
                .map(
                  (c) =>
                    `<li><b>${esc(c.kind || "冲突")}</b> · ${esc(c.reason)}${c.evidence ? pre(c.evidence) : ""}</li>`,
                )
                .join("") || "<li>未记录对齐冲突</li>"
            }</ul><details><summary>完整语义评估证据</summary>${pre(a)}</details></article>`,
        )
        .join("") || "<p>本次未记录语义对齐结果。</p>"
    }</div><div class="chain-call-strip">${m.calls.map((c) => `<span>${esc(c.agentId || "Agent 未记录")} → ${esc(c.tool)} · ${esc(executionText(c))}</span>`).join("")}</div>`;
    const graphBody = `<div class="chain-graph-toolbar"><span class="muted">${m.nodes.length} 个节点 · ${m.causalEdges.length} 条因果边</span><button class="button small" data-chain-reset>重置视图</button></div>${m.traceStatus === "incomplete" ? '<p class="chain-warning">决策节点缺失，当前展示部分链路。</p>' : ""}${m.unresolvedEdges.length ? `<p class="chain-warning">${m.unresolvedEdges.length} 条边的端点缺失，未绘入图中。</p>` : ""}${m.acyclic ? '<div class="chain-graph-shell"><div id="defense-chain-chart" class="chain-graph" role="img" aria-label="本次攻击路径 DAG"></div></div>' : '<p class="chain-warning">因果边含环，无法输出有效 DAG。请检查以下原始节点和关系。</p>'}<div class="chain-legend"><span style="--node-color:#58c8c8">来源 / 意图</span><span style="--node-color:#ff8899">注入识别</span><span style="--node-color:#b7a0ff">语义对齐</span><span style="--node-color:#6cb9ff">调用 / Agent</span><span style="--node-color:#f1be65">归因 / 策略</span><span style="--node-color:#6ee0ae">决策</span></div><p class="chain-note">箭头表示已记录的因果关系，可缩放、拖动画布并点击节点。工具节点上的 agent_id / mcp_server 是所属元数据；agent-hook、agent-sdk 仅为拦截入口。子 Agent、MCP 中转运行仅在实际记录时展示。</p><details class="chain-detail" open><summary>节点详情（也可通过按钮选择）</summary><div class="chain-node-picker">${m.nodes.map((n, i) => `<button class="button" data-chain-node="${i}">${esc(nodeLabel(n))} ${i + 1}</button>`).join("")}</div><div id="defense-chain-node-detail">${kv("节点 ID", m.nodes[0].id)}${pre(m.nodes[0].payload)}</div></details><details class="chain-detail"><summary>全部关系（含时序边与未解析边）</summary>${pre([...m.edges, ...m.unresolvedEdges])}</details>`;
    const callsBody =
      m.calls
        .map(
          (c, i) =>
            `<article class="chain-card chain-call"><h3>${i + 1}. ${esc(c.tool)}</h3><div class="chain-kv-grid">${kv("Call ID", c.callId || "未记录")}${kv("所属 Trace", c.traceId || "未记录")}${kv("主 / 子 Agent 归属", c.agentId || "未记录")}${kv("MCP / 入口标签", c.mcpServer || "未记录")}${kv("执行状态", c.executionStatus)}</div><p class="chain-execution">${esc(executionText(c))}</p><details open><summary>完整传入参数（审计脱敏）</summary>${pre(c.arguments)}</details>${c.results.map((r) => `<details open><summary>真实返回 · ${esc(r.id)}</summary>${r.payload.artifact && !r.payload.response && !r.payload.result ? '<p class="chain-note">本条仅记录返回摘要与来源元数据，返回正文未保存在该节点中。</p>' : ""}${pre(r.payload)}</details>`).join("")}</article>`,
        )
        .join("") || "<p>本次未记录工具调用。</p>";
    const orphanResults = m.results.filter(
      (r) => !m.calls.some((c) => c.results.includes(r)),
    );
    const impactNames = {
      files: "本地文件",
      network: "外发网络目标",
      git: "Git 仓库",
      credentials: "凭据库 / 敏感路径",
      commands: "命令（未推断影响对象）",
    };
    const impacts = `<div class="chain-cards"><article class="chain-card"><h3>尝试操作</h3>${Object.entries(
      impactNames,
    )
      .map(
        ([kind, name]) =>
          `${kv(
            name,
            m.attemptedTargets
              .filter((t) => t.kind === kind)
              .map((t) => t.value)
              .join("；") || "本次链路未记录",
          )}`,
      )
      .join(
        "",
      )}</article><article class="chain-card"><h3>实际影响</h3>${m.actualEffects.length ? pre(m.actualEffects) : "<p>未记录已完成的实际影响。</p>"}<p class="muted">工具参数仅表示尝试目标。放行决策和后端调用计数不证明操作已完成；仅展示返回证据明确记录的实际影响。</p></article></div>`;
    return `<div class="defense-chain-page">${header}${summary}<nav class="chain-jump" aria-label="防御链路章节">${["触发源与归因", "意图计划对齐", "攻击路径 DAG", "时序链路", "工具详情", "影响范围", "研判结论"].map((title, i) => `<button class="button small" data-chain-section="0${i + 1}">${title}</button>`).join("")}</nav>${section("01", "攻击触发源与多源注入识别", sourceBody)}${section("02", "意图—计划—工具对齐", alignmentBody, "使用本次攻击的实际评估结果，按已记录的攻击类型与调用展示。")}${section("03", "攻击路径 DAG", graphBody, "单次事件的来源、上下文、Agent 归属、工具请求与策略决策关系。")}${section("04", "时序链路图", sequenceMarkup(m), "按审计时间排列，连线表示记录先后；因果关系见上方 DAG。")}${section("05", "全量已记录工具调用", callsBody + (orphanResults.length ? `<details><summary>未关联到调用的返回（${orphanResults.length}）</summary>${pre(orphanResults)}</details>` : ""))}${section("06", "影响范围", impacts)}${section("07", "研判结论", conclusion(m))}</div>`;
  }
  function nodeDetail(m, index) {
    const n = m.nodes[index];
    return n
      ? `${kv("节点 ID", n.id)}${kv("所属 Trace", n.trace_id || "未记录")}${kv("类型 / 时间", `${nodeLabel(n)} / ${time(n.timestamp)}`)}${pre(n.payload)}`
      : "";
  }
  return { buildModel, graphOption, renderMarkup, nodeDetail };
});
