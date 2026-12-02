// pawsim 前端：原生 JS + 内联 SVG，无外部依赖，可完全离线运行。
const $ = (sel) => document.querySelector(sel);
const api = async (path) => (await fetch(path)).json();
const pct = (x) => (x * 100).toFixed(2) + "%";
const ns = (n) => (n / 1e9).toFixed(0) + "s"; // 纳秒→秒展示
const esc = (s) => String(s).replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));

// ---- 标签页切换 ----
document.querySelectorAll("nav button").forEach((btn) => {
  btn.onclick = () => {
    document.querySelectorAll("nav button").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    btn.classList.add("active");
    $("#" + btn.dataset.tab).classList.add("active");
    if (btn.dataset.tab === "egresses") loadEgresses();
    if (btn.dataset.tab === "timeline") loadTimeline();
    if (btn.dataset.tab === "scenarios") loadScenarios();
    if (btn.dataset.tab === "diagnosis") loadDiagnosis();
    if (btn.dataset.tab === "verify") loadVerify();
    if (btn.dataset.tab === "scan") loadScan();
  };
});

// ---- 通用 SVG 折线图 ----
function lineChart({ width = 1200, height = 260, series, xLabel, yMax }) {
  const pad = { l: 56, r: 16, t: 16, b: 32 };
  const iw = width - pad.l - pad.r, ih = height - pad.t - pad.b;
  const n = Math.max(...series.map((s) => s.data.length));
  const maxV = yMax || Math.max(1, ...series.flatMap((s) => s.data));
  const X = (i) => pad.l + (n <= 1 ? 0 : (i / (n - 1)) * iw);
  const Y = (v) => pad.t + ih - (v / maxV) * ih;
  let grid = "";
  for (let g = 0; g <= 4; g++) {
    const y = pad.t + (g / 4) * ih, val = Math.round(maxV * (1 - g / 4));
    grid += `<line x1="${pad.l}" y1="${y}" x2="${width - pad.r}" y2="${y}" stroke="#2d3a47"/>
      <text x="${pad.l - 8}" y="${y + 3}" text-anchor="end" fill="#8595a5" font-size="10">${val}</text>`;
  }
  const paths = series.map((s) => {
    const d = s.data.map((v, i) => `${i ? "L" : "M"}${X(i)},${Y(v)}`).join(" ");
    return `<path d="${d}" fill="none" stroke="${s.color}" stroke-width="${s.width || 1.6}"/>`;
  }).join("");
  const legend = series.map((s) =>
    `<span><i style="background:${s.color}"></i>${esc(s.name)}</span>`).join("");
  return `<div class="legend">${legend}</div>
    <svg viewBox="0 0 ${width} ${height}" width="100%">
      <g class="axis">${grid}
      <text x="${width / 2}" y="${height - 6}" text-anchor="middle" fill="#8595a5" font-size="11">${esc(xLabel || "")}</text>
      </g>${paths}
    </svg>`;
}

// ---- 总览 ----
async function loadOverview() {
  const o = await api("/api/overview");
  const cards = [
    ["主机总数", o.client_count, ""], ["出口设备", o.egress_count, ""],
    ["建连会话", o.session_total, ""], ["最终失败", o.session_fail, o.session_fail ? "bad" : "ok"],
    ["会话失败率", pct(o.failure_rate), o.failure_rate > 0.05 ? "bad" : "ok"],
    ["PAWS 静默丢弃", o.paws_drops, "bad"], ["受影响出口", o.affected, "warn"],
    ["服务器内核", o.server_family, ""],
  ];
  $("#overview").innerHTML = `
    <div class="cards">${cards.map(([k, v, c]) =>
      `<div class="card"><div class="k">${k}</div><div class="v ${c}">${v}</div></div>`).join("")}</div>
    <div class="panel"><h2>服务器内核参数（故障相关）</h2>${paramTable(o.server_params)}</div>
    <div class="panel"><h2>时间桶上的建连与丢弃曲线</h2>
      ${lineChart({
        series: [
          { name: "SYN 总数", color: "#4b9be8", data: o.buckets.map((b) => b.syn) },
          { name: "受理成功", color: "#3fb96b", data: o.buckets.map((b) => b.accepted) },
          { name: "PAWS 静默丢弃", color: "#e5534b", data: o.buckets.map((b) => b.paws_drop) },
        ],
        xLabel: "仿真时间（每桶 10s，从左到右）",
      })}
    </div>
    <div class="panel"><h2>连接资源占用</h2>
      ${lineChart({
        series: [
          { name: "TIME_WAIT 峰值", color: "#d9a23e", data: o.buckets.map((b) => b.tw_count_peak) },
          { name: "半连接队列峰值", color: "#7c6ff0", data: o.buckets.map((b) => b.backlog_peak) },
          { name: "已建立连接峰值", color: "#3fb96b", data: o.buckets.map((b) => b.established_peak) },
        ],
        xLabel: "仿真时间",
      })}
    </div>`;
}

function paramTable(p) {
  const rows = [
    ["net.ipv4.tcp_tw_recycle", p["net.ipv4.tcp_tw_recycle"], p["net.ipv4.tcp_tw_recycle"] === 1],
    ["net.ipv4.tcp_timestamps", p["net.ipv4.tcp_timestamps"], false],
    ["net.ipv4.tcp_tw_reuse", p["net.ipv4.tcp_tw_reuse"], false],
    ["tcp_max_tw_buckets", p["net.ipv4.tcp_max_tw_buckets"], false],
    ["tcp_max_syn_backlog", p["net.ipv4.tcp_max_syn_backlog"], false],
    ["somaxconn", p["net.core.somaxconn"], false],
    ["PAWS 窗口 (ms)", p.paws_window_ms, false],
    ["fin_timeout (s)", p["net.ipv4.tcp_fin_timeout"], false],
  ];
  return `<table><thead><tr><th>参数</th><th>值</th><th>风险</th></tr></thead><tbody>
    ${rows.map(([k, v, danger]) => `<tr><td class="mono">${k}</td><td>${v}</td>
      <td>${danger ? '<span class="flag">快速回收已开启</span>' : '<span class="muted">—</span>'}</td></tr>`).join("")}
    </tbody></table>`;
}

// ---- 出口列表 ----
async function loadEgresses() {
  const list = await api("/api/egresses");
  list.sort((a, b) => b.paws_drop - a.paws_drop);
  $("#egresses").innerHTML = `
    <div class="panel"><h2>受影响出口（按 PAWS 丢弃数排序，点击查看主机时间戳与时间线）</h2>
    <table><thead><tr><th>出口</th><th>NAT 模式</th><th>SYN</th><th>受理</th>
      <th>PAWS 丢弃</th><th>静默率</th><th>受影响主机</th><th></th></tr></thead><tbody>
    ${list.map((e) => `<tr>
      <td>${esc(e.label || e.id)}<div class="muted mono">${esc(e.id)}</div></td>
      <td><span class="pill">${esc(e.nat)}</span></td>
      <td>${e.syn}</td><td>${e.accepted}</td>
      <td class="flag">${e.paws_drop}</td>
      <td>${pct(e.syn ? e.paws_drop / e.syn : 0)}</td>
      <td>${e.hosts_affected}</td>
      <td><button class="btn" onclick="showEgress('${e.id}')">详情</button></td>
    </tr>`).join("")}
    </tbody></table></div>
    <div id="egress-detail"></div>`;
}

window.showEgress = async (id) => {
  const d = await api("/api/egress/" + id);
  // 时间戳走势图：取前 12 台主机，画它们在仿真窗口内的 tsval 曲线
  const sampleHosts = d.hosts.slice(0, 12);
  const t0 = 0, t1 = 120_000_000_000; // 前 120s
  const colors = ["#e5534b", "#4b9be8", "#3fb96b", "#d9a23e", "#7c6ff0", "#e08fd0",
    "#56c2c2", "#b0855a", "#8fa8d6", "#9bd17b", "#e0a458", "#c26b9e"];
  const series = sampleHosts.map((h, i) => {
    const tick = Number(h.tick_ns), boot = Number(h.boot_at_ns);
    const data = [];
    for (let t = t0; t <= t1; t += 10_000_000_000) {
      const elapsed = t - boot;
      data.push(elapsed <= 0 ? 0 : Math.floor((elapsed / tick) * (1 + h.ppm / 1e6)) % 4294967296);
    }
    return { name: h.id + (h.ts_disabled ? "(无TS)" : ""), color: colors[i % colors.length], data };
  });
  // 时间线：该出口前 300 条事件的成功/丢弃散点
  const events = d.trace.slice(0, 300);
  const W = 1200, H = 200, pad = 56;
  const maxAt = Math.max(...events.map((e) => e.at), 1);
  const dots = events.map((e) => {
    const x = pad + (e.at / maxAt) * (W - pad - 20);
    const y = e.verdict === "ACCEPT" ? H - 70 : H - 130;
    const c = e.verdict === "ACCEPT" ? "#3fb96b" : "#e5534b";
    return `<circle class="timeline-dot" cx="${x}" cy="${y}" r="3.2" fill="${c}">
      <title>${esc(e.client)} t=${ns(e.at)} ts=${e.tsval} ${esc(e.reason)} 尝试#${e.attempt}</title></circle>`;
  }).join("");
  $("#egress-detail").innerHTML = `
    <div class="panel"><h2>出口 ${esc(id)} — 各主机 TCP 时间戳走势（前 12 台，前 120s）</h2>
      <div class="muted" style="margin-bottom:8px">每台主机起点（开机时间）、走速（tick）、晶振漂移（ppm）各不相同——
        共享同一公网地址时，这些互不相同的时间戳正是 PAWS 误判的来源。</div>
      ${lineChart({ height: 300, series, xLabel: "仿真时间（秒）" })}
      <div class="host-grid">${d.hosts.slice(0, 24).map((h) => `
        <div class="host"><div class="name">${esc(h.id)} ${h.ts_disabled ? '<span class="badge info">无时间戳</span>' : ""}</div>
        <div>tick: ${h.tick_ns / 1e6}ms &nbsp; ppm: ${h.ppm > 0 ? "+" : ""}${h.ppm}</div>
        <div class="muted">开机偏移: ${(h.boot_at_ns / 86400e9).toFixed(1)} 天前</div></div>`).join("")}</div>
    </div>
    <div class="panel"><h2>建连成功 / 被丢时间线（前 300 个 SYN）</h2>
      <div class="legend"><span><i style="background:#3fb96b"></i>受理（回 SYNACK）</span>
        <span><i style="background:#e5534b"></i>PAWS 静默丢弃（无任何回应）</span></div>
      <svg viewBox="0 0 ${W} ${H}" width="100%">${dots}</svg>
      <div class="muted">鼠标悬停圆点可看每条请求的主机、tsval、判定原因与重传次数。</div>
    </div>`;
};

// ---- 全局时间线 ----
async function loadTimeline() {
  const buckets = await api("/api/timeline");
  $("#timeline").innerHTML = `
    <div class="panel"><h2>全局建连结果时间线</h2>
    ${lineChart({
      height: 280,
      series: [
        { name: "受理成功", color: "#3fb96b", data: buckets.map((b) => b.accepted) },
        { name: "PAWS 静默丢弃", color: "#e5534b", data: buckets.map((b) => b.paws_drop) },
        { name: "SYN 重传", color: "#d9a23e", data: buckets.map((b) => b.retransmitted) },
        { name: "NAT/conntrack 丢弃", color: "#7c6ff0", data: buckets.map((b) => b.nat_drop) },
      ],
      xLabel: "仿真时间（每桶 10s）",
    })}</div>`;
}

// ---- 场景对比 ----
async function loadScenarios() {
  const rows = await api("/api/scenarios");
  $("#scenarios").innerHTML = `
    <div class="panel"><h2>四种修复做法 vs 基线（同一份工作负载，只改一项变量）</h2>
    <table><thead><tr><th>场景</th><th>会话失败率</th><th>PAWS 丢弃</th>
      <th>静默丢弃</th><th>TW 占用峰值</th><th>建连峰值</th><th>结论</th></tr></thead><tbody>
    ${rows.map((r) => `<tr>
      <td class="mono">${esc(r.scenario)}</td>
      <td class="${r.failure_rate > 0 ? "flag" : "ok-flag"}">${pct(r.failure_rate)}</td>
      <td class="${r.paws_drops > 0 ? "flag" : "ok-flag"}">${r.paws_drops}</td>
      <td>${r.silent_drops}</td><td>${r.tw_peak}</td><td>${r.estab_peak}</td>
      <td>${verdict(r)}</td></tr>`).join("")}
    </tbody></table></div>
    <div class="panel"><h2>失败率对比</h2>
      ${barChart(rows.map((r) => ({ label: r.scenario, value: r.failure_rate, color: r.paws_drops > 0 ? "#e5534b" : "#3fb96b" })), true)}
    </div>
    <div class="panel"><h2>TIME_WAIT 连接占用峰值对比</h2>
      ${barChart(rows.map((r) => ({ label: r.scenario, value: r.tw_peak, color: "#d9a23e" })), false)}
    </div>`;
}

function verdict(r) {
  if (r.scenario === "baseline") return '<span class="badge critical">现状：持续静默丢包</span>';
  if (r.paws_drops === 0 && r.failure_rate === 0) return '<span class="badge ok">彻底消除</span>';
  if (r.paws_drops === 0) return '<span class="badge ok">PAWS 已消除</span>';
  return '<span class="badge warn">未消除：调窗口对密集短连接无效</span>';
}

function barChart(items, isRate) {
  const max = Math.max(...items.map((i) => i.value), 1);
  return `<table style="border:none">${items.map((i) => `
    <tr><td style="width:160px" class="mono">${esc(i.label)}</td>
    <td><div style="background:${i.color};height:20px;width:${(i.value / max) * 100}%;min-width:3px;border-radius:3px;display:inline-block"></div>
    <span style="margin-left:8px">${isRate ? pct(i.value) : i.value}</span></td></tr>`).join("")}</table>`;
}

// ---- 反推诊断 ----
async function loadDiagnosis() {
  const r = await api("/api/diagnosis");
  $("#diagnosis").innerHTML = `
    <div class="cards">
      <div class="card"><div class="k">PAWS 成因前提</div>
        <div class="v ${r.paws_possible ? "bad" : "ok"}">${r.paws_possible ? "成立" : "不成立"}</div></div>
      <div class="card"><div class="k">只看报错能否发现</div>
        <div class="v ${r.naive_detected ? "warn" : "bad"}">${r.naive_detected ? "能" : "不能"}</div></div>
      <div class="card"><div class="k">高/中置信度受影响对端</div>
        <div class="v warn">${r.hypotheses.length}</div></div>
    </div>
    <div class="panel"><h2>判定前提</h2><ul>${r.preconditions.map((p) => `<li>${esc(p)}</li>`).join("")}</ul></div>
    <div class="panel"><h2>受影响对端（仅依据计数器 + 抓包静默率反推）</h2>
      <table><thead><tr><th>服务器视角对端键</th><th>静默率</th><th>置信度</th><th>判定原因</th></tr></thead><tbody>
      ${r.hypotheses.map((h) => `<tr><td class="mono">${esc(h.peer_id)}</td>
        <td class="flag">${pct(h.silent_rate)}</td>
        <td><span class="badge ${h.confidence === "high" ? "critical" : "warn"}">${h.confidence}</span></td>
        <td>${esc(h.cause)}<div class="muted">${esc(h.why)}</div></td></tr>`).join("")}
      </tbody></table></div>
    <div class="panel"><h2>排除的其他成因</h2><ul>
      ${r.alternative_causes_excluded.map((a) => `<li>${esc(a)}</li>`).join("")}</ul>
      <p class="muted">${esc(r.naive_reason)}</p></div>`;
}

// ---- 验收对账 ----
async function loadVerify() {
  const v = await api("/api/verify");
  const r = v.reconcile, s = v.score, n = v.naive;
  $("#verify").innerHTML = `
    <div class="cards">
      <div class="card"><div class="k">逐请求对账检查数</div><div class="v">${r.checked}</div></div>
      <div class="card"><div class="k">对账不一致</div>
        <div class="v ${r.mismatches.length ? "bad" : "ok"}">${r.mismatches.length}</div></div>
      <div class="card"><div class="k">识别精确率</div><div class="v ok">${pct(s.precision)}</div></div>
      <div class="card"><div class="k">识别召回率</div><div class="v ok">${pct(s.recall)}</div></div>
      <div class="card"><div class="k">F1</div><div class="v">${s.f1.toFixed(3)}</div></div>
      <div class="card"><div class="k">朴素做法发现数</div><div class="v bad">${n.detected_issues}</div></div>
      <div class="card"><div class="k">多发现对象</div><div class="v warn">${s.extra_found_vs_naive}</div></div>
    </div>
    <div class="panel"><h2>独立 oracle 对账说明</h2>
      <p class="muted">验收器不读取引擎内部状态，而是用第二套实现重建 per-peer 时间戳表，
      对 trace 里每个 SYN 重新计算期望裁决，再与仿真结果逐条比对。
      不一致数为 0 表示每个建连请求的结果和原因都能逐一对上。</p></div>
    <div class="panel"><h2>做法对比（验收口径）</h2>
      <table><thead><tr><th>场景</th><th>失败率</th><th>PAWS 丢弃</th><th>TW 峰值</th></tr></thead><tbody>
      ${v.comparison.map((c) => `<tr><td class="mono">${esc(c.scenario)}</td>
        <td>${pct(c.failure_rate)}</td><td>${c.paws_drops}</td><td>${c.tw_peak}</td></tr>`).join("")}
      </tbody></table></div>`;
}

// ---- 内核参数扫描 ----
async function loadScan() {
  const reports = await api("/api/scan");
  $("#scan").innerHTML = `<div class="panel"><h2>服务器内核参数扫描（按风险分排序）</h2>
    ${reports.map((h) => `
      <div style="margin-bottom:18px;border:1px solid var(--line);border-radius:8px;padding:14px">
        <div><strong>${esc(h.host)}</strong> <span class="pill">内核 ${esc(h.kernel)}</span>
          <span class="badge ${h.risk_score >= 40 ? "critical" : h.risk_score > 0 ? "warn" : "ok"}">
          风险分 ${h.risk_score}/100</span></div>
        ${h.findings.length ? `<table style="margin-top:10px"><thead><tr><th>等级</th><th>规则</th>
          <th>问题</th><th>说明 / 建议</th></tr></thead><tbody>
          ${h.findings.map((f) => `<tr>
            <td><span class="badge ${f.severity}">${f.severity}</span></td>
            <td class="mono">${f.rule_id}</td><td>${esc(f.title)}</td>
            <td class="muted">${esc(f.detail)}<br><strong>建议：</strong>${esc(f.advice)}</td></tr>`).join("")}
        </tbody></table>` : '<p class="ok-flag" style="margin:8px 0 0">未发现风险参数</p>'}
      </div>`).join("")}</div>`;
}

loadOverview();
