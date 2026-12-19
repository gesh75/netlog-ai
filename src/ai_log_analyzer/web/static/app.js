// AI Log Analyzer — vanilla JS frontend with phased incident playbook + live execution.
// All dynamic content uses createElement/textContent to prevent XSS.
const $ = (id) => document.getElementById(id);

function el(tag, opts = {}, ...children) {
  const node = document.createElement(tag);
  if (opts.className) node.className = opts.className;
  if (opts.text != null) node.textContent = opts.text;
  if (opts.attrs) Object.entries(opts.attrs).forEach(([k, v]) => node.setAttribute(k, v));
  if (opts.on) Object.entries(opts.on).forEach(([k, v]) => node.addEventListener(k, v));
  if (opts.style) Object.assign(node.style, opts.style);
  children.flat().forEach((c) => {
    if (c == null) return;
    node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
  });
  return node;
}

function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }


// ── CLI syntax highlighter + copyable code block ────────────────────────────

/**
 * Lightweight regex tokenizer for FRR / Junos / EOS CLI snippets.
 * Returns a DocumentFragment so callers can append it directly.
 */
const _CLI_KEYWORDS = new Set([
  "show","set","no","configure","commit","rollback","clear",
  "request","monitor","ping","traceroute","write","reload",
  "delete","activate","deactivate","edit","run","exit","quit",
]);
const _CLI_COMMANDS = new Set([
  "router","neighbor","interface","interfaces","protocols","bgp","ospf",
  "ospfv3","isis","static","vlan","vlans","mpls","ldp","rsvp","evpn",
  "vxlan","security","zone","policy","policies","firewall","filter",
  "syslog","logging","system","services","login","user","class",
  "snmp","ntp","tacplus","tacplus-server","tacacs","radius","radius-server",
  "lldp","stp","spanning-tree","rstp","mstp","lacp","redundancy",
  "address","peer","peer-as","remote-as","route","routing","authentication",
  "authentication-key","peer-address","group","family","unit","mtu","inet",
  "inet6","aggregate","aggregated-ether-options","bfd","graceful-restart",
  "vtysh",
]);

function highlightCli(text) {
  const frag = document.createDocumentFragment();
  if (!text) return frag;
  const lines = String(text).split("\n");
  lines.forEach((line, idx) => {
    if (idx > 0) frag.appendChild(document.createTextNode("\n"));
    // SafetyGuardrail placeholders get a distinct warning treatment (v2.js)
    if (typeof NV2 !== "undefined" && NV2.isBlocked(line)) {
      frag.appendChild(NV2.blockedLine(line));
      return;
    }
    // Comments (whole-line)
    if (/^\s*[#!]/.test(line)) {
      frag.appendChild(el("span", { className: "cli-cmt", text: line }));
      return;
    }
    // Tokenize: split on whitespace/punctuation we want to preserve
    const re = /("[^"]*"|'[^']*'|\d+\.\d+\.\d+\.\d+(?:\/\d+)?|--?[\w-]+|\b\d+\b|[a-zA-Z][\w-]*|\s+|[^\s\w])/g;
    const tokens = line.match(re) || [line];
    tokens.forEach((tok) => {
      if (!tok) return;
      if (/^\s+$/.test(tok)) {
        frag.appendChild(document.createTextNode(tok));
        return;
      }
      if (/^["']/.test(tok)) {
        frag.appendChild(el("span", { className: "cli-str", text: tok }));
        return;
      }
      if (/^\d+\.\d+\.\d+\.\d+/.test(tok)) {
        frag.appendChild(el("span", { className: "cli-ip", text: tok }));
        return;
      }
      if (/^--?[\w-]+$/.test(tok)) {
        frag.appendChild(el("span", { className: "cli-flag", text: tok }));
        return;
      }
      if (/^\d+$/.test(tok)) {
        frag.appendChild(el("span", { className: "cli-num", text: tok }));
        return;
      }
      const low = tok.toLowerCase();
      if (_CLI_KEYWORDS.has(low)) {
        frag.appendChild(el("span", { className: "cli-kw", text: tok }));
        return;
      }
      if (_CLI_COMMANDS.has(low)) {
        frag.appendChild(el("span", { className: "cli-cmd", text: tok }));
        return;
      }
      frag.appendChild(document.createTextNode(tok));
    });
  });
  return frag;
}

/**
 * Wrap a code string in a styled block with a 📋 Copy button.
 * Returns a div.code-block element.
 *   codeBlock("show ip bgp summary", { lang: "frr" })
 */
function codeBlock(text, { lang = "" } = {}) {
  const wrap = el("div", { className: "code-block" });
  const pre = el("pre");
  pre.appendChild(highlightCli(text));
  wrap.appendChild(pre);
  if (lang) wrap.appendChild(el("div", { className: "code-block-lang", text: lang }));
  const btn = el("button", { className: "code-copy-btn", text: "Copy" });
  btn.addEventListener("click", async (ev) => {
    ev.stopPropagation();
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = "Copied!";
      btn.classList.add("copied");
      setTimeout(() => { btn.textContent = "Copy"; btn.classList.remove("copied"); }, 1500);
    } catch {
      btn.textContent = "Failed";
      setTimeout(() => { btn.textContent = "Copy"; }, 1500);
    }
  });
  wrap.appendChild(btn);
  return wrap;
}


// ── Recent file paths (localStorage-backed, exposed via <datalist>) ───────

const _RECENT_PATHS_KEY = "ai_log_analyzer:recent_paths";
const _RECENT_PATHS_MAX = 8;

function loadRecentPaths() {
  try {
    const raw = localStorage.getItem(_RECENT_PATHS_KEY);
    return raw ? JSON.parse(raw) : [];
  } catch {
    return [];
  }
}

function pushRecentPath(path) {
  if (!path) return;
  try {
    let list = loadRecentPaths();
    // De-dupe — move existing entry to the front instead of duplicating.
    list = list.filter((p) => p !== path);
    list.unshift(path);
    if (list.length > _RECENT_PATHS_MAX) list = list.slice(0, _RECENT_PATHS_MAX);
    localStorage.setItem(_RECENT_PATHS_KEY, JSON.stringify(list));
    refreshRecentPathsDatalist(list);
  } catch {
    /* localStorage unavailable — silent no-op */
  }
}

function refreshRecentPathsDatalist(list) {
  const dl = $("recent-paths-list");
  if (!dl) return;
  while (dl.firstChild) dl.removeChild(dl.firstChild);
  (list || loadRecentPaths()).forEach((p) => {
    // `value` is not in el()'s top-level options — must go through attrs.
    dl.appendChild(el("option", { attrs: { value: p } }));
  });
}

// ── Score-history sparkline (localStorage-backed) ──────────────────────────

const _SCORE_HISTORY_KEY = "ai_log_analyzer:score_history";
const _SCORE_HISTORY_MAX = 10;

function pushScoreHistory(score) {
  try {
    const raw = localStorage.getItem(_SCORE_HISTORY_KEY);
    const hist = raw ? JSON.parse(raw) : [];
    hist.push({ score: Number(score) || 0, ts: Date.now() });
    while (hist.length > _SCORE_HISTORY_MAX) hist.shift();
    localStorage.setItem(_SCORE_HISTORY_KEY, JSON.stringify(hist));
    return hist;
  } catch {
    return [{ score: Number(score) || 0, ts: Date.now() }];
  }
}

function renderSparkline(hist) {
  const svg = $("spark-svg");
  const empty = $("spark-empty");
  if (!svg || !empty) return;
  // With 0 or 1 data points there is no meaningful trend to draw — show a
  // friendly placeholder + the single score as a labeled dot so the panel
  // doesn't look broken on the first run.
  if (!hist || hist.length === 0) {
    empty.innerHTML = "";
    empty.textContent = "Run more analyses to build a score trend.";
    empty.style.display = "block";
    svg.style.display = "none";
    return;
  }

  empty.style.display = "none";
  svg.style.display = "block";
  clear(svg);

  const w = 200, h = 36, pad = 4;
  const NS = "http://www.w3.org/2000/svg";
  const scores = hist.map((p) => p.score);
  const min = Math.min(...scores, 60);
  const max = Math.max(...scores, 100);
  const range = Math.max(1, max - min);
  const stepX = scores.length > 1 ? (w - 2 * pad) / (scores.length - 1) : 0;
  const points = scores.map((s, i) => {
    const x = pad + i * stepX;
    const y = h - ((s - min) / range) * (h - 2 * pad) - pad;
    return [x, y, s];
  });

  // Light dashed baseline at score=70 for visual reference (within domain only).
  if (min <= 70 && 70 <= max) {
    const refY = h - ((70 - min) / range) * (h - 2 * pad) - pad;
    const ref = document.createElementNS(NS, "line");
    ref.setAttribute("x1", "0"); ref.setAttribute("x2", String(w));
    ref.setAttribute("y1", refY.toFixed(1)); ref.setAttribute("y2", refY.toFixed(1));
    ref.setAttribute("stroke", "var(--border-hi)");
    ref.setAttribute("stroke-dasharray", "2 3");
    ref.setAttribute("stroke-width", "0.6");
    svg.appendChild(ref);
  }

  // Polyline (only when we have >= 2 points).
  if (points.length >= 2) {
    const path = points.map((p, i) => `${i === 0 ? "M" : "L"}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ");
    const polyline = document.createElementNS(NS, "path");
    polyline.setAttribute("d", path);
    polyline.setAttribute("fill", "none");
    polyline.setAttribute("stroke", "var(--accent-2)");
    polyline.setAttribute("stroke-width", "1.5");
    polyline.setAttribute("stroke-linecap", "round");
    polyline.setAttribute("stroke-linejoin", "round");
    svg.appendChild(polyline);
  }

  // Dots — last one larger; native SVG <title> for hover values.
  points.forEach((p, i) => {
    const dot = document.createElementNS(NS, "circle");
    dot.setAttribute("cx", p[0].toFixed(1));
    dot.setAttribute("cy", p[1].toFixed(1));
    dot.setAttribute("r", i === points.length - 1 ? "3" : "1.5");
    dot.setAttribute("fill", "var(--accent-2)");
    const ttl = document.createElementNS(NS, "title");
    ttl.textContent = `Run ${i + 1}: score ${p[2]}`;
    dot.appendChild(ttl);
    svg.appendChild(dot);
  });

  // Min/max labels at the ends of the line (only shown with >= 2 points).
  if (points.length >= 2) {
    const minLabel = document.createElementNS(NS, "text");
    minLabel.setAttribute("x", "2"); minLabel.setAttribute("y", String(h - 1));
    minLabel.setAttribute("fill", "var(--muted-2)");
    minLabel.setAttribute("font-size", "8");
    minLabel.textContent = String(scores[0]);
    svg.appendChild(minLabel);
    const maxLabel = document.createElementNS(NS, "text");
    maxLabel.setAttribute("x", String(w - 16)); maxLabel.setAttribute("y", String(h - 1));
    maxLabel.setAttribute("fill", "var(--accent-2)");
    maxLabel.setAttribute("font-size", "8");
    maxLabel.textContent = String(scores[scores.length - 1]);
    svg.appendChild(maxLabel);
  }
}


// ── Context breadcrumb ─────────────────────────────────────────────────────

function setContext(text) {
  const bar = $("context-bar");
  if (!bar) return;
  if (!text) { bar.style.display = "none"; return; }
  const t = $("context-text");
  t.textContent = text;
  // Full string survives in the title attr so the truncated ellipsis variant
  // can still be inspected on hover.
  t.title = text;
  bar.style.display = "flex";
}


// ── Chip-picker for FRR containers ─────────────────────────────────────────

function selectedContainerCount() {
  const sel = $("containers");
  if (!sel) return 0;
  return Array.from(sel.options).filter((o) => o.selected).length;
}

function syncRunButton() {
  const btn = $("run-btn");
  if (!btn || btn.classList.contains("running")) return;
  const src = $("source") ? $("source").value : "";
  const needsContainer = src === "frr" && selectedContainerCount() === 0;
  const needsConnector = src === "connector" && !($("connector-source") && $("connector-source").value);
  btn.disabled = needsContainer || needsConnector;
  // Keep aria-label in sync with the visible text (WCAG 2.5.3): the label
  // must contain the button's visible text, which changes per state.
  if (needsContainer)      { btn.textContent = "Select a container"; btn.setAttribute("aria-label", "Select a container"); }
  else if (needsConnector) { btn.textContent = "Select a connector"; btn.setAttribute("aria-label", "Select a connector"); }
  else                     { btn.textContent = "▶ Run Analysis";     btn.setAttribute("aria-label", "▶ Run Analysis"); }
}

function refreshChipsCount() {
  const sel = $("containers");
  if (!sel) return;
  const total = sel.options.length;
  const n = selectedContainerCount();
  const lbl = $("chips-count");
  if (lbl) {
    if (total === 0)       lbl.textContent = "no containers";
    else if (n === 0)      lbl.textContent = "none selected";
    else if (n === total)  lbl.textContent = `all ${total} selected`;
    else                   lbl.textContent = `${n}/${total} selected`;
  }
  syncRunButton();
}

// Bulk toggle helpers — wired to the "All" / "None" sidebar buttons.
function setAllChips(selected) {
  const sel = $("containers");
  if (!sel) return;
  Array.from(sel.options).forEach((opt) => { opt.selected = selected; });
  // Sync visual chips too.
  const picker = $("chip-picker");
  if (picker) {
    Array.from(picker.children).forEach((chip) => {
      chip.classList.toggle("selected", selected);
      chip.setAttribute("aria-pressed", selected ? "true" : "false");
    });
  }
  refreshChipsCount();
}

function rebuildContainerChips() {
  const picker = $("chip-picker");
  const sel = $("containers");
  if (!picker || !sel) return;
  picker.setAttribute("role", "group");
  picker.setAttribute("aria-label", "Container picker (toggle to include)");
  clear(picker);
  Array.from(sel.options).forEach((opt) => {
    const chip = el("span", {
      className: "chip-pick" + (opt.selected ? " selected" : ""),
      text: opt.value,
      attrs: {
        role: "button",
        tabindex: "0",
        "aria-pressed": opt.selected ? "true" : "false",
        "aria-label": `Toggle container ${opt.value}`,
      },
    });
    const toggle = () => {
      opt.selected = !opt.selected;
      chip.classList.toggle("selected", opt.selected);
      chip.setAttribute("aria-pressed", opt.selected ? "true" : "false");
      refreshChipsCount();
    };
    chip.addEventListener("click", toggle);
    chip.addEventListener("keydown", (e) => {
      if (e.key === " " || e.key === "Enter") { e.preventDefault(); toggle(); }
    });
    picker.appendChild(chip);
  });
  refreshChipsCount();
}

async function fetchJSON(url, opts = {}) {
  const r = await fetch(url, { headers: { "Content-Type": "application/json" }, ...opts });
  if (!r.ok) {
    const err = await r.json().catch(() => ({ error: r.statusText }));
    throw new Error(err.error || `HTTP ${r.status}`);
  }
  return r.json();
}

function setStatus(msg) {
  const el = $("status");
  el.textContent = msg || "";
  el.classList.toggle("show", !!msg);
}

// ── Toast notifications ─────────────────────────────────────────────────────
// kind: "info" | "success" | "error". duration in ms; 0 = sticky (manual close).
const _TOAST_ICONS = { info: "ℹ️", success: "✅", error: "⚠️" };
function toast(message, kind = "info", duration = 4000) {
  const stack = $("toast-stack");
  if (!stack) return;
  const t = document.createElement("div");
  t.className = `toast ${kind}`;
  t.setAttribute("role", kind === "error" ? "alert" : "status");
  const icon = document.createElement("span");
  icon.className = "toast-icon";
  icon.textContent = _TOAST_ICONS[kind] || "ℹ️";
  const body = document.createElement("div");
  body.className = "toast-body";
  body.textContent = String(message ?? "");
  const close = document.createElement("button");
  close.className = "toast-close";
  close.setAttribute("aria-label", "Dismiss notification");
  // The ✕ glyph is decorative: hide it from AT so the accessible name
  // ("Dismiss notification") is not flagged for missing the visible text.
  close.innerHTML = '<span aria-hidden="true">✕</span>';
  const dismiss = () => {
    if (!t.parentNode) return;
    t.classList.add("leaving");
    setTimeout(() => t.remove(), 200);
  };
  close.addEventListener("click", dismiss);
  t.appendChild(icon); t.appendChild(body); t.appendChild(close);
  stack.appendChild(t);
  if (duration > 0) setTimeout(dismiss, duration);
  return t;
}

// ── Panel-level loading/progress ────────────────────────────────────────────
// Inject an indeterminate progress bar at the top of `panel` and mark it busy.
// Returns a "clear" function that removes the bar + clears aria-busy.
function showPanelProgress(panelId, label) {
  const panel = $(panelId);
  if (!panel) return () => {};
  panel.style.display = "block";
  panel.setAttribute("aria-busy", "true");
  // Reuse existing bar if present
  let bar = panel.querySelector(".progress-bar");
  if (!bar) {
    bar = document.createElement("div");
    bar.className = "progress-bar";
    bar.setAttribute("role", "progressbar");
    bar.setAttribute("aria-label", label || "Loading");
    // Insert just after the first h2 (so it sits under the title)
    const h2 = panel.querySelector("h2");
    if (h2 && h2.nextSibling) panel.insertBefore(bar, h2.nextSibling);
    else panel.insertBefore(bar, panel.firstChild);
  }
  return () => {
    panel.removeAttribute("aria-busy");
    if (bar && bar.parentNode) bar.remove();
  };
}

// Chip badges have inner <span class="pulse"></span><span>text</span> structure.
// Update only the second span so the pulse dot is preserved.
function setChipText(badgeId, text) {
  const badge = $(badgeId);
  const spans = badge.querySelectorAll("span");
  const target = spans.length >= 2 ? spans[1] : spans[0] || badge;
  target.textContent = text;
}

// ── Provider / health badges ─────────────────────────────────────────────────
async function refreshLLMStatus() {
  try {
    const s = await fetchJSON("/api/llm/status");
    const provInfo = (s.providers_available || []).find((p) => p.id === s.provider) || {};
    const reachable = !!provInfo.available;
    setChipText("llm-badge", reachable ? `LLM: ${s.enabled ? "on" : "off"}` : "LLM: unreachable");
    $("llm-badge").classList.toggle("ok",   !!s.enabled && reachable);
    $("llm-badge").classList.toggle("warn", !s.enabled || !reachable);

    const lastErr = (s.last_errors || {})[s.provider];
    let label = `Provider: ${s.provider}`;
    if (!provInfo.available) label += " (unreachable)";
    if (lastErr) label += " ⚠";
    setChipText("prov-badge", label);
    $("prov-badge").title = lastErr ||
      ((provInfo.available ? "reachable" : "not reachable") + " — " + (provInfo.model || ""));
    $("prov-badge").classList.toggle("ok",   !!provInfo.available && !lastErr && !!s.enabled);
    $("prov-badge").classList.toggle("warn", !provInfo.available || !!lastErr || !s.enabled);
    $("provider").value = s.provider;
    const fallback = (s.providers_available || []).find((p) => p.available);
    if (!reachable && fallback && fallback.id !== s.provider && !$("provider").dataset.switching) {
      $("provider").dataset.switching = "1";
      $("provider").value = fallback.id;
      changeProvider().finally(() => { delete $("provider").dataset.switching; });
    }

    // Visually dim the Provider chip + sidebar select when LLM is off — the
    // header badge alone is easy to miss when scanning the sidebar.
    $("prov-badge").classList.toggle("llm-disabled", !s.enabled);
    const provSection = $("provider").closest(".side-section-body");
    if (provSection) provSection.classList.toggle("llm-disabled", !s.enabled);
    // Sync the checkbox in the Provider section
    const box = $("use-llm");
    if (box && !box.dataset.userSet && box.checked !== !!s.enabled) {
      box.checked = !!s.enabled;
    }
  } catch {
    setChipText("llm-badge", "LLM: error");
    $("llm-badge").classList.add("crit");
  }
}

async function refreshNetToolStatus() {
  try {
    const h = await fetchJSON("/api/health");
    const ok = !!h.network_tool_available;
    setChipText("ntool-badge", `NetTool: ${ok ? "online :5757" : "offline"}`);
    $("ntool-badge").classList.toggle("ok",   ok);
    $("ntool-badge").classList.toggle("warn", !ok);
    // Header badge follows the package version — never hardcode it again
    if (h.version) {
      const brand = document.querySelector(".brand-version");
      if (brand) brand.textContent = `v${h.version}`;
    }
  } catch {
    setChipText("ntool-badge", "NetTool: error");
    $("ntool-badge").classList.add("crit");
  }
}

async function loadContainers() {
  const btn = $("reload-containers");
  if (btn) {
    btn.disabled = true;
    btn.dataset.origText = btn.textContent;
    btn.dataset.origLabel = btn.getAttribute("aria-label") || "";
    btn.textContent = "⏳ Reloading…";
    // Keep the accessible name identical to the visible loading text so
    // the two never disagree mid-load (axe label-content-name-mismatch).
    btn.setAttribute("aria-label", "⏳ Reloading…");
    btn.classList.add("running");
  }
  try {
    const data = await fetchJSON("/api/lab/containers");
    const sel = $("containers");
    clear(sel);
    (data.containers || []).forEach((name) => {
      sel.appendChild(el("option", { text: name, attrs: { value: name } }));
    });
    rebuildContainerChips();
    setStatus(`Found ${data.containers.length} lab container(s)`);
    // Pre-fill Optimize hostname if empty
    if (!$("opt-host").value && data.containers.length > 0) {
      $("opt-host").value = data.containers[0];
    }
  } catch (e) {
    setStatus(`Error loading containers: ${e.message}`);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = btn.dataset.origText || "↻ Reload Containers";
      btn.setAttribute("aria-label", btn.dataset.origLabel || btn.textContent);
      btn.classList.remove("running");
    }
  }
}

function showSourceControls() {
  const src = $("source").value;
  // Each control panel ships with hidden + aria-hidden + inert so screen readers
  // and keyboard nav skip them while collapsed. All three must be toggled in
  // sync — otherwise the input stays uneditable when revealed.
  const panels = [
    { id: "frr-controls",       active: src === "frr"  },
    { id: "raw-controls",       active: src === "raw"  },
    { id: "file-controls",      active: src === "file" },
    { id: "connector-controls", active: src === "connector" },
  ];
  if (src === "connector") loadConnectorSources();
  for (const { id, active } of panels) {
    const el = $(id);
    if (!el) continue;
    el.classList.toggle("hidden", !active);
    el.toggleAttribute("inert", !active);
    if (active) {
      el.removeAttribute("aria-hidden");
    } else {
      el.setAttribute("aria-hidden", "true");
    }
  }
  syncRunButton();
}

// ── Run analysis ─────────────────────────────────────────────────────────────
async function runAnalysis() {
  if ($("source").value === "frr" && selectedContainerCount() === 0) {
    setStatus("Select at least one container");
    toast("Select at least one lab container", "error");
    syncRunButton();
    return;
  }
  if ($("source").value === "connector" && !($("connector-source") && $("connector-source").value)) {
    setStatus("Select a registered connector");
    toast("Select a registered connector source", "error");
    syncRunButton();
    return;
  }
  const btn = $("run-btn");
  btn.disabled = true;
  btn.classList.add("running");
  btn.setAttribute("aria-busy", "true");
  setStatus("Running analysis…");
  // Show indeterminate progress bar on the idle/welcome panel so the user sees
  // visible motion while the (possibly long) LLM call is in flight.
  const clearProgress = showPanelProgress("idle-state", "Running analysis");
  const source = $("source").value;
  const useLLM = $("use-llm").checked;
  const body = { source, use_llm: useLLM };

  if (source === "frr") {
    body.containers = Array.from($("containers").selectedOptions).map((o) => o.value);
    body.tail = parseInt($("tail").value, 10) || 500;
  } else if (source === "raw") {
    body.text = $("raw-text").value;
    body.hostname = $("raw-host").value;
  } else if (source === "file") {
    body.path = $("file-path").value;
  } else if (source === "connector") {
    body.source = $("connector-source").value;
  }

  try {
    const result = await fetchJSON("/api/analyze", { method: "POST", body: JSON.stringify(body) });
    render(result);
    // Persist the successful file path into the recent-paths history so the
    // user can autocomplete it next time via the datalist dropdown.
    if (source === "file" && body.path) {
      pushRecentPath(body.path);
    }
    const summary = `${result.classified_events.length} events analyzed (${result.llm_powered ? "LLM" : "KB"})`;
    setStatus(`Done — ${summary}`);
    toast(`Analysis complete — ${summary}`, "success");
  } catch (e) {
    setStatus(`Error: ${e.message}`);
    toast(`Analysis failed: ${e.message}`, "error", 6000);
  } finally {
    btn.classList.remove("running");
    btn.removeAttribute("aria-busy");
    clearProgress();
    syncRunButton();
  }
}

async function changeProvider() {
  const provider = $("provider").value;
  try {
    await fetchJSON("/api/llm/provider", { method: "POST", body: JSON.stringify({ provider }) });
    refreshLLMStatus();
  } catch (e) {
    setStatus(`Provider error: ${e.message}`);
    refreshLLMStatus();
  }
}

function sevBadge(severity) {
  return el("span", { className: `sev sev-${severity}`, text: severity });
}

/** Confirmed/Suspected confidence badge — CONFIRMED is the strong/actionable
 *  variant, SUSPECTED the muted "needs a 2nd source" variant. Pairs icon+text
 *  so it never relies on color alone. */
function confBadge(status, sourceCount) {
  const confirmed = status === "confirmed";
  return el("span", {
    className: confirmed ? "conf conf-confirmed" : "conf conf-suspected",
    text: `${confirmed ? "✓ CONFIRMED" : "? SUSPECTED"} · ${sourceCount} src`,
  });
}

/** Per-source coverage pips: filled = source flagged this host, hollow = clean.
 *  allSources is the full source_ids list from the result. */
function sourcePips(deviceSources, allSources) {
  const flagged = new Set(deviceSources || []);
  const wrap = el("span", { className: "src-pips" });
  (allSources || []).forEach((sid) => {
    wrap.appendChild(el("span", {
      className: "pip " + (flagged.has(sid) ? "pip-on" : "pip-off"),
      attrs: { title: sid + (flagged.has(sid) ? " (flagged)" : " (clean)") },
      text: "●",
    }));
  });
  return wrap;
}

/** Tiny origin pill next to a hostname — tells the user where the event
 *  came from (SecureCRT recording, FRR docker logs, etc). Returns null for
 *  generic syslog so the table stays uncluttered. */
function sourceBadge(appname) {
  const a = (appname || "").toLowerCase();
  if (a === "scrt-session") {
    return el("span", { className: "src-badge scrt", text: "SCRT" });
  }
  if (a === "frr" || a === "watchfrr" || a === "bgpd" || a === "ospfd" || a === "zebra") {
    return el("span", { className: "src-badge frr", text: "FRR" });
  }
  return null;
}

// ── Main render ──────────────────────────────────────────────────────────────

/** Circle stroke-dasharray for our gauge (r=74 → 2πr ≈ 464.96). */
const GAUGE_CIRC = 464.96;

function _updateGauge(score, grade) {
  const arc = $("gauge-arc");
  if (!arc) return;
  const pct = Math.max(0, Math.min(100, Number(score) || 0)) / 100;
  arc.setAttribute("stroke-dashoffset", String(GAUGE_CIRC * (1 - pct)));
  // Color the arc by grade
  const color = ({
    A: "var(--ok)", B: "#79c0ff", C: "var(--med)",
    D: "#ff7b72", F: "var(--crit)",
  })[grade] || "var(--ok)";
  arc.style.stroke = color;
}

function _setHealthStatZero(id, count) {
  const card = $(id);
  if (!card) return;
  card.classList.toggle("zero", !count);
}

function _updateKpiGrid(r) {
  $("kpi-grid").style.display = "grid";
  // Health
  $("kpi-health-val").textContent = r.score;
  $("kpi-health-val").className = "kpi-value grade-" + r.grade;
  $("kpi-health-sub").textContent = `${r.grade} — ${r.grade_label}`;
  const kpiHealth = $("kpi-health");
  kpiHealth.classList.remove("ok", "high", "crit", "med");
  if      (r.grade === "A") kpiHealth.classList.add("ok");
  else if (r.grade === "B" || r.grade === "C") kpiHealth.classList.add("med");
  else if (r.grade === "D" || r.grade === "F") kpiHealth.classList.add("crit");

  // Active alerts (critical + high)
  const alerts = (r.severity_counts.critical || 0) + (r.severity_counts.high || 0);
  $("kpi-alerts-val").textContent = alerts;
  $("kpi-alerts-val").style.color = alerts > 0 ? "var(--crit)" : "var(--ok)";
  const kpiAlerts = $("kpi-alerts");
  kpiAlerts.classList.remove("ok", "high", "crit");
  kpiAlerts.classList.add(alerts === 0 ? "ok" : alerts >= 3 ? "crit" : "high");

  // Devices monitored — from top_devices array
  $("kpi-devices-val").textContent = (r.top_devices || []).length || "—";

  // Last analysis time (from generated_at ISO string)
  const ts = r.generated_at || "";
  if (ts) {
    const d = new Date(ts);
    if (!isNaN(d.getTime())) {
      const hh = String(d.getUTCHours()).padStart(2, "0");
      const mm = String(d.getUTCMinutes()).padStart(2, "0");
      $("kpi-time-val").textContent = `${hh}:${mm}`;
      $("kpi-time-sub").textContent = `${d.toISOString().slice(0,10)} UTC`;
    } else {
      $("kpi-time-val").textContent = "—";
    }
  }
}


function unknownHint(template) {
  const t = String(template || "").toLowerCase();
  if (t.includes("tcp-sig")) return "TCP signature failed on a session. Usually follows a BGP or interface flap.";
  if (t.includes("password") || t.includes("bgpd")) return "A BGP neighbor line the classifier did not match. The password is already redacted.";
  if (t.includes("mkdir")) return "FRR tried to create a directory that already exists. Noise unless the path itself is wrong.";
  if (t.includes("configuration file")) return "FRR could not read or write its config file.";
  return "No built-in rule matched this shape.";
}

function render(r) {
  lastAnalyzeResult = r;
  // Hide the idle welcome panel once we have a real result
  const idle = $("idle-state");
  if (idle) idle.style.display = "none";

  // Context breadcrumb — describe what we're showing
  const source = $("source") ? $("source").value : "";
  const ctxParts = [];
  if (source === "frr") {
    const conts = Array.from($("containers").options).filter((o) => o.selected);
    if (conts.length) ctxParts.push(`FRR containers: ${conts.map((c) => c.value).join(", ")}`);
    else              ctxParts.push("FRR lab — all containers");
  } else if (source === "raw") {
    const h = ($("raw-host").value || "").trim();
    ctxParts.push(h ? `Raw logs · ${h}` : "Raw logs");
  } else if (source === "file") {
    ctxParts.push(`File: ${$("file-path").value || "(unspecified)"}`);
  } else if (source === "connector") {
    const id = ($("connector-source") && $("connector-source").value) || "";
    ctxParts.push(id ? `Connector: ${id}` : "Registered connector");
  }
  ctxParts.push(`${r.classified_events.length} events`);
  setContext(ctxParts.join("  ·  "));

  // KPI dashboard row
  _updateKpiGrid(r);

  // Score-history sparkline
  const hist = pushScoreHistory(r.score);
  renderSparkline(hist);

  // Health panel + circular gauge
  $("health-panel").style.display = "block";
  const score = $("score");
  score.textContent = r.score;
  score.className = "score-num grade-" + r.grade;
  $("grade-label").textContent = `${r.grade} — ${r.grade_label}`;
  _updateGauge(r.score, r.grade);

  const sc = r.severity_counts || {};
  $("stat-crit").textContent = sc.critical || 0;
  $("stat-high").textContent = sc.high     || 0;
  $("stat-med").textContent  = sc.medium   || 0;
  _setHealthStatZero("hs-crit", sc.critical);
  _setHealthStatZero("hs-high", sc.high);
  _setHealthStatZero("hs-med",  sc.medium);

  const handoff = r.handoff || {};
  const hPanel = $("handoff-panel");
  if (hPanel) {
    if (handoff.brief) {
      hPanel.style.display = "block";
      $("handoff-brief").textContent = handoff.brief;
      const ticket = handoff.ticket || {};
      $("handoff-posted").textContent = ticket.posted ? "(posted)" : "(not posted)";
      $("handoff-ticket-meta").textContent =
        [ticket.urgency, ticket.configuration_item, ticket.short_description]
          .filter(Boolean).join(" · ");
      $("handoff-notes").textContent = ticket.work_notes || handoff.paste || "";
    } else {
      hPanel.style.display = "none";
    }
  }

  // Summary
  $("summary-panel").style.display = "block";
  const ul = $("summary-list");
  clear(ul);
  (r.executive_summary || []).forEach((b) => ul.appendChild(el("li", { text: b })));
  const eng = $("summary-engine");
  eng.textContent = r.llm_powered ? "LLM" : "KB";
  eng.className = "ai-badge " + (r.llm_powered ? "" : "kb-badge");

  // Action items
  $("actions-panel").style.display = "block";
  $("action-count").textContent = `(${r.action_items.length})`;
  const aTbody = $("actions-table").querySelector("tbody");
  clear(aTbody);
  r.action_items.forEach((item) => {
    const devLabel = `${item.devices.length}: ${item.devices.slice(0, 3).join(", ")}`;
    // Incident-memory recurrence: "this exact issue appeared N times before"
    const rec = item.recurrence;
    const descCell = rec && rec.count
      ? el("td", {}, document.createTextNode(item.description + " "),
          el("span", { className: "row-msg",
            text: `↻ seen ${rec.count}× before (last ${String(rec.last_seen || "").slice(0, 10)})` }))
      : el("td", { text: item.description });
    if (typeof NV2 !== "undefined") NV2.actionRowExtras(item).forEach((c) => descCell.appendChild(c));
    const tr = el("tr", { className: item.suppressed_by ? "action suppressed-row" : "action" },
      el("td", {}, sevBadge(item.severity)),
      descCell,
      el("td", { text: String(item.count) }),
      el("td", { text: devLabel }),
    );
    tr.addEventListener("click", () => togglePhasedPlan(tr, item));
    aTbody.appendChild(tr);
  });

  // Fabric stability (flaps, bursts, 24h risk)
  const stab = r.stability || {};
  const stabPanel = $("stability-panel");
  if (stabPanel) {
    const devs = stab.devices || [];
    if (devs.length) {
      stabPanel.style.display = "block";
      $("stability-score").textContent = `(fabric ${stab.fabric_score}/100 · ${stab.device_count} devices)`;
      const sTbody = $("stability-table").querySelector("tbody");
      clear(sTbody);
      devs.slice(0, 15).forEach((d) => {
        const riskClass = d.risk_24h === "high" ? "sev-row-critical"
          : d.risk_24h === "medium" ? "sev-row-medium" : "";
        const flapLabel = d.flaps
          ? `${d.flaps}× ${d.flapping_entity || ""}`.trim() : "—";
        const trendIcon = d.trend === "rising" ? "↗" : d.trend === "falling" ? "↘" : "→";
        sTbody.appendChild(el("tr", { className: riskClass },
          el("td", { text: d.hostname }),
          el("td", { text: String(d.score) }),
          el("td", { text: flapLabel }),
          el("td", { text: d.burst_ratio > 1 ? `${d.burst_ratio}×` : "—" }),
          el("td", { text: `${trendIcon} ${d.trend}` }),
          el("td", { text: d.risk_24h.toUpperCase() }),
        ));
      });
      const recs = $("stability-recs");
      clear(recs);
      (stab.recommendations || []).forEach((t) => recs.appendChild(el("li", { text: t })));
    } else {
      stabPanel.style.display = "none";
    }
  }

  // Unknown patterns (mined templates of lines no KB rule matched)
  const up = r.unknown_patterns || {};
  const upTemplates = up.top_templates || [];
  const upPanel = $("unknown-panel");
  if (upPanel) {
    if (upTemplates.length) {
      upPanel.style.display = "block";
      $("unknown-count").textContent =
        `(${up.template_count} templates · ${up.total_unclassified} lines)`;
      const uTbody = $("unknown-table").querySelector("tbody");
      clear(uTbody);
      upTemplates.forEach((t) => {
        const hostLabel = t.host_count > 3
          ? `${t.host_count}: ${t.hosts.slice(0, 3).join(", ")}…`
          : t.hosts.join(", ");
        const flags = (t.severity_hint !== "info" ? "⚠" : "") + (t.is_new ? " 🆕" : "");
        const tr = el("tr", { className: t.severity_hint !== "info" ? "sev-row-medium" : "" },
          el("td", { text: flags.trim() }),
          el("td", {},
            el("div", { className: "row-msg", text: t.template, style: { whiteSpace: "pre-wrap", maxWidth: "520px" } }),
            el("div", { className: "row-msg", text: unknownHint(t.template), style: { color: "var(--muted)", marginTop: "2px" } }),
          ),
          el("td", { text: String(t.count) }),
          el("td", { text: hostLabel }),
        );
        uTbody.appendChild(tr);
      });
    } else {
      upPanel.style.display = "none";
    }
  }

  // Causal timeline
  const tl = r.timeline || [];
  const tlPanel = $("timeline-panel");
  if (tlPanel) {
    if (tl.length) {
      tlPanel.style.display = "block";
      $("timeline-count").textContent = `(${tl.length})`;
      const list = $("timeline-list");
      clear(list);
      tl.forEach((n) => {
        const cause = n.cause_of ? ` ← ${n.cause_of}` : "";
        const when = n.t && n.t !== "—" ? n.t : "time unknown";
        const sample = n.sample ? ` — ${n.sample}` : "";
        list.appendChild(el("li", {
          text: `${when} · ${n.device} · ${n.severity} · ${n.title}${sample}${cause}`,
        }));
      });
    } else {
      tlPanel.style.display = "none";
    }
  }

  // Blast radius
  const blast = r.blast || {};
  const bPanel = $("blast-panel");
  if (bPanel) {
    const devices = blast.devices || [];
    if (devices.length) {
      bPanel.style.display = "block";
      $("blast-count").textContent = `(${blast.device_count || devices.length} devices)`;
      $("blast-impact").textContent = blast.estimated_impact || "";
      const chips = $("blast-chips");
      clear(chips);
      devices.forEach((d) => chips.appendChild(el("span", {
        className: "chip",
        text: d === blast.epicenter ? `${d} · epicenter` : d,
      })));
    } else {
      bPanel.style.display = "none";
    }
  }

  // Change window
  const cw = r.change_window || {};
  const cwPanel = $("changewin-panel");
  if (cwPanel) {
    if (cw.detected) {
      cwPanel.style.display = "block";
      const hosts = (cw.devices || []).join(", ") || "unknown";
      $("changewin-msg").textContent =
        `${cw.count} config-commit event(s) on ${hosts}. Treat as change-induced until proven otherwise.`;
      const samples = $("changewin-samples");
      clear(samples);
      (cw.samples || []).forEach((s) => samples.appendChild(el("li", { className: "row-msg", text: s })));
    } else {
      cwPanel.style.display = "none";
    }
  }

  // EVPN causal overlay (opt-in analysis field; hidden when empty / off)
  const evpn = r.evpn_causal || {};
  const evpnPanel = $("evpn-causal-panel");
  if (evpnPanel) {
    const hyps = evpn.hypotheses || [];
    if (hyps.length) {
      evpnPanel.style.display = "block";
      const count = $("evpn-causal-count");
      if (count) count.textContent = `(${hyps.length})`;
      const list = $("evpn-causal-list");
      if (list) {
        clear(list);
        hyps.forEach((h) => {
          const root = h.root_cause || {};
          const suppressed = (h.suppressed_symptoms || []).length;
          const ratio = Number(h.symptom_suppression_ratio || 0);
          list.appendChild(el("li", {
            text: `${root.device || "unknown"} · ${root.summary || ""} · `
              + `suppressed ${suppressed} · ratio ${ratio.toFixed(2)} · `
              + `conf ${(Number(h.confidence) || 0).toFixed(2)} — ${h.rationale || ""}`,
          }));
        });
      }
    } else {
      evpnPanel.style.display = "none";
    }
  }

  // Remediation & ITSM panel
  const remPanel = $("remediation-panel");
  if (remPanel) {
    const devices = r.devices || [];
    const actionItems = r.action_items || [];
    const allDevs = new Set(devices);
    actionItems.forEach((a) => (a.devices || []).forEach((d) => allDevs.add(d)));
    if (allDevs.size > 0 || (r.remediation_plans || []).length > 0) {
      remPanel.style.display = "block";
      const devSelect = $("remediation-device-select");
      if (devSelect) {
        clear(devSelect);
        Array.from(allDevs).sort().forEach((d) => {
          const opt = document.createElement("option");
          opt.value = d;
          opt.textContent = d;
          devSelect.appendChild(opt);
        });
      }
      const count = $("remediation-count");
      if (count) count.textContent = `(${allDevs.size} targets)`;
      if ((r.remediation_plans || []).length > 0) {
        const cardOut = $("remediation-card-out");
        if (cardOut) {
          cardOut.style.display = "block";
          cardOut.textContent = r.remediation_plans.map((p) =>
            `### Remediation Plan ${p.plan_id} — ${p.device} (${p.vendor})\n` +
            `Action: ${p.action_type} | Rollback: ${p.rollback_minutes}m\n` +
            `Rationale: ${p.rationale}\n` +
            `Apply:\n${(p.config_commands || []).concat(p.commit_with_timer_commands || []).join("\n")}`
          ).join("\n\n---\n\n");
        }
      }
    } else {
      remPanel.style.display = "none";
    }
  }

  // Sanitize diff
  const sd = r.sanitize_diff || {};
  const sdPanel = $("sanitize-panel");
  if (sdPanel) {
    if (sd.total) {
      sdPanel.style.display = "block";
      const rules = Object.entries(sd.by_rule || {}).map(([k, v]) => `${k}×${v}`).join(" · ");
      $("sanitize-count").textContent = `(${sd.total} redactions${rules ? " · " + rules : ""})`;
      $("sanitize-out").textContent = sd.sanitized || "";
    } else {
      sdPanel.style.display = "none";
    }
  }

  // Events
  $("events-panel").style.display = "block";
  const totalEvents = (r.classified_events || []).length;
  const shownEvents = Math.min(totalEvents, 100);
  const ec = $("events-count");
  if (ec) ec.textContent = totalEvents > shownEvents
    ? `${shownEvents} of ${totalEvents} shown`
    : `${totalEvents}`;
  const eTbody = $("events-table").querySelector("tbody");
  clear(eTbody);
  r.classified_events.slice(0, 100).forEach((e) => {
    const desc = (e.description || "").trim();
    const sample = (e.sample_message || "").trim();
    // De-dupe: only show sample_message if it adds info beyond description.
    const showSample = sample && sample !== desc && !desc.includes(sample);
    const descCell = showSample
      ? el("td", {},
          desc,
          el("br"),
          el("span", { className: "row-msg", text: sample }),
        )
      : el("td", { text: desc });
    // Source-origin badge (SCRT recording, FRR docker, etc.) — shown next to
    // the hostname so it's grouped with the device, not the description.
    const srcBadge = sourceBadge(e.appname);
    const hostCell = el("td", {}, document.createTextNode(e.hostname || ""));
    if (srcBadge) hostCell.appendChild(srcBadge);
    if (typeof NV2 !== "undefined") NV2.eventBadges(e).forEach((b) => hostCell.appendChild(b));
    // Severity-tinted row for scannability
    const tr = el("tr", { className: `sev-row-${e.severity || "info"}` },
      el("td", {}, sevBadge(e.severity)),
      el("td", {}, el("span", { className: "row-msg", text: e.timestamp || "" })),
      hostCell,
      el("td", {}, el("span", { className: "row-msg", text: e.category })),
      descCell,
    );
    eTbody.appendChild(tr);
  });
  if (typeof NV2 !== "undefined") NV2.onAnalysis(r);
}

// ── Phased incident playbook (the deep-dive panel) ───────────────────────────
function togglePhasedPlan(rowEl, item) {
  const next = rowEl.nextElementSibling;
  if (next && next.dataset.deep) { next.remove(); return; }

  const d = item.deep_analysis || {};
  const llmBadge = el("span", {
    className: d.llm_powered ? "ai-badge" : "ai-badge kb-badge",
    text: d.llm_powered ? "LLM" : "KB",
  });

  const rootCause = typeof NV2 !== "undefined"
    ? NV2.playbookEvidence(d)
    : [el("div", { text: d.root_cause || "—" })];
  const deep = el("div", { className: "deep" },
    el("h3", {}, "Root Cause ", llmBadge),
    ...rootCause,
    el("h3", { text: "Risk" }),
    el("div", { text: d.risk || "—" }),
    el("h3", { text: "Context" }),
    el("div", {},
      el("div", { text: d.device_context || "" }),
      el("div", { text: d.urgency || "" }),
      el("div", { text: "Timeline: " + (d.timeline || "—") }),
    ),
    el("h3", { text: "Incident Playbook (5 phases)" }),
    ...renderPhases(d.phases || [], item.devices),
    el("h3", { text: "Preventive Config" }),
    (d.preventive_config || []).length
      ? codeBlock((d.preventive_config || []).join("\n"))
      : el("div", { text: "—" }),
    el("h3", { text: "Monitoring Recommendations" }),
    renderListOrDash(d.monitoring),
    el("h3", { text: "Sample Log Lines" }),
    el("pre", { text: (d.sample_messages || []).join("\n") }),
  );

  const td = el("td", { attrs: { colspan: "4" } }, deep);
  const tr = el("tr", {}, td);
  tr.dataset.deep = "1";
  rowEl.after(tr);
  // Scroll the newly-expanded playbook into view — without this the user
  // clicks a row and sees no visible change because the deep panel renders
  // below the fold. scrollIntoView on a <tr> is unreliable across browsers,
  // so we compute the absolute target ourselves and use window.scrollTo.
  requestAnimationFrame(() => {
    const rect = tr.getBoundingClientRect();
    const target = window.scrollY + rect.top - 85;   // ~85px = sticky header height
    window.scrollTo({ top: target, behavior: "smooth" });
  });
}

function renderListOrDash(items) {
  if (!items || !items.length) return el("div", { text: "—" });
  const ul = el("ul");
  items.forEach((m) => ul.appendChild(el("li", { text: m })));
  return ul;
}

function renderPhases(phases, devices) {
  if (!phases.length) return [el("div", { text: "No phases produced." })];
  return phases.map((p) => renderPhase(p, devices));
}

function renderPhase(phase, devices) {
  const wrap = el("div", { className: "phase" });
  const body = el("div", { className: "phase-body" });
  const head = el("div", { className: "phase-head" },
    el("span", { className: "phase-name phase-" + (phase.name || "Diagnose"), text: phase.name || "—" }),
    el("span", { className: "phase-goal", text: phase.goal || "" }),
  );
  let open = phase.name !== "Optimize"; // Optimize collapsed by default
  body.style.display = open ? "block" : "none";
  head.addEventListener("click", () => {
    open = !open;
    body.style.display = open ? "block" : "none";
  });
  wrap.appendChild(head);

  (phase.actions || []).forEach((action) => {
    body.appendChild(renderAction(action, devices));
  });
  if (!phase.actions || !phase.actions.length) {
    body.appendChild(el("div", { className: "row-msg", text: "(no actions)" }));
  }
  wrap.appendChild(body);
  return wrap;
}

function renderAction(action, devices) {
  const card = el("div", { className: "action-card" });
  const cliDict = action.cli || {};
  const platforms = Object.keys(cliDict);

  // Platform selector (only show if multiple)
  const devList = action.devices || [];
  let activePlatform = pickDefaultPlatform(platforms, devList);
  const codeEl = el("code");
  const setCode = (txt) => { clear(codeEl); codeEl.appendChild(highlightCli(txt || "(no command for platform)")); };
  setCode(cliDict[activePlatform]);

  // Copy button for this CLI command — small inline icon (action-cli stays interactive)
  const copyBtn = el("button", {
    className: "tiny secondary",
    text: "📋",
    attrs: { title: "Copy command" },
    style: { padding: "2px 8px", margin: 0, width: "auto", flex: "0 0 auto" },
  });
  copyBtn.addEventListener("click", async (ev) => {
    ev.stopPropagation();
    try {
      await navigator.clipboard.writeText(cliDict[activePlatform] || "");
      copyBtn.textContent = "✓";
      setTimeout(() => { copyBtn.textContent = "📋"; }, 1200);
    } catch {
      copyBtn.textContent = "✗";
      setTimeout(() => { copyBtn.textContent = "📋"; }, 1200);
    }
  });

  const platformSel = el("select", { style: { width: "auto", padding: "2px 6px", fontSize: "11px" } });
  platforms.forEach((p) => {
    const blocked = typeof NV2 !== "undefined" && NV2.isBlocked(cliDict[p]);
    platformSel.appendChild(el("option", { text: blocked ? `⛔ ${p}` : p, attrs: { value: p } }));
  });
  platformSel.value = activePlatform;
  platformSel.addEventListener("change", () => {
    activePlatform = platformSel.value;
    setCode(cliDict[activePlatform]);
  });

  // ▶ Run on device button
  const hostInput = el("input", {
    attrs: { placeholder: pickDefaultHost(devices) || "hostname", value: pickDefaultHost(devices) || "" },
    style: { width: "140px", padding: "2px 6px", fontSize: "11px" },
  });
  const outputBox = el("div", { className: "action-output", style: { display: "none" } });

  const runBtn = el("button", {
    className: "tiny run-btn",
    text: "▶ Run",
    style: { background: "var(--ok)", color: "#0d1117" },
    on: {
      click: async () => {
        const host = hostInput.value.trim();
        const cmd = codeEl.textContent;
        if (!host || !cmd) return;
        runBtn.disabled = true;
        outputBox.style.display = "block";
        outputBox.classList.remove("err");
        outputBox.textContent = `→ ${host}: ${cmd}\n…running…`;
        try {
          const r = await fetchJSON("/api/run", {
            method: "POST",
            body: JSON.stringify({ hostname: host, command: cmd }),
          });
          outputBox.textContent = (r.output || "(no output)") + (r.error ? "\n[stderr] " + r.error : "");
          if (!r.ok) outputBox.classList.add("err");
        } catch (e) {
          outputBox.classList.add("err");
          outputBox.textContent = "Error: " + e.message;
        } finally {
          runBtn.disabled = false;
        }
      },
    },
  });

  const cliRow = el("div", { className: "action-cli" },
    codeEl,
    copyBtn,
    platformSel,
    hostInput,
    runBtn,
  );
  // A command the SafetyGuardrail withheld is never sent to a device.
  const syncBlocked = () => {
    const blocked = typeof NV2 !== "undefined" && NV2.isBlocked(cliDict[activePlatform]);
    runBtn.disabled = blocked;
    runBtn.title = blocked ? "Withheld by SafetyGuardrail: requires manual engineering review" : "";
    cliRow.classList.toggle("blocked", blocked);
  };
  platformSel.addEventListener("change", syncBlocked);
  syncBlocked();
  card.appendChild(cliRow);
  if (action.expected) {
    card.appendChild(el("div", { className: "action-meta" },
      el("span", { className: "expected", text: "✓ expected: " }),
      action.expected,
    ));
  }
  if (action.note) {
    card.appendChild(el("div", { className: "action-meta", text: "note: " + action.note }));
  }
  card.appendChild(outputBox);
  return card;
}

function pickDefaultPlatform(platforms, devices = []) {
  const isForti = (devices || []).some((d) => /forti|fgt/i.test(String(d || "")));
  const order = isForti
    ? ["fortios", "fortinet", "fortinet_fortios", "any", "frr", "junos", "eos"]
    : ["frr", "junos", "eos", "fortios", "any"];
  for (const p of order) {
    if (platforms.includes(p)) return p;
  }
  return platforms[0] || (isForti ? "fortios" : "frr");
}

function pickDefaultHost(devices) {
  return devices && devices.length ? devices[0] : "";
}

// ── Optimize panel ───────────────────────────────────────────────────────────
async function runOptimize() {
  const host = $("opt-host").value.trim();
  const platform = $("opt-platform").value;
  if (!host) { setStatus("Optimize: hostname required"); return; }
  setContext(`Device · ${host} (${platform})`);
  await runOptimizeRequest({ hostname: host, platform }, `Optimize: fetching config + analyzing ${host}…`, $("opt-btn"));
}

async function runSampleOptimize() {
  const sampleId = $("sample-picker").value;
  if (!sampleId) { setStatus("Sample optimize: pick a sample first"); return; }
  setContext(`Sample · ${sampleId}`);
  await runOptimizeRequest({ sample_id: sampleId }, `Optimize: analyzing sample ${sampleId}…`, $("sample-opt-btn"));
}

async function runOptimizeRequest(body, statusMsg, btn) {
  btn.disabled = true; btn.setAttribute("aria-busy", "true");
  setStatus(statusMsg);
  $("optimize-panel").style.display = "block";
  $("opt-summary").textContent = "Running…";
  clear($("opt-findings"));
  clear($("opt-monitoring"));
  const clearProgress = showPanelProgress("optimize-panel", "Optimizing config");
  try {
    const r = await fetchJSON("/api/optimize", {
      method: "POST",
      body: JSON.stringify(body),
    });
    renderOptimize(r);
    const n = r.findings ? r.findings.length : 0;
    setStatus(`Optimize: done (${n} findings, score ${r.score || 0}/100)`);
    toast(`Optimization complete — ${n} findings, score ${r.score || 0}/100.`, "success");
  } catch (e) {
    $("opt-summary").textContent = "Error: " + e.message;
    setStatus(`Optimize error: ${e.message}`);
    toast("Optimize error: " + e.message, "error", 6000);
  } finally {
    clearProgress();
    btn.disabled = false; btn.removeAttribute("aria-busy");
  }
}

async function loadSites() {
  try {
    const data = await fetchJSON("/api/sites");
    const picker = $("site-picker");
    clear(picker);
    picker.appendChild(el("option", { text: "— select a site —", attrs: { value: "" } }));
    (data.sites || []).forEach((s) => {
      const kb = Math.round((s.total_bytes || 0) / 1024);
      const label = `${s.site} — ${s.device_count} devices · ${s.vendor} · ${kb} KB · ${s.total_redactions} redactions`;
      picker.appendChild(el("option", { text: label, attrs: { value: s.id } }));
    });
  } catch (e) {
    setStatus(`Could not load sites: ${e.message}`);
  }
}

async function showSiteMeta() {
  const id = $("site-picker").value;
  const meta = $("site-meta");
  if (!id) { meta.textContent = ""; return; }
  try {
    const d = await fetchJSON("/api/sites");
    const site = (d.sites || []).find((s) => s.id === id);
    if (!site) { meta.textContent = ""; return; }
    const devList = site.devices.map((x) => `${x.hostname} (${x.function})`).join(", ");
    meta.textContent = devList;
  } catch (e) {
    meta.textContent = "(error)";
  }
}

async function runSiteOptimize() {
  const id = $("site-picker").value;
  if (!id) { toast("Site analysis: pick a site first.", "error"); return; }
  const btn = $("site-opt-btn");
  btn.disabled = true; btn.setAttribute("aria-busy", "true");
  setContext(`Site · ${id.toUpperCase()}`);
  setStatus(`Site analysis: running cross-device review on ${id.toUpperCase()}…`);
  $("site-panel").style.display = "block";
  $("site-summary").innerHTML =
    `<span style="color:var(--accent-2);">●</span> ` +
    `Analyzing <strong>${id.toUpperCase()}</strong> — sanitizing configs, ` +
    `building cross-device topology, querying LLM (this can take 15–30s on large bundles)…`;
  clear($("site-topology"));
  clear($("site-findings"));
  clear($("site-monitoring"));
  // Inject a few skeleton shimmer blocks so the user sees motion under the bar.
  const fakeWrap = $("site-findings");
  for (let i = 0; i < 3; i++) {
    fakeWrap.appendChild(el("div", { className: "skeleton",
      style: { height: "28px", margin: "8px 0", borderRadius: "6px" } }));
  }
  const clearProgress = showPanelProgress("site-panel", "Analyzing site");
  try {
    const r = await fetchJSON("/api/optimize/site", {
      method: "POST",
      body: JSON.stringify({ site_id: id }),
    });
    renderSiteAnalysis(r);
    const n = (r.cross_device_findings || []).length;
    setStatus(`Site analysis: done (${n} findings, score ${r.site_score || 0}/100)`);
    toast(`Site analysis complete — ${n} findings, score ${r.site_score || 0}/100.`, "success");
  } catch (e) {
    $("site-summary").textContent = "Error: " + e.message;
    setStatus(`Site analysis error: ${e.message}`);
    toast("Site analysis error: " + e.message, "error", 6000);
  } finally {
    clearProgress();
    btn.disabled = false; btn.removeAttribute("aria-busy");
  }
}

function renderSiteAnalysis(r) {
  $("site-engine").textContent = r.llm_powered ? "LLM" : "KB";
  $("site-engine").className = "ai-badge " + (r.llm_powered ? "" : "kb-badge");
  $("site-summary").textContent = `${r.site_summary || ""} — Site maturity: ${r.site_score || 0}/100`;

  // Topology
  const topo = r.topology || {};
  const topoWrap = $("site-topology");
  clear(topoWrap);
  if (topo.devices_seen && topo.devices_seen.length) {
    topoWrap.appendChild(el("div", { className: "row-msg",
      text: `Devices analyzed (${topo.devices_seen.length}): ${topo.devices_seen.join(", ")}` }));
  }
  if (topo.roles && typeof topo.roles === "object") {
    Object.entries(topo.roles).forEach(([role, devs]) => {
      if (!Array.isArray(devs)) return;
      topoWrap.appendChild(el("div", { className: "row-msg",
        text: `${role}: ${devs.join(", ")}` }));
    });
  }
  if (Array.isArray(topo.isp_uplinks) && topo.isp_uplinks.length) {
    topoWrap.appendChild(el("div", { className: "row-msg",
      text: `ISP uplinks: ${topo.isp_uplinks.join("; ")}` }));
  }

  // Findings
  const fWrap = $("site-findings");
  clear(fWrap);
  (r.cross_device_findings || []).forEach((f) => {
    const affected = (f.affected_devices || []).join(", ") || "—";
    const card = el("div", { className: "finding" },
      el("div", {},
        sevBadge(f.severity || "medium"),
        " ",
        el("strong", { text: f.title || "(no title)" }),
        " — ",
        el("span", { className: "row-msg", text: f.category || "" }),
      ),
      el("div", { className: "finding-evidence",
        text: "Affected devices: " + affected }),
      el("div", { className: "finding-evidence",
        text: "Evidence: " + (f.evidence || "—") }),
      el("div", { style: { margin: "6px 0", fontSize: "12px" },
        text: f.rationale || "" }),
    );
    const fpd = f.fix_per_device || {};
    if (Object.keys(fpd).length) {
      card.appendChild(el("h4", {
        text: "Per-Device Fix",
        style: { fontSize: "11px", color: "var(--muted)", marginTop: "8px" } }));
      Object.entries(fpd).forEach(([dev, cmds]) => {
        if (!Array.isArray(cmds) || !cmds.length) return;
        card.appendChild(el("div", { className: "row-msg",
          style: { marginTop: "4px" }, text: `▸ ${dev}` }));
        card.appendChild(el("pre", { text: cmds.join("\n") }));
      });
    }
    if (Array.isArray(f.verify_cli) && f.verify_cli.length) {
      card.appendChild(el("h4", { text: "Verify",
        style: { fontSize: "11px", color: "var(--muted)", marginTop: "8px" } }));
      card.appendChild(el("pre", { text: f.verify_cli.join("\n") }));
    }
    fWrap.appendChild(card);
  });

  const monUl = $("site-monitoring");
  clear(monUl);
  (r.monitoring_gaps || []).forEach((m) => monUl.appendChild(el("li", { text: m })));
}

async function loadSamples() {
  try {
    const data = await fetchJSON("/api/samples");
    const picker = $("sample-picker");
    clear(picker);
    picker.appendChild(el("option", { text: "— select a sample —", attrs: { value: "" } }));
    (data.samples || []).forEach((s) => {
      const kb = Math.round((s.sanitized_bytes || 0) / 1024);
      const label = `${s.id} — ${s.function} [${kb} KB, ${s.redacted} redactions]`;
      picker.appendChild(el("option", { text: label, attrs: { value: s.id } }));
    });
  } catch (e) {
    setStatus(`Could not load samples: ${e.message}`);
  }
}

async function showSampleMeta() {
  const id = $("sample-picker").value;
  const meta = $("sample-meta");
  if (!id) { meta.textContent = ""; return; }
  try {
    const d = await fetchJSON("/api/samples/" + encodeURIComponent(id));
    meta.textContent = `${d.total_lines} lines · ${Math.round(d.total_chars/1024)} KB sanitized`;
  } catch (e) {
    meta.textContent = "(preview error)";
  }
}

function renderOptimize(r) {
  $("opt-engine").textContent = r.llm_powered ? "LLM" : "KB";
  $("opt-engine").className = "ai-badge " + (r.llm_powered ? "" : "kb-badge");
  $("opt-summary").textContent = `${r.summary || ""} — Maturity score: ${r.score || 0}/100`;

  const fWrap = $("opt-findings");
  clear(fWrap);
  (r.findings || []).forEach((f) => {
    const card = el("div", { className: "finding" },
      el("div", {},
        sevBadge(f.severity || "medium"),
        " ",
        el("strong", { text: f.title || "(no title)" }),
        " — ",
        el("span", { className: "row-msg", text: f.category || "" }),
      ),
      el("div", { className: "finding-evidence", text: "Evidence: " + (f.evidence || "—") }),
      el("div", { style: { margin: "6px 0", fontSize: "12px" }, text: f.rationale || "" }),
    );
    // Colored section headers — left-border accent matches the severity color
    // language used elsewhere (cyan = action/patch, orange = rollback caution,
    // green = post-change verify).
    const h4 = (text, accent) => el("h4", {
      text,
      style: {
        fontSize: "11px", color: "var(--fg-dim)", marginTop: "10px",
        textTransform: "uppercase", letterSpacing: "0.5px",
        padding: "4px 0 4px 8px",
        borderLeft: `3px solid ${accent}`,
        background: "rgba(255,255,255,0.012)",
        borderRadius: "2px",
      },
    });
    if (f.patch && f.patch.length) {
      card.appendChild(h4("Proposed Patch", "var(--accent-2)"));
      card.appendChild(codeBlock(f.patch.join("\n"), { lang: r.platform || "" }));
    }
    if (f.rollback && f.rollback.length) {
      card.appendChild(h4("Rollback", "var(--high)"));
      card.appendChild(codeBlock(f.rollback.join("\n"), { lang: r.platform || "" }));
    }
    if (f.verify_cli && f.verify_cli.length) {
      card.appendChild(h4("Verify CLI", "var(--ok)"));
      card.appendChild(codeBlock(f.verify_cli.join("\n"), { lang: r.platform || "" }));
    }
    fWrap.appendChild(card);
  });

  // ── Wire "Copy All Patches" button (new) ───────────────────────────────
  const copyAllBtn = $("opt-copy-all-btn");
  if (copyAllBtn) {
    const allPatches = (r.findings || [])
      .filter((f) => f.patch && f.patch.length)
      .map((f, idx) => `# ── ${idx + 1}. ${f.title || "Finding"} ──\n${f.patch.join("\n")}`)
      .join("\n\n");
    copyAllBtn.disabled = !allPatches;
    copyAllBtn.onclick = async () => {
      if (!allPatches) return;
      try {
        await navigator.clipboard.writeText(allPatches);
        flashCopied(copyAllBtn, "✅ Copied!");
        toast("All patches copied to clipboard.", "success");
      } catch (e) { toast("Copy failed: " + e.message, "error"); }
    };
  }

  const monUl = $("opt-monitoring");
  monUl.className = "monitoring-gaps-list";
  clear(monUl);
  (r.monitoring_gaps || []).forEach((m) => {
    monUl.appendChild(el("li", { className: "monitoring-gap", text: m }));
  });
}

// ── A. Cross-source correlation ───────────────────────────────────────────────
let _correlateAllSources = [];   // captured for pip rendering / sort

async function runCorrelate() {
  const btn = $("correlate-btn");
  const minSev = $("correlate-minsev").value;
  const since = parseInt($("correlate-since").value, 10) || 3600;
  btn.disabled = true; btn.setAttribute("aria-busy", "true");
  setStatus("Correlate: scanning sources…");
  setContext("Device · cross-source correlation");
  $("correlate-panel").style.display = "block";
  $("correlate-summary").textContent = "Running…";
  clear($("correlate-table-wrap"));
  const clearProgress = showPanelProgress("correlate-panel", "Correlating sources");
  try {
    const r = await fetchJSON("/api/correlate", {
      method: "POST",
      body: JSON.stringify({ since_seconds: since, min_severity: minSev }),
    });
    renderCorrelate(r);
    setStatus(`Correlate: ${r.confirmed_count} confirmed, ${r.suspected_count} suspected `
              + `across ${r.source_ids.length} sources`);
    toast(`Correlation done — ${r.confirmed_count} confirmed, `
          + `${r.suspected_count} suspected.`, "success");
  } catch (e) {
    $("correlate-summary").textContent = "Error: " + e.message;
    setStatus(`Correlate error: ${e.message}`);
    toast("Correlate error: " + e.message, "error", 6000);
  } finally {
    clearProgress(); btn.disabled = false; btn.removeAttribute("aria-busy");
  }
}

function renderCorrelate(r) {
  _correlateAllSources = r.source_ids || [];
  const skippedN = Object.keys(r.skipped || {}).length;
  $("correlate-summary").textContent =
    `${r.device_count} device(s) · ${r.confirmed_count} confirmed · `
    + `${r.suspected_count} suspected · ${r.source_ids.length} source(s)`
    + (skippedN ? ` · ${skippedN} source(s) skipped` : "");

  const wrap = $("correlate-table-wrap"); clear(wrap);
  if (!(r.devices || []).length) {
    wrap.appendChild(el("p", { className: "row-msg", text: "No actionable devices in window." }));
    return;
  }
  // Backend already sorts confirmed-first, worst-severity, then events desc.
  const table = el("table", { className: "events-table" });
  const thead = el("thead", {}, el("tr", {},
    el("th", { text: "Confidence" }), el("th", { text: "Device" }),
    el("th", { text: "Source coverage" }), el("th", { text: "# Src" }),
    el("th", { text: "Worst severity" }), el("th", { text: "Events" }),
    el("th", { text: "" }),
  ));
  const tbody = el("tbody");
  (r.devices || []).forEach((d) => {
    const tr = el("tr", { className: `sev-row-${d.worst_severity || "info"}` },
      el("td", {}, confBadge(d.status, d.source_count)),
      el("td", {}, el("strong", { text: d.hostname })),
      el("td", {}, sourcePips(d.sources, _correlateAllSources)),
      el("td", { text: String(d.source_count) }),
      el("td", {}, sevBadge(d.worst_severity || "info")),
      el("td", { text: String(d.total_events) }),
      el("td", {}, el("button", {
        className: "tiny secondary",
        text: "🔬 Triage",
        attrs: { style: "width:auto;margin:0;padding:3px 9px;font-size:10px;" },
        on: { click: () => triageDevice(d.hostname) },
      })),
    );
    tbody.appendChild(tr);
  });
  table.appendChild(thead); table.appendChild(tbody);
  wrap.appendChild(table);
}

// ── B. Per-device triage ──────────────────────────────────────────────────────
async function runTriage() {
  const host = $("triage-host").value.trim();
  if (!host) { setStatus("Triage: hostname required"); toast("Triage: hostname required", "error"); return; }
  await triageDevice(host);
}

async function triageDevice(hostname) {
  const btn = $("triage-btn");
  $("triage-host").value = hostname;
  if (btn) { btn.disabled = true; btn.setAttribute("aria-busy", "true"); }
  setStatus(`Triage: analyzing ${hostname}…`);
  setContext(`Device · triage ${hostname}`);
  $("triage-panel").style.display = "block";
  $("triage-verdict").textContent = "Running…";
  $("triage-verdict").className = "triage-verdict";
  clear($("triage-histogram")); clear($("triage-processes")); clear($("triage-patterns"));
  const clearProgress = showPanelProgress("triage-panel", "Triaging device");
  try {
    const r = await fetchJSON("/api/triage", {
      method: "POST", body: JSON.stringify({ hostname }),
    });
    renderTriage(r);
    setStatus(`Triage: ${hostname} — score ${r.health_score}/100`);
    toast(`Triage complete — ${hostname}, score ${r.health_score}/100.`, "success");
  } catch (e) {
    $("triage-verdict").textContent = "Error: " + e.message;
    setStatus(`Triage error: ${e.message}`);
    toast("Triage error: " + e.message, "error", 6000);
  } finally {
    clearProgress(); if (btn) { btn.disabled = false; btn.removeAttribute("aria-busy"); }
  }
}

// Map a 0-100 health score to a status band (verdict banner uses STATUS palette,
// not the severity palette — per research "status ≠ severity").
function _healthBand(score) {
  if (score >= 80) return { cls: "ok",   label: "HEALTHY" };
  if (score >= 50) return { cls: "warn", label: "DEGRADED" };
  return { cls: "crit", label: "DOWN" };
}

// Order severity buckets most→least severe for the histogram (raw syslog labels
// emitted by the backend severity_dist).
const _RAW_SEV_ORDER = ["emerg", "alert", "crit", "error", "err", "warning", "warn", "notice", "info", "debug"];
function _rawSevClass(raw) {
  if (["emerg", "alert", "crit"].includes(raw)) return "critical";
  if (["error", "err"].includes(raw))           return "high";
  if (["warning", "warn"].includes(raw))        return "medium";
  if (["notice"].includes(raw))                 return "low";
  return "info";
}

function renderTriage(r) {
  // 1. Verdict banner (status-colored) ─ top of hierarchy
  const band = _healthBand(r.health_score);
  const banner = $("triage-verdict");
  banner.className = "triage-verdict band-" + band.cls;
  banner.textContent = "";
  banner.appendChild(el("strong", { text: `${band.label} · ${r.hostname}` }));
  banner.appendChild(el("div", {
    style: { fontSize: "12px", marginTop: "4px", opacity: "0.9" },
    text: `${r.verdict} — ${r.total_events} events · top process: ${r.top_process || "—"}`
          + (r.issue_type ? ` · ${r.issue_type}` : ""),
  }));

  // 2. Health score ring — reuse the existing gauge color-by-band convention.
  $("triage-score").textContent = String(r.health_score);
  const arc = $("triage-gauge-arc");
  if (arc) {
    const TR_CIRC = 578.05;  // matches index.html stroke-dasharray (r=92)
    arc.setAttribute("stroke-dashoffset",
      String(TR_CIRC * (1 - Math.max(0, Math.min(100, r.health_score)) / 100)));
    arc.style.stroke = ({ ok: "var(--ok)", warn: "var(--warn)", crit: "var(--crit)" })[band.cls];
  }

  // 3. Severity histogram — horizontal segmented bars, most→least severe.
  const hist = $("triage-histogram"); clear(hist);
  const buckets = Object.entries(r.severity_dist || {})
    .sort((a, b) => _RAW_SEV_ORDER.indexOf(a[0]) - _RAW_SEV_ORDER.indexOf(b[0]));
  const maxCount = Math.max(1, ...buckets.map(([, c]) => c));
  buckets.forEach(([raw, count]) => {
    const sevCls = _rawSevClass(raw);
    hist.appendChild(el("div", { className: "hist-row" },
      el("span", { className: "hist-label" }, sevBadge(sevCls)),
      el("span", {
        className: `hist-bar sev-row-${sevCls}`,
        style: { width: Math.round((count / maxCount) * 100) + "%" },
      }),
      el("span", { className: "hist-count", text: `${raw}: ${count}` }),
    ));
  });

  // 4. Top processes (ranked, highest first — backend already sorted desc).
  const procWrap = $("triage-processes"); clear(procWrap);
  const ptable = el("table", { className: "events-table" });
  ptable.appendChild(el("thead", {}, el("tr", {},
    el("th", { text: "Process" }), el("th", { text: "Events" }), el("th", { text: "%" }))));
  const ptbody = el("tbody");
  (r.processes || []).slice(0, 10).forEach((p) => {
    ptbody.appendChild(el("tr", {},
      el("td", {}, el("strong", { text: p.process })),
      el("td", { text: String(p.count) }),
      el("td", { text: `${p.pct}%` })));
  });
  ptable.appendChild(ptbody); procWrap.appendChild(ptable);

  // 5. Deduplicated error patterns — highest count first (backend sorted desc).
  const patWrap = $("triage-patterns"); clear(patWrap);
  if (!(r.patterns || []).length) {
    patWrap.appendChild(el("p", { className: "row-msg", text: "No error-grade patterns." }));
  }
  (r.patterns || []).forEach((p) => {
    patWrap.appendChild(el("div", { className: "finding" },
      el("div", {},
        sevBadge(_rawSevClass((p.severity || "").toLowerCase())), " ",
        el("strong", { text: `×${p.count}` }), " ",
        el("span", { className: "src-badge", text: p.app || "—" })),
      el("div", { className: "finding-evidence", text: p.pattern })));
  });
}

// ── Last site analysis result (for report exports) ────────────────────────────
let lastSiteResult = null;
let lastAnalyzeResult = null;

// ── Topology rendering (cytoscape + ELK layered layout) ──────────────────────
//
// State lives in module-scoped vars so the layer chips can re-render without
// re-fetching from the API. Pinned positions are persisted in localStorage
// keyed by `${siteId}::${layer}` — drag a node, refresh, stays put.
let _topoState = {
  siteId: null,       // lowercase id matching the API
  topo: null,         // the JSON returned by /api/topology
  layer: "physical",  // active layer chip
  cy: null,           // cytoscape instance (null until first render)
  groupByPop: true,   // POP compound nodes on/off
  showIps: false,     // PHYSICAL: hide IPs by default — toggle to reveal
  showCausal: false,  // EVPN causal overlay — off by default
};
const TOPO_LAYERS = ["physical", "bgp", "ospf", "vxlan"];

// Lower = closer to the top in the layered layout. Anything not listed gets
// MAX so it sinks to the bottom (where hosts/unknowns naturally belong).
const TIER_RANK = {
  superspine: 0, spine: 1, leaf: 2,
  core: 0,      edge: 1,  dist: 2,
  fw: 0,        rt: 1,    sw: 2,
};

// Pins are shared across ALL layers for a given site so toggling PHYSICAL→BGP
// keeps each node in the same position — BGP/OSPF/VXLAN inherit the L1 layout
// instead of recomputing per layer. Old per-layer keys are auto-migrated on read.
function _pinStorageKey(siteId, _layer) {
  return `netlog-ai.topo.pins.${siteId}`;
}
function _loadPins(siteId, _layer) {
  try {
    const raw = localStorage.getItem(_pinStorageKey(siteId));
    if (raw) return JSON.parse(raw);
    // Migrate any pre-v7 per-layer pins into the merged store on first read.
    const merged = {};
    for (const l of ["physical", "bgp", "ospf", "vxlan"]) {
      const legacy = localStorage.getItem(`netlog-ai.topo.pins.${siteId}.${l}`);
      if (legacy) Object.assign(merged, JSON.parse(legacy));
    }
    if (Object.keys(merged).length) localStorage.setItem(_pinStorageKey(siteId), JSON.stringify(merged));
    return merged;
  } catch { return {}; }
}
function _savePin(siteId, _layer, nodeId, pos) {
  try {
    const key = _pinStorageKey(siteId);
    const pins = _loadPins(siteId);
    pins[nodeId] = { x: Math.round(pos.x), y: Math.round(pos.y) };
    localStorage.setItem(key, JSON.stringify(pins));
  } catch { /* quota exceeded or private mode — non-fatal */ }
}
function _clearPins(siteId, _layer) {
  try {
    localStorage.removeItem(_pinStorageKey(siteId));
    // Also clear any leftover per-layer keys from the old scheme.
    for (const l of ["physical", "bgp", "ospf", "vxlan"]) {
      localStorage.removeItem(`netlog-ai.topo.pins.${siteId}.${l}`);
    }
  } catch { /* */ }
}

async function renderTopology(siteId) {
  setStatus(`Topology: building graph for ${siteId.toUpperCase()}…`);
  $("topo-panel").style.display = "block";
  let topo;
  try {
    topo = await fetchJSON("/api/topology/" + encodeURIComponent(siteId));
  } catch (e) {
    setStatus("Topology error: " + e.message);
    return;
  }
  // Apply finding overlay if we have a recent site analysis for this site
  if (lastSiteResult && lastSiteResult.site_id && lastSiteResult.site_id.toLowerCase() === siteId.toLowerCase()) {
    const findings = lastSiteResult.cross_device_findings || [];
    const sevOrder = { critical: 4, high: 3, medium: 2, low: 1, "": 0 };
    topo.nodes.forEach((n) => {
      let worst = "";
      findings.forEach((f) => {
        const aff = f.affected_devices || [];
        if (aff.includes(n.id)) {
          const s = (f.severity || "").toLowerCase();
          if ((sevOrder[s] || 0) > (sevOrder[worst] || 0)) worst = s;
        }
      });
      n.finding_severity = worst;
    });
  }
  _topoState.siteId = siteId.toLowerCase();
  _topoState.topo = topo;
  // Initialize chip handlers + reset/grouping toggle once per page.
  _wireTopoChipsOnce();
  // Default to PHYSICAL — falls back automatically if absent (rare).
  const initialLayer = _firstLayerWithEdges(topo) || "physical";
  _setActiveChip(initialLayer);
  _topoState.layer = initialLayer;
  await _renderCytoscape();
  setStatus(`Topology: ${topo.nodes.length} nodes / ${topo.edges.length} edges`);
}

function _firstLayerWithEdges(topo) {
  for (const l of TOPO_LAYERS) {
    if (topo.edges.some((e) => (e.layers || []).includes(l))) return l;
  }
  return null;
}

function _wireTopoChipsOnce() {
  const row = $("topo-layer-chips");
  if (!row || row.dataset.wired === "1") return;
  row.dataset.wired = "1";
  row.querySelectorAll(".topo-chip").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const layer = btn.dataset.layer;
      if (!layer || layer === _topoState.layer) return;
      _setActiveChip(layer);
      _topoState.layer = layer;
      await _renderCytoscape();
    });
  });
  const reset = $("topo-reset-layout");
  if (reset) reset.addEventListener("click", async () => {
    if (!_topoState.siteId) return;
    _clearPins(_topoState.siteId, _topoState.layer);
    await _renderCytoscape();
    toast(`Layout reset for ${_topoState.siteId.toUpperCase()} (${_topoState.layer.toUpperCase()})`, "info");
  });
  const grpToggle = $("topo-group-pop");
  if (grpToggle) grpToggle.addEventListener("change", async () => {
    _topoState.groupByPop = grpToggle.checked;
    await _renderCytoscape();
  });
  const ipToggle = $("topo-show-ips");
  if (ipToggle) ipToggle.addEventListener("change", async () => {
    _topoState.showIps = ipToggle.checked;
    await _renderCytoscape();
  });
  const causalToggle = $("topo-show-causal");
  if (causalToggle) causalToggle.addEventListener("change", async () => {
    _topoState.showCausal = causalToggle.checked;
    await _renderCytoscape();
  });
}

function _setActiveChip(layer) {
  document.querySelectorAll("#topo-layer-chips .topo-chip").forEach((b) => {
    const on = b.dataset.layer === layer;
    b.classList.toggle("active", on);
    b.setAttribute("aria-selected", on ? "true" : "false");
  });
}

function _colorForNode(n) {
  if (n.finding_severity === "critical") return "#f85149";
  if (n.finding_severity === "high")     return "#ff7b72";
  if (n.finding_severity === "medium")   return "#d29922";
  if (n.role === "firewall") return "#bc8cff";
  if (n.role === "router")   return "#58a6ff";
  if (n.role === "switch")   return "#3fb950";
  return "#8b949e";
}

// Edge labels split across three positions to avoid the "everything piles up
// at the midpoint" problem on dense fabrics:
//
//   • src-end label  — LOCAL data near the source node (its iface/IP/RID/VTEP)
//   • tgt-end label  — REMOTE data near the target node (its iface/IP/RID/VTEP)
//   • mid label      — SHARED data on the line (subnet, AS pair, area, VNI list)
//
// IP Fabric and Forward Networks use this pattern: interface descriptions are
// shown as labels at each end of the edge, common attributes in the middle.
// Short forms for vendor interface naming. Keeps endpoint labels skinny so they
// fit "along the line" without colliding.
//   Ethernet1            → Et1
//   ethernet-1/3         → et1/3
//   GigabitEthernet0/1   → Gi0/1
//   TenGigE0/0/0/1       → Te0/0/0/1
//   HundredGigE0/0/0/1   → Hu0/0/0/1
//   FortyGigE0/0/0/1     → Fo0/0/0/1
//   xe-0/0/1             → xe0/0/1  (Junos)
//   ge-0/0/1             → ge0/0/1
//   et-0/0/1             → et0/0/1
function _shortIface(name) {
  if (!name) return "";
  let s = String(name);
  s = s.replace(/^HundredGig(?:abit)?Ethernet/i, "Hu");
  s = s.replace(/^FortyGig(?:abit)?Ethernet/i, "Fo");
  s = s.replace(/^TwentyFiveGig(?:abit)?Ethernet/i, "Twe");
  s = s.replace(/^TenGig(?:abit)?Ethernet|^TenGigE/i, "Te");
  s = s.replace(/^GigabitEthernet/i, "Gi");
  s = s.replace(/^Ethernet/i, "Et");
  s = s.replace(/^ethernet-/, "et");
  s = s.replace(/^xe-/i, "xe");
  s = s.replace(/^ge-/i, "ge");
  s = s.replace(/^et-/i, "et");
  s = s.replace(/^mge-/i, "mge");
  return s;
}

// Drop the CIDR mask from "10.0.1.4/31" → "10.0.1.4" so endpoint labels are
// shorter. The mask isn't useful at the endpoint (it's the same /31 on both
// ends and shown once on the L1 link tooltip).
function _ipOnly(cidr) {
  if (!cidr) return "";
  const i = cidr.indexOf("/");
  return i > 0 ? cidr.slice(0, i) : cidr;
}

// Format link speed e.g. "100G" / "10G" / "1G" when the parser found it on
// either side, or when the site manifest declared a default_link_speed. Skip
// when unknown — never invent.
function _linkSpeed(e) {
  const sp = e.speed || e.src_speed || e.dst_speed;
  return sp ? String(sp) : "";
}

function _edgeLabels(e, layer) {
  // PHYSICAL: default to IFACE NAME ONLY at each endpoint (e.g. ``Et1``) so a
  // dense Clos fabric doesn't drown in labels. The user can toggle "Show IPs"
  // to reveal IP at each end, or hover an edge for full detail in the tooltip.
  // Descriptions repeat ("to spine2-ceos" on every leaf↔spine2 link) so we
  // keep them off the canvas — visible on hover only.
  if (layer === "physical") {
    const showIps = !!_topoState.showIps;
    const srcParts = [_shortIface(e.src_iface)];
    const tgtParts = [_shortIface(e.dst_iface)];
    if (showIps) {
      if (e.src_ip) srcParts.push(_ipOnly(e.src_ip));
      if (e.dst_ip) tgtParts.push(_ipOnly(e.dst_ip));
    }
    const mid = _linkSpeed(e); // only speed at midpoint (when present)
    return {
      src: srcParts.filter(Boolean).join(" "),
      tgt: tgtParts.filter(Boolean).join(" "),
      mid: mid || "",
    };
  }

  // For BGP / OSPF / VXLAN: per-node attrs (AS, RID, VTEP) move to the NODE label
  // and edges stay clean — Hurricane Electric / bgp.he.net style.
  // Only show per-edge attrs that genuinely differ per link.
  if (layer === "bgp") {
    // Only iBGP/eBGP needs a tag; AS already shown on each node.
    const tag = e.bgp_type ? e.bgp_type.toUpperCase() : "";
    return { src: "", tgt: "", mid: tag };
  }
  if (layer === "ospf") {
    // Area is per-adjacency. Skip RID (on nodes) and timers (rarely vary).
    return {
      src: "", tgt: "",
      mid: e.ospf_area ? `area ${e.ospf_area}` : "",
    };
  }
  if (layer === "vxlan") {
    // VTEP shown on each node. Show VNI list only if present and short.
    const vnis = [...(e.l2_vnis || []), ...(e.l3_vnis || [])];
    if (!vnis.length) return { src: "", tgt: "", mid: "" };
    if (vnis.length === 1) return { src: "", tgt: "", mid: `VNI ${vnis[0]}` };
    return { src: "", tgt: "", mid: `${vnis.length} VNIs` };
  }
  return { src: "", tgt: "", mid: "" };
}

// Per-layer node label — hostname plus the one most relevant attribute for
// the active layer. Hurricane Electric pattern: AS lives on the node, not on
// every edge it touches.
function _nodeLabel(n, layer) {
  const host = n.id;
  if (layer === "bgp"   && n.asn)        return `${host}\nAS${n.asn}`;
  if (layer === "ospf"  && n.router_id)  return `${host}\nRID ${n.router_id}`;
  if (layer === "vxlan" && n.vtep_ip)    return `${host}\nVTEP ${n.vtep_ip}`;
  return host;
}

// Rich tooltip text shown on edge hover — multi-line, full detail.
function _edgeTooltip(e, layer) {
  if (layer === "physical") {
    const a = `${e.source}${e.src_iface ? " · " + e.src_iface : ""}${e.src_ip ? " (" + e.src_ip + ")" : ""}`;
    const b = `${e.target}${e.dst_iface ? " · " + e.dst_iface : ""}${e.dst_ip ? " (" + e.dst_ip + ")" : ""}`;
    return [
      `${a}  ↔  ${b}`,
      e.subnet ? `Subnet: ${e.subnet}` : null,
      e.description ? `Description: ${e.description}` : null,
    ].filter(Boolean).join("\n");
  }
  if (layer === "bgp") {
    return [
      `${e.source} (AS${e.src_asn ?? "?"})  ↔  ${e.target} (AS${e.dst_asn ?? "?"})`,
      e.bgp_type ? `Type: ${e.bgp_type.toUpperCase()}` : null,
      (e.bgp_afs || []).length ? `Address Families: ${e.bgp_afs.join(", ")}` : null,
      e.bgp_vrf && e.bgp_vrf !== "default" ? `VRF: ${e.bgp_vrf}` : "VRF: default",
      (e.src_ip || e.dst_ip) ? `Neighbor IPs: ${e.src_ip || "?"} ↔ ${e.dst_ip || "?"}` : null,
    ].filter(Boolean).join("\n");
  }
  if (layer === "ospf") {
    return [
      `${e.source} (RID ${e.src_router_id || "?"})  ↔  ${e.target} (RID ${e.dst_router_id || "?"})`,
      e.ospf_area ? `Area: ${e.ospf_area}` : null,
      e.ospf_network_type ? `Network Type: ${e.ospf_network_type}` : null,
      (e.ospf_hello != null && e.ospf_dead != null) ? `Hello: ${e.ospf_hello}s · Dead: ${e.ospf_dead}s` : null,
      e.ospf_cost != null ? `Cost: ${e.ospf_cost}` : null,
    ].filter(Boolean).join("\n");
  }
  if (layer === "vxlan") {
    return [
      `${e.source} (VTEP ${e.src_vtep || "?"})  ↔  ${e.target} (VTEP ${e.dst_vtep || "?"})`,
      (e.l2_vnis || []).length ? `L2 VNIs: ${e.l2_vnis.join(", ")}` : null,
      (e.l3_vnis || []).length ? `L3 VNIs: ${e.l3_vnis.join(", ")}` : null,
    ].filter(Boolean).join("\n");
  }
  return "";
}

async function _renderCytoscape() {
  if (typeof cytoscape === "undefined" && typeof NV2 !== "undefined" && NV2.loadTopologyDeps) {
    setStatus("Topology: loading graph libraries…");
    try {
      await NV2.loadTopologyDeps();
    } catch (e) {
      setStatus("Topology error: " + e.message);
      return;
    }
  }
  if (typeof cytoscape === "undefined") {
    setStatus("Cytoscape not loaded — refresh the page.");
    return;
  }
  const { siteId, topo, layer, groupByPop } = _topoState;
  if (!topo) return;
  const container = $("topo-cy");
  if (!container) return;

  // Filter edges to the active layer. OSPF/IGP layer with zero edges = no IGP
  // configured anywhere on this site; render nodes only (as a visible empty
  // state) so the user can clearly tell IGP is absent. For other layers, fall
  // back to L1 edges so device inventory is still visible.
  const activeEdges = topo.edges.filter((e) => (e.layers || []).includes(layer));
  const edgesToDraw = activeEdges.length > 0
    ? activeEdges
    : (layer === "ospf"
        ? []
        : topo.edges.filter((e) => (e.layers || []).includes("l1")));

  // Empty-state banner — explicit "no IGP / no VXLAN configured" message so
  // empty layers don't look like a rendering bug. Only fires when the layer
  // genuinely has zero edges (i.e. not when we successfully fell back to L1).
  const banner = document.getElementById("topo-empty-banner");
  if (banner) {
    if (activeEdges.length === 0 && layer !== "physical") {
      const layerName = {
        ospf: "OSPF (or any internal IGP)",
        bgp: "BGP",
        vxlan: "VXLAN / EVPN",
      }[layer] || layer.toUpperCase();
      banner.textContent =
        `No ${layerName} configured on this site — showing ${topo.nodes.length} devices only.`;
      banner.style.display = "block";
    } else {
      banner.style.display = "none";
      banner.textContent = "";
    }
  }

  const pins = _loadPins(siteId, layer);
  const popsPresent = groupByPop && topo.nodes.some((n) => n.pop);

  // Build cytoscape elements. POP compound nodes are added as parents and the
  // node `parent` field wires children under them.
  const elements = [];
  if (popsPresent) {
    const seen = new Set();
    topo.nodes.forEach((n) => {
      if (n.pop && !seen.has(n.pop)) {
        seen.add(n.pop);
        elements.push({
          data: { id: `pop:${n.pop}`, label: n.pop.toUpperCase(), isPop: true },
          classes: "pop-group",
        });
      }
    });
  }
  topo.nodes.forEach((n) => {
    const node = {
      data: {
        id: n.id, label: _nodeLabel(n, layer), role: n.role || "unknown",
        tier: n.tier || "", pop: n.pop || "", asn: n.asn,
        routerId: n.router_id || "",
        vtepIp: n.vtep_ip || "",
        bgpAfs: n.bgp_afs || [],
        l2vnis: n.l2_vnis || [],
        l3vnis: n.l3_vnis || [],
        vrfs: n.vrfs || [],
        bgcolor: _colorForNode(n),
        sev: n.finding_severity || "",
        protos: [
          n.has_bgp ? "BGP" : null,
          n.has_ospf ? "OSPF" : null,
          n.has_evpn ? "EVPN" : null,
          n.has_vxlan ? "VXLAN" : null,
          n.isp_uplink ? "ISP" : null,
        ].filter(Boolean).join(" · "),
      },
      classes: n.finding_severity ? `sev-${n.finding_severity}` : "",
    };
    if (popsPresent && n.pop) node.data.parent = `pop:${n.pop}`;
    const pin = pins[n.id];
    if (pin) {
      node.position = { x: pin.x, y: pin.y };
      node.locked = false; // we re-lock after layout; user can still drag
    }
    elements.push(node);
  });
  edgesToDraw.forEach((e, i) => {
    const labels = _edgeLabels(e, layer);
    elements.push({
      data: {
        id: `e${i}-${e.source}-${e.target}-${layer}`,
        source: e.source, target: e.target,
        // Three label slots: source-end, target-end, midpoint. Cytoscape
        // styles bind to these via `source-label` / `target-label` / `label`.
        srcLabel: labels.src,
        tgtLabel: labels.tgt,
        label: labels.mid,
        tooltip: _edgeTooltip(e, layer),
        kind: e.kind,
        layer,
        bgpType: e.bgp_type || "",
      },
      classes: `layer-${layer} kind-${e.kind}${layer === "bgp" && e.bgp_type ? " bgp-" + e.bgp_type : ""}`,
    });
  });

  // Opt-in EVPN causal overlay (off by default). Elements use id
  // `device:LAYER` so they never collide with topology node ids.
  if (_topoState.showCausal) {
    const causal = (
      (lastAnalyzeResult && lastAnalyzeResult.evpn_causal)
      || (lastSiteResult && lastSiteResult.evpn_causal)
      || {}
    );
    const extra = causal.cytoscape_elements || topo.evpn_causal_elements || [];
    extra.forEach((elmt) => elements.push(elmt));
  }

  // Destroy any prior instance so we don't leak listeners / canvases.
  if (_topoState.cy) {
    try { _topoState.cy.destroy(); } catch { /* */ }
    _topoState.cy = null;
  }

  const cy = cytoscape({
    container,
    elements,
    style: [
      {
        selector: "node",
        style: {
          "background-color": "data(bgcolor)",
          "border-color": "#0d1117",
          "border-width": 2,
          "label": "data(label)",
          "color": "#c9d1d9",
          "font-size": 11,
          "font-family": "ui-monospace, monospace",
          "text-valign": "bottom",
          "text-margin-y": 6,
          "text-wrap": "wrap",
          "text-max-width": 160,
          "line-height": 1.15,
          "text-outline-color": "#0d1117",
          "text-outline-width": 2,
          "width": 36,
          "height": 36,
          "overlay-padding": 4,
        },
      },
      {
        selector: "node.sev-critical",
        style: { "border-color": "#f85149", "border-width": 4 },
      },
      {
        selector: "node.sev-high",
        style: { "border-color": "#ff7b72", "border-width": 3 },
      },
      {
        selector: "node.spof-critical",
        style: {
          "border-width": 5,
          "border-color": "#f59e0b",
          "border-style": "double",
        },
      },
      {
        selector: "node.spof-critical.spof-pulse",
        style: { "border-color": "#f85149", "border-width": 7 },
      },
      {
        selector: "node.spof-latent",
        style: {
          "border-width": 3,
          "border-color": "#eab308",
          "border-style": "dashed",
        },
      },
      {
        selector: "node.has-active-chg",
        style: { "label": "data(overlayLabel)", "border-color": "#38bdf8" },
      },
      {
        selector: "node.flap-dampened",
        style: { "background-color": "#7c2d12", "border-color": "#fb923c" },
      },
      {
        selector: "edge.flap-dampened",
        style: { "line-color": "#fb923c", "line-style": "dashed", "width": 3 },
      },
      {
        selector: "node.pop-group",
        style: {
          "background-opacity": 0.10,
          "background-color": "#58a6ff",
          "border-color": "#30363d",
          "border-width": 1,
          "border-style": "dashed",
          "label": "data(label)",
          "color": "#8b949e",
          "font-size": 10,
          "text-valign": "top",
          "text-halign": "center",
          "text-margin-y": -4,
          "padding": "16px",
          "shape": "round-rectangle",
        },
      },
      {
        selector: "edge",
        style: {
          "width": 1.6,
          "line-color": "#4a5160",
          "curve-style": "bezier",
          // Three labels per edge: mid (shared info), source-end (local data),
          // target-end (remote data). All axis-aligned, wrapped, with pill BGs.
          "label": "data(label)",
          "source-label": "data(srcLabel)",
          "target-label": "data(tgtLabel)",
          "font-size": 10,
          "font-family": "ui-monospace, monospace",
          "color": "#c9d1d9",
          "text-wrap": "wrap",
          "text-max-width": 200,
          "line-height": 1.1,
          // Labels follow the edge angle — IP Fabric / NetBrain style. Far
          // less midpoint clutter on dense fabrics; reads naturally because
          // the label is parallel to the line it describes.
          "text-rotation": "autorotate",
          // Pull endpoint labels in toward each node.
          "source-text-offset": 36,
          "target-text-offset": 36,
          "source-text-margin-y": -6,
          "target-text-margin-y": -6,
          "text-background-color": "#0d1117",
          "text-background-opacity": 0.85,
          "text-background-padding": 2,
          "text-background-shape": "round-rectangle",
          "text-border-color": "#30363d",
          "text-border-width": 1,
          "text-border-opacity": 0.5,
        },
      },
      {
        // PHYSICAL = the L1/L3 combined view: muted line, IP+iface label
        selector: "edge.layer-physical",
        style: { "line-color": "#58a6ff", "line-style": "solid", "width": 1.6 },
      },
      {
        selector: "edge.layer-bgp",
        style: { "line-color": "#bc8cff", "line-style": "solid", "width": 2 },
      },
      {
        // eBGP — directional arrow (different AS, peer-to-peer)
        selector: "edge.layer-bgp.bgp-ebgp",
        style: {
          "target-arrow-shape": "triangle",
          "target-arrow-color": "#bc8cff",
          "curve-style": "bezier",
        },
      },
      {
        // iBGP — dashed, no arrow (same AS, fabric internal)
        selector: "edge.layer-bgp.bgp-ibgp",
        style: { "line-style": "dashed" },
      },
      {
        selector: "edge.layer-ospf",
        style: { "line-color": "#3fb950", "line-style": "dashed", "width": 1.6 },
      },
      {
        selector: "edge.layer-vxlan",
        style: { "line-color": "#ff7b72", "line-style": "dashed", "width": 2 },
      },
      {
        selector: "node.causal-node",
        style: {
          "shape": "diamond",
          "width": 22,
          "height": 22,
          "background-color": "#d29922",
        },
      },
      {
        selector: "edge.causal_propagation",
        style: { "line-color": "#d29922", "width": 1.4, "target-arrow-shape": "triangle" },
      },
      {
        selector: "edge.causal-dashed",
        style: { "line-style": "dashed" },
      },
      {
        selector: "edge:active",
        style: { "line-color": "#58a6ff", "width": 3 },
      },
      {
        selector: 'node[causal_role = "root_cause"]',
        style: {
          "border-width": 4,
          "border-color": "#ef4444",
          "background-color": "#7f1d1d",
        },
      },
      {
        selector: 'edge[line_style = "dashed"]',
        style: {
          "line-style": "dashed",
          "line-color": "#a855f7",
          "target-arrow-color": "#a855f7",
          "width": 2,
        },
      },
    ],
  });

  // Tooltip via cytoscape's built-in (we attach the title to the canvas element
  // on hover; a tippy-style popper would be nicer but adds another dep).
  cy.on("mouseover", "node", (evt) => {
    const n = evt.target.data();
    const lines = [
      n.label,
      n.role && n.role !== "unknown" ? `Role: ${n.role}` : null,
      n.tier ? `Tier: ${n.tier}` : null,
      n.pop ? `POP: ${n.pop.toUpperCase()}` : null,
      n.asn ? `AS: ${n.asn}` : null,
      n.routerId ? `Router-ID: ${n.routerId}` : null,
      n.vtepIp ? `VTEP: ${n.vtepIp}` : null,
      (n.bgpAfs || []).length ? `BGP AFs: ${n.bgpAfs.join(", ")}` : null,
      (n.l2vnis || []).length ? `L2 VNIs: ${n.l2vnis.join(", ")}` : null,
      (n.l3vnis || []).length ? `L3 VNIs: ${n.l3vnis.join(", ")}` : null,
      (n.vrfs || []).length ? `VRFs: ${n.vrfs.join(", ")}` : null,
      n.protos ? `Protocols: ${n.protos}` : null,
      n.sev ? `Finding: ${n.sev.toUpperCase()}` : null,
    ].filter(Boolean);
    container.title = lines.join("\n");
  });
  cy.on("mouseout", "node", () => { container.title = ""; });
  cy.on("mouseover", "edge", (evt) => {
    const e = evt.target.data();
    container.title = e.tooltip || (e.label ? `${e.label} (${e.layer.toUpperCase()})` : `Layer: ${e.layer.toUpperCase()}`);
  });
  cy.on("mouseout", "edge", () => { container.title = ""; });

  // Pin on drag-end: locks the node's position to localStorage so refreshes
  // / layer toggles preserve the user's arrangement.
  cy.on("dragfree", "node", (evt) => {
    const n = evt.target;
    if (n.data("isPop")) return; // don't pin compound parents
    _savePin(_topoState.siteId, _topoState.layer, n.id(), n.position());
  });

  // If we have pins for every visible node, skip the ELK layout entirely.
  const visibleNodeIds = topo.nodes.map((n) => n.id);
  const allPinned = visibleNodeIds.length > 0 && visibleNodeIds.every((id) => pins[id]);

  if (allPinned) {
    cy.fit(undefined, 30);
  } else {
    // Nested ELK layout:
    //   - When grouped by POP: root uses `box` packing so POPs sit side-by-side
    //     as separate clusters, and each POP-parent uses `layered DOWN` so its
    //     devices stack by tier (core on top → edge → dist).
    //   - When ungrouped: root uses a single `layered DOWN` pass with tier
    //     partitioning so the whole site reads top-to-bottom by role.
    const popCount = cy.nodes(".pop-group").length;
    const grouped = popCount > 0;
    const layoutOpts = {
      name: "elk",
      nodeDimensionsIncludeLabels: true,
      fit: true,
      padding: 40,
      elk: grouped
        ? {
            // Root: pack POP boxes like rectangles. `box` honours each compound's
            // own algorithm for the internal layout. Bigger spacing now to fit
            // 3-4 line edge labels without overlap.
            "algorithm": "box",
            "elk.spacing.nodeNode": 110,
            "elk.padding": "[top=30,left=30,bottom=30,right=30]",
            "elk.hierarchyHandling": "INCLUDE_CHILDREN",
          }
        : {
            "algorithm": "layered",
            "elk.direction": "DOWN",
            "elk.layered.spacing.nodeNodeBetweenLayers": 180,
            "elk.spacing.nodeNode": 130,
            "elk.layered.nodePlacement.strategy": "NETWORK_SIMPLEX",
            "elk.layered.crossingMinimization.strategy": "LAYER_SWEEP",
            // Activate partitioning so per-node `elk.partitioning.partition`
            // values are honored — without this, the layered algorithm picks
            // its own layer assignment which can flip core/spine to the bottom.
            "elk.partitioning.activate": "true",
          },
      // Per-node options — POP compound parents get layered-DOWN inside them;
      // leaf nodes carry a partition hint so cores sit above edges/dists.
      nodeLayoutOptions: (node) => {
        if (node.data("isPop")) {
          return {
            "elk.algorithm": "layered",
            "elk.direction": "DOWN",
            "elk.layered.spacing.nodeNodeBetweenLayers": 140,
            "elk.spacing.nodeNode": 100,
            "elk.padding": "[top=30,left=24,bottom=24,right=24]",
            "elk.partitioning.activate": "true",
          };
        }
        const tier = node.data("tier");
        const rank = TIER_RANK[tier];
        if (rank !== undefined) {
          // Used by layered. `partition` keeps nodes with same rank on same layer.
          return { "elk.partitioning.partition": String(rank) };
        }
        return {};
      },
    };
    try {
      cy.layout(layoutOpts).run();
    } catch (e) {
      console.warn("ELK layout failed, falling back to cose:", e);
      cy.layout({ name: "cose", animate: false, fit: true, padding: 30 }).run();
    }
    // After layout, re-apply any user-pinned positions (overrides ELK for those nodes).
    Object.entries(pins).forEach(([id, pos]) => {
      const n = cy.getElementById(id);
      if (n && n.length) n.position(pos);
    });
    // Auto-pin every node now that ELK has placed them. This makes the layout
    // sticky across layer toggles — switching BGP/OSPF/VXLAN reuses the same
    // L1/L3 positions instead of recomputing. Reset Layout clears the cache.
    cy.nodes().forEach((n) => {
      if (n.data("isPop")) return;
      _savePin(_topoState.siteId, _topoState.layer, n.id(), n.position());
    });
    cy.fit(undefined, 30);
  }

  _topoState.cy = cy;
}

// Flash a button to ✅ Copied! for 1.5s, then restore.
function flashCopied(btn, label) {
  if (!btn) return;
  const orig = btn.dataset.origLabel || btn.textContent;
  btn.dataset.origLabel = orig;
  btn.textContent = label || "✅ Copied!";
  btn.classList.add("copied");
  clearTimeout(btn._flashT);
  btn._flashT = setTimeout(() => {
    btn.textContent = btn.dataset.origLabel;
    btn.classList.remove("copied");
  }, 1500);
}

async function exportMermaid() {
  const id = $("site-picker").value;
  if (!id) { toast("Pick a site first.", "error"); return; }
  const btn = $("export-mermaid");
  try {
    const r = await fetch("/api/topology/" + encodeURIComponent(id) + "?format=mermaid");
    const t = await r.text();
    await navigator.clipboard.writeText(t);
    flashCopied(btn, "✅ Copied!");
    toast("Mermaid diagram copied to clipboard.", "success");
  } catch (e) { toast("Copy failed: " + e.message, "error"); }
}

async function exportDot() {
  const id = $("site-picker").value;
  if (!id) { toast("Pick a site first.", "error"); return; }
  const btn = $("export-dot");
  try {
    const r = await fetch("/api/topology/" + encodeURIComponent(id) + "?format=dot");
    const t = await r.text();
    await navigator.clipboard.writeText(t);
    flashCopied(btn, "✅ Copied!");
    toast("Graphviz DOT copied to clipboard.", "success");
  } catch (e) { toast("Copy failed: " + e.message, "error"); }
}

// ── Compliance ───────────────────────────────────────────────────────────────
async function runCompliance() {
  const id = $("site-picker").value;
  if (!id) { setStatus("Pick a site first."); return; }
  setStatus(`Compliance: running checks on ${id.toUpperCase()}…`);
  $("compliance-panel").style.display = "block";
  try {
    const r = await fetchJSON("/api/compliance/" + encodeURIComponent(id));
    $("comp-summary").textContent =
      `${r.passed}/${r.total_checks} checks passed (${r.pass_rate}%) — ${r.failed} failures`;
    const wrap = $("comp-rules"); clear(wrap);
    (r.rules || []).forEach((rule) => {
      const pct = rule.pass + rule.fail ? Math.round(100 * rule.pass / (rule.pass + rule.fail)) : 0;
      const card = el("div", { className: "finding" },
        el("div", {},
          sevBadge(rule.severity),
          " ",
          el("strong", { text: rule.rule_name }),
          el("span", { className: "row-msg", style: { float: "right" }, text: `${rule.pass} pass / ${rule.fail} fail (${pct}%)` }),
        ),
        el("div", { className: "row-msg", style: { marginTop: "4px" }, text: rule.description }),
      );
      if (rule.failing_devices && rule.failing_devices.length) {
        const ul = el("ul", { style: { marginTop: "6px" } });
        rule.failing_devices.forEach((fd) => {
          ul.appendChild(el("li", {},
            el("strong", { text: fd.device }),
            " — ",
            el("span", { className: "row-msg", text: fd.reason }),
          ));
        });
        card.appendChild(ul);
      }
      wrap.appendChild(card);
    });
    setStatus(`Compliance: ${r.failed} failures across ${r.total_checks} checks.`);
  } catch (e) {
    setStatus("Compliance error: " + e.message);
  }
}

// ── Copilot ──────────────────────────────────────────────────────────────────
async function askCopilot() {
  const q = $("copilot-q").value.trim();
  if (!q) { toast("Copilot: type a question first.", "error"); return; }
  const id = $("site-picker").value;
  if (!id) { toast("Copilot: pick a site under 🌐 Site first.", "error"); return; }
  const btn = $("copilot-btn");
  btn.disabled = true; btn.setAttribute("aria-busy", "true");
  setStatus(`Copilot: asking…`);
  $("copilot-panel").style.display = "block";
  $("copilot-answer").textContent = "Thinking…";
  if ($("copilot-evidence")) clear($("copilot-evidence"));
  const clearProgress = showPanelProgress("copilot-panel", "Asking copilot");
  try {
    const r = await fetchJSON("/api/copilot", {
      method: "POST",
      body: JSON.stringify({ question: q, site_id: id }),
    });
    if (typeof NV2 !== "undefined") NV2.renderCopilot(r);
    else $("copilot-answer").textContent = r.answer || "(no answer)";
    $("copilot-engine").textContent = r.llm_powered ? "LLM" : "OFF";
    $("copilot-engine").className = "ai-badge " + (r.llm_powered ? "" : "kb-badge");
    setStatus(`Copilot: done.`);
    toast("Copilot replied.", "success");
  } catch (e) {
    setStatus("Copilot error: " + e.message);
    toast("Copilot error: " + e.message, "error", 6000);
    $("copilot-answer").textContent = "Error: " + e.message;
  } finally {
    clearProgress();
    btn.disabled = false; btn.removeAttribute("aria-busy");
  }
}

// ── Post-mortem search ───────────────────────────────────────────────────────
async function postMortem() {
  const pattern = $("pm-pattern").value.trim();
  const id = $("site-picker").value;
  if (!pattern) { toast("Post-mortem: enter a pattern.", "error"); return; }
  if (!id)      { toast("Post-mortem: pick a site first.", "error"); return; }
  const btn = $("pm-btn");
  btn.disabled = true; btn.setAttribute("aria-busy", "true");
  setStatus(`Post-mortem: searching fleet for "${pattern}"…`);
  $("pm-panel").style.display = "block";
  const clearProgress = showPanelProgress("pm-panel", "Searching fleet");
  try {
    const r = await fetchJSON("/api/postmortem/" + encodeURIComponent(id), {
      method: "POST",
      body: JSON.stringify({ pattern }),
    });
    $("pm-summary").textContent =
      `Pattern "${r.pattern}" — ${r.devices_with_matches}/${r.total_devices_checked} devices, ${r.total_matches} total hits`;
    const wrap = $("pm-results"); clear(wrap);
    (r.matches || []).forEach((m) => {
      const card = el("div", { className: "finding" },
        el("div", {},
          el("strong", { text: m.device }),
          " ",
          el("span", { className: "row-msg", text: `[${m.platform}] · ${m.match_count} matches` }),
        ),
      );
      (m.snippets || []).forEach((s) => {
        card.appendChild(el("pre", { text: s }));
      });
      wrap.appendChild(card);
    });
    setStatus(`Post-mortem: ${r.devices_with_matches}/${r.total_devices_checked} devices matched.`);
    toast(`Found matches on ${r.devices_with_matches}/${r.total_devices_checked} devices.`, "success");
  } catch (e) {
    setStatus("Post-mortem error: " + e.message);
    toast("Post-mortem error: " + e.message, "error", 6000);
  } finally {
    clearProgress();
    const btn = $("pm-btn");
    btn.disabled = false; btn.removeAttribute("aria-busy");
  }
}

// ── Site-Wide Strategic Optimization ────────────────────────────────────────
async function runSiteWideOptimize() {
  const id = $("site-picker").value;
  if (!id) { toast("Pick a site first.", "error"); return; }
  const btn = $("site-wide-btn");
  btn.disabled = true; btn.setAttribute("aria-busy", "true");
  setStatus(`Site-Wide Optimization: analyzing ${id.toUpperCase()}…`);
  $("site-wide-panel").style.display = "block";
  $("site-wide-summary").textContent = "Running strategic analysis…";
  clear($("site-wide-score-row"));
  clear($("site-wide-gaps"));
  clear($("site-wide-bp-applied"));
  clear($("site-wide-roadmap"));
  const clearProgress = showPanelProgress("site-wide-panel", "Strategic optimization");
  try {
    const r = await fetchJSON(`/api/optimize/site-wide/${encodeURIComponent(id)}`, {
      method: "POST", body: JSON.stringify({}),
    });
    renderSiteWide(r);
    const n = (r.gaps || []).length;
    const fd = r.fabric_design_score ?? 0;
    const op = r.operational_readiness_score ?? 0;
    setStatus(`Site-Wide Optimization: ${n} gaps · fabric ${fd}/100 · ops ${op}/100`);
    toast(`Strategic analysis complete — ${n} gaps · fabric ${fd} · ops ${op}.`, "success");
  } catch (e) {
    $("site-wide-summary").textContent = "Error: " + e.message;
    setStatus(`Site-Wide error: ${e.message}`);
    toast("Site-wide error: " + e.message, "error", 6000);
  } finally {
    clearProgress();
    btn.disabled = false; btn.removeAttribute("aria-busy");
  }
}

function renderSiteWide(r) {
  $("site-wide-engine").textContent = r.llm_powered ? "LLM" : "OFF";
  $("site-wide-engine").className = "ai-badge " + (r.llm_powered ? "" : "kb-badge");
  $("site-wide-summary").textContent = r.site_summary || "";

  // Score / tier row — two vectors (fabric design + operational readiness)
  const row = $("site-wide-score-row");
  clear(row);
  const gradeFor = (s) =>
    s >= 90 ? "A" : s >= 75 ? "B" : s >= 60 ? "C" : s >= 40 ? "D" : "F";

  const fabric = r.fabric_design_score ?? 0;
  const ops    = r.operational_readiness_score ?? 0;

  row.appendChild(el("div", { style: { textAlign: "center" }, title: "Routing topology, HA, lifecycle, BGP tuning, overlay fabric" },
    el("div", { className: "score-num grade-" + gradeFor(fabric), text: String(fabric) }),
    el("div", { style: { color: "var(--muted)", fontSize: "12px" }, text: "Fabric Design / 100" }),
  ));
  row.appendChild(el("div", { style: { textAlign: "center" }, title: "NTP, syslog, AAA, SNMPv3, monitoring, compliance hygiene" },
    el("div", { className: "score-num grade-" + gradeFor(ops), text: String(ops) }),
    el("div", { style: { color: "var(--muted)", fontSize: "12px" }, text: "Operational Readiness / 100" }),
  ));
  row.appendChild(el("div", { style: { textAlign: "center", flex: "1" } },
    el("div", { style: { fontSize: "22px", fontWeight: "700" }, text: r.maturity_tier || "—" }),
    el("div", { style: { color: "var(--muted)", fontSize: "12px" }, text: "Tier classification" }),
  ));
  if (r.facts) {
    row.appendChild(el("div", { style: { textAlign: "center", flex: "1" } },
      el("div", { style: { fontSize: "22px", fontWeight: "700" }, text: String(r.facts.device_count) }),
      el("div", { style: { color: "var(--muted)", fontSize: "12px" }, text: "Devices" }),
    ));
    row.appendChild(el("div", { style: { textAlign: "center", flex: "1" } },
      el("div", { style: { fontSize: "22px", fontWeight: "700" }, text: String(r.facts.isp_count_active) }),
      el("div", { style: { color: "var(--muted)", fontSize: "12px" }, text: "Active ISPs" }),
    ));
  }

  // Gaps
  const gapsWrap = $("site-wide-gaps");
  clear(gapsWrap);
  if (!r.gaps || !r.gaps.length) {
    gapsWrap.appendChild(el("div", { className: "row-msg", text: "No strategic gaps identified." }));
  }
  (r.gaps || []).forEach((g, idx) => {
    const card = el("div", { className: "finding" });
    const head = el("div", {},
      sevBadge(g.severity || "medium"),
      " ",
      el("strong", { text: `${idx + 1}. ${g.title || "(no title)"}` }),
      " — ",
      el("span", { className: "row-msg", text: g.category || "" }),
      el("span", { className: "row-msg", style: { float: "right" },
        text: `effort: ${g.estimated_effort || "?"} · ROI: ${g.roi || "?"}` }),
    );
    card.appendChild(head);
    if (g.current_state) {
      card.appendChild(el("div", { style: { marginTop: "8px" } },
        el("strong", { text: "Now: " }),
        el("span", { className: "row-msg", text: g.current_state })));
    }
    if (g.ideal_state) {
      card.appendChild(el("div", {},
        el("strong", { text: "Target: " }),
        el("span", { className: "row-msg", text: g.ideal_state })));
    }
    if (g.rationale) {
      card.appendChild(el("div", { style: { margin: "6px 0", fontSize: "12px" }, text: g.rationale }));
    }
    if (Array.isArray(g.implementation) && g.implementation.length) {
      card.appendChild(el("h4", { text: "Implementation Steps",
        style: { fontSize: "11px", color: "var(--muted)", marginTop: "8px" } }));
      const ol = el("ol");
      g.implementation.forEach((s) => ol.appendChild(el("li", { text: s })));
      card.appendChild(ol);
    }
    if (g.config_changes && typeof g.config_changes === "object") {
      Object.entries(g.config_changes).forEach(([host, cmds]) => {
        if (!Array.isArray(cmds) || !cmds.length) return;
        card.appendChild(el("h4", { text: `Config on ${host}`,
          style: { fontSize: "11px", color: "var(--muted)", marginTop: "8px" } }));
        card.appendChild(el("pre", { text: cmds.join("\n") }));
      });
    }
    gapsWrap.appendChild(card);
  });

  // Best practices applied
  const bpUl = $("site-wide-bp-applied");
  clear(bpUl);
  (r.best_practices_applied || []).forEach((b) =>
    bpUl.appendChild(el("li", { text: b })));
  if (!r.best_practices_applied || !r.best_practices_applied.length) {
    bpUl.appendChild(el("li", { className: "row-msg", text: "—" }));
  }

  // Raw LLM debug (only when parsing failed)
  if (r.raw) {
    const gapsWrap = $("site-wide-gaps");
    const det = el("details", { style: { marginTop: "12px" } });
    det.appendChild(el("summary", { text: `Show raw LLM response (${r.raw_length || r.raw.length} chars)` }));
    det.appendChild(el("pre", {
      text: r.raw,
      style: { whiteSpace: "pre-wrap", maxHeight: "400px", overflow: "auto",
               fontSize: "11px", background: "var(--panel)", padding: "8px" },
    }));
    gapsWrap.appendChild(det);
  }

  // Roadmap
  const rm = $("site-wide-roadmap");
  clear(rm);
  const phaseTitles = {
    phase_1_immediate_0_30_days: "Phase 1 — Immediate (0-30 days)",
    phase_2_short_term_30_90_days: "Phase 2 — Short-term (30-90 days)",
    phase_3_medium_term_90_180_days: "Phase 3 — Medium-term (90-180 days)",
    phase_4_long_term_6_12_months: "Phase 4 — Long-term (6-12 months)",
  };
  Object.entries(r.roadmap || {}).forEach(([k, items]) => {
    const title = phaseTitles[k] || k.replace(/_/g, " ");
    const card = el("div", { className: "finding" },
      el("strong", { text: title }),
    );
    if (Array.isArray(items) && items.length) {
      const ul = el("ul");
      items.forEach((it) => ul.appendChild(el("li", { text: it })));
      card.appendChild(ul);
    } else {
      card.appendChild(el("div", { className: "row-msg", text: "—" }));
    }
    rm.appendChild(card);
  });
}

// ── Comprehensive site documentation ────────────────────────────────────────
async function downloadSiteDoc(fmt) {
  const id = $("site-picker").value;
  if (!id) { setStatus("Pick a site first."); return; }
  setStatus(`Site Doc: generating ${fmt.toUpperCase()} for ${id.toUpperCase()}…`);
  try {
    const resp = await fetch(`/api/sitedoc/${encodeURIComponent(id)}?format=${fmt}`);
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({ error: resp.statusText }));
      throw new Error(err.error || `HTTP ${resp.status}`);
    }
    const blob = await resp.blob();
    const ext = { md: "md", html: "html", pdf: "pdf" }[fmt] || "txt";
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = `${id}-site-doc.${ext}`; a.click();
    URL.revokeObjectURL(url);
    setStatus(`Site Doc: downloaded ${id}-site-doc.${ext}`);
  } catch (e) {
    setStatus(`Site Doc error: ${e.message}`);
  }
}

// ── Report exports ───────────────────────────────────────────────────────────
async function exportReport(fmt) {
  if (!lastSiteResult) { setStatus("Run site analysis first."); return; }
  const id = $("site-picker").value || (lastSiteResult.site_id || "site").toLowerCase();
  setStatus(`Exporting ${fmt.toUpperCase()}…`);
  try {
    const resp = await fetch("/api/report/" + encodeURIComponent(id), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ format: fmt, analysis_result: lastSiteResult }),
    });
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({ error: resp.statusText }));
      throw new Error(err.error || `HTTP ${resp.status}`);
    }
    const blob = await resp.blob();
    const ext = { md: "md", html: "html", csv: "csv", pdf: "pdf" }[fmt] || "txt";
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = `${id}-report.${ext}`; a.click();
    URL.revokeObjectURL(url);
    setStatus(`Exported ${id}-report.${ext}`);
  } catch (e) {
    setStatus(`Export error: ${e.message}`);
  }
}

// Hook into renderSiteAnalysis to remember the last result
const _origRenderSite = renderSiteAnalysis;
renderSiteAnalysis = function (r) {
  lastSiteResult = r;
  _origRenderSite(r);
};

// ── Sidebar tab switching (ARIA-correct) ────────────────────────────────────
function switchSideTab(name) {
  document.querySelectorAll(".side-tab").forEach((t) => {
    const active = t.dataset.tab === name;
    t.classList.toggle("active", active);
    t.setAttribute("aria-selected", active ? "true" : "false");
    t.setAttribute("tabindex", active ? "0" : "-1");
  });
  document.querySelectorAll(".side-group").forEach((g) => {
    const active = g.dataset.tab === name;
    g.classList.toggle("active", active);
    // Keep hidden/inert in sync so screen readers + keyboard focus skip inactive panels.
    if (active) { g.removeAttribute("hidden"); g.removeAttribute("inert"); }
    else        { g.setAttribute("hidden", ""); g.setAttribute("inert", ""); }
  });
  // Reset both the page scroll and the sidebar's internal scroll — avoids
  // landing on a tab at a confusing scroll position from the previous one.
  const siteOnly = ["topo-panel", "site-panel", "compliance-panel", "copilot-panel", "pm-panel", "site-wide-panel"];
  if (name !== "site") {
    siteOnly.forEach((id) => {
      const panel = $(id);
      if (panel) panel.style.display = "none";
    });
  } else if (typeof _topoState !== "undefined" && _topoState.topo) {
    const topo = $("topo-panel");
    if (topo) topo.style.display = "block";
  }
  hideIdleStateIfAnyPanelVisible();
  window.scrollTo({ top: 0, behavior: "smooth" });
  const aside = document.querySelector("aside");
  if (aside) aside.scrollTop = 0;
  // Recheck overflow class after the new tab's content settles — different
  // tabs have different sidebar heights (SITE is taller because of more
  // collapsible sections).
  setTimeout(() => {
    if (!aside) return;
    const overflowing = aside.scrollHeight > aside.clientHeight + 4;
    const scrolledToBottom = aside.scrollTop + aside.clientHeight >= aside.scrollHeight - 4;
    aside.classList.toggle("has-overflow", overflowing && !scrolledToBottom);
  }, 120);
}

// Hide the welcome/idle panel once any analytical panel appears. Observed via
// the same display change every renderer already does.
function hideIdleStateIfAnyPanelVisible() {
  const watch = ["health-panel", "summary-panel", "actions-panel", "optimize-panel",
                  "site-panel", "topo-panel", "compliance-panel", "copilot-panel",
                  "pm-panel", "site-wide-panel", "correlate-panel", "triage-panel"];
  const anyVisible = watch.some((id) => {
    const el = $(id);
    return el && el.style.display !== "none" && el.style.display !== "";
  });
  const idle = $("idle-state");
  if (idle) idle.style.display = anyVisible ? "none" : "block";
}

// ── Init ─────────────────────────────────────────────────────────────────────
// ── Live Tail (SSE) ──────────────────────────────────────────────────────────
let _tailES = null;
let _tailCount = 0;

async function loadConnectorSources() {
  const sel = $("connector-source");
  if (!sel) return;
  try {
    const data = await fetchJSON("/api/sources");
    const previous = sel.value;
    clear(sel);
    const registered = data.sources || [];
    registered.forEach((s) => {
      const opt = el("option", { text: `${s.id} (${s.type})` });
      opt.value = s.id;
      sel.appendChild(opt);
    });
    if (!registered.length) {
      (data.known_kinds || []).forEach((k) => {
        const opt = el("option", { text: `${k} (not configured)` });
        opt.value = k;
        sel.appendChild(opt);
      });
    }
    if (previous && Array.from(sel.options).some((o) => o.value === previous)) {
      sel.value = previous;
    }
    if (!sel.options.length) {
      sel.appendChild(el("option", { text: "(no connectors registered)" }));
      sel.lastChild.value = "";
    }
  } catch {
    if (!sel.options.length) {
      sel.appendChild(el("option", { text: "(sources API unavailable)" }));
      sel.lastChild.value = "";
    }
  }
  syncRunButton();
}

async function loadTailSources() {
  const sel = $("tail-source");
  if (!sel) return;
  try {
    const data = await fetchJSON("/api/sources");
    clear(sel);
    (data.sources || []).filter((s) => s.type === "syslog" || s.type === "snmp").forEach((s) => {
      sel.appendChild(el("option", { text: s.id }));
      sel.lastChild.value = s.id;
    });
    if (!sel.options.length) {
      sel.appendChild(el("option", { text: "(no syslog / SNMP sources registered)" }));
      sel.lastChild.value = "";
    }
  } catch { /* sources API unavailable — leave empty */ }
}


async function listenLocalSyslog() {
  const btn = $("tail-listen-btn");
  if (btn) btn.disabled = true;
  try {
    await fetchJSON("/api/sources", {
      method: "POST",
      body: JSON.stringify({
        id: "lab-syslog",
        type: "syslog",
        url: "udp://127.0.0.1:5514",
        extra: { bind: "127.0.0.1", port: "5514", proto: "udp" },
      }),
    });
    await loadTailSources();
    if ($("tail-source")) $("tail-source").value = "lab-syslog";
    setStatus("Listening for syslog on UDP 127.0.0.1:5514");
    toast("Syslog listener ready on UDP 5514", "success");
  } catch (err) {
    setStatus(`Syslog listener failed: ${err.message}`);
    toast(`Syslog listener failed: ${err.message}`, "error", 6000);
  } finally {
    if (btn) btn.disabled = false;
  }
}

function stopLiveTail() {
  if (_tailES) { _tailES.close(); _tailES = null; }
  const btn = $("tail-btn");
  if (btn) btn.textContent = "▶ Start Live Tail";
}

// Read the SSE stream with fetch() rather than EventSource, so the API token
// travels in the Authorization header (added by v2.js) and never in the URL.
// Mirrors EventSource: an HTTP error ends the tail, a dropped connection retries.
function openTailStream(url, onmessage) {
  const ctl = new AbortController();
  const handle = { close: () => ctl.abort() };
  (async () => {
    while (!ctl.signal.aborted) {
      let reader = null;
      try {
        const resp = await fetch(url, { signal: ctl.signal, headers: { Accept: "text/event-stream" } });
        if (!resp.ok) {
          if (_tailES === handle) { stopLiveTail(); setStatus(`Live tail stopped: HTTP ${resp.status}`); }
          return;
        }
        reader = resp.body.pipeThrough(new TextDecoderStream()).getReader();
        let buf = "";
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += value;
          let i;
          while ((i = buf.indexOf("\n\n")) >= 0) {
            const lines = buf.slice(0, i).split("\n");
            buf = buf.slice(i + 2);
            if (lines.some((l) => l.startsWith("event:"))) continue;   // e.g. "hello"
            const data = lines.filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trimStart());
            if (data.length) onmessage({ data: data.join("\n") });
          }
        }
      } catch { /* network drop, abort, or a handler error */ } finally {
        if (reader) reader.cancel().catch(() => {});   // free the server's stream slot before a retry
      }
      if (ctl.signal.aborted) return;
      setStatus("Live tail connection lost — retrying automatically…");
      await new Promise((r) => setTimeout(r, 3000));
    }
  })();
  return handle;
}

function toggleLiveTail() {
  if (_tailES) { stopLiveTail(); return; }
  const src = $("tail-source").value;
  if (!src) { setStatus("Register a syslog source first (Device tab → Sources)."); return; }
  const minSev = $("tail-min-sev").value;
  const panel = $("live-panel");
  panel.style.display = "block";
  const idle = $("idle-state");
  if (idle) idle.style.display = "none";
  _tailCount = 0;
  const tbody = $("live-table").querySelector("tbody");
  clear(tbody);
  const onmessage = (msg) => {
    let e;
    try { e = JSON.parse(msg.data); } catch { return; }
    _tailCount += 1;
    $("live-count").textContent = `(${_tailCount} events · ${src})`;
    const tr = el("tr", { className: `sev-row-${e.severity || "info"}` },
      el("td", {}, sevBadge(e.severity)),
      el("td", {}, el("span", { className: "row-msg", text: e.timestamp || "" })),
      el("td", { text: e.hostname || "" }),
      el("td", {}, el("span", { className: "row-msg", text: e.category })),
      el("td", { text: e.description || "" }),
    );
    tbody.insertBefore(tr, tbody.firstChild);
    while (tbody.children.length > 200) tbody.removeChild(tbody.lastChild);
  };
  _tailES = openTailStream(`/api/tail/${encodeURIComponent(src)}?min_severity=${minSev}`, onmessage);
  $("tail-btn").textContent = "⏸ Stop Live Tail";
}

async function refreshRules() {
  const list = $("rule-list");
  const status = $("rule-status");
  if (!list) return;
  try {
    const data = await fetchJSON("/api/rules");
    clear(list);
    const custom = data.custom || [];
    if (!custom.length) {
      list.appendChild(el("li", {
        className: "row-msg",
        text: `Built-in KB: ${data.builtin_count} patterns. No custom rules yet.`,
      }));
    } else {
      custom.forEach((r) => {
        list.appendChild(el("li", {
          text: `[${r.severity}/${r.category}] ${r.description} — /${r.pattern}/`,
        }));
      });
    }
  } catch (err) {
    if (status) status.textContent = "Could not load rules.";
  }
}

async function addCustomRule() {
  const status = $("rule-status");
  const pattern = ($("rule-pattern")?.value || "").trim();
  const severity = $("rule-severity")?.value || "high";
  const category = ($("rule-category")?.value || "custom").trim() || "custom";
  const description = ($("rule-desc")?.value || "").trim() || "Custom rule match";
  if (!pattern) {
    if (status) status.textContent = "Pattern is required.";
    return;
  }
  try {
    const res = await fetch("/api/rules", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ rules: [{ pattern, severity, category, description }] }),
    });
    const data = await res.json();
    if (!res.ok || !data.added) {
      if (status) status.textContent = (data.errors || [data.error || "rejected"]).join("; ");
      return;
    }
    if (status) status.textContent = `Added. ${data.custom_total} custom rule(s) loaded.`;
    $("rule-pattern").value = "";
    $("rule-desc").value = "";
    refreshRules();
  } catch {
    if (status) status.textContent = "Add failed.";
  }
}

let loadedSnowChanges = [];
let _spofPulseTimer = null;

function loadDemoSnowChanges() {
  const cy = _topoState && _topoState.cy;
  const first = cy && cy.nodes("[!isPop]").length ? cy.nodes("[!isPop]")[0].id() : "leaf01";
  const started = new Date(Date.now() - 30 * 60 * 1000).toISOString();
  loadedSnowChanges = [{
    number: "CHG0030001",
    short_description: "BGP neighbor 192.0.2.10 MTU and interface change",
    cmdb_ci: first,
    state: "Implement",
    start_date: started,
    end_date: "",
    risk: "High",
    assigned_to: "netops",
    close_notes: "",
  }];
  const summary = $("snow-summary");
  if (summary) summary.textContent = `Loaded demo CHG0030001 on ${first}.`;
  setStatus("Demo ServiceNow change loaded.");
}

function clearDeepAnalyticsOverlay() {
  if (_spofPulseTimer) {
    clearInterval(_spofPulseTimer);
    _spofPulseTimer = null;
  }
  const cy = _topoState && _topoState.cy;
  if (!cy) return;
  cy.nodes().forEach((node) => {
    node.removeClass("spof-critical spof-latent has-active-chg flap-dampened spof-pulse");
    const base = node.data("baseLabel");
    if (base) {
      node.data("label", base);
      node.data("overlayLabel", base);
    }
  });
  cy.edges().removeClass("flap-dampened");
}

async function runDeepAnalyticsOverlay() {
  const logText = ($("raw-text") && $("raw-text").value) || "";
  const site = ($("site-picker") && $("site-picker").value) || "";
  let payload = null;
  try {
    const res = await fetch("/api/analytics/deep", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        log_text: logText,
        site,
        changes: loadedSnowChanges,
      }),
    });
    payload = await res.json();
    if (!res.ok) throw new Error(payload.error || "deep analytics failed");
  } catch (err) {
    setStatus(err.message || "Deep analytics failed.");
    return;
  }
  _paintDeepCards(payload);
  _paintDeepGraph(payload.device_overlays || {});
  const panel = $("deep-analytics-panel");
  if (panel && panel.tagName === "DETAILS") panel.open = true;
  setStatus("Deep AIOps overlay updated.");
}

function _paintDeepCards(payload) {
  const blast = payload.blast_radius || {};
  const flap = payload.flap_analysis || {};
  const changes = payload.change_correlation || {};
  const score = $("blast-score");
  if (score) score.textContent = String(blast.blast_radius_score ?? "—");
  const spofs = $("blast-spofs");
  if (spofs) {
    const cuts = (blast.articulation_points || []).join(", ") || "none";
    const critical = (blast.critical_spofs || []).join(", ") || "none";
    spofs.textContent = `Cut vertices: ${cuts}. Critical SPOF: ${critical}.`;
  }
  const loss = $("blast-redundancy");
  if (loss) {
    const nodes = blast.nodes || [];
    const worst = nodes.reduce((best, node) => {
      return !best || node.redundancy_loss_pct > best.redundancy_loss_pct ? node : best;
    }, null);
    loss.textContent = worst
      ? `Redundancy loss: ${worst.device} ${worst.redundancy_loss_pct}%`
      : "Redundancy loss: —";
  }
  const flapSummary = $("flap-summary");
  if (flapSummary) {
    const top = (flap.entities || [])[0];
    const pattern = top ? top.pattern : "INSUFFICIENT_DATA";
    const peak = top ? top.peak_penalty : 0;
    flapSummary.textContent =
      `Dampened storms: ${flap.dampened_count || 0}. Peak penalty: ${peak}. Pattern: ${pattern}.`;
  }
  const cli = $("flap-cli");
  if (cli) {
    const hints = flap.recommended_dampening_cli || {};
    const lines = Object.entries(hints).flatMap(([vendor, commands]) => [
      `# ${vendor}`,
      ...(commands || []),
    ]);
    cli.textContent = lines.join("\n") || "No dampening CLI.";
  }
  const snow = $("snow-summary");
  if (snow) {
    const top = changes.top_suspect_change;
    const confidence = changes.overall_change_induced_probability || 0;
    snow.textContent = top
      ? `Correlated ${top} at ${Math.round(confidence * 100)}% confidence.`
      : "No correlated ServiceNow change.";
  }
}

function _paintDeepGraph(overlays) {
  const cy = _topoState && _topoState.cy;
  if (!cy) return;
  clearDeepAnalyticsOverlay();
  cy.nodes().forEach((node) => {
    if (node.data("isPop")) return;
    const key = Object.keys(overlays).find(
      (name) => name.toLowerCase() === String(node.id()).toLowerCase(),
    );
    if (!key) return;
    const info = overlays[key];
    const base = node.data("baseLabel") || node.data("label") || node.id();
    node.data("baseLabel", base);
    let label = base;
    if (info.risk_tier === "CRITICAL_SPOF") node.addClass("spof-critical");
    else if (info.is_spof || info.risk_tier === "LATENT_SPOF") node.addClass("spof-latent");
    if ((info.dampened_flaps || 0) > 0) {
      node.addClass("flap-dampened");
      node.connectedEdges().addClass("flap-dampened");
    }
    if (info.active_change && (info.change_confidence || 0) >= 0.5) {
      node.addClass("has-active-chg");
      label = `${base}\n[CHG ${info.active_change}]`;
    }
    node.data("overlayLabel", label);
    node.data("label", label);
  });
  if (_spofPulseTimer) clearInterval(_spofPulseTimer);
  _spofPulseTimer = setInterval(() => {
    cy.nodes(".spof-critical").toggleClass("spof-pulse");
  }, 800);
}

async function previewServiceNowSync() {
  const logText = ($("raw-text") && $("raw-text").value) || "";
  const site = ($("site-picker") && $("site-picker").value) || "";
  let payload = null;
  try {
    const res = await fetch("/api/itsm/servicenow/sync", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        log_text: logText,
        site,
        changes: loadedSnowChanges,
        dry_run: true,
      }),
    });
    payload = await res.json();
    if (!res.ok) throw new Error(payload.error || "ServiceNow preview failed");
  } catch (err) {
    setStatus(err.message || "ServiceNow preview failed.");
    return;
  }
  const notes = (payload.payload && payload.payload.work_notes) || "";
  const idNode = $("snow-preview-id");
  if (idNode) idNode.textContent = `correlation_id ${payload.correlation_id || ""}`;
  const noteNode = $("snow-preview-notes");
  if (noteNode) noteNode.textContent = notes;
  const dialog = $("snow-preview-dialog");
  if (dialog && dialog.showModal) dialog.showModal();
}

document.addEventListener("DOMContentLoaded", () => {
  // Sidebar tabs
  document.querySelectorAll(".side-tab").forEach((tab) => {
    tab.addEventListener("click", () => switchSideTab(tab.dataset.tab));
  });
  // Run-button running animation + idle hide
  const _origSetStatus = setStatus;
  // Periodically check if any panel surfaced and hide idle state accordingly
  setInterval(hideIdleStateIfAnyPanelVisible, 1000);

  $("source").addEventListener("change", showSourceControls);
  const _connectorSel = $("connector-source");
  if (_connectorSel) _connectorSel.addEventListener("change", syncRunButton);
  loadConnectorSources();
  $("provider").addEventListener("change", changeProvider);
  $("run-btn").addEventListener("click", runAnalysis);
  $("opt-btn").addEventListener("click", runOptimize);
  $("correlate-btn").addEventListener("click", runCorrelate);
  $("triage-btn").addEventListener("click", runTriage);
  $("sample-opt-btn").addEventListener("click", runSampleOptimize);
  $("sample-picker").addEventListener("change", showSampleMeta);
  $("site-opt-btn").addEventListener("click", runSiteOptimize);
  $("site-picker").addEventListener("change", showSiteMeta);
  $("reload-containers").addEventListener("click", loadContainers);
  const _tailBtn = $("tail-btn");
  if (_tailBtn) { _tailBtn.addEventListener("click", toggleLiveTail); loadTailSources(); }
  // All/None bulk-toggle (previously dead handlers — the IDs existed in HTML
  // but no JS was wired, so clicking "All" only highlighted the button itself).
  const _allBtn = $("chips-all");
  const _noneBtn = $("chips-none");
  if (_allBtn)  _allBtn.addEventListener("click",  () => setAllChips(true));
  if (_noneBtn) _noneBtn.addEventListener("click", () => setAllChips(false));
  // New batch
  $("topo-btn").addEventListener("click", () => {
    const id = $("site-picker").value; if (!id) { setStatus("Pick a site first."); return; }
    renderTopology(id);
  });
  const _deepBtn = $("btn-deep-overlay");
  if (_deepBtn) {
    _deepBtn.addEventListener("click", () => {
      const pressed = _deepBtn.getAttribute("aria-pressed") === "true";
      _deepBtn.setAttribute("aria-pressed", pressed ? "false" : "true");
      if (pressed) clearDeepAnalyticsOverlay();
      else runDeepAnalyticsOverlay();
    });
  }
  const _demoChg = $("btn-load-demo-chg");
  if (_demoChg) _demoChg.addEventListener("click", loadDemoSnowChanges);
  const _snowPreview = $("btn-snow-preview");
  if (_snowPreview) _snowPreview.addEventListener("click", previewServiceNowSync);
  const _snowClose = $("btn-snow-preview-close");
  if (_snowClose) {
    _snowClose.addEventListener("click", () => {
      const dialog = $("snow-preview-dialog");
      if (dialog && dialog.close) dialog.close();
    });
  }
  $("comply-btn").addEventListener("click", runCompliance);
  $("copilot-btn").addEventListener("click", askCopilot);
  $("pm-btn").addEventListener("click", postMortem);
  $("export-mermaid").addEventListener("click", exportMermaid);
  $("export-dot").addEventListener("click", exportDot);
  $("rep-md-btn").addEventListener("click",   () => exportReport("md"));
  $("rep-html-btn").addEventListener("click", () => exportReport("html"));
  $("rep-csv-btn").addEventListener("click",  () => exportReport("csv"));
  $("rep-pdf-btn").addEventListener("click",  () => exportReport("pdf"));
  $("sitedoc-md-btn").addEventListener("click",   () => downloadSiteDoc("md"));
  $("sitedoc-html-btn").addEventListener("click", () => downloadSiteDoc("html"));
  $("site-wide-btn").addEventListener("click", runSiteWideOptimize);

  // "⚡ Generate Safe Plan" is wired in v2.js (vendor CLI / Ansible / Nornir tabs).

  const itsmBtn = $("itsm-preview-btn");
  if (itsmBtn) {
    itsmBtn.addEventListener("click", async () => {
      const dev = $("remediation-device-select")?.value || "leaf1";
      const vendor = $("remediation-vendor-select")?.value || "arista_eos";
      const previewDiv = $("itsm-preview-out");
      const mdOut = $("itsm-markdown-out");
      const fpSpan = $("itsm-fingerprint");
      try {
        if (previewDiv) previewDiv.style.display = "block";
        if (mdOut) mdOut.textContent = "Fetching two-way ITSM correlation preview...";
        const res = await fetch("/api/itsm/enrich", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            system: "jira",
            device: dev,
            vendor,
            root_cause_summary: "Automated root cause detected by causal inference",
            dry_run: true,
          }),
        });
        const data = await res.json();
        if (data.ok) {
          if (fpSpan) fpSpan.textContent = data.fingerprint;
          if (mdOut) mdOut.textContent = data.markdown_card;
        } else {
          if (mdOut) mdOut.textContent = `Error: ${data.error || "Failed"}`;
        }
      } catch (err) {
        if (mdOut) mdOut.textContent = `Error: ${err.message}`;
      }
    });
  }
  loadSamples();
  loadSites();
  $("use-llm").addEventListener("change", async (e) => {
    e.target.dataset.userSet = "1";
    try {
      await fetchJSON("/api/llm/toggle", {
        method: "POST", body: JSON.stringify({ enabled: e.target.checked }),
      });
    } catch (err) {
      e.target.checked = !e.target.checked;
      setStatus(`Could not change LLM: ${err.message}`);
    }
    refreshLLMStatus();
  });
  showSourceControls();
  loadContainers();
  refreshLLMStatus();
  refreshNetToolStatus();
  refreshRules();
  const ruleBtn = $("rule-add-btn");
  if (ruleBtn) ruleBtn.addEventListener("click", addCustomRule);
  const tailListen = $("tail-listen-btn");
  if (tailListen) tailListen.addEventListener("click", listenLocalSyslog);
  refreshRecentPathsDatalist();   // hydrate File Path autocomplete from localStorage

  // Sidebar overflow detection — toggles the bottom-fade scroll hint when the
  // sidebar has content below the visible area (typically on short viewports).
  const _aside = document.querySelector("main > aside");
  if (_aside) {
    const _updateOverflow = () => {
      const overflowing = _aside.scrollHeight > _aside.clientHeight + 4;
      const scrolledToBottom = _aside.scrollTop + _aside.clientHeight >= _aside.scrollHeight - 4;
      _aside.classList.toggle("has-overflow", overflowing && !scrolledToBottom);
    };
    _aside.addEventListener("scroll", _updateOverflow, { passive: true });
    window.addEventListener("resize",  _updateOverflow);
    // Re-check when collapsible sections toggle (height changes).
    document.querySelectorAll(".side-section").forEach((s) =>
      s.addEventListener("toggle", _updateOverflow)
    );
    // Initial + delayed run (containers/sites may inflate the sidebar async).
    _updateOverflow();
    setTimeout(_updateOverflow, 500);
    setTimeout(_updateOverflow, 2000);
  }
  // Polling — bumped from 15s to 30s to reduce server chatter.
  // (Health/Status are cheap reads, but a tool sitting idle shouldn't poll every 15s.)
  setInterval(refreshLLMStatus,     30000);
  setInterval(refreshNetToolStatus, 30000);

  // ── Keyboard shortcuts ────────────────────────────────────────────────────
  // 1/2/3 → switch sidebar tab (when not typing in an input).
  // Ctrl/Cmd+Enter → Run Analysis (global), or submit Copilot from textarea,
  // or submit Post-Mortem from input. Enter in pm-pattern also submits.
  document.addEventListener("keydown", (ev) => {
    const tag = (ev.target.tagName || "").toLowerCase();
    const inEditable = tag === "input" || tag === "textarea" || tag === "select" ||
                       ev.target.isContentEditable;
    const cmd = ev.ctrlKey || ev.metaKey;

    // Plain Enter in the Post-Mortem pattern field submits the search.
    if (!ev.shiftKey && !cmd && ev.key === "Enter" && ev.target.id === "pm-pattern") {
      ev.preventDefault();
      $("pm-btn").click();
      return;
    }

    if (cmd && ev.key === "Enter") {
      ev.preventDefault();
      if (ev.target.id === "copilot-q") {
        $("copilot-btn").click();
      } else if (ev.target.id === "pm-pattern") {
        $("pm-btn").click();
      } else {
        // Global: trigger Run Analysis when on Logs tab; SITE → Analyze Whole Site.
        const activeTab = document.querySelector(".side-tab.active")?.dataset.tab;
        if (activeTab === "site")        $("site-opt-btn").click();
        else if (activeTab === "device") $("opt-btn").click();
        else                              $("run-btn").click();
      }
      return;
    }

    // Number keys 1/2/3 switch tabs (only outside editable controls).
    if (!cmd && !ev.shiftKey && !ev.altKey && !inEditable && ["1","2","3"].includes(ev.key)) {
      const map = { "1": "logs", "2": "device", "3": "site" };
      switchSideTab(map[ev.key]);
      ev.preventDefault();
    }

    // Escape closes the most recent toast (if any).
    if (ev.key === "Escape" && !inEditable) {
      const last = document.querySelector("#toast-stack .toast:last-child .toast-close");
      if (last) last.click();
    }
  });
});
