#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build a 100% self-contained, zero-network, single-file interactive HTML pitch deck
# for nanom from a local git mirror (safe behind a corporate firewall / air-gap).
#
# Usage:
#   ./tools/build_pitch_deck.sh [output.html]
# Default output: ./nanom_pitch_deck.html
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_FILE="${1:-${REPO_ROOT}/nanom_pitch_deck.html}"

GIT_SHA="local"
GIT_DATE="$(date -u +%Y-%m-%d)"
if command -v git >/dev/null 2>&1 && git -C "${REPO_ROOT}" rev-parse --short HEAD >/dev/null 2>&1; then
  GIT_SHA="$(git -C "${REPO_ROOT}" rev-parse --short HEAD)"
fi

mkdir -p "$(dirname "${OUT_FILE}")"

cat <<'EOF_HTML' > "${OUT_FILE}"
<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>nanom — Wire-Format Substrate for AI-Automated Sensor Protocols</title>
  <style>
    /* 100% self-contained offline CSS — zero external CDNs, fonts, or network calls */
    [data-theme="dark"] {
      --bg: #0b1020;
      --card: #111827;
      --surface: #1e293b;
      --border: #1f2937;
      --border-strong: #334155;
      --fg: #e2e8f0;
      --fg-strong: #f8fafc;
      --muted: #94a3b8;
      --primary: #3b82f6;
      --primary-soft: rgba(59, 130, 246, 0.16);
      --primary-fg: #ffffff;
      --primary-text: #60a5fa;
      --success: #10b981;
      --success-soft: rgba(16, 185, 129, 0.14);
      --success-text: #34d399;
      --warning: #f59e0b;
      --warning-soft: rgba(245, 158, 11, 0.14);
      --warning-text: #fbbf24;
      --error: #ef4444;
      --error-soft: rgba(239, 68, 68, 0.15);
      --error-text: #f87171;
      --accent: #a855f7;
      --accent-text: #c084fc;
      --code-fg: #cbd5e1;
      --code-bad: #fca5a5;
      --code-good: #86efac;
    }
    [data-theme="light"] {
      --bg: #f1f5f9;
      --card: #ffffff;
      --surface: #e2e8f0;
      --border: #cbd5e1;
      --border-strong: #94a3b8;
      --fg: #1e293b;
      --fg-strong: #0f172a;
      --muted: #475569;
      --primary: #2563eb;
      --primary-soft: rgba(37, 99, 235, 0.12);
      --primary-fg: #ffffff;
      --primary-text: #1d4ed8;
      --success: #059669;
      --success-soft: rgba(5, 150, 105, 0.12);
      --success-text: #047857;
      --warning: #d97706;
      --warning-soft: rgba(217, 119, 6, 0.12);
      --warning-text: #b45309;
      --error: #dc2626;
      --error-soft: rgba(220, 38, 38, 0.12);
      --error-text: #b91c1c;
      --accent: #7c3aed;
      --accent-text: #6d28d9;
      --code-fg: #1e293b;
      --code-bad: #991b1b;
      --code-good: #166534;
    }

    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 0;
      background: var(--bg);
      color: var(--fg);
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      font-size: 14px;
      line-height: 1.5;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      -webkit-font-smoothing: antialiased;
    }
    code, pre, .mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    pre {
      margin: 0;
      overflow-x: auto;
      tab-size: 2;
      font-size: 12px;
      line-height: 1.55;
      padding: 12px 14px;
      border-radius: 10px;
      background: var(--bg);
      border: 1px solid var(--border);
      color: var(--code-fg);
    }
    code {
      font-size: 0.92em;
    }
    kbd {
      padding: 2px 6px;
      border-radius: 5px;
      background: var(--surface);
      border: 1px solid var(--border-strong);
      font-family: inherit;
      font-size: 11px;
    }

    /* Header & Nav */
    header {
      position: sticky;
      top: 0;
      z-index: 20;
      background: var(--card);
      border-bottom: 1px solid var(--border);
      padding: 12px 20px;
    }
    .container { max-width: 1120px; width: 100%; margin: 0 auto; }
    .topbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }
    .brand { display: flex; align-items: center; gap: 12px; min-width: 0; }
    .logo {
      width: 34px; height: 34px; border-radius: 8px;
      background: var(--primary); color: var(--primary-fg);
      font-weight: 700; font-size: 14px;
      display: inline-flex; align-items: center; justify-content: center;
      flex-shrink: 0;
    }
    .brand-title { font-weight: 700; font-size: 15px; color: var(--fg-strong); }
    .brand-sub { font-size: 12px; color: var(--muted); }
    .controls { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

    .btn {
      padding: 6px 12px;
      border-radius: 7px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
      border: 1px solid var(--border-strong);
      background: var(--surface);
      color: var(--fg);
      transition: opacity 0.15s;
    }
    .btn:hover { opacity: 0.88; }
    .btn:disabled { opacity: 0.4; cursor: default; }
    .btn-primary {
      background: var(--primary);
      color: var(--primary-fg);
      border-color: transparent;
    }

    .nav-strip {
      margin-top: 10px;
      display: flex;
      gap: 6px;
      overflow-x: auto;
      padding-bottom: 2px;
    }
    .pill {
      padding: 5px 10px;
      border-radius: 7px;
      font-size: 12px;
      white-space: nowrap;
      cursor: pointer;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--muted);
      transition: all 0.15s;
    }
    .pill:hover { color: var(--fg-strong); }
    .pill.active {
      background: var(--primary);
      color: var(--primary-fg);
      border-color: transparent;
      font-weight: 600;
    }

    /* Main & Slides */
    main { flex: 1; padding: 24px 20px 36px; }
    .slide { display: none; animation: fadeIn 0.18s ease-out; }
    .slide.active { display: block; }
    @keyframes fadeIn {
      from { opacity: 0; transform: translateY(4px); }
      to { opacity: 1; transform: translateY(0); }
    }

    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 28px;
    }
    .subcard {
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
    }
    .badge {
      display: inline-flex;
      align-items: center;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
      background: var(--primary-soft);
      color: var(--primary-text);
      border: 1px solid rgba(59, 130, 246, 0.3);
    }
    .badge-warn {
      background: var(--warning-soft);
      color: var(--warning-text);
      border-color: rgba(245, 158, 11, 0.35);
      border-radius: 7px;
    }
    .badge-ok {
      background: var(--success-soft);
      color: var(--success-text);
      border-color: rgba(16, 185, 129, 0.35);
      border-radius: 7px;
    }

    h1 {
      margin: 14px 0 12px;
      font-size: clamp(24px, 3.2vw, 36px);
      line-height: 1.2;
      color: var(--fg-strong);
      letter-spacing: -0.02em;
    }
    h2 {
      margin: 0 0 6px;
      font-size: clamp(19px, 2.2vw, 24px);
      color: var(--fg-strong);
    }
    .lead {
      color: var(--muted);
      font-size: 15px;
      max-width: 820px;
      margin: 0 0 20px;
    }
    .sublead {
      color: var(--muted);
      font-size: 13px;
      margin: 0 0 18px;
    }

    /* Grids */
    .grid { display: grid; gap: 14px; }
    .grid-2 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .grid-3 { grid-template-columns: repeat(3, minmax(0, 1fr)); }
    .grid-4 { grid-template-columns: repeat(4, minmax(0, 1fr)); }
    .grid-5 { grid-template-columns: 2fr 3fr; }
    .grid-6 { grid-template-columns: repeat(6, minmax(0, 1fr)); }
    @media (max-width: 900px) {
      .grid-4, .grid-5, .grid-6 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .grid-3 { grid-template-columns: 1fr; }
    }
    @media (max-width: 640px) {
      .grid-2, .grid-4, .grid-5, .grid-6 { grid-template-columns: 1fr; }
      .card { padding: 18px; }
    }

    .stat-num { font-size: 28px; font-weight: 800; line-height: 1.1; }
    .stat-label { font-size: 13px; font-weight: 600; color: var(--fg-strong); margin-top: 6px; }
    .stat-desc { font-size: 12px; color: var(--muted); margin-top: 3px; }

    .tabs { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px; }
    .tab-btn {
      padding: 6px 12px;
      border-radius: 8px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--muted);
    }
    .tab-btn.active {
      background: var(--primary);
      color: var(--primary-fg);
      border-color: transparent;
    }

    .ul-clean { list-style: none; padding: 0; margin: 0; display: grid; gap: 8px; font-size: 12.5px; color: var(--muted); }
    .ul-clean li { display: flex; gap: 8px; }

    .border-err { border-color: rgba(239, 68, 68, 0.45); }
    .border-ok { border-color: rgba(16, 185, 129, 0.45); }
    .border-warn { border-color: rgba(245, 158, 11, 0.45); }
    .border-pri { border-color: var(--primary); }

    /* Inputs */
    label.field { display: flex; flex-direction: column; gap: 4px; font-size: 12px; color: var(--muted); }
    input[type="text"], input[type="number"] {
      width: 100%;
      padding: 7px 10px;
      border-radius: 7px;
      border: 1px solid var(--border-strong);
      background: var(--bg);
      color: var(--fg-strong);
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12.5px;
    }
    .col-span-2 { grid-column: span 2; }
    @media (max-width: 640px) { .col-span-2 { grid-column: span 1; } }

    /* Sandbox Hex */
    .hex-eth { background: rgba(59, 130, 246, 0.18); border-bottom: 2px solid #3b82f6; }
    .hex-vlan { background: rgba(168, 85, 247, 0.18); border-bottom: 2px solid #a855f7; }
    .hex-ip { background: rgba(16, 185, 129, 0.18); border-bottom: 2px solid #10b981; }
    .hex-udp { background: rgba(245, 158, 11, 0.18); border-bottom: 2px solid #f59e0b; }
    .hex-sip { background: rgba(236, 72, 153, 0.18); border-bottom: 2px solid #ec4899; }
    .hex-pay { background: rgba(100, 116, 139, 0.18); border-bottom: 2px solid #64748b; }
    .hex-corrupt { background: rgba(239, 68, 68, 0.35); border-bottom: 2px solid #ef4444; font-weight: 700; }
    .hex-byte { display: inline-block; padding: 1px 4px; margin: 0 4px 5px 0; border-radius: 4px; font-size: 12px; }

    /* Bars */
    .bar-track {
      width: 100%; height: 12px; border-radius: 999px;
      background: var(--bg); border: 1px solid var(--border); overflow: hidden;
    }
    .bar-fill { height: 100%; border-radius: 999px; transition: width 0.25s ease; }

    /* Comparison Table */
    table.cmp { width: 100%; border-collapse: collapse; font-size: 12.5px; }
    table.cmp th, table.cmp td {
      text-align: left;
      padding: 10px 12px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }
    table.cmp th { color: var(--fg-strong); font-weight: 700; background: var(--bg); }
    table.cmp td { color: var(--muted); }

    .footer-bar {
      margin-top: 20px;
      padding-top: 14px;
      border-top: 1px solid var(--border);
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      font-size: 12px;
      color: var(--muted);
    }
    .flex-between { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }
    .status-box { padding: 12px 14px; border-radius: 10px; font-size: 12px; border: 1px solid; margin: 14px 0; }
  </style>
</head>
<body>
  <header>
    <div class="container">
      <div class="topbar">
        <div class="brand">
          <span class="logo">nm</span>
          <div>
            <div class="brand-title">nanom for AI-Driven Sensor Protocols</div>
            <div class="brand-sub">Zero-copy C++23 Parsing · Crafting · AUTOSAR E2E · Arrow · Offline Build (__GIT_SHA__)</div>
          </div>
        </div>
        <div class="controls">
          <button class="btn" onclick="toggleTheme()" id="btn-theme">☀ Light</button>
          <button class="btn" id="btn-prev" onclick="prevSlide()">← Prev</button>
          <span id="slide-counter" class="mono" style="font-size:12px; color:var(--muted); padding:0 4px;">1 / 9</span>
          <button class="btn btn-primary" id="btn-next" onclick="nextSlide()">Next →</button>
        </div>
      </div>
      <div id="slide-nav" class="nav-strip"></div>
    </div>
  </header>

  <main class="container">

    <!-- ==================== SLIDE 1: THESIS ==================== -->
    <section class="slide active" data-title="1. Thesis">
      <div class="card">
        <span class="badge">Proposal · Protocol Codec Substrate for AI Agents</span>
        <h1>
          Give Your AI Agent a <span style="color:var(--primary-text);">Battle-Tested Wire Substrate</span> — Don't Let It Freestyle Binary Parsing &amp; Crafting Every Time
        </h1>
        <p class="lead">
          When onboarding new sensor revisions or prospective vendors from NIP, ARXML, or vendor ICDs, an AI agent is great at
          translating specs into structured definitions — and terrible at repeatedly hand-writing UB-free bit-packing,
          checksum back-patching, streaming reassembly, and Arrow export. <strong style="color:var(--fg-strong);">nanom</strong>
          is the header-only C++23 library that turns one protocol definition into a verified parser, crafter, E2E protector, and Arrow table.
        </p>

        <div class="grid grid-4">
          <div class="subcard">
            <div class="stat-num mono" style="color:var(--primary-text);">7 ns</div>
            <div class="stat-label">Per Crafted Frame</div>
            <div class="stat-desc">Eth/VLAN/IPv4/UDP/SOME-IP via overlay_mut + RFC 1624</div>
          </div>
          <div class="subcard">
            <div class="stat-num mono" style="color:var(--success-text);">82 ns</div>
            <div class="stat-label">Streaming Parse / Pkt</div>
            <div class="stat-desc">Parity with stable Rust nom (~18 GiB/s, safety on)</div>
          </div>
          <div class="subcard">
            <div class="stat-num mono" style="color:var(--warning-text);">1 → 4</div>
            <div class="stat-label">Single Source of Truth</div>
            <div class="stat-desc">1 struct / JSONL → Parse + Craft + Verify + Arrow</div>
          </div>
          <div class="subcard">
            <div class="stat-num mono" style="color:var(--accent-text);">0 deps</div>
            <div class="stat-label">Header-Only Apache-2.0</div>
            <div class="stat-desc">Stdlib only · libFuzzer + ASan/UBSan + Scapy/Cantools oracles</div>
          </div>
        </div>

        <div class="footer-bar">
          <span>Use <kbd>←</kbd> <kbd>→</kbd> arrow keys or the top bar to navigate · Built offline from git <code class="mono">__GIT_SHA__</code> (__GIT_DATE__)</span>
          <button class="btn btn-primary" onclick="nextSlide()">Start: Why Freestyling Fails →</button>
        </div>
      </div>
    </section>

    <!-- ==================== SLIDE 2: FREESTYLING VS NANOM ==================== -->
    <section class="slide" data-title="2. Why Not Freestyle">
      <div class="card">
        <h2>What Goes Wrong When an AI Agent Freestyles Binary Code</h2>
        <p class="sublead">Click any failure mode below to compare ad-hoc AI-generated C++ against <code>nanom</code>'s structural guardrails.</p>
        <div id="fail-tabs" class="tabs"></div>
        <div id="fail-content" class="grid grid-2"></div>
      </div>
    </section>

    <!-- ==================== SLIDE 3: ARCHITECTURE ==================== -->
    <section class="slide" data-title="3. Architecture">
      <div class="card">
        <div class="flex-between" style="margin-bottom:14px;">
          <div>
            <h2>System Architecture: Exact Scope of Each Layer</h2>
            <p class="sublead" style="margin-bottom:0;">Click any stage in the pipeline to inspect ownership, artifacts, and explicit boundaries.</p>
          </div>
          <span class="badge badge-warn">Clear boundary: nanom is pure bytes-in / bytes-out</span>
        </div>
        <div id="arch-stages" class="grid grid-4" style="margin-bottom:16px;"></div>
        <div id="arch-detail" class="subcard"></div>
      </div>
    </section>

    <!-- ==================== SLIDE 4: MEDIUMS ==================== -->
    <section class="slide" data-title="4. Mediums">
      <div class="card">
        <h2>How nanom Maps to Every Sensor Medium</h2>
        <p class="sublead">Switch mediums to inspect real idioms from the <code>nanom</code> codebase (Ethernet, CAN/CAN-FD, UART, SPI).</p>
        <div id="medium-tabs" class="tabs"></div>
        <div id="medium-panel" class="grid grid-5"></div>
      </div>
    </section>

    <!-- ==================== SLIDE 5: LIVE SANDBOX ==================== -->
    <section class="slide" data-title="5. Live Sandbox">
      <div class="card">
        <div class="flex-between" style="margin-bottom:14px;">
          <div>
            <h2>Interactive Wire Sandbox: Craft, Patch &amp; Verify</h2>
            <p class="sublead" style="margin-bottom:0;">
              Mirrors <code>examples/craft_frame.cpp</code> (Eth → 802.1Q → IPv4 → UDP → SOME/IP). Edit fields to watch computed lengths, RFC 1071 checksums, and range checks react live.
            </p>
          </div>
          <div class="controls">
            <button class="btn btn-primary" onclick="stepSession()">⚡ Patch Next Frame (+1)</button>
            <button class="btn" onclick="resetSandbox()">Reset</button>
          </div>
        </div>

        <div class="grid grid-6" style="margin-bottom:12px;">
          <label class="field">VLAN ID (12b)<input id="sb-vid" type="number" value="100" min="0" max="5000" oninput="renderSandbox()" /></label>
          <label class="field">IPv4 Ident (hex)<input id="sb-ident" type="text" value="1c46" maxlength="4" oninput="renderSandbox()" /></label>
          <label class="field">Service ID (hex)<input id="sb-srv" type="text" value="1234" maxlength="4" oninput="renderSandbox()" /></label>
          <label class="field">Session ID<input id="sb-sess" type="number" value="1" min="0" max="65535" oninput="renderSandbox()" /></label>
          <label class="field col-span-2">Payload (hex bytes)<input id="sb-pay" type="text" value="deadbeef0102030405" oninput="renderSandbox()" /></label>
        </div>

        <div class="flex-between" style="font-size:12px;">
          <label style="display:inline-flex; align-items:center; gap:8px; cursor:pointer;">
            <input id="sb-corrupt" type="checkbox" onchange="renderSandbox()" />
            <span>Flip 1 bit in payload (simulates wire corruption → tests <code>verify_computed</code>)</span>
          </label>
          <button class="btn" style="color:var(--warning-text);" onclick="document.getElementById('sb-vid').value=4096; renderSandbox();">
            Test out-of-range VID=4096 (12-bit overflow)
          </button>
        </div>

        <div id="sb-status" class="status-box mono"></div>

        <div class="subcard">
          <div class="flex-between" style="margin-bottom:10px; font-size:12px;">
            <strong style="color:var(--fg-strong);">Wire Bytes (<span id="sb-len">71</span> bytes)</strong>
            <div style="display:flex; flex-wrap:wrap; gap:6px;">
              <span class="hex-byte hex-eth">Eth (14B)</span>
              <span class="hex-byte hex-vlan">802.1Q (4B)</span>
              <span class="hex-byte hex-ip">IPv4 (20B)</span>
              <span class="hex-byte hex-udp">UDP (8B)</span>
              <span class="hex-byte hex-sip">SOME/IP (16B)</span>
              <span class="hex-byte hex-pay">Payload</span>
            </div>
          </div>
          <div id="sb-hex" class="mono" style="line-height:1.9; word-break:break-all;"></div>
        </div>
      </div>
    </section>

    <!-- ==================== SLIDE 6: BENCHMARKS ==================== -->
    <section class="slide" data-title="6. Benchmarks">
      <div class="card">
        <div class="flex-between" style="margin-bottom:16px;">
          <div>
            <h2>Measured Performance (Falsifiable, In-Repo)</h2>
            <p class="sublead" style="margin-bottom:0;">Every number comes from reproducible benchmarks in <code>bench/</code> with byte-identical oracle checks.</p>
          </div>
          <div class="controls">
            <button id="bm-btn-craft" class="tab-btn" onclick="renderBench('craft')">Crafting (Sim)</button>
            <button id="bm-btn-parse" class="tab-btn" onclick="renderBench('parse')">Parsing (Rx)</button>
            <button id="bm-btn-pdu" class="tab-btn" onclick="renderBench('pdu')">AUTOSAR PDU</button>
          </div>
        </div>
        <div id="bm-chart" style="display:grid; gap:14px; margin-bottom:16px;"></div>
        <div id="bm-note" class="subcard" style="font-size:12.5px; color:var(--muted);"></div>
      </div>
    </section>

    <!-- ==================== SLIDE 7: AI WORKFLOW ==================== -->
    <section class="slide" data-title="7. AI Workflow">
      <div class="card">
        <h2>Why AI Agents Converge Faster on nanom</h2>
        <p class="sublead">Designed with AI agents as target users: tight compiler feedback, 1:1 Rust <code>nom</code> vocabulary, and automatic round-trip verification.</p>

        <div class="grid grid-4" style="margin-bottom:16px;">
          <div class="subcard">
            <div class="mono" style="font-size:11px; color:var(--primary-text); font-weight:700;">STEP 01 · SPEC → MODEL</div>
            <div class="stat-label">Tiny Declarative Output</div>
            <p class="stat-desc">Instead of 500 lines of bit-shift boilerplate, the agent emits a 20-line <code>NANOM_DESCRIBE</code> struct or <code>desc.jsonl</code> from NIP/ARXML/PDF.</p>
          </div>
          <div class="subcard">
            <div class="mono" style="font-size:11px; color:var(--success-text); font-weight:700;">STEP 02 · COMPILE GUARD</div>
            <div class="stat-label">Instant Compiler Feedback</div>
            <p class="stat-desc"><code>v.get&lt;"typo"&gt;()</code> &amp; <code>calc&lt;"typo"&gt;</code> fail at compile time listing valid fields. Disjoint <code>Parser</code> vs <code>Crafter</code> concepts block mixups.</p>
          </div>
          <div class="subcard">
            <div class="mono" style="font-size:11px; color:var(--warning-text); font-weight:700;">STEP 03 · ROUND-TRIP</div>
            <div class="stat-label">Self-Testing Codecs</div>
            <p class="stat-desc">The agent runs <code>strct(emit(x)) == x</code>, <code>verify_computed</code>, and diffs against golden PCAPs/DBC bytes via <code>ctest</code>.</p>
          </div>
          <div class="subcard">
            <div class="mono" style="font-size:11px; color:var(--accent-text); font-weight:700;">STEP 04 · REV BUMP</div>
            <div class="stat-label">v1 → v2 in Minutes</div>
            <p class="stat-desc">Vendor adds a 12-bit field or flips endianness? One edit updates parser, simulator crafter, verifier, and Arrow schema in lockstep.</p>
          </div>
        </div>

        <div class="subcard grid grid-3" style="font-size:12.5px;">
          <div>
            <strong style="color:var(--fg-strong);">1:1 Rust nom Vocabulary</strong>
            <p class="stat-desc">LLMs already know <code>tag</code>, <code>take</code>, <code>alt</code>, <code>preceded</code>, <code>length_data</code>, <code>cut</code>, <code>context</code> deeply from training data.</p>
          </div>
          <div>
            <strong style="color:var(--fg-strong);">Machine-Readable Docs</strong>
            <p class="stat-desc">Ships with <code>llms.txt</code>, <code>CHEATSHEET.md</code>, and <code>nanom-single.hpp</code> so agents ingest the API cleanly.</p>
          </div>
          <div>
            <strong style="color:var(--fg-strong);">Direct Arrow / Python Bridge</strong>
            <p class="stat-desc"><code>soa&lt;T&gt;</code> &amp; <code>export_arrow</code> hand zero-copy buffers straight to nanoarrow / Polars / Lance.</p>
          </div>
        </div>
      </div>
    </section>

    <!-- ==================== SLIDE 8: VS SCAPY & RUST NOM ==================== -->
    <section class="slide" data-title="8. vs Scapy & Rust">
      <div class="card">
        <h2>Honest Tradeoffs: vs. Python Scapy &amp; vs. Rust <code>nom</code></h2>
        <p class="sublead">The two sharpest questions any team will ask — answered candidly, including where alternatives legitimately win.</p>

        <div id="vs-tabs" class="tabs"></div>
        <div id="vs-panel"></div>
      </div>
    </section>

    <!-- ==================== SLIDE 9: BOUNDARIES & PILOT ==================== -->
    <section class="slide" data-title="9. Boundaries & Pilot">
      <div class="card">
        <h2>Honest Engineering Boundaries &amp; 2-Week Pilot Plan</h2>
        <p class="sublead">No silver bullets: here is what <code>nanom</code> does <em>not</em> include today, and how to validate it cleanly before committing.</p>

        <div class="grid grid-2">
          <div class="subcard border-warn">
            <div style="font-weight:700; color:var(--warning-text); margin-bottom:10px;">What nanom Does NOT Do (And How We Handle It)</div>
            <ul class="ul-clean">
              <li><span style="color:var(--warning-text); font-weight:700;">•</span><span><strong style="color:var(--fg-strong);">No native NIP / ARXML XML parser:</strong> <code>nanom::layout</code> consumes JSON Lines. Pair it with a thin Python/agent extractor (ARXML/NIP → <code>desc.jsonl</code> or C++ structs).</span></li>
              <li><span style="color:var(--warning-text); font-weight:700;">•</span><span><strong style="color:var(--fg-strong);">No timed sending or bus I/O:</strong> No sockets, <code>timerfd</code>/PTP, <code>SocketCAN</code>, <code>termios</code>, or <code>spidev</code>. Your simulator harness owns timing &amp; TX; <code>nanom</code> fills <code>span_sink</code>.</span></li>
              <li><span style="color:var(--warning-text); font-weight:700;">•</span><span><strong style="color:var(--fg-strong);">C++23 toolchain required:</strong> GCC ≥ 13 or Clang ≥ 18. If legacy targets are C++17/20, isolate <code>nanom</code> inside one C++23 TU behind a C/C++20 or Python API (as done in <code>nanolance</code>).</span></li>
              <li><span style="color:var(--warning-text); font-weight:700;">•</span><span><strong style="color:var(--fg-strong);">Known codec edges:</strong> <code>craft</code> is compile-time (no runtime <code>dyn_craft</code> yet); E2E P22 lacks an external oracle (P01–P11 verified vs <code>autosar-e2e</code>); SOME/IP-TP reassembly &amp; UART COBS/SLIP are small caller helpers.</span></li>
            </ul>
          </div>

          <div class="subcard border-ok">
            <div style="font-weight:700; color:var(--success-text); margin-bottom:10px;">Suggested 2-Week Bake-Off Pilot</div>
            <p class="stat-desc" style="margin-bottom:12px;">Don't decide on slides — run a head-to-head trial on two real protocols from your backlog:</p>
            <div style="display:grid; gap:10px;">
              <div class="card" style="padding:12px; border-radius:10px;">
                <strong style="color:var(--fg-strong); font-size:12.5px;">Target A: 1 Ethernet Sensor (e.g., SOME/IP or Custom UDP)</strong>
                <div class="stat-desc">AI agent generates <code>NANOM_DESCRIBE</code> + <code>craft::framed_by</code> + <code>soa&lt;T&gt;</code> vs. freestyled C++ / Scapy.</div>
              </div>
              <div class="card" style="padding:12px; border-radius:10px;">
                <strong style="color:var(--fg-strong); font-size:12.5px;">Target B: 1 Signal PDU (CAN-FD / ARXML-derived)</strong>
                <div class="stat-desc">Extract to <code>desc.jsonl</code> + <code>layout::e2e</code> → zero-recompile encode, protect, decode, Arrow export.</div>
              </div>
              <div class="card" style="padding:12px; border-radius:10px;">
                <strong style="color:var(--fg-strong); font-size:12.5px;">Scorecard Metrics</strong>
                <div class="stat-desc">1. Time to golden-PCAP parity · 2. Bugs found by ASan/UBSan + fuzzing · 3. Diff size for a v1→v2 spec revision · 4. Sim TX throughput &amp; Arrow ingestion speed.</div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>

  </main>

  <script>
    // ===================== THEME TOGGLE =====================
    function toggleTheme() {
      const root = document.documentElement;
      const next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      document.getElementById('btn-theme').textContent = next === 'dark' ? '☀ Light' : '☾ Dark';
    }

    // ===================== SLIDE NAVIGATION =====================
    const slides = Array.from(document.querySelectorAll('.slide'));
    let currentSlide = 0;

    function buildNav() {
      document.getElementById('slide-nav').innerHTML = slides.map((s, i) =>
        `<button onclick="goSlide(${i})" id="nav-pill-${i}" class="pill">${s.dataset.title}</button>`
      ).join('');
    }
    function updateSlideUI() {
      slides.forEach((s, i) => s.classList.toggle('active', i === currentSlide));
      document.getElementById('slide-counter').textContent = `${currentSlide + 1} / ${slides.length}`;
      slides.forEach((_, i) => document.getElementById(`nav-pill-${i}`).classList.toggle('active', i === currentSlide));
      document.getElementById('btn-prev').disabled = currentSlide === 0;
      document.getElementById('btn-next').disabled = currentSlide === slides.length - 1;
    }
    function goSlide(i) { currentSlide = Math.max(0, Math.min(slides.length - 1, i)); updateSlideUI(); }
    function nextSlide() { goSlide(currentSlide + 1); }
    function prevSlide() { goSlide(currentSlide - 1); }

    document.addEventListener('keydown', (e) => {
      if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA') return;
      if (e.key === 'ArrowRight' || e.key === 'PageDown') nextSlide();
      if (e.key === 'ArrowLeft' || e.key === 'PageUp') prevSlide();
    });

    function escapeHtml(s) {
      return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
    }

    // ===================== SLIDE 2: FAILURE MODES =====================
    const failModes = [
      {
        label: 'Parser / Crafter Drift',
        badTitle: 'AI Freestyling: Two Divergent Implementations',
        badPoints: [
          'Agent writes parse_sensor() with manual offsets and craft_sensor() separately.',
          'Sensor rev v2 shifts a 12-bit field or changes endianness → one side updates, the other silently breaks.',
          'Simulator sends packets that only its own buggy parser accepts.'
        ],
        badCode: `// Freestyled: offsets duplicated in two places\nuint16_t parse_id(const uint8_t* b) { return (b[12]<<8)|b[13]; }\nvoid craft_id(uint8_t* b, uint16_t v) { b[14]=v>>8; b[15]=v; } // drift!`,
        goodTitle: 'nanom: Single Source of Truth',
        goodPoints: [
          'One NANOM_DESCRIBE struct (or desc.jsonl) drives parsing, crafting, in-place patching, and Arrow schema.',
          'Guaranteed inverse: strct(emit(x)) == x and emit(strct(b)) == b.',
          'Rev v1 → v2 is a single localized edit with compile-time field checks.'
        ],
        goodCode: `struct sensor_hdr { nm::be<u16> msg_id; nm::ubits<12> seq; nm::ubits<4> flags; };\nNANOM_DESCRIBE(sensor_hdr, msg_id, seq, flags);\n// Same struct: nm::strct<sensor_hdr>() AND nm::craft::framed_by(hdr)`
      },
      {
        label: 'Memory Safety & UB',
        badTitle: 'AI Freestyling: Classic C++ Binary UB',
        badPoints: [
          'LLMs frequently emit reinterpret_cast<const Hdr*>(buf) → strict-aliasing & unaligned-load UB.',
          'Forgot bounds check on truncated packet or hostile TLV length → OOB read or OOM allocation.',
          'Silent truncation when writing a 13-bit value into a 12-bit bitfield.'
        ],
        badCode: `// Freestyled: UB + OOB on truncated frame\nauto* hdr = reinterpret_cast<const PacketHdr*>(buf); // UB!\nstd::vector<uint8_t> v(hdr->tlv_len); // hostile len -> OOM`,
        goodTitle: 'nanom: Structural Memory Safety',
        goodPoints: [
          'overlay<T>() decodes via byte assembly + std::bit_cast — zero reinterpret_cast UB.',
          'Every combinator bounds-checks; count_fits guards hostile lengths; span_sink refuses overflow.',
          'emit/craft refuse out-of-range bitfields; -DNANOM_STRICT=1 enforces lifetime safety at zero ns cost.'
        ],
        goodCode: `auto v = nm::overlay<vlan_hdr>()(in);        // bounds-checked, bit_cast\n// Out-of-range write refused, nothing written:\nassert(!nm::overlay_mut<vlan_hdr>(buf)->set<"vid">(4096));`
      },
      {
        label: 'Bit Packing & Endianness',
        badTitle: 'AI Freestyling: Motorola / Intel Bit Hell',
        badPoints: [
          'AUTOSAR/DBC Motorola "sawtooth" start-bit numbering is the #1 bug in hand-written CAN/PDU code.',
          'Mixing BE network headers with LE sensor payloads leads to subtle byte-swap mistakes.',
          'Signed two\'s-complement sign-extension on 10-bit or 12-bit signals is routinely botched.'
        ],
        badCode: `// Freestyled: off-by-one shift on 12-bit signed Motorola signal\nint16_t accel = ((buf[12] & 0x0F) << 8) | buf[13]; // forgot sign-ext!`,
        goodTitle: 'nanom: Verified Bit & Signal Packing',
        goodPoints: [
          'be<T>, le<T>, ubits<N>, ibits<N> encode wire order in the type system; mixing BE/LE in one struct is safe.',
          'nanom::layout supports DBC Intel + Motorola (MSB & LSB start bits), factor/offset, mux, update bits.',
          'Verified byte-for-byte against cantools on 4,000+ random signals & 60 random CAN-FD messages.'
        ],
        goodCode: `{"raw_file":"VehDyn","scalar_name":"Accel","bit_offset":103,\n "bit_width":12,"byte_order":"motorola","signed":true,"factor":0.01}`
      },
      {
        label: 'Checksums, Lengths & E2E',
        badTitle: 'AI Freestyling: Broken CRCs & Framing',
        badPoints: [
          'Computing IPv4/UDP pseudo-header checksums and nested header lengths requires temporary buffers or fragile offset math.',
          'AUTOSAR E2E (P01..P11) has subtle DataID modes, excluded CRC bytes, and counter wrap rules (0..14 vs 0..15).'
        ],
        badCode: `// Freestyled: forgot UDP pseudo-header & 0 -> 0xFFFF rule\nudp->checksum = ~ones_complement_sum(udp_bytes, len); // wrong!`,
        goodTitle: 'nanom: Computed Fields & Verified E2E',
        goodPoints: [
          'craft::framed_by() reserves header slots in span_sink and back-patches lengths & checksums with zero temp allocations.',
          'checksum.hpp: RFC 1071/1624 + 7 AUTOSAR CRCs (slicing-by-8, constexpr, ~2 GB/s).',
          'e2e::protector / checker (P01..P11) verified byte-for-byte against autosar-e2e.'
        ],
        goodCode: `auto frame = nc::put_bytes(payload) | nc::framed_by(sip)\n  | nc::framed_by(udp, udp_v4_ctx{{}, src, dst}) | nc::framed_by(ip);\ne2e::protector tx({.prof = e2e::profile::p05, .data_id = 0x1234});`
      }
    ];
    let activeFail = 0;

    function renderFails() {
      document.getElementById('fail-tabs').innerHTML = failModes.map((m, i) =>
        `<button onclick="activeFail=${i}; renderFails();" class="tab-btn ${i===activeFail?'active':''}">${m.label}</button>`
      ).join('');
      const m = failModes[activeFail];
      document.getElementById('fail-content').innerHTML = `
        <div class="subcard border-err">
          <div style="font-weight:700; color:var(--error-text); margin-bottom:10px;">✕ ${m.badTitle}</div>
          <ul class="ul-clean" style="margin-bottom:12px;">${m.badPoints.map(p=>`<li><span>•</span><span>${p}</span></li>`).join('')}</ul>
          <pre style="color:var(--code-bad);">${escapeHtml(m.badCode)}</pre>
        </div>
        <div class="subcard border-ok">
          <div style="font-weight:700; color:var(--success-text); margin-bottom:10px;">✓ ${m.goodTitle}</div>
          <ul class="ul-clean" style="margin-bottom:12px;">${m.goodPoints.map(p=>`<li><span>•</span><span>${p}</span></li>`).join('')}</ul>
          <pre style="color:var(--code-good);">${escapeHtml(m.goodCode)}</pre>
        </div>
      `;
    }

    // ===================== SLIDE 3: ARCHITECTURE =====================
    const archStages = [
      {
        num: '01', title: 'Spec Ingestion', owner: 'Your AI Agent / Extractor', badge: 'External to nanom', color: 'var(--accent-text)',
        summary: 'Reads NIP, ARXML, DBC, or vendor PDFs/ICDs and emits declarative protocol models.',
        owns: [
          'Parses ARXML / NIP XML or unstructured vendor PDF tables',
          'For signal-based PDUs (CAN/CAN-FD/I-PDU): emits desc.jsonl + enums.json (no C++ recompile needed)',
          'For header-framed protocols (Eth/SOME-IP/UART/SPI): emits NANOM_DESCRIBE structs + computed<T> + craft pipeline'
        ],
        notOwns: 'Never writes manual bit-shifts, pointer casts, CRC loops, or Arrow buffer plumbing.'
      },
      {
        num: '02', title: 'Wire Codec & E2E', owner: 'nanom (Header-Only C++23)', badge: 'Core nanom Layer', color: 'var(--primary-text)',
        summary: 'Pure bytes-in / bytes-out substrate: parse, craft, patch in-place, verify, and protect.',
        owns: [
          'Parsing: nom combinators, streaming incomplete, strct<T>, zero-copy overlay<T>, nanom_shark L2–L4 + defrag',
          'Crafting: craft::framed_by (zero-temp back-patch), overlay_mut + RFC 1624 incremental checksums',
          'AUTOSAR Signals & E2E: layout::plan (Intel/Motorola, mux, scaling, update bits) + E2E P01–P11 + 7 CRCs'
        ],
        notOwns: 'Zero sockets, zero timers, zero XML parsers, zero third-party dependencies.'
      },
      {
        num: '03', title: 'Timed Sim & Bus I/O', owner: 'Your Simulation Harness', badge: 'External to nanom', color: 'var(--warning-text)',
        summary: 'Owns clock pacing, scheduling, fault injection scenarios, and physical/virtual medium TX/RX.',
        owns: [
          'Timed sending: timerfd / epoll / SO_TXTIME / PTP-synchronized transmit loops',
          'Medium drivers: AF_PACKET / UDP sockets (Eth), SocketCAN (CAN/FD), termios (UART), spidev (SPI)',
          'Passes a fixed stack/ring buffer as nm::span_sink to nanom, then transmits sink.written()'
        ],
        notOwns: 'Does not re-implement protocol framing, endianness, or checksums.'
      },
      {
        num: '04', title: 'Analytics & Sign-Off', owner: 'nanoarrow / Polars / Lance', badge: 'Direct nanom Export', color: 'var(--success-text)',
        summary: 'Zero-copy columnar output for automated verification, golden-capture diffing, and data lakes.',
        owns: [
          'soa<T> accumulates parsed headers into 64-byte-aligned Arrow-ready chunks (no transpose)',
          'layout::export_arrow exports nullable physical + raw signal columns & dictionary-encoded enums',
          'Zero-copy Arrow PyCapsule into Python (Polars / PyArrow / DuckDB) — 35–90× faster than Python parsers'
        ],
        notOwns: 'No custom CSV/JSON glue code or per-packet Python loops.'
      }
    ];
    let activeArch = 1;

    function renderArch() {
      document.getElementById('arch-stages').innerHTML = archStages.map((st, i) => `
        <button onclick="activeArch=${i}; renderArch();" class="subcard ${i===activeArch?'border-pri':''}" style="text-align:left; cursor:pointer;">
          <div class="flex-between" style="font-size:11px; margin-bottom:6px;">
            <span class="mono" style="font-weight:700; color:${st.color};">STAGE ${st.num}</span>
            <span style="color:var(--muted);">${st.badge}</span>
          </div>
          <div style="font-weight:700; color:var(--fg-strong); font-size:14px;">${st.title}</div>
          <div style="font-size:12px; color:var(--muted); margin-top:2px;">${st.owner}</div>
        </button>
      `).join('');

      const s = archStages[activeArch];
      document.getElementById('arch-detail').innerHTML = `
        <div class="flex-between" style="padding-bottom:10px; border-bottom:1px solid var(--border); margin-bottom:12px;">
          <div>
            <span class="mono" style="font-weight:700; color:${s.color}; margin-right:8px;">STAGE ${s.num}</span>
            <strong style="color:var(--fg-strong); font-size:15px;">${s.title}</strong>
            <span style="color:var(--muted); font-size:12px; margin-left:6px;">(${s.owner})</span>
          </div>
          <span class="badge">${s.badge}</span>
        </div>
        <p style="margin:0 0 14px; color:var(--muted); font-size:13px;">${s.summary}</p>
        <div class="grid grid-3" style="font-size:12.5px;">
          <div class="col-span-2">
            <strong style="color:var(--fg-strong); display:block; margin-bottom:6px;">Responsibilities</strong>
            <ul class="ul-clean">${s.owns.map(o=>`<li><span>•</span><span>${o}</span></li>`).join('')}</ul>
          </div>
          <div class="card" style="padding:12px; border-radius:10px;">
            <strong style="color:var(--fg-strong); display:block; margin-bottom:6px;">Explicit Non-Goal</strong>
            <div style="color:var(--muted);">${s.notOwns}</div>
          </div>
        </div>
      `;
    }

    // ===================== SLIDE 4: MEDIUMS =====================
    const mediums = [
      {
        label: 'Automotive Ethernet', fit: 'First-Class · Production Ready',
        highlights: [
          'Eth II, 802.1Q VLAN, IPv4/IPv6 (+ defrag), UDP/TCP, SOME/IP (+ SD), gPTP, LLDP already in repo.',
          'Inside-out framing with zero-temp-vector back-patching of lengths & pseudo-header checksums.',
          'Template + overlay_mut + RFC 1624 incremental checksum = 7 ns/frame (6–7 GB/s simulation rate).',
          'Note: SOME/IP-TP segmentation reassembly is caller-side.'
        ],
        code: `// Craft Eth / VLAN / IPv4 / UDP / SOME-IP inside-out (examples/craft_frame.cpp)
auto frame = nc::put_bytes(payload)
           | nc::framed_by(someip)
           | nc::framed_by(udp, udp_v4_ctx{{}, src_ip, dst_ip})
           | nc::framed_by(ip)
           | nc::framed_by(vlan)
           | nc::framed_by(eth);

nm::span_sink sink{tx_buf};          // fixed buffer, overflow = error
auto n = nc::write(frame, sink);     // lengths + checksums back-patched

// High-rate sim loop: patch session_id & IPv4 ident in 7 ns
ipm->set<"ident">(id + 1);
ipm->set<"checksum">(nm::inet::update16(old_csum, id, id + 1));`
      },
      {
        label: 'CAN / CAN-FD (AUTOSAR)', fit: 'First-Class · Zero-Recompile PDUs',
        highlights: [
          'nanom::layout loads signal maps from JSON Lines at runtime — new sensor rev = new JSONL, no recompile.',
          'Intel & Motorola (sawtooth MSB/LSB) bit packing, signed/unsigned, factor/offset, min/max, mux, update bits.',
          'AUTOSAR E2E profiles P01, P02, P04, P05, P06, P07, P11 verified byte-for-byte against cantools + autosar-e2e.',
          'Exports nullable physical + raw Arrow columns directly.'
        ],
        code: `// Compile PDU plan once from JSONL (examples/layout_encode_e2e.cpp)
auto vd = lay::plan::compile(*desc, "VehicleDynamics").value();
auto Speed = *vd.find("Speed"), Torque = *vd.find("Torque");

// Atomic physical encode (validates min/max, mux, rounding first)
vd.encode({{Mux, 1, /*raw=*/true}, {Speed, 88.5}, {Torque, -12.3}}, pdu);

// AUTOSAR E2E Profile 05 protect (CRC16 + rolling counter)
e2e::protector tx({.prof = e2e::profile::p05, .data_id = 0x1234});
tx.protect(pdu);

// Receiver: verify E2E -> decode to nullable Arrow columns
assert(rx.check(pdu) == e2e::status::ok);
lay::export_arrow(lay::decode(vd, stream, {.physical = true}).value(), &s, &a);`
      },
      {
        label: 'UART / Serial Streams', fit: 'Strong Fit · Streaming Built-In',
        highlights: [
          'nm::streaming + errk::incomplete(needed) handles arbitrary chunked serial reads cleanly.',
          'tag() / take_until() for sync preambles; length_data() for variable payloads; checksum.hpp for CRC8/16/32.',
          'Note: COBS / SLIP / HDLC byte-stuffing is not pre-packaged (~20 lines to add as a helper).'
        ],
        code: `// Incremental UART sensor frame parser (handles partial serial reads)
struct uart_hdr { std::array<u8, 2> sync; u8 msg_id; nm::le<u16> len; };
NANOM_DESCRIBE(uart_hdr, sync, msg_id, len);

auto frame_p = nm::flat_map(
  nm::verify(nm::strct<uart_hdr>(), [](auto& h) { return h.sync == sync_magic; }),
  [](uart_hdr h) {
    return nm::seq(nm::value(h), nm::take(h.len), nm::le_u16); // payload + CRC16
  });

auto r = frame_p(nm::streaming(nm::from(ring_buf, have_bytes)));
if (!r && r.error().kind == nm::errk::incomplete)
  read_more_from_uart(r.error().needed); // bounded, deterministic`
      },
      {
        label: 'SPI / Register Frames', fit: 'Strong Fit · Packed Bitfields',
        highlights: [
          'ubits<N> / ibits<N> handle odd ADC/register widths (10b, 12b, 14b, 24b) in MSB0 or LSB0 order.',
          'to_bytes_exact() crafts fixed register commands at compile time (constexpr, zero overhead).',
          'overlay<T>() reads MISO response registers zero-copy without UB.'
        ],
        code: `// SPI IMU / ADC 24-bit command & response (fixed bit-packed struct)
struct spi_adc_sample {
  nm::ubits<1>  valid;
  nm::ubits<3>  channel;
  nm::ibits<12> raw_adc;   // signed 12-bit, sign-extended automatically
  u8            crc8;
};
NANOM_DESCRIBE(spi_adc_sample, valid, channel, raw_adc, crc8);

// Craft command into exact 3-byte SPI TX buffer (constexpr-capable)
auto tx = nm::to_bytes(spi_adc_sample{1, 2, -512, 0});

// Zero-copy decode MISO response
auto rx = nm::overlay<spi_adc_sample>()(nm::from(miso_buf));
int adc_val = rx->value.get<"raw_adc">();`
      }
    ];
    let activeMedium = 0;

    function renderMediums() {
      document.getElementById('medium-tabs').innerHTML = mediums.map((m, i) =>
        `<button onclick="activeMedium=${i}; renderMediums();" class="tab-btn ${i===activeMedium?'active':''}">${m.label}</button>`
      ).join('');
      const m = mediums[activeMedium];
      document.getElementById('medium-panel').innerHTML = `
        <div class="subcard">
          <div class="badge badge-ok" style="margin-bottom:12px;">${m.fit}</div>
          <ul class="ul-clean">${m.highlights.map(h=>`<li><span>•</span><span>${h}</span></li>`).join('')}</ul>
        </div>
        <pre>${escapeHtml(m.code)}</pre>
      `;
    }

    // ===================== SLIDE 5: LIVE SANDBOX =====================
    function inetChecksum(bytes) {
      let sum = 0;
      for (let i = 0; i < bytes.length; i += 2) {
        sum += (bytes[i] << 8) | ((i + 1 < bytes.length) ? bytes[i + 1] : 0);
      }
      while (sum > 0xffff) sum = (sum & 0xffff) + (sum >>> 16);
      return (~sum) & 0xffff;
    }
    function parseHexBytes(str) {
      const clean = str.replace(/[^0-9a-fA-F]/g, '');
      const out = [];
      for (let i = 0; i + 1 < clean.length; i += 2) out.push(parseInt(clean.slice(i, i + 2), 16));
      return out;
    }
    function hex2(n) { return (n & 0xff).toString(16).padStart(2, '0'); }
    function hex4(n) { return (n & 0xffff).toString(16).padStart(4, '0'); }

    function stepSession() {
      const idEl = document.getElementById('sb-ident');
      const sEl = document.getElementById('sb-sess');
      idEl.value = hex4(((parseInt(idEl.value || '0', 16) || 0) + 1) & 0xffff);
      sEl.value = ((parseInt(sEl.value || '0', 10) || 0) + 1) & 0xffff;
      renderSandbox();
    }
    function resetSandbox() {
      document.getElementById('sb-vid').value = 100;
      document.getElementById('sb-ident').value = '1c46';
      document.getElementById('sb-srv').value = '1234';
      document.getElementById('sb-sess').value = 1;
      document.getElementById('sb-pay').value = 'deadbeef0102030405';
      document.getElementById('sb-corrupt').checked = false;
      renderSandbox();
    }
    function renderSandbox() {
      const vid = parseInt(document.getElementById('sb-vid').value, 10);
      const ident = parseInt(document.getElementById('sb-ident').value || '0', 16) & 0xffff;
      const srv = parseInt(document.getElementById('sb-srv').value || '0', 16) & 0xffff;
      const sess = parseInt(document.getElementById('sb-sess').value || '0', 10) & 0xffff;
      const payload = parseHexBytes(document.getElementById('sb-pay').value);
      const corrupt = document.getElementById('sb-corrupt').checked;
      const statusEl = document.getElementById('sb-status');

      if (isNaN(vid) || vid < 0 || vid > 4095) {
        statusEl.style.background = 'var(--error-soft)';
        statusEl.style.borderColor = 'var(--error)';
        statusEl.style.color = 'var(--error-text)';
        statusEl.innerHTML = `✕ encode_error: vlan_hdr.vid = ${vid} exceeds ubits&lt;12&gt; max (4095). Nothing written to span_sink!`;
        return;
      }

      const eth = [0x02,0x00,0x00,0x00,0x00,0x02, 0x02,0x00,0x00,0x00,0x00,0x01, 0x81,0x00];
      const tci = (3 << 13) | (vid & 0xfff);
      const vlan = [(tci >> 8) & 0xff, tci & 0xff, 0x08, 0x00];
      const someipLen = 8 + payload.length;
      const someip = [
        (srv >> 8) & 0xff, srv & 0xff, 0x80, 0x01,
        (someipLen >>> 24) & 0xff, (someipLen >>> 16) & 0xff, (someipLen >>> 8) & 0xff, someipLen & 0xff,
        0x00, 0x01, (sess >> 8) & 0xff, sess & 0xff, 0x01, 0x01, 0x02, 0x00
      ];
      const udpLen = 8 + 16 + payload.length;
      const udp = [0x77, 0x25, 0x77, 0x2d, (udpLen >> 8) & 0xff, udpLen & 0xff, 0x00, 0x00];
      const pseudo = [10, 0, 0, 1, 10, 0, 0, 2, 0, 17, (udpLen >> 8) & 0xff, udpLen & 0xff];
      let udpCsum = inetChecksum([...pseudo, ...udp, ...someip, ...payload]);
      if (udpCsum === 0) udpCsum = 0xffff;
      udp[6] = (udpCsum >> 8) & 0xff; udp[7] = udpCsum & 0xff;

      const ipLen = 20 + udpLen;
      const ip = [
        0x45, 0x00, (ipLen >> 8) & 0xff, ipLen & 0xff,
        (ident >> 8) & 0xff, ident & 0xff, 0x40, 0x00,
        0x40, 0x11, 0x00, 0x00, 10, 0, 0, 1, 10, 0, 0, 2
      ];
      const ipCsum = inetChecksum(ip);
      ip[10] = (ipCsum >> 8) & 0xff; ip[11] = ipCsum & 0xff;

      const wirePay = [...payload];
      if (corrupt && wirePay.length > 0) wirePay[0] ^= 0x01;
      const udpOk = inetChecksum([...pseudo, ...udp, ...someip, ...wirePay]) === 0;

      if (udpOk) {
        statusEl.style.background = 'var(--success-soft)';
        statusEl.style.borderColor = 'var(--success)';
        statusEl.style.color = 'var(--success-text)';
        statusEl.innerHTML = `✓ craft::write() OK (${14+4+ipLen} B) · IPv4 total_len=${ipLen}, csum=0x${hex4(ipCsum)} · UDP len=${udpLen}, csum=0x${hex4(udpCsum)} · SOME/IP len=${someipLen} · verify_computed&lt;T&gt;() = PASS`;
      } else {
        statusEl.style.background = 'var(--error-soft)';
        statusEl.style.borderColor = 'var(--error)';
        statusEl.style.color = 'var(--error-text)';
        statusEl.innerHTML = `✕ verify_computed&lt;udp_hdr&gt;() = FAIL! Flipped bit in payload[0] broke UDP pseudo-header checksum (expected 0x${hex4(udpCsum)}).`;
      }

      document.getElementById('sb-len').textContent = 14 + 4 + ipLen;
      const segs = [
        { cls: 'hex-eth', bytes: eth }, { cls: 'hex-vlan', bytes: vlan },
        { cls: 'hex-ip', bytes: ip }, { cls: 'hex-udp', bytes: udp },
        { cls: 'hex-sip', bytes: someip }, { cls: 'hex-pay', bytes: wirePay, isPay: true }
      ];
      let html = '';
      segs.forEach(seg => seg.bytes.forEach((b, idx) => {
        const cls = (seg.isPay && corrupt && idx === 0) ? 'hex-corrupt' : seg.cls;
        html += `<span class="hex-byte ${cls}">${hex2(b)}</span>`;
      }));
      document.getElementById('sb-hex').innerHTML = html;
    }

    // ===================== SLIDE 6: BENCHMARKS =====================
    const benchData = {
      craft: {
        unit: 'ns / frame (lower is better)',
        note: 'Measured in bench/craft_bench.cpp: 94-byte Eth + 802.1Q + IPv4 + UDP + SOME/IP notification (2M frames, best of 5, byte-identical verified via FNV hash). Template + RFC 1624 + pcap header writes at 6–7 GB/s.',
        rows: [
          { label: 'Template copy + RFC 1624 incremental csum', val: 7, max: 150, color: 'var(--success)', tag: '7 ns · Fastest sim loop' },
          { label: 'Template copy + full IPv4 csum', val: 11, max: 150, color: 'var(--success)', tag: '11 ns' },
          { label: 'Template + overlay_mut + recompute()', val: 16, max: 150, color: 'var(--primary)', tag: '11–21 ns' },
          { label: 'Template + patch + pcap record hdr', val: 17, max: 150, color: 'var(--primary)', tag: '16–18 ns (6–7 GB/s)' },
          { label: 'emit<> per layer (full field build)', val: 29, max: 150, color: 'var(--warning)', tag: '25–33 ns' },
          { label: 'nanom::craft combinators (×5 layers)', val: 142, max: 150, color: 'var(--accent)', tag: '138–147 ns · Max ergonomics' }
        ]
      },
      parse: {
        unit: 'ns / packet (lower is better)',
        note: 'Streaming pcapng (docs/BENCH_RUST_NOM.md): equal work (EPB + all option TLVs, byte-identical). Automotive Eth (docs/PERF_NETWORK.md): 1.05M pkts (VLAN, IPv4/6, SOME/IP, SD, fragments) decoded into 25 Arrow-ready SoA tables.',
        rows: [
          { label: 'nanom streaming pcapng (full safety on)', val: 82, max: 270, color: 'var(--success)', tag: '82 ns (~18 GiB/s)' },
          { label: 'Rust nom streaming pcapng (hand-written)', val: 83, max: 270, color: 'var(--primary)', tag: '83 ns (Parity)' },
          { label: 'Rust pcap-parser crate (allocates opts)', val: 138, max: 270, color: 'var(--muted)', tag: '138 ns' },
          { label: 'nanom_shark projected (packets + SOME/IP)', val: 175, max: 270, color: 'var(--warning)', tag: '~175 ns' },
          { label: 'nanom_shark full decode (25 SoA tables)', val: 258, max: 270, color: 'var(--accent)', tag: '250–265 ns (0.19 alloc/pkt)' }
        ]
      },
      pdu: {
        unit: 'ns / signal (lower is better)',
        note: 'Measured in docs/LAYOUT.md on a 64-byte CAN-FD PDU. Atomic encode() validates min/max, rounding, and multiplexor selection for every signal before writing a single bit.',
        rows: [
          { label: 'plan.set_bits_unchecked (raw masked)', val: 4.8, max: 25, color: 'var(--success)', tag: '4.8 ns / signal' },
          { label: 'plan.set (physical + min/max + round)', val: 11.9, max: 25, color: 'var(--primary)', tag: '11.9 ns / signal' },
          { label: 'plan.encode (atomic multi-signal + mux)', val: 22.9, max: 25, color: 'var(--warning)', tag: '22.9 ns / signal' }
        ]
      }
    };
    function renderBench(key) {
      ['craft','parse','pdu'].forEach(k => document.getElementById(`bm-btn-${k}`).classList.toggle('active', k === key));
      const d = benchData[key];
      document.getElementById('bm-chart').innerHTML =
        `<div class="mono" style="font-size:12px; color:var(--muted);">${d.unit}</div>` +
        d.rows.map(r => {
          const pct = Math.max(4, Math.round((r.val / r.max) * 100));
          return `<div>
            <div class="flex-between" style="font-size:12.5px; margin-bottom:4px;">
              <strong style="color:var(--fg-strong);">${r.label}</strong>
              <span class="mono" style="color:var(--muted);">${r.tag}</span>
            </div>
            <div class="bar-track"><div class="bar-fill" style="width:${pct}%; background:${r.color};"></div></div>
          </div>`;
        }).join('');
      document.getElementById('bm-note').textContent = d.note;
    }

    // ===================== SLIDE 8: VS SCAPY & RUST NOM =====================
    const vsModes = [
      {
        label: 'vs. Python Scapy (Low-Rate / Prototyping)',
        verdict: 'If you truly only ever run 10 Hz Python bench scripts, Scapy (+ cantools) wins on REPL speed. nanom wins the moment you hit real sensor rates, large captures, or C++ HIL.',
        theirWins: [
          'Zero compile step: edit Python, run sendp() / sniff() / .show() in 0.2s.',
          'Built-in L2–L7 socket I/O and automotive contrib layers (SOME/IP, UDS, DoIP, ISOTP).',
          'Massive LLM familiarity for quick one-off scripts.'
        ],
        nanomWins: [
          'Eliminates the Two-Stack Tax: one definition serves Python Arrow analytics (35–90× faster than dpkt/python-pcapng), high-rate Ethernet sims (6–7 GB/s), and real-time C++.',
          'One unified substrate vs. gluing 5 Python libs (scapy + cantools + autosar-e2e + pyserial + pyarrow).',
          'Blocks AI typos & silent bitfield truncation (Scapy silently accepts pkt.sesison_id = 2 as a dynamic attribute!).',
          'AUTOSAR signal PDUs (desc.jsonl) also need zero recompilation.'
        ],
        rows: [
          ['Iteration / REPL', 'Instant (Python)', 'Compile for headers; instant JSONL for PDUs'],
          ['High-rate Eth / LiDAR / PCAP', 'Collapses (>100× slower)', '7 ns craft · 82 ns parse · zero-copy Arrow'],
          ['AI Typo / Overflow Protection', 'Permissive (silent bugs)', 'Compile-time field checks + encode_error'],
          ['AUTOSAR Signals + E2E + Arrow', 'Glue 4–5 separate packages', 'Built-in, oracle-verified vs cantools/autosar-e2e']
        ]
      },
      {
        label: 'vs. Rust nom + Siblings (Real-Time Vibecoding)',
        verdict: 'Rust has native borrow-checked lifetimes and great compiler diagnostics, but lacks a single cohesive automotive/Arrow codec — and introduces an FFI/Cargo boundary into C++ stacks.',
        theirWins: [
          'Borrow checker proves zero-copy slice lifetimes natively at compile time.',
          'rustc compiler diagnostics are generally cleaner for vibecoding LLMs than deep C++23 template errors.'
        ],
        nanomWins: [
          'Cohesive 1-lib stack vs. stitching 5 Rust crates: nom (parse-only, MSB0-only bits) + cookie-factory (doesn\'t share structs!) + deku/binrw (no 7 ns overlay_mut, no E2E, no runtime JSONL PDUs) + can-dbc + arrow-rs.',
          'Zero-FFI drop-in for C++ real-time / ROS 2 / AUTOSAR Adaptive / CUDA / nanoarrow pipelines (header-only, 0 deps, no Cargo in CMake).',
          'Proven speed parity with stable Rust nom (~82 vs ~83 ns/pkt streaming pcapng; ~parity on nm::dyn vs Rc<dyn Fn>).',
          'Transfers LLMs\' Rust nom knowledge without fighting \'a lifetime annotations across FFI.'
        ],
        rows: [
          ['Shared Parse + Craft + Patch', 'Split across nom / cookie-factory / deku', 'One NANOM_DESCRIBE struct + overlay_mut (7 ns)'],
          ['Bit-field Orders & Runtime PDUs', 'nom::bits is MSB0-only; no JSONL PDU', 'MSB0 + LSB0 + Motorola/Intel JSONL + E2E P01–P11'],
          ['C++ / HIL / nanoarrow Integration', 'Cargo + cxx/bindgen FFI glue', 'Header-only C++23, zero deps, direct Arrow C Data'],
          ['Speed (equal-work pcapng)', '~83 ns/pkt (Rust nom)', '~82 ns/pkt (nanom full safety — parity)']
        ]
      }
    ];
    let activeVs = 0;

    function renderVs() {
      document.getElementById('vs-tabs').innerHTML = vsModes.map((v, i) =>
        `<button onclick="activeVs=${i}; renderVs();" class="tab-btn ${i===activeVs?'active':''}">${v.label}</button>`
      ).join('');
      const v = vsModes[activeVs];
      document.getElementById('vs-panel').innerHTML = `
        <div class="subcard border-pri" style="margin-bottom:14px; font-size:13px;">
          <strong style="color:var(--primary-text);">Honest Bottom Line:</strong>
          <span style="color:var(--fg-strong);"> ${v.verdict}</span>
        </div>
        <div class="grid grid-2" style="margin-bottom:14px;">
          <div class="subcard border-warn">
            <div style="font-weight:700; color:var(--warning-text); margin-bottom:8px;">Where the Alternative Genuinely Wins</div>
            <ul class="ul-clean">${v.theirWins.map(w=>`<li><span style="color:var(--warning-text);">•</span><span>${w}</span></li>`).join('')}</ul>
          </div>
          <div class="subcard border-ok">
            <div style="font-weight:700; color:var(--success-text); margin-bottom:8px;">Where nanom Wins</div>
            <ul class="ul-clean">${v.nanomWins.map(w=>`<li><span style="color:var(--success-text);">•</span><span>${w}</span></li>`).join('')}</ul>
          </div>
        </div>
        <div class="subcard" style="padding:0; overflow-x:auto;">
          <table class="cmp">
            <thead><tr><th>Dimension</th><th>${activeVs===0?'Python Scapy':'Rust nom + Siblings'}</th><th>nanom</th></tr></thead>
            <tbody>${v.rows.map(r=>`<tr><td style="color:var(--fg-strong); font-weight:600;">${r[0]}</td><td>${r[1]}</td><td style="color:var(--fg);">${r[2]}</td></tr>`).join('')}</tbody>
          </table>
        </div>
      `;
    }

    // Init
    buildNav();
    updateSlideUI();
    renderFails();
    renderArch();
    renderMediums();
    renderSandbox();
    renderBench('craft');
    renderVs();
  </script>
</body>
</html>
EOF_HTML

# Stamp local git mirror commit SHA and build date (works on both GNU and BSD sed)
TMP_FILE="${OUT_FILE}.tmp"
sed -e "s|__GIT_SHA__|${GIT_SHA}|g" -e "s|__GIT_DATE__|${GIT_DATE}|g" "${OUT_FILE}" > "${TMP_FILE}"
mv "${TMP_FILE}" "${OUT_FILE}"

echo "Built air-gapped pitch deck: ${OUT_FILE} (git ${GIT_SHA}, zero external URLs)"
