#include "longene/gui.hpp"

#include "longene/broker.hpp"
#include "longene/classify.hpp"
#include "longene/installer.hpp"
#include "longene/irp.hpp"
#include "longene/service_shim.hpp"
#include "longene/software_dongle.hpp"
#include "longene/store.hpp"
#include "longene/synthetic.hpp"
#include "longene/tiers.hpp"
#include "longene/usb.hpp"
#include "longene/version.hpp"
#include "longene/wine_installer.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <sstream>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace longene {
namespace {

bool path_exists(const char* p) { return ::access(p, F_OK) == 0; }

bool cmd_on_path(const char* prog) {
    const char* path = std::getenv("PATH");
    if (!path) return false;
    std::string p(path);
    size_t start = 0;
    while (start <= p.size()) {
        size_t colon = p.find(':', start);
        std::string dir =
            p.substr(start, colon == std::string::npos ? std::string::npos
                                                       : colon - start);
        if (!dir.empty()) {
            fs::path cand = fs::path(dir) / prog;
            if (::access(cand.c_str(), X_OK) == 0) return true;
        }
        if (colon == std::string::npos) break;
        start = colon + 1;
    }
    return false;
}

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    return out;
}

std::string url_decode(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
            char hex[3] = {s[i + 1], s[i + 2], 0};
            char* end = nullptr;
            long v = std::strtol(hex, &end, 16);
            if (end == hex + 2) {
                out += static_cast<char>(v);
                i += 2;
                continue;
            }
        } else if (s[i] == '+') {
            out += ' ';
            continue;
        }
        out += s[i];
    }
    return out;
}

std::string query_param(const std::string& query, const std::string& key) {
    std::string needle = key + "=";
    size_t pos = 0;
    while (pos < query.size()) {
        size_t amp = query.find('&', pos);
        std::string part =
            query.substr(pos, amp == std::string::npos ? std::string::npos
                                                       : amp - pos);
        if (part.rfind(needle, 0) == 0)
            return url_decode(part.substr(needle.size()));
        if (amp == std::string::npos) break;
        pos = amp + 1;
    }
    return "";
}

std::string safe_basename(const std::string& name) {
    std::string base = fs::path(name).filename().string();
    std::string out;
    for (unsigned char c : base) {
        if (std::isalnum(c) || c == '.' || c == '-' || c == '_')
            out += static_cast<char>(c);
    }
    if (out.empty() || out == "." || out == "..") return "installer.bin";
    return out;
}

bool send_all(int fd, const void* buf, size_t len) {
    const auto* p = static_cast<const uint8_t*>(buf);
    while (len > 0) {
        ssize_t n = ::send(fd, p, len, MSG_NOSIGNAL);
        if (n <= 0) return false;
        p += n;
        len -= static_cast<size_t>(n);
    }
    return true;
}

void send_http(int fd, int status, const char* status_text,
               const char* content_type, const std::string& body) {
    std::ostringstream hdr;
    hdr << "HTTP/1.1 " << status << " " << status_text << "\r\n"
        << "Content-Type: " << content_type << "\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "Cache-Control: no-store\r\n"
        << "Connection: close\r\n\r\n";
    std::string h = hdr.str();
    send_all(fd, h.data(), h.size());
    if (!body.empty()) send_all(fd, body.data(), body.size());
}

// Tiny embedded 1-click beginner UI (pure HTML/CSS/JS, works 100% offline).
const char* kGuiHtml = R"HTML(<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Longene-ng — 1-Click Windows Dongle Helper</title>
<meta name="description" content="Run Windows USB dongles, software keys, and industrial hardware apps on Linux with one click.">
<style>
  :root {
    --bg: #f5f4f0;
    --surface: #ffffff;
    --surface-soft: #faf9f6;
    --border: #e5e2da;
    --border-strong: #d4d0c5;
    --ink: #1a1d1f;
    --muted: #5c636a;
    --accent: #0f766e;
    --accent-hover: #0d625b;
    --accent-soft: #eaf6f4;
    --ok: #15803d;
    --ok-soft: #ecfdf3;
    --warn: #b45309;
    --warn-soft: #fffbeb;
    --err: #b91c1c;
    --err-soft: #fef2f2;
    --shadow: 0 1px 2px rgba(24,26,31,0.05), 0 8px 24px rgba(24,26,31,0.04);
    --radius: 16px;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    background: var(--bg);
    color: var(--ink);
    font-family: "Inter", "Plus Jakarta Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }
  .shell {
    max-width: 960px;
    margin: 0 auto;
    padding: 28px 24px 56px;
  }
  header.topbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    margin-bottom: 28px;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 14px;
  }
  .brand-icon {
    width: 46px;
    height: 46px;
    border-radius: 13px;
    background: linear-gradient(145deg, #0f766e, #0e4f5c);
    display: grid;
    place-items: center;
    box-shadow: 0 4px 12px rgba(15,118,110,0.22);
    flex-shrink: 0;
  }
  .brand h1 {
    margin: 0;
    font-size: 21px;
    font-weight: 700;
    letter-spacing: -0.02em;
  }
  .brand p {
    margin: 2px 0 0;
    font-size: 13.5px;
    color: var(--muted);
  }
  .top-actions {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .status-chip {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 7px 13px;
    border-radius: 999px;
    font-size: 13px;
    font-weight: 600;
    background: var(--ok-soft);
    color: var(--ok);
    border: 1px solid #ccebd8;
  }
  .status-chip.warn {
    background: var(--warn-soft);
    color: var(--warn);
    border-color: #f6dfad;
  }
  .dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: currentColor;
  }
  .mode-btn {
    background: var(--surface);
    border: 1px solid var(--border);
    color: var(--muted);
    padding: 7px 13px;
    border-radius: 10px;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    transition: background .15s, color .15s, border-color .15s;
  }
  .mode-btn:hover {
    background: var(--surface-soft);
    color: var(--ink);
    border-color: var(--border-strong);
  }
  .hero-strip {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    box-shadow: var(--shadow);
    padding: 20px 24px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 16px;
    margin-bottom: 22px;
  }
  .checks {
    display: flex;
    flex-wrap: wrap;
    gap: 18px;
  }
  .check-item {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 13.5px;
    font-weight: 500;
  }
  .check-badge {
    width: 22px;
    height: 22px;
    border-radius: 50%;
    display: grid;
    place-items: center;
    font-size: 12px;
    font-weight: 700;
  }
  .check-badge.ok { background: var(--ok-soft); color: var(--ok); }
  .check-badge.no { background: var(--warn-soft); color: var(--warn); }
  .grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 20px;
  }
  @media (max-width: 780px) {
    .grid { grid-template-columns: 1fr; }
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    box-shadow: var(--shadow);
    padding: 24px;
    display: flex;
    flex-direction: column;
    gap: 16px;
  }
  .card.wide {
    grid-column: 1 / -1;
  }
  .step-label {
    font-size: 11.5px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--accent);
    margin-bottom: 4px;
  }
  .card h2 {
    margin: 0;
    font-size: 18px;
    font-weight: 700;
    letter-spacing: -0.015em;
  }
  .card-desc {
    margin: 0;
    font-size: 14px;
    color: var(--muted);
  }
  .btn-row {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
  }
  button.primary {
    background: var(--accent);
    color: #fff;
    border: none;
    border-radius: 11px;
    padding: 11px 18px;
    font-size: 14px;
    font-weight: 600;
    cursor: pointer;
    transition: background .15s, transform .08s;
  }
  button.primary:hover { background: var(--accent-hover); }
  button.primary:active { transform: translateY(1px); }
  button.secondary {
    background: var(--surface-soft);
    color: var(--ink);
    border: 1px solid var(--border-strong);
    border-radius: 11px;
    padding: 10px 16px;
    font-size: 13.5px;
    font-weight: 600;
    cursor: pointer;
    transition: background .15s, border-color .15s;
  }
  button.secondary:hover { background: #efede7; }
  button:disabled { opacity: 0.55; cursor: not-allowed; }
  .toggle-box {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 14px 16px;
    border-radius: 12px;
    background: var(--surface-soft);
    border: 1px solid var(--border);
  }
  .toggle-box strong { display: block; font-size: 14.5px; }
  .toggle-box span { font-size: 13px; color: var(--muted); }
  .switch {
    position: relative;
    width: 48px;
    height: 28px;
    border-radius: 999px;
    background: #cfd4d9;
    border: none;
    cursor: pointer;
    transition: background .2s;
    flex-shrink: 0;
  }
  .switch::after {
    content: "";
    position: absolute;
    top: 3px;
    left: 3px;
    width: 22px;
    height: 22px;
    border-radius: 50%;
    background: #fff;
    box-shadow: 0 1px 3px rgba(0,0,0,0.2);
    transition: transform .2s;
  }
  .switch.on { background: var(--accent); }
  .switch.on::after { transform: translateX(20px); }
  .dropzone {
    border: 1.5px dashed var(--border-strong);
    border-radius: 12px;
    background: var(--surface-soft);
    padding: 20px;
    text-align: center;
    cursor: pointer;
    transition: border-color .15s, background .15s;
  }
  .dropzone:hover, .dropzone.drag {
    border-color: var(--accent);
    background: var(--accent-soft);
  }
  .dropzone strong { display: block; font-size: 14px; margin-bottom: 4px; }
  .dropzone span { font-size: 12.5px; color: var(--muted); }
  .input-row {
    display: flex;
    gap: 10px;
  }
  input[type="text"] {
    flex: 1;
    min-width: 0;
    padding: 11px 14px;
    border-radius: 11px;
    border: 1px solid var(--border-strong);
    font-size: 14px;
    background: var(--surface);
    color: var(--ink);
  }
  input[type="text"]:focus {
    outline: 2px solid rgba(15,118,110,0.25);
    border-color: var(--accent);
  }
  .tabs {
    display: inline-flex;
    background: var(--surface-soft);
    border: 1px solid var(--border);
    border-radius: 11px;
    padding: 3px;
    width: fit-content;
  }
  .tab {
    border: none;
    background: transparent;
    padding: 7px 14px;
    border-radius: 8px;
    font-size: 13px;
    font-weight: 600;
    color: var(--muted);
    cursor: pointer;
  }
  .tab.active {
    background: var(--surface);
    color: var(--ink);
    box-shadow: 0 1px 2px rgba(0,0,0,0.06);
  }
  .list {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  #services-list {
    max-height: 248px;
    overflow-y: auto;
    padding-right: 4px;
  }
  .row-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 10px 13px;
    border-radius: 11px;
    background: var(--surface-soft);
    border: 1px solid var(--border);
  }
  .row-item .title { font-size: 14px; font-weight: 600; }
  .row-item .sub { font-size: 12.5px; color: var(--muted); }
  .pill {
    font-size: 12px;
    font-weight: 600;
    padding: 4px 10px;
    border-radius: 999px;
    background: #eceae3;
    color: var(--muted);
    white-space: nowrap;
  }
  .pill.live { background: var(--ok-soft); color: var(--ok); }
  .feedback {
    padding: 12px 14px;
    border-radius: 11px;
    font-size: 13.5px;
    background: var(--accent-soft);
    color: #0d4f49;
    border: 1px solid #c5e7e2;
    display: none;
    white-space: pre-line;
  }
  .feedback.show { display: block; }
  .feedback.err { background: var(--err-soft); color: var(--err); border-color: #f5c2c2; }
  .feedback.ok { background: var(--ok-soft); color: var(--ok); border-color: #c6ebd5; }
  .wine-banner {
    background: var(--warn-soft);
    border: 1px solid #f2d399;
    border-radius: var(--radius);
    box-shadow: var(--shadow);
    padding: 18px 22px;
    margin-bottom: 22px;
  }
  .wine-banner-body {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 14px;
  }
  .wine-banner strong {
    display: block;
    font-size: 15px;
    color: var(--ink);
  }
  .wine-banner p {
    margin: 3px 0 0;
    font-size: 13.5px;
    color: var(--muted);
  }
  .wine-adv-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 10px;
    padding: 10px 14px;
    border-radius: 11px;
    background: var(--surface-soft);
    border: 1px solid var(--border);
    font-size: 13px;
    color: var(--muted);
  }
  .adv-only { display: none; }
  body.advanced .adv-only { display: block; }
  body.advanced .wine-adv-row.adv-only { display: flex; }
  .muted-empty {
    font-size: 13.5px;
    color: var(--muted);
    padding: 12px 14px;
    background: var(--surface-soft);
    border-radius: 11px;
    border: 1px solid var(--border);
  }
  footer {
    margin-top: 26px;
    text-align: center;
    font-size: 12.5px;
    color: var(--muted);
  }
</style>
</head>
<body>
<div class="shell">
  <header class="topbar">
    <div class="brand">
      <div class="brand-icon" aria-hidden="true">
        <svg width="26" height="26" viewBox="0 0 128 128" fill="none">
          <rect x="42" y="18" width="44" height="26" rx="5" fill="#B9E6E2"/>
          <rect x="52" y="26" width="8" height="10" rx="2" fill="#0F766E"/>
          <rect x="68" y="26" width="8" height="10" rx="2" fill="#0F766E"/>
          <rect x="32" y="42" width="64" height="62" rx="16" fill="#FFFFFF"/>
          <circle cx="64" cy="69" r="9" fill="#0F766E"/>
          <rect x="60.5" y="74" width="7" height="15" rx="3.5" fill="#0F766E"/>
        </svg>
      </div>
      <div>
        <h1>Longene-ng</h1>
        <p>1-click Windows dongle &amp; hardware launcher for Linux</p>
      </div>
    </div>
    <div class="top-actions">
      <div id="overall-chip" class="status-chip"><span class="dot"></span><span id="overall-text">Checking...</span></div>
      <button id="btn-mode" class="mode-btn" type="button">Show Details</button>
    </div>
  </header>

  <section class="hero-strip" aria-label="Computer readiness">
    <div class="checks" id="checks-bar">
      <div class="check-item"><span class="check-badge ok" id="chk-wine">?</span><span>Windows Runner (Wine)</span></div>
      <div class="check-item"><span class="check-badge ok" id="chk-usb">?</span><span>USB Ports</span></div>
      <div class="check-item"><span class="check-badge ok" id="chk-dongle">?</span><span>Practice Dongle</span></div>
      <div class="check-item adv-only"><span class="check-badge ok" id="chk-vm">?</span><span>VM / VFIO Ready</span></div>
    </div>
    <button id="btn-refresh" class="secondary" type="button">Refresh Status</button>
  </section>

  <section id="wine-banner" class="wine-banner" style="display:none;" aria-label="Install Wine">
    <div class="wine-banner-body">
      <div>
        <strong id="wine-banner-title">Windows Runner (Wine) is not installed yet</strong>
        <p id="wine-banner-desc">Install Wine right here in one click so you can open Windows programs directly.</p>
      </div>
      <div class="btn-row">
        <button id="btn-install-wine" class="primary" type="button">Install Wine Now</button>
        <button id="btn-install-wine-portable" class="secondary" type="button">Portable (No Password)</button>
      </div>
    </div>
    <div id="wine-feedback" class="feedback" style="margin-top:12px;"></div>
  </section>

  <main class="grid">
    <!-- Step 1: Dongle / Practice Dongle -->
    <section class="card" id="card-dongle">
      <div>
        <div class="step-label">Step 1</div>
        <h2>Connect a Dongle (or Try Without One)</h2>
      </div>
      <p class="card-desc">No physical USB dongle handy? Turn on the built-in practice dongle with one click to verify everything works.</p>

      <div class="toggle-box">
        <div>
          <strong id="dongle-title">Practice Software Dongle</strong>
          <span id="dongle-sub">Off — click the switch to plug it in</span>
        </div>
        <button id="sw-dongle" class="switch" type="button" aria-label="Toggle practice software dongle" aria-pressed="false"></button>
      </div>

      <div class="btn-row">
        <button id="btn-test-dongle" class="primary" type="button">1-Click Quick Test</button>
        <button id="btn-run-demo" class="secondary" type="button">Step-by-Step Demo</button>
      </div>
      <div id="dongle-feedback" class="feedback"></div>

      <div id="usb-list" class="list"></div>
    </section>

    <!-- Step 2: Drivers OR Licence Services -->
    <section class="card" id="card-setup">
      <div>
        <div class="step-label">Step 2</div>
        <h2>Drivers &amp; Software-Key Services</h2>
      </div>
      <div class="tabs" role="tablist">
        <button id="tab-services" class="tab active" type="button" role="tab">Licence Services</button>
        <button id="tab-drivers" class="tab" type="button" role="tab">Install Driver File</button>
      </div>

      <div id="pane-services">
        <p class="card-desc" style="margin-bottom:12px;">Detected software-dongle &amp; network licence servers on this computer (CodeMeter, Guardant, Sentinel, WibuKey, MARX).</p>
        <div id="services-list" class="list"></div>
        <div id="service-feedback" class="feedback" style="margin-top:10px;"></div>
      </div>

      <div id="pane-drivers" style="display:none;">
        <p class="card-desc" style="margin-bottom:12px;">Drop any vendor driver ZIP, MSI, or setup EXE here. Longene-ng unpacks it safely without running untrusted setup code.</p>
        <div id="dropzone" class="dropzone" tabindex="0">
          <strong>Click or drop a driver installer here</strong>
          <span>Supports .zip, .msi, .exe (WibuKey, Guardant, MARX, KEYLOK, Sentinel)</span>
          <input id="file-input" type="file" style="display:none" accept=".zip,.msi,.exe,.msm,.cab">
        </div>
        <div id="driver-feedback" class="feedback" style="margin-top:10px;"></div>
        <div id="drivers-list" class="list" style="margin-top:12px;"></div>
      </div>
    </section>

    <!-- Step 3: Open Windows App -->
    <section class="card wide" id="card-launch">
      <div>
        <div class="step-label">Step 3</div>
        <h2>Open Your Windows Program</h2>
      </div>
      <p class="card-desc">Pick any 64-bit or 32-bit Windows <code>.exe</code>. Longene-ng automatically connects it to your dongle or licence service — no terminal commands needed.</p>
      <div class="input-row">
        <input id="app-path" type="text" placeholder="/home/you/Downloads/MyWindowsApp.exe" aria-label="Path to Windows program">
        <button id="btn-launch" class="primary" type="button">Open App</button>
      </div>
      <div class="wine-adv-row adv-only">
        <span>Wine runtime: <code id="wine-path-info">Checking...</code></span>
        <button id="btn-portable-wine-adv" class="secondary" style="padding:6px 12px;font-size:12.5px;" type="button">Download Portable Wine</button>
      </div>
      <div id="launch-feedback" class="feedback"></div>
    </section>
  </main>

  <footer id="footer-info">Longene-ng — Runs locally on 127.0.0.1 only. Your physical or software licences never leave this machine.</footer>
</div>

<script>
const $ = id => document.getElementById(id);

function showFeedback(el, text, kind = '') {
  el.textContent = text;
  el.className = 'feedback show' + (kind ? ' ' + kind : '');
}

async function api(path, opts = {}) {
  const res = await fetch(path, opts);
  return await res.json();
}

function setBadge(el, ok) {
  el.textContent = ok ? '✓' : '!';
  el.className = 'check-badge ' + (ok ? 'ok' : 'no');
}

let winePollTimer = null;

function setWineButtonsDisabled(disabled) {
  for (const id of ['btn-install-wine', 'btn-install-wine-portable', 'btn-portable-wine-adv']) {
    const b = $(id);
    if (b) b.disabled = disabled;
  }
}

async function pollWineInstall() {
  try {
    const st = await api('/api/wine/install-status');
    const tail = (st.log || []).slice(-5).join('\n');
    const text = st.message + (tail ? '\n' + tail : '');
    if (st.installing) {
      $('wine-banner').style.display = 'block';
      setWineButtonsDisabled(true);
      showFeedback($('wine-feedback'), text);
      winePollTimer = setTimeout(pollWineInstall, 800);
    } else {
      winePollTimer = null;
      setWineButtonsDisabled(false);
      if (st.done) {
        $('wine-banner').style.display = 'block';
        showFeedback($('wine-feedback'), text, st.ok ? 'ok' : 'err');
      }
      refresh();
    }
  } catch (e) {
    winePollTimer = null;
    setWineButtonsDisabled(false);
  }
}

async function startWineInstall(mode) {
  $('wine-banner').style.display = 'block';
  setWineButtonsDisabled(true);
  showFeedback($('wine-feedback'), mode === 'portable'
    ? 'Starting portable Wine download (no password needed)...'
    : 'Starting inline Wine installation...');
  try {
    const r = await api('/api/wine/install?mode=' + encodeURIComponent(mode), { method: 'POST' });
    showFeedback($('wine-feedback'), r.message, r.ok ? '' : 'err');
    if (r.ok && !winePollTimer) pollWineInstall();
    else if (!r.ok) setWineButtonsDisabled(false);
  } catch (e) {
    setWineButtonsDisabled(false);
    showFeedback($('wine-feedback'), 'Could not contact local Longene-ng server.', 'err');
  }
}

async function refresh() {
  try {
    const s = await api('/api/status');
    setBadge($('chk-wine'), s.wine_ok);
    setBadge($('chk-usb'), s.usb_ok);
    setBadge($('chk-dongle'), s.software_dongle_running);
    setBadge($('chk-vm'), s.kvm_ok || s.vfio_ok);

    const chip = $('overall-chip');
    if (s.wine_ok) {
      chip.className = 'status-chip';
      $('overall-text').textContent = 'Ready to Use';
    } else if (s.wine_installing) {
      chip.className = 'status-chip warn';
      $('overall-text').textContent = 'Installing Wine...';
    } else {
      chip.className = 'status-chip warn';
      $('overall-text').textContent = 'Install Wine to Run Apps';
    }

    const wb = $('wine-banner');
    const fbShown = $('wine-feedback').classList.contains('show');
    if (!s.wine_ok || s.wine_installing) {
      wb.style.display = 'block';
      if (s.wine_summary) $('wine-banner-desc').textContent = s.wine_summary;
    } else if (!fbShown) {
      wb.style.display = 'none';
    }
    if ($('wine-path-info')) {
      $('wine-path-info').textContent = s.wine_path || 'Not installed yet';
    }
    setWineButtonsDisabled(!!s.wine_installing);
    if (s.wine_installing && !winePollTimer) pollWineInstall();

    const sw = $('sw-dongle');
    sw.className = 'switch' + (s.software_dongle_running ? ' on' : '');
    sw.setAttribute('aria-pressed', String(s.software_dongle_running));
    $('dongle-sub').textContent = s.software_dongle_running
      ? `Plugged in (${s.software_dongle_serial}) — ready for Windows apps`
      : 'Off — click the switch to plug it in';

    const usbEl = $('usb-list');
    if (!s.devices || s.devices.length === 0) {
      usbEl.innerHTML = '<div class="muted-empty">No physical USB dongles detected right now. You can use the Practice Dongle above or any Licence Service on the right.</div>';
    } else {
      usbEl.innerHTML = s.devices.map(d =>
        `<div class="row-item"><div><div class="title">${d.name}</div><div class="sub">${d.reason}</div></div><span class="pill">${d.tier}</span></div>`
      ).join('');
    }

    const svcEl = $('services-list');
    const sortedSvcs = (s.services || []).slice().sort((a, b) => (b.listening ? 1 : 0) - (a.listening ? 1 : 0));
    svcEl.innerHTML = sortedSvcs.map(sv => {
      const statusText = sv.listening ? 'Running' : (sv.port ? `Port ${sv.port}` : 'On demand');
      const liveClass = sv.listening ? ' live' : '';
      const btn = sv.port
        ? `<button class="secondary" style="padding:6px 11px;font-size:12.5px;" onclick="toggleProxy('${sv.service}', ${sv.port})">${sv.proxy_active ? 'Stop Bridge' : 'Bridge'}</button>`
        : '';
      return `<div class="row-item"><div><div class="title">${sv.name}</div><div class="sub">${sv.note}</div></div><div style="display:flex;align-items:center;gap:8px;"><span class="pill${liveClass}">${statusText}</span>${btn}</div></div>`;
    }).join('');

    const drvEl = $('drivers-list');
    if (!s.drivers || s.drivers.length === 0) {
      drvEl.innerHTML = '<div class="muted-empty">No vendor drivers installed yet. Drop an installer above to add one safely.</div>';
    } else {
      drvEl.innerHTML = s.drivers.map(dr =>
        `<div class="row-item"><div><div class="title">${dr.provider || dr.id}</div><div class="sub">${dr.version || 'Hash-pinned driver package'}</div></div><span class="pill live">Installed</span></div>`
      ).join('');
    }

    $('footer-info').textContent = `Longene-ng v${s.version} — Running privately on 127.0.0.1. Never uploads files or modifies your kernel.`;
  } catch (e) {
    $('overall-text').textContent = 'Connection lost';
  }
}

$('btn-install-wine').addEventListener('click', () => startWineInstall('auto'));
$('btn-install-wine-portable').addEventListener('click', () => startWineInstall('portable'));
$('btn-portable-wine-adv').addEventListener('click', () => startWineInstall('portable'));

$('sw-dongle').addEventListener('click', async () => {
  const r = await api('/api/software-dongle/toggle', { method: 'POST' });
  showFeedback($('dongle-feedback'), r.message, r.ok ? 'ok' : 'err');
  refresh();
});

$('btn-test-dongle').addEventListener('click', async () => {
  showFeedback($('dongle-feedback'), 'Running end-to-end check...');
  const r = await api('/api/software-dongle/test', { method: 'POST' });
  showFeedback($('dongle-feedback'), r.message, r.ok ? 'ok' : 'err');
  refresh();
});

$('btn-run-demo').addEventListener('click', async () => {
  const r = await api('/api/demo', { method: 'POST' });
  showFeedback($('dongle-feedback'), r.message, r.ok ? 'ok' : 'err');
});

$('btn-refresh').addEventListener('click', refresh);

$('btn-mode').addEventListener('click', () => {
  document.body.classList.toggle('advanced');
  $('btn-mode').textContent = document.body.classList.contains('advanced') ? 'Simple View' : 'Show Details';
});

$('tab-services').addEventListener('click', () => {
  $('tab-services').classList.add('active');
  $('tab-drivers').classList.remove('active');
  $('pane-services').style.display = 'block';
  $('pane-drivers').style.display = 'none';
});
$('tab-drivers').addEventListener('click', () => {
  $('tab-drivers').classList.add('active');
  $('tab-services').classList.remove('active');
  $('pane-drivers').style.display = 'block';
  $('pane-services').style.display = 'none';
});

async function toggleProxy(service, port) {
  const r = await api('/api/service-proxy/toggle?service=' + encodeURIComponent(service) + '&port=' + port, { method: 'POST' });
  showFeedback($('service-feedback'), r.message, r.ok ? 'ok' : 'err');
  refresh();
}
window.toggleProxy = toggleProxy;

async function uploadInstaller(file) {
  if (!file) return;
  showFeedback($('driver-feedback'), `Safely unpacking ${file.name} (never runs vendor setup code)...`);
  const buf = await file.arrayBuffer();
  const r = await api('/api/install-upload?name=' + encodeURIComponent(file.name), {
    method: 'POST',
    headers: { 'Content-Type': 'application/octet-stream' },
    body: buf
  });
  showFeedback($('driver-feedback'), r.message, r.ok ? 'ok' : 'err');
  refresh();
}

const dz = $('dropzone');
dz.addEventListener('click', () => $('file-input').click());
dz.addEventListener('dragover', e => { e.preventDefault(); dz.classList.add('drag'); });
dz.addEventListener('dragleave', () => dz.classList.remove('drag'));
dz.addEventListener('drop', e => {
  e.preventDefault();
  dz.classList.remove('drag');
  if (e.dataTransfer.files.length) uploadInstaller(e.dataTransfer.files[0]);
});
$('file-input').addEventListener('change', e => {
  if (e.target.files.length) uploadInstaller(e.target.files[0]);
});

$('btn-launch').addEventListener('click', async () => {
  const path = $('app-path').value.trim();
  if (!path) {
    showFeedback($('launch-feedback'), 'Enter the path to a Windows .exe program first.', 'err');
    return;
  }
  showFeedback($('launch-feedback'), 'Starting your Windows program...');
  const r = await api('/api/run-app?path=' + encodeURIComponent(path), { method: 'POST' });
  showFeedback($('launch-feedback'), r.message, r.ok ? 'ok' : 'err');
});

refresh();
</script>
</body>
</html>
)HTML";

}  // namespace

struct GuiServer::State {
    std::mutex mu;
    bool dongle_running = false;
    std::unique_ptr<SoftwareDongle> dongle;
    int dongle_listen_fd = -1;
    std::atomic<bool> dongle_stop{false};
    std::thread dongle_thread;
    fs::path dongle_socket = default_broker_socket();
    std::map<std::string, std::unique_ptr<ServiceShim>> proxies;

    // Inline Wine installer background task state.
    bool wine_installing = false;
    bool wine_done = false;
    bool wine_ok = false;
    std::string wine_msg;
    std::vector<std::string> wine_log;
    std::thread wine_thread;

    void stop_dongle_locked() {
        if (!dongle_running) return;
        dongle_stop.store(true);
        if (dongle_listen_fd >= 0) {
            ::shutdown(dongle_listen_fd, SHUT_RDWR);
            ::close(dongle_listen_fd);
            dongle_listen_fd = -1;
        }
        if (dongle_thread.joinable()) dongle_thread.join();
        std::error_code ec;
        fs::remove(dongle_socket, ec);
        dongle.reset();
        dongle_running = false;
    }

    std::string start_dongle_locked() {
        if (dongle_running) return "";
        dongle = std::make_unique<SoftwareDongle>("SOFT-0001");
        dongle->plug_in();
        dongle_socket = default_broker_socket();
        std::error_code ec;
        fs::remove(dongle_socket, ec);
        int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) return "Could not create local broker socket.";
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::strncpy(addr.sun_path, dongle_socket.c_str(),
                     sizeof(addr.sun_path) - 1);
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
            ::listen(fd, 8) != 0) {
            ::close(fd);
            return "Could not bind broker socket at " + dongle_socket.string();
        }
        dongle_listen_fd = fd;
        dongle_stop.store(false);
        dongle_running = true;
        SoftwareDongle* raw_dongle = dongle.get();
        dongle_thread = std::thread([this, raw_dongle]() {
            while (!dongle_stop.load()) {
                pollfd pfd{dongle_listen_fd, POLLIN, 0};
                if (::poll(&pfd, 1, 150) <= 0) continue;
                int cfd = ::accept(dongle_listen_fd, nullptr, nullptr);
                if (cfd < 0) break;
                while (!dongle_stop.load()) {
                    uint8_t hdr[20];
                    size_t got = 0;
                    while (got < sizeof(hdr)) {
                        ssize_t n = ::read(cfd, hdr + got, sizeof(hdr) - got);
                        if (n <= 0) { got = 0; break; }
                        got += static_cast<size_t>(n);
                    }
                    if (got != sizeof(hdr)) break;
                    uint32_t plen = 0;
                    std::memcpy(&plen, hdr + 16, 4);
                    if (plen > ipc::kMaxPayload) break;
                    std::vector<uint8_t> frame(hdr, hdr + 20);
                    frame.resize(20 + plen);
                    size_t pgot = 0;
                    while (pgot < plen) {
                        ssize_t n = ::read(cfd, frame.data() + 20 + pgot, plen - pgot);
                        if (n <= 0) { pgot = plen + 1; break; }
                        pgot += static_cast<size_t>(n);
                    }
                    if (pgot != plen) break;
                    ipc::Message msg;
                    size_t consumed = 0;
                    if (!ipc::decode_message(frame, msg, consumed)) break;
                    ipc::Response resp = raw_dongle->handle(msg);
                    auto enc = ipc::encode(resp);
                    size_t sent = 0;
                    while (sent < enc.size()) {
                        ssize_t n = ::write(cfd, enc.data() + sent, enc.size() - sent);
                        if (n <= 0) break;
                        sent += static_cast<size_t>(n);
                    }
                }
                ::close(cfd);
            }
        });
        return "";
    }

    ~State() {
        std::thread wt;
        {
            std::lock_guard<std::mutex> lk(mu);
            stop_dongle_locked();
            for (auto& [k, v] : proxies)
                if (v) v->stop();
            proxies.clear();
            wt = std::move(wine_thread);
        }
        if (wt.joinable()) wt.join();
    }
};

GuiServer::GuiServer() : state_(std::make_unique<State>()) {}
GuiServer::~GuiServer() { stop(); }

std::string GuiServer::start(uint16_t port) {
    if (running_.load()) return "";
    listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd_ < 0)
        return std::string("Could not create local GUI socket: ") +
               std::strerror(errno);
    int yes = 1;
    ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        ::listen(listen_fd_, 16) != 0) {
        std::string err = "Could not start 1-click GUI on 127.0.0.1:" +
                          std::to_string(port) + ": " + std::strerror(errno);
        ::close(listen_fd_);
        listen_fd_ = -1;
        return err;
    }
    sockaddr_in bound{};
    socklen_t blen = sizeof(bound);
    ::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&bound), &blen);
    port_ = ntohs(bound.sin_port);
    running_.store(true);
    thread_ = std::thread(&GuiServer::serve_loop, this);
    return "";
}

void GuiServer::stop() {
    if (!running_.exchange(false)) return;
    if (listen_fd_ >= 0) {
        ::shutdown(listen_fd_, SHUT_RDWR);
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
    if (thread_.joinable()) thread_.join();
}

void GuiServer::serve_loop() {
    while (running_.load()) {
        pollfd pfd{listen_fd_, POLLIN, 0};
        int r = ::poll(&pfd, 1, 200);
        if (r <= 0) continue;
        int cfd = ::accept(listen_fd_, nullptr, nullptr);
        if (cfd < 0) continue;
        handle_client(cfd);
        ::close(cfd);
    }
}

void GuiServer::handle_client(int fd) {
    // Read HTTP request header (up to 16 KB) + optional body (up to 64 MB).
    std::string raw;
    raw.reserve(4096);
    char buf[4096];
    size_t header_end = std::string::npos;
    while (header_end == std::string::npos && raw.size() < 16384) {
        ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) return;
        raw.append(buf, static_cast<size_t>(n));
        header_end = raw.find("\r\n\r\n");
    }
    if (header_end == std::string::npos) {
        send_http(fd, 400, "Bad Request", "text/plain", "Bad HTTP request");
        return;
    }
    std::string head = raw.substr(0, header_end);
    size_t content_length = 0;
    {
        std::istringstream hs(head);
        std::string line;
        std::getline(hs, line);
        while (std::getline(hs, line)) {
            if (line.size() > 15 &&
                strncasecmp(line.c_str(), "Content-Length:", 15) == 0) {
                content_length = std::strtoull(line.c_str() + 15, nullptr, 10);
            }
        }
    }
    if (content_length > 64u * 1024 * 1024) {
        send_http(fd, 413, "Payload Too Large", "application/json",
                  "{\"ok\":false,\"message\":\"File is larger than 64 MB.\"}");
        return;
    }
    std::string body = raw.substr(header_end + 4);
    while (body.size() < content_length) {
        size_t want = std::min(sizeof(buf), content_length - body.size());
        ssize_t n = ::recv(fd, buf, want, 0);
        if (n <= 0) break;
        body.append(buf, static_cast<size_t>(n));
    }

    // Parse request line: METHOD /path?query HTTP/1.1
    std::string method, target;
    {
        std::istringstream rl(head.substr(0, head.find("\r\n")));
        rl >> method >> target;
    }
    std::string path = target, query;
    if (size_t q = target.find('?'); q != std::string::npos) {
        path = target.substr(0, q);
        query = target.substr(q + 1);
    }

    if (method == "GET" && (path == "/" || path == "/index.html")) {
        send_http(fd, 200, "OK", "text/html; charset=utf-8", kGuiHtml);
        return;
    }
    if (method == "GET" && path == "/favicon.ico") {
        static const std::string kFavicon =
            "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 128 128'>"
            "<rect x='8' y='8' width='112' height='112' rx='28' fill='#0F766E'/>"
            "<rect x='42' y='24' width='44' height='24' rx='4' fill='#B9E6E2'/>"
            "<rect x='34' y='46' width='60' height='54' rx='14' fill='#FFF'/>"
            "<circle cx='64' cy='70' r='9' fill='#0F766E'/>"
            "<rect x='60.5' y='74' width='7' height='14' rx='3.5' fill='#0F766E'/>"
            "</svg>";
        send_http(fd, 200, "OK", "image/svg+xml", kFavicon);
        return;
    }

    if (method == "GET" && path == "/api/status") {
        auto wine_plan = detect_wine_install_plan();
        bool wine_ok = wine_plan.wine_installed;
        bool usb_ok = path_exists("/sys/bus/usb/devices");
        bool kvm_ok = path_exists("/dev/kvm");
        bool vfio_ok = path_exists("/dev/vfio/vfio");
        auto devices = enumerate_usb_sysfs();
        DriverStore store(default_store_path());
        auto drivers = store.list();
        auto profiles = known_service_profiles();

        bool dongle_on = false;
        bool wine_installing = false;
        std::string dongle_serial = "SOFT-0001";
        std::string dongle_sock = default_broker_socket().string();
        std::map<std::string, uint16_t> active_proxies;
        {
            std::lock_guard<std::mutex> lk(state_->mu);
            dongle_on = state_->dongle_running;
            wine_installing = state_->wine_installing;
            if (state_->dongle) dongle_serial = state_->dongle->serial();
            dongle_sock = state_->dongle_socket.string();
            for (const auto& [svc, sh] : state_->proxies)
                if (sh && sh->running()) active_proxies[svc] = sh->port();
        }

        std::ostringstream j;
        j << "{\"version\":\"" << json_escape(kVersion) << "\","
          << "\"wine_ok\":" << (wine_ok ? "true" : "false") << ","
          << "\"wine_path\":\"" << json_escape(wine_plan.wine_path) << "\","
          << "\"wine_distro_manager\":\"" << json_escape(wine_plan.distro_manager) << "\","
          << "\"wine_summary\":\"" << json_escape(wine_plan.summary) << "\","
          << "\"wine_installing\":" << (wine_installing ? "true" : "false") << ","
          << "\"usb_ok\":" << (usb_ok ? "true" : "false") << ","
          << "\"kvm_ok\":" << (kvm_ok ? "true" : "false") << ","
          << "\"vfio_ok\":" << (vfio_ok ? "true" : "false") << ","
          << "\"software_dongle_running\":" << (dongle_on ? "true" : "false") << ","
          << "\"software_dongle_serial\":\"" << json_escape(dongle_serial) << "\","
          << "\"software_dongle_socket\":\"" << json_escape(dongle_sock) << "\","
          << "\"devices\":[";
        for (size_t i = 0; i < devices.size(); ++i) {
            const auto& d = devices[i];
            auto c = classify(d);
            std::string name = d.manufacturer.empty()
                                   ? (d.product.empty() ? "USB Device" : d.product)
                                   : d.manufacturer + " " + d.product;
            if (i) j << ",";
            j << "{\"name\":\"" << json_escape(name) << "\","
              << "\"tier\":\"" << json_escape(tier_name(c.tier)) << "\","
              << "\"reason\":\"" << json_escape(c.reason) << "\"}";
        }
        j << "],\"drivers\":[";
        for (size_t i = 0; i < drivers.size(); ++i) {
            if (i) j << ",";
            j << "{\"id\":\"" << json_escape(drivers[i].id) << "\","
              << "\"provider\":\"" << json_escape(drivers[i].info.provider) << "\","
              << "\"version\":\"" << json_escape(drivers[i].info.driver_version) << "\"}";
        }
        j << "],\"services\":[";
        for (size_t i = 0; i < profiles.size(); ++i) {
            const auto& p = profiles[i];
            bool listening = p.tcp_port ? tcp_port_ready("127.0.0.1", p.tcp_port, 35)
                                        : false;
            bool proxy_active = active_proxies.count(p.service) > 0;
            if (i) j << ",";
            j << "{\"name\":\"" << json_escape(p.name) << "\","
              << "\"service\":\"" << json_escape(p.service) << "\","
              << "\"port\":" << p.tcp_port << ","
              << "\"note\":\"" << json_escape(p.note) << "\","
              << "\"listening\":" << (listening ? "true" : "false") << ","
              << "\"proxy_active\":" << (proxy_active ? "true" : "false") << "}";
        }
        j << "]}";
        send_http(fd, 200, "OK", "application/json", j.str());
        return;
    }

    if (method == "GET" && path == "/api/wine/plan") {
        auto plan = detect_wine_install_plan();
        std::ostringstream j;
        j << "{\"wine_installed\":" << (plan.wine_installed ? "true" : "false") << ","
          << "\"wine_path\":\"" << json_escape(plan.wine_path) << "\","
          << "\"distro_manager\":\"" << json_escape(plan.distro_manager) << "\","
          << "\"has_system_cmd\":" << (!plan.system_cmd.empty() ? "true" : "false") << ","
          << "\"portable_url\":\"" << json_escape(plan.portable_url) << "\","
          << "\"portable_dir\":\"" << json_escape(plan.portable_dir.string()) << "\","
          << "\"summary\":\"" << json_escape(plan.summary) << "\"}";
        send_http(fd, 200, "OK", "application/json", j.str());
        return;
    }

    if (method == "GET" && path == "/api/wine/install-status") {
        std::lock_guard<std::mutex> lk(state_->mu);
        std::ostringstream j;
        j << "{\"installing\":" << (state_->wine_installing ? "true" : "false") << ","
          << "\"done\":" << (state_->wine_done ? "true" : "false") << ","
          << "\"ok\":" << (state_->wine_ok ? "true" : "false") << ","
          << "\"message\":\"" << json_escape(state_->wine_msg) << "\","
          << "\"log\":[";
        for (size_t i = 0; i < state_->wine_log.size(); ++i) {
            if (i) j << ",";
            j << "\"" << json_escape(state_->wine_log[i]) << "\"";
        }
        j << "]}";
        send_http(fd, 200, "OK", "application/json", j.str());
        return;
    }

    if (method == "POST" && path == "/api/wine/install") {
        std::string mode = query_param(query, "mode");
        if (mode.empty()) mode = "auto";
        auto plan = detect_wine_install_plan();
        if (mode == "dry-run") {
            std::ostringstream j;
            j << "{\"ok\":true,\"dry_run\":true,"
              << "\"wine_installed\":" << (plan.wine_installed ? "true" : "false") << ","
              << "\"distro_manager\":\"" << json_escape(plan.distro_manager) << "\","
              << "\"portable_url\":\"" << json_escape(plan.portable_url) << "\","
              << "\"message\":\"" << json_escape(plan.summary) << "\"}";
            send_http(fd, 200, "OK", "application/json", j.str());
            return;
        }
        std::thread old_thread;
        {
            std::lock_guard<std::mutex> lk(state_->mu);
            if (state_->wine_installing) {
                send_http(fd, 200, "OK", "application/json",
                          "{\"ok\":true,\"installing\":true,\"message\":\"Wine installation is already in progress...\"}");
                return;
            }
            old_thread = std::move(state_->wine_thread);
            state_->wine_installing = true;
            state_->wine_done = false;
            state_->wine_ok = false;
            state_->wine_log.clear();
            state_->wine_msg = (mode == "portable")
                                   ? "Downloading portable Wine (no password needed)..."
                                   : "Installing Wine inline...";
        }
        if (old_thread.joinable()) old_thread.join();

        State* st = state_.get();
        std::thread worker([st, mode, plan]() {
            auto on_log = [st](const std::string& line) {
                std::lock_guard<std::mutex> lk(st->mu);
                if (st->wine_log.size() >= 64)
                    st->wine_log.erase(st->wine_log.begin());
                st->wine_log.push_back(line);
            };
            WineInstallResult res;
            if (mode == "portable")
                res = install_wine_portable(plan, on_log);
            else if (mode == "system")
                res = install_wine_system(plan, on_log);
            else
                res = install_wine_auto(false, on_log);
            std::lock_guard<std::mutex> lk(st->mu);
            st->wine_ok = res.ok;
            st->wine_msg = res.message;
            st->wine_done = true;
            st->wine_installing = false;
        });
        {
            std::lock_guard<std::mutex> lk(state_->mu);
            state_->wine_thread = std::move(worker);
        }
        send_http(fd, 200, "OK", "application/json",
                  "{\"ok\":true,\"installing\":true,\"message\":\"Wine installation started. Progress will appear below.\"}");
        return;
    }

    if (method == "POST" && path == "/api/software-dongle/toggle") {
        std::lock_guard<std::mutex> lk(state_->mu);
        if (state_->dongle_running) {
            state_->stop_dongle_locked();
            send_http(fd, 200, "OK", "application/json",
                      "{\"ok\":true,\"running\":false,\"message\":\"Practice software dongle unplugged.\"}");
        } else {
            std::string err = state_->start_dongle_locked();
            if (!err.empty()) {
                send_http(fd, 200, "OK", "application/json",
                          "{\"ok\":false,\"running\":false,\"message\":\"" +
                              json_escape(err) + "\"}");
            } else {
                send_http(fd, 200, "OK", "application/json",
                          "{\"ok\":true,\"running\":true,\"message\":\"Practice software dongle plugged in (serial SOFT-0001). Ready for Windows apps!\"}");
            }
        }
        return;
    }

    if (method == "POST" && path == "/api/software-dongle/test") {
        SoftwareDongle test_dongle("SOFT-0001");
        test_dongle.plug_in();
        ipc::Message open_m{ipc::MessageType::OpenDevice, 1, 0, {}};
        std::string dev = R"(\\.\SyntheticDongle)";
        open_m.payload.assign(dev.begin(), dev.end());
        auto r1 = test_dongle.handle(open_m);
        auto r2 = test_dongle.handle({ipc::MessageType::Ioctl, 2,
                                      synthetic::kIoctlGetSerial, {}});
        auto r3 = test_dongle.handle({ipc::MessageType::Ioctl, 3,
                                      0x0022B000u /* HID_GET_ATTRIBUTES */, {}});
        auto r4 = test_dongle.handle({ipc::MessageType::Ioctl, 4,
                                      0x0022A008u /* WINUSB_WRITE_PIPE */,
                                      {0x01, 'O', 'K'}});
        auto r5 = test_dongle.handle({ipc::MessageType::Ioctl, 5,
                                      0x0022A004u /* WINUSB_READ_PIPE */,
                                      {0x81, 16, 0, 0, 0}});
        bool ok = r1.status == NtStatus::Success &&
                  r2.status == NtStatus::Success &&
                  r3.status == NtStatus::Success &&
                  r4.status == NtStatus::Success &&
                  r5.status == NtStatus::Success &&
                  std::string(r5.payload.begin(), r5.payload.end()) == "OK";
        std::string serial(r2.payload.begin(), r2.payload.end());
        std::string msg = ok
            ? "All checks passed!\n• Opened \\\\.\\SyntheticDongle\n• Dongle serial: " +
                  serial + "\n• HID attributes & WinUSB pipe round-trip verified"
            : "Quick test failed -- check your installation.";
        send_http(fd, 200, "OK", "application/json",
                  std::string("{\"ok\":") + (ok ? "true" : "false") +
                      ",\"message\":\"" + json_escape(msg) + "\"}");
        return;
    }

    if (method == "POST" && path == "/api/demo") {
        IrpEngine engine;
        auto drv = std::make_shared<synthetic::DongleDriver>("DEMO-0001");
        engine.attach(synthetic::kDevicePath, drv);
        auto s1 = engine.pnp(synthetic::kDevicePath, PnpMinor::StartDevice);
        std::vector<uint8_t> out;
        auto s2 = engine.device_io_control(synthetic::kDevicePath,
                                           synthetic::kIoctlGetSerial, {}, out, 64);
        std::string serial(out.begin(), out.end());
        engine.pnp(synthetic::kDevicePath, PnpMinor::SurpriseRemoval);
        auto s3 = engine.device_io_control(synthetic::kDevicePath,
                                           synthetic::kIoctlGetSerial, {}, out, 64);
        std::ostringstream m;
        m << "1. Driver started: " << status_explain(s1) << "\n"
          << "2. Asked dongle for serial: " << serial << " (" << status_explain(s2) << ")\n"
          << "3. Unplugged dongle mid-work: handled cleanly (" << status_explain(s3) << ")";
        send_http(fd, 200, "OK", "application/json",
                  "{\"ok\":true,\"message\":\"" + json_escape(m.str()) + "\"}");
        return;
    }

    if (method == "POST" && path == "/api/service-proxy/toggle") {
        std::string svc = query_param(query, "service");
        int port = std::atoi(query_param(query, "port").c_str());
        if (svc.empty() || port <= 0 || port > 65535) {
            send_http(fd, 200, "OK", "application/json",
                      "{\"ok\":false,\"message\":\"Pick a service with a TCP port.\"}");
            return;
        }
        std::lock_guard<std::mutex> lk(state_->mu);
        if (auto it = state_->proxies.find(svc); it != state_->proxies.end()) {
            it->second->stop();
            state_->proxies.erase(it);
            send_http(fd, 200, "OK", "application/json",
                      "{\"ok\":true,\"message\":\"Stopped local bridge for " +
                          json_escape(svc) + ".\"}");
            return;
        }
        ServiceProfile prof{svc, svc, static_cast<uint16_t>(port),
                            "Local GUI service bridge"};
        auto shim = ServiceShim::tcp_proxy(prof, "127.0.0.1",
                                           static_cast<uint16_t>(port));
        std::string err = shim->start(0);  // ephemeral local bridge port
        if (!err.empty()) {
            send_http(fd, 200, "OK", "application/json",
                      "{\"ok\":false,\"message\":\"" + json_escape(err) + "\"}");
            return;
        }
        uint16_t local_port = shim->port();
        state_->proxies[svc] = std::move(shim);
        send_http(fd, 200, "OK", "application/json",
                  "{\"ok\":true,\"message\":\"Local bridge active on 127.0.0.1:" +
                      std::to_string(local_port) + " -> 127.0.0.1:" +
                      std::to_string(port) + " for " + json_escape(svc) + ".\"}");
        return;
    }

    if (method == "POST" && path == "/api/install-upload") {
        std::string fname = safe_basename(query_param(query, "name"));
        std::vector<uint8_t> bytes(body.begin(), body.end());
        if (bytes.empty()) {
            send_http(fd, 200, "OK", "application/json",
                      "{\"ok\":false,\"message\":\"No file data received.\"}");
            return;
        }
        fs::path out_dir = fs::temp_directory_path() /
                           ("longene-gui-extract-" + fs::path(fname).stem().string());
        ExtractOptions opts;
        opts.force = true;
        auto ex = extract_installer(bytes, fname, out_dir.string(), opts);
        if (!ex.ok) {
            auto rep = analyze_installer(bytes, fname);
            send_http(fd, 200, "OK", "application/json",
                      "{\"ok\":false,\"message\":\"" +
                          json_escape(rep.kind + ": " + ex.explanation) + "\"}");
            return;
        }
        std::ostringstream msg;
        msg << "Unpacked " << ex.extracted_files.size() << " file(s) from "
            << fname << " safely (no vendor code was run).";
        if (!ex.driver_package_dirs.empty()) {
            DriverStore store(default_store_path());
            auto ir = store.install(ex.driver_package_dirs[0], true);
            msg << "\n" << ir.message;
        } else {
            msg << "\nExtracted to: " << out_dir.string();
        }
        send_http(fd, 200, "OK", "application/json",
                  "{\"ok\":true,\"message\":\"" + json_escape(msg.str()) + "\"}");
        return;
    }

    if (method == "POST" && path == "/api/run-app") {
        std::string app_path = query_param(query, "path");
        if (app_path.empty() || !fs::exists(app_path)) {
            send_http(fd, 200, "OK", "application/json",
                      "{\"ok\":false,\"message\":\"Could not find that .exe file. Check the path and try again.\"}");
            return;
        }
        if (find_wine_binary().empty()) {
            send_http(fd, 200, "OK", "application/json",
                      "{\"ok\":false,\"message\":\"Wine is not installed yet. Click 'Install Wine Now' (or 'Portable (No Password)') at the top of this page.\"}");
            return;
        }
        std::error_code ec;
        fs::path self = fs::read_symlink("/proc/self/exe", ec);
        if (ec || self.empty()) {
            send_http(fd, 200, "OK", "application/json",
                      "{\"ok\":false,\"message\":\"Could not locate longenectl binary.\"}");
            return;
        }
        pid_t pid = ::fork();
        if (pid == 0) {
            ::setsid();
            std::string self_s = self.string();
            char* argv[] = {self_s.data(), const_cast<char*>("run"),
                            app_path.data(), nullptr};
            ::execv(self_s.c_str(), argv);
            ::_exit(127);
        }
        send_http(fd, 200, "OK", "application/json",
                  "{\"ok\":true,\"message\":\"Launched " +
                      json_escape(fs::path(app_path).filename().string()) +
                      " under Wine with Longene device support!\"}");
        return;
    }

    send_http(fd, 404, "Not Found", "application/json",
              "{\"ok\":false,\"message\":\"Not found\"}");
}

int run_gui_server(const GuiOptions& opts) {
    GuiServer server;
    std::string err = server.start(opts.port);
    if (!err.empty()) {
        std::cerr << err << "\n";
        return 1;
    }
    std::string url = server.url();
    std::cout << "Longene-ng 1-Click GUI is running at: " << url << "\n"
              << "Runs privately on this computer only (127.0.0.1). Press Ctrl-C to stop.\n"
              << std::flush;
    if (opts.open_browser && cmd_on_path("xdg-open")) {
        pid_t pid = ::fork();
        if (pid == 0) {
            ::setsid();
            char* argv[] = {const_cast<char*>("xdg-open"), url.data(), nullptr};
            ::execvp("xdg-open", argv);
            ::_exit(127);
        }
    }
    for (;;) ::pause();
    return 0;
}

}  // namespace longene
