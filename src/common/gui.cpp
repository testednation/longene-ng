#include "longene/gui.hpp"

#include "longene/app_library.hpp"
#include "longene/bottles.hpp"
#include "longene/broker.hpp"
#include "longene/classify.hpp"
#include "longene/compat.hpp"
#include "longene/hw_backends.hpp"
#include "longene/installer.hpp"
#include "longene/irp.hpp"
#include "longene/msix.hpp"
#include "longene/net_relay.hpp"
#include "longene/service_shim.hpp"
#include "longene/software_dongle.hpp"
#include "longene/store.hpp"
#include "longene/subsystems.hpp"
#include "longene/synthetic.hpp"
#include "longene/tiers.hpp"
#include "longene/trace.hpp"
#include "longene/usb.hpp"
#include "longene/usb_setup.hpp"
#include "longene/version.hpp"
#include "longene/vm.hpp"
#include "longene/webview2.hpp"
#include "longene/wine_installer.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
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

bool ends_with_ci(const std::string& s, const char* suf) {
    size_t sl = std::strlen(suf);
    if (s.size() < sl) return false;
    for (size_t i = 0; i < sl; ++i) {
        if (std::tolower(static_cast<unsigned char>(s[s.size() - sl + i])) !=
            std::tolower(static_cast<unsigned char>(suf[i])))
            return false;
    }
    return true;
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
               const char* content_type, const std::string& body,
               const std::string& extra_headers = "") {
    std::ostringstream hdr;
    hdr << "HTTP/1.1 " << status << " " << status_text << "\r\n"
        << "Content-Type: " << content_type << "\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "Cache-Control: no-store\r\n"
        << extra_headers
        << "Connection: close\r\n\r\n";
    std::string h = hdr.str();
    send_all(fd, h.data(), h.size());
    if (!body.empty()) send_all(fd, body.data(), body.size());
}

// PlugWine 1-click beginner UI (zero external dependencies, 100% offline).
const char* kGuiHtml = R"HTML(<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PlugWine — 1-Click Windows Hardware &amp; Dongle Bridge</title>
<meta name="description" content="Plug Windows USB dongles, software keys, and industrial hardware straight into Linux with one click.">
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
    --wine: #9f1239;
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
    max-width: 980px;
    margin: 0 auto;
    padding: 24px 24px 52px;
  }
  header.topbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    flex-wrap: wrap;
    margin-bottom: 22px;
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
    background: linear-gradient(145deg, #0f766e, #134e4a);
    display: grid;
    place-items: center;
    box-shadow: 0 4px 12px rgba(15,118,110,0.22);
    flex-shrink: 0;
  }
  .brand h1 {
    margin: 0;
    font-size: 22px;
    font-weight: 800;
    letter-spacing: -0.025em;
    display: flex;
    align-items: baseline;
    gap: 8px;
  }
  .brand h1 .sub-badge {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--muted);
    background: #eceae3;
    padding: 2px 8px;
    border-radius: 999px;
    letter-spacing: 0;
  }
  .brand p {
    margin: 2px 0 0;
    font-size: 13.5px;
    color: var(--muted);
  }
  .top-actions {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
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
    padding: 7px 12px;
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
    padding: 16px 20px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 14px;
    margin-bottom: 18px;
  }
  .checks {
    display: flex;
    flex-wrap: wrap;
    gap: 16px;
  }
  .check-item {
    display: flex;
    align-items: center;
    gap: 7px;
    font-size: 13.5px;
    font-weight: 500;
  }
  .check-badge {
    width: 21px;
    height: 21px;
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
    gap: 18px;
  }
  @media (max-width: 780px) {
    .grid { grid-template-columns: 1fr; }
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    box-shadow: var(--shadow);
    padding: 22px;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
  .card.wide {
    grid-column: 1 / -1;
  }
  .step-label {
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--accent);
    margin-bottom: 3px;
  }
  .card h2 {
    margin: 0;
    font-size: 17.5px;
    font-weight: 700;
    letter-spacing: -0.015em;
  }
  .card-desc {
    margin: 0;
    font-size: 13.5px;
    color: var(--muted);
  }
  .btn-row {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
  }
  button.primary {
    background: var(--accent);
    color: #fff;
    border: none;
    border-radius: 10px;
    padding: 10px 16px;
    font-size: 13.5px;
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
    border-radius: 10px;
    padding: 9px 14px;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    transition: background .15s, border-color .15s;
  }
  button.secondary:hover { background: #efede7; }
  button.sm {
    padding: 5px 10px;
    font-size: 12px;
    border-radius: 8px;
  }
  button:disabled { opacity: 0.55; cursor: not-allowed; }
  .toggle-box {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 13px 15px;
    border-radius: 12px;
    background: var(--surface-soft);
    border: 1px solid var(--border);
  }
  .toggle-box strong { display: block; font-size: 14px; }
  .toggle-box span { font-size: 12.5px; color: var(--muted); }
  .switch {
    position: relative;
    width: 46px;
    height: 26px;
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
    width: 20px;
    height: 20px;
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
    padding: 18px;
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
    gap: 8px;
    flex-wrap: wrap;
  }
  input[type="text"] {
    flex: 1;
    min-width: 220px;
    padding: 10px 13px;
    border-radius: 10px;
    border: 1px solid var(--border-strong);
    font-size: 13.5px;
    background: var(--surface);
    color: var(--ink);
  }
  input[type="text"]:focus {
    outline: 2px solid rgba(15,118,110,0.25);
    border-color: var(--accent);
  }
  .chk-row {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 13px;
    color: var(--muted);
    user-select: none;
  }
  .tabs {
    display: inline-flex;
    background: var(--surface-soft);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 3px;
    width: fit-content;
  }
  .tab {
    border: none;
    background: transparent;
    padding: 6px 13px;
    border-radius: 8px;
    font-size: 12.5px;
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
    max-height: 224px;
    overflow-y: auto;
    padding-right: 4px;
  }
  .row-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 9px 12px;
    border-radius: 10px;
    background: var(--surface-soft);
    border: 1px solid var(--border);
  }
  .row-item .title { font-size: 13.5px; font-weight: 600; }
  .row-item .sub { font-size: 12px; color: var(--muted); }
  .pill {
    font-size: 11.5px;
    font-weight: 600;
    padding: 3px 9px;
    border-radius: 999px;
    background: #eceae3;
    color: var(--muted);
    white-space: nowrap;
  }
  .pill.live { background: var(--ok-soft); color: var(--ok); }
  .feedback {
    padding: 11px 13px;
    border-radius: 10px;
    font-size: 13px;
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
    padding: 16px 20px;
    margin-bottom: 18px;
  }
  .wine-banner-body {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 12px;
  }
  .wine-banner strong { display: block; font-size: 14.5px; color: var(--ink); }
  .wine-banner p { margin: 2px 0 0; font-size: 13px; color: var(--muted); }
  .adv-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 10px;
    padding: 10px 13px;
    border-radius: 10px;
    background: var(--surface-soft);
    border: 1px solid var(--border);
    font-size: 13px;
    color: var(--muted);
  }
  .adv-only { display: none; }
  body.advanced .adv-only { display: block; }
  body.advanced .check-item.adv-only { display: flex; }
  body.advanced .adv-row.adv-only { display: flex; }
  body.advanced .card.adv-only { display: flex; }
  .muted-empty {
    font-size: 13px;
    color: var(--muted);
    padding: 11px 13px;
    background: var(--surface-soft);
    border-radius: 10px;
    border: 1px solid var(--border);
  }
  .modal-backdrop {
    position: fixed;
    inset: 0;
    background: rgba(20, 24, 28, 0.45);
    display: none;
    align-items: center;
    justify-content: center;
    padding: 20px;
    z-index: 50;
  }
  .modal-backdrop.open { display: flex; }
  .modal {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 16px;
    box-shadow: 0 20px 50px rgba(0,0,0,0.2);
    width: 100%;
    max-width: 620px;
    max-height: 80vh;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }
  .modal-head {
    padding: 16px 20px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }
  .modal-head h3 { margin: 0; font-size: 16px; }
  .modal-bar {
    padding: 10px 20px;
    background: var(--surface-soft);
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    font-size: 12.5px;
    color: var(--muted);
  }
  .modal-list {
    padding: 12px 20px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .fs-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 8px 12px;
    border-radius: 9px;
    border: 1px solid var(--border);
    background: var(--surface);
    cursor: pointer;
    font-size: 13.5px;
    text-align: left;
  }
  .fs-item:hover {
    border-color: var(--accent);
    background: var(--accent-soft);
  }
  footer {
    margin-top: 24px;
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
        <svg width="28" height="28" viewBox="0 0 128 128" fill="none">
          <rect x="42" y="18" width="44" height="24" rx="5" fill="#B9E6E2"/>
          <rect x="52" y="25" width="8" height="10" rx="2" fill="#0F766E"/>
          <rect x="68" y="25" width="8" height="10" rx="2" fill="#0F766E"/>
          <rect x="30" y="42" width="68" height="62" rx="18" fill="#FFFFFF"/>
          <path d="M64 54 C64 54 78 70 78 79 C78 86.7 71.7 93 64 93 C56.3 93 50 86.7 50 79 C50 70 64 54 64 54 Z" fill="#BE123C"/>
          <circle cx="59.5" cy="79" r="3" fill="#FDA4AF" opacity="0.85"/>
        </svg>
      </div>
      <div>
        <h1>PlugWine <span class="sub-badge">powered by Longene-ng</span></h1>
        <p>Plug Windows USB dongles, software keys &amp; hardware straight into Linux</p>
      </div>
    </div>
    <div class="top-actions">
      <div id="overall-chip" class="status-chip"><span class="dot"></span><span id="overall-text">Checking...</span></div>
      <button id="btn-export-trace" class="mode-btn" type="button">Export Report</button>
      <button id="btn-mode" class="mode-btn" type="button">Show Details</button>
    </div>
  </header>

  <section class="hero-strip" aria-label="Computer readiness">
    <div class="checks" id="checks-bar">
      <div class="check-item"><span class="check-badge ok" id="chk-wine">?</span><span>Wine Runner</span></div>
      <div class="check-item"><span class="check-badge ok" id="chk-usb">?</span><span>USB Permissions</span></div>
      <div class="check-item"><span class="check-badge ok" id="chk-dongle">?</span><span>Practice Dongle</span></div>
      <div class="check-item adv-only"><span class="check-badge ok" id="chk-ccid">?</span><span>Smart Card (CCID)</span></div>
      <div class="check-item adv-only"><span class="check-badge ok" id="chk-vm">?</span><span>VM / VFIO Ready</span></div>
    </div>
    <div class="btn-row">
      <button id="btn-fix-usb" class="secondary sm" type="button" style="display:none;">Fix USB Permissions</button>
      <button id="btn-refresh" class="secondary sm" type="button">Refresh</button>
    </div>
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
    <div id="wine-feedback" class="feedback" style="margin-top:10px;"></div>
  </section>
  <div id="top-feedback" class="feedback" style="margin-bottom:16px;"></div>

  <main class="grid">
    <!-- Step 1: Dongle / Practice Dongle -->
    <section class="card" id="card-dongle">
      <div>
        <div class="step-label">Step 1</div>
        <h2>Connect a Dongle (or Try Without One)</h2>
      </div>
      <p class="card-desc">Plug in a real USB dongle (auto-detected live), or turn on the built-in practice dongle with one click to verify everything works.</p>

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

    <!-- Step 2: Drivers, Licence Services, App Bottles & MSIX Unpacker -->
    <section class="card" id="card-setup">
      <div>
        <div class="step-label">Step 2</div>
        <h2>Services, Drivers, Bottles &amp; MSIX</h2>
      </div>
      <div class="tabs" role="tablist">
        <button id="tab-services" class="tab active" type="button" role="tab">Licence Services</button>
        <button id="tab-drivers" class="tab" type="button" role="tab">Driver File</button>
        <button id="tab-bottles" class="tab" type="button" role="tab">App Bottles</button>
        <button id="tab-msix" class="tab" type="button" role="tab">MSIX / AppX</button>
        <button id="tab-subsystems" class="tab" type="button" role="tab">Subsystems</button>
      </div>

      <div id="pane-services">
        <p class="card-desc" style="margin-bottom:10px;">Live software-dongle &amp; network licence servers detected on this computer (CodeMeter, Guardant, Sentinel, WibuKey, MARX, FlexNet, iLok).</p>
        <div id="services-list" class="list"></div>
        <div id="service-feedback" class="feedback" style="margin-top:10px;"></div>
      </div>

      <div id="pane-drivers" style="display:none;">
        <p class="card-desc" style="margin-bottom:10px;">Drop any vendor driver ZIP, MSI, CAB, 7z, or setup EXE here. PlugWine unpacks it safely without running untrusted setup code.</p>
        <div id="dropzone" class="dropzone" tabindex="0">
          <strong>Click or drop a driver installer here</strong>
          <span>Supports .zip, .msi, .exe, .cab, .7z (WibuKey, Guardant, MARX, KEYLOK, Sentinel)</span>
          <input id="file-input" type="file" style="display:none" accept=".zip,.msi,.exe,.msm,.cab,.7z">
        </div>
        <div id="driver-feedback" class="feedback" style="margin-top:10px;"></div>
        <div id="drivers-list" class="list" style="margin-top:10px;"></div>
      </div>

      <div id="pane-bottles" style="display:none;">
        <p class="card-desc" style="margin-bottom:10px;">Create isolated per-app Wine bottles with curated recipes (Quicken/WebView2 fix, CAD/DXVK, Creative/MSIX, Pro-Audio ASIO, Industrial/PLC).</p>
        <div class="input-row">
          <input id="bottle-name" type="text" placeholder="Bottle name (e.g. Quicken or SolidEdge)">
          <select id="bottle-recipe" style="padding:10px 12px;border-radius:10px;border:1px solid var(--border);background:var(--card);color:var(--ink);font-size:13px;">
            <option value="finance-quicken">Finance (Quicken / QuickBooks + WebView2 Fix)</option>
            <option value="cad-solidworks">CAD (SOLIDWORKS / Solid Edge + DXVK + WebView2)</option>
            <option value="creative-affinity">Creative / MSIX (Affinity V2 + DXVK)</option>
            <option value="audio-daw">Pro Audio DAW (WineASIO + iLok/eLicenser)</option>
            <option value="industrial-plc">Industrial / PLC / USB Dongle</option>
            <option value="legacy-32bit">Legacy 32-Bit Windows 7 App</option>
          </select>
          <button id="btn-create-bottle" class="primary sm" type="button">Create Bottle</button>
        </div>
        <div id="bottle-feedback" class="feedback" style="margin-top:10px;"></div>
        <div id="bottles-list" class="list" style="margin-top:10px;"></div>
      </div>

      <div id="pane-msix" style="display:none;">
        <p class="card-desc" style="margin-bottom:10px;">Drop any Windows Store / Windows App SDK <code>.msix</code> or <code>.appx</code> package (like Affinity V2). PlugWine unpacks it safely without Microsoft Store and adds the app to My Apps.</p>
        <div id="msix-dropzone" class="dropzone" tabindex="0">
          <strong>Click or drop an .msix or .appx package here</strong>
          <span>Parses AppxManifest.xml &amp; registers runnable .exe entry points automatically</span>
          <input id="msix-input" type="file" style="display:none" accept=".msix,.appx,.zip">
        </div>
        <div id="msix-feedback" class="feedback" style="margin-top:10px;"></div>
      </div>

      <div id="pane-subsystems" style="display:none;">
        <p class="card-desc" style="margin-bottom:10px;">Modular Windows 10/11 user-space subsystem translators (WinRT, Shell IFileOperation, DWM/Dark Mode, GDI dibdrv, AppModel/MSIX, Terminal Services, WebView2, Hardware IPC) — runs natively under Wine without a KVM VM.</p>
        <div id="subsystems-list" class="list"></div>
        <div id="subsystems-feedback" class="feedback" style="margin-top:10px;"></div>
      </div>
    </section>

    <!-- Step 3: Open & Save Windows Apps -->
    <section class="card wide" id="card-launch">
      <div>
        <div class="step-label">Step 3</div>
        <h2>Open &amp; Save Your Windows Programs</h2>
      </div>
      <p class="card-desc">Browse for any 64-bit or 32-bit Windows <code>.exe</code>. PlugWine automatically wires WinUSB, HID, SetupAPI, and Smart Card (WinSCard) bridges — save favorites for 1-click launch or desktop menu icons.</p>
      <div class="input-row">
        <input id="app-path" type="text" placeholder="Click Browse... to pick a Windows .exe program" aria-label="Path to Windows program">
        <button id="btn-browse" class="secondary" type="button">Browse...</button>
        <button id="btn-launch" class="primary" type="button">Open App</button>
        <button id="btn-save-app" class="secondary" type="button">Save to My Apps</button>
      </div>
      <label class="chk-row">
        <input id="chk-bridge-dlls" type="checkbox" checked>
        <span>Auto-enable WinUSB, HID, SetupAPI &amp; WinSCard bridge DLLs (recommended for dongle &amp; industrial apps)</span>
      </label>
      <div id="launch-feedback" class="feedback"></div>
      <div id="saved-apps-wrap" style="display:none;">
        <div class="step-label" style="margin-top:4px;">My Saved Apps</div>
        <div id="saved-apps-list" class="list"></div>
      </div>
    </section>

    <!-- Advanced / Details Card -->
    <section class="card wide adv-only" id="card-advanced">
      <div>
        <div class="step-label">Advanced Tools</div>
        <h2>Runtime, WebView2 Fix, LAN Discovery, Live I/O &amp; Turnkey Micro-VM</h2>
      </div>
      <div class="adv-row">
        <span>Wine runtime: <code id="wine-path-info">Checking...</code></span>
        <button id="btn-portable-wine-adv" class="secondary sm" type="button">Download Portable Wine</button>
      </div>
      <div class="adv-row">
        <span id="wine-health-info">32-bit WoW64 &amp; VC++ runtimes: Checking...</span>
        <span id="hw-ports-info" class="pill">HID/LPT: 0</span>
      </div>
      <div class="adv-row">
        <span id="webview2-info">WebView2 Wine fix (black login screens): Checking...</span>
        <button id="btn-fix-webview2" class="secondary sm" type="button">1-Click Fix WebView2</button>
      </div>
      <div class="adv-row">
        <span id="audio-info">Pro-Audio ASIO (PipeWire / WineASIO): Checking...</span>
        <span id="vm-host-info" class="pill">Tier 4 VM: Checking...</span>
      </div>
      <div class="adv-row">
        <span id="ccid-info">Smart Card (PC/SC CCID): Checking...</span>
        <div class="btn-row">
          <button id="btn-fix-usb-adv" class="secondary sm" type="button">Fix USB Permissions</button>
          <button id="btn-install-pcscd" class="secondary sm" type="button">Install Smart Card (pcscd)</button>
        </div>
      </div>
      <div class="adv-row" style="flex-direction:column;align-items:stretch;">
        <strong style="color:var(--ink);">LAN Licence Server Auto-Discovery (Sentinel, CodeMeter, Guardant, WibuKey, MARX, FlexNet)</strong>
        <div class="input-row">
          <input id="lan-host" type="text" placeholder="Optional server IP or hostname (e.g. 192.168.1.50)">
          <button id="btn-scan-lan" class="secondary sm" type="button">Scan Licence Servers</button>
        </div>
        <div id="lan-results" class="list"></div>
      </div>
      <div class="adv-row" style="flex-direction:column;align-items:stretch;">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
          <strong style="color:var(--ink);">Live Dongle &amp; Smart Card I/O Activity</strong>
          <button id="btn-refresh-activity" class="secondary sm" type="button">Refresh Log</button>
        </div>
        <div id="activity-log" class="feedback show" style="font-family:ui-monospace,monospace;font-size:12px;max-height:130px;overflow:auto;">No I/O activity yet. Turn on the Practice Dongle or run 1-Click Quick Test.</div>
      </div>
      <div class="adv-row" style="flex-direction:column;align-items:stretch;">
        <strong style="color:var(--ink);">Turnkey Tier 4 Micro-VM &amp; Seamless RemoteApp (Office 365, Adobe CC, Visual Studio, Revit, kernel drivers)</strong>
        <div class="input-row">
          <input id="vm-iso" type="text" placeholder="/path/to/Windows.iso">
          <input id="vm-disk" type="text" placeholder="/home/you/plugwine-vm.qcow2">
          <button id="btn-vm-plan" class="secondary sm" type="button">Preview VM Plan</button>
          <button id="btn-vm-quickstart" class="primary sm" type="button">Quickstart VM</button>
        </div>
        <div class="input-row">
          <input id="vm-app" type="text" placeholder="C:\Program Files\MyApp\App.exe">
          <button id="btn-vm-rdp" class="secondary sm" type="button">Generate .rdp</button>
          <button id="btn-vm-launch-app" class="primary sm" type="button">Launch Seamless Window</button>
        </div>
      </div>
      <div id="adv-feedback" class="feedback"></div>
    </section>
  </main>

  <footer id="footer-info">PlugWine (powered by Longene-ng) — Runs privately on 127.0.0.1 only. Your physical or software licences never leave this machine.</footer>
</div>

<!-- Built-in Visual File Picker Modal -->
<div id="fs-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-label="Choose a Windows program">
  <div class="modal">
    <div class="modal-head">
      <h3>Choose a Windows Program (.exe)</h3>
      <button id="btn-fs-close" class="secondary sm" type="button">Close</button>
    </div>
    <div class="modal-bar">
      <button id="btn-fs-up" class="secondary sm" type="button">Up</button>
      <button id="btn-fs-home" class="secondary sm" type="button">Home</button>
      <button id="btn-fs-dl" class="secondary sm" type="button">Downloads</button>
      <code id="fs-cur-dir" style="overflow:hidden;text-overflow:ellipsis;">/</code>
    </div>
    <div id="fs-entries" class="modal-list"></div>
  </div>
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
let fsState = { dir: '', parent: '', home: '' };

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
    showFeedback($('wine-feedback'), 'Could not contact local PlugWine server.', 'err');
  }
}

async function refresh() {
  try {
    const s = await api('/api/status');
    setBadge($('chk-wine'), s.wine_ok);
    setBadge($('chk-usb'), s.usb_ok && s.udev_ok);
    setBadge($('chk-dongle'), s.software_dongle_running);
    setBadge($('chk-ccid'), s.pcscd_running);
    setBadge($('chk-vm'), s.kvm_ok || s.vfio_ok);

    $('btn-fix-usb').style.display = s.udev_ok ? 'none' : 'inline-block';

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
    $('wine-path-info').textContent = s.wine_path || 'Not installed yet';
    $('wine-health-info').textContent = (s.wine_health_summary || '32-bit/VC++ status unavailable') +
      (s.wine_health_hint ? ' — ' + s.wine_health_hint : '');
    $('hw-ports-info').textContent = `hidraw: ${s.hidraw_count || 0} · LPT: ${s.parport_count || 0}`;
    $('ccid-info').textContent = s.pcscd_summary || 'Smart Card (PC/SC CCID) status unavailable';
    setWineButtonsDisabled(!!s.wine_installing);
    if (s.wine_installing && !winePollTimer) pollWineInstall();
    if (document.body.classList.contains('advanced')) refreshActivity();

    const sw = $('sw-dongle');
    sw.className = 'switch' + (s.software_dongle_running ? ' on' : '');
    sw.setAttribute('aria-pressed', String(s.software_dongle_running));
    $('dongle-sub').textContent = s.software_dongle_running
      ? `Plugged in (${s.software_dongle_serial}) — ready for Windows apps`
      : 'Off — click the switch to plug it in';

    const usbEl = $('usb-list');
    if (!s.devices || s.devices.length === 0) {
      usbEl.innerHTML = '<div class="muted-empty">No physical USB dongles plugged in right now (auto-detecting live). Turn on the Practice Dongle above or use a Licence Service on the right.</div>';
    } else {
      usbEl.innerHTML = s.devices.map(d =>
        `<div class="row-item"><div><div class="title">${d.name}</div><div class="sub">${d.reason}</div></div><span class="pill live">${d.tier}</span></div>`
      ).join('');
    }

    const svcEl = $('services-list');
    const sortedSvcs = (s.services || []).slice().sort((a, b) => (b.listening ? 1 : 0) - (a.listening ? 1 : 0));
    svcEl.innerHTML = sortedSvcs.map(sv => {
      const statusText = sv.listening ? 'Running' : (sv.port ? `Port ${sv.port}` : 'On demand');
      const liveClass = sv.listening ? ' live' : '';
      const btn = sv.port
        ? `<button class="secondary sm" onclick="toggleProxy('${sv.service}', ${sv.port})">${sv.proxy_active ? 'Stop Bridge' : 'Bridge'}</button>`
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

    const appsWrap = $('saved-apps-wrap');
    const appsList = $('saved-apps-list');
    if (s.apps && s.apps.length > 0) {
      appsWrap.style.display = 'block';
      appsList.innerHTML = s.apps.map(a =>
        `<div class="row-item"><div><div class="title">${a.name}</div><div class="sub">${a.exe_path}${a.bridge_dlls ? ' · WinUSB/HID/SetupAPI' : ''}</div></div>` +
        `<div class="btn-row"><button class="primary sm" onclick="launchSaved('${a.id}')">Open</button>` +
        `<button class="secondary sm" onclick="makeShortcut('${a.id}')">Menu Icon</button>` +
        `<button class="secondary sm" onclick="deleteApp('${a.id}')">Remove</button></div></div>`
      ).join('');
    } else {
      appsWrap.style.display = 'none';
    }

    $('footer-info').textContent = `PlugWine v${s.version} (powered by Longene-ng) — Running privately on 127.0.0.1. Never uploads files or modifies your kernel.`;
  } catch (e) {
    $('overall-text').textContent = 'Connection lost';
  }
}

async function openBrowser(dir = '') {
  $('fs-modal').classList.add('open');
  const d = await api('/api/fs/browse?dir=' + encodeURIComponent(dir));
  fsState = { dir: d.dir, parent: d.parent, home: d.home };
  $('fs-cur-dir').textContent = d.dir;
  const list = $('fs-entries');
  if (!d.entries || d.entries.length === 0) {
    list.innerHTML = '<div class="muted-empty">No subfolders or Windows .exe files here.</div>';
    return;
  }
  list.innerHTML = d.entries.map(e => {
    const icon = e.is_dir ? '📁' : (e.is_exe ? '🪟' : '📄');
    const tag = e.is_dir ? 'Folder' : (e.is_exe ? 'Windows App' : 'File');
    const enc = encodeURIComponent(e.path);
    return `<button class="fs-item" type="button" onclick="pickFsEntry('${enc}', ${e.is_dir})"><span>${icon} ${e.name}</span><span class="pill${e.is_exe ? ' live' : ''}">${tag}</span></button>`;
  }).join('');
}

function pickFsEntry(encPath, isDir) {
  const p = decodeURIComponent(encPath);
  if (isDir) {
    openBrowser(p);
  } else {
    $('app-path').value = p;
    $('fs-modal').classList.remove('open');
  }
}
window.pickFsEntry = pickFsEntry;

async function launchSaved(id) {
  showFeedback($('launch-feedback'), 'Starting your Windows program...');
  const r = await api('/api/run-app?app_id=' + encodeURIComponent(id), { method: 'POST' });
  showFeedback($('launch-feedback'), r.message, r.ok ? 'ok' : 'err');
}
async function makeShortcut(id) {
  const r = await api('/api/apps/shortcut?id=' + encodeURIComponent(id), { method: 'POST' });
  showFeedback($('launch-feedback'), r.message, r.ok ? 'ok' : 'err');
}
async function deleteApp(id) {
  const r = await api('/api/apps/delete?id=' + encodeURIComponent(id), { method: 'POST' });
  showFeedback($('launch-feedback'), r.message, r.ok ? 'ok' : 'err');
  refresh();
}
window.launchSaved = launchSaved;
window.makeShortcut = makeShortcut;
window.deleteApp = deleteApp;

async function fixUsb() {
  showFeedback($('top-feedback'), 'Installing USB dongle & serial udev permissions (may prompt for administrator approval)...');
  const r = await api('/api/usb/fix-permissions', { method: 'POST' });
  showFeedback($('top-feedback'), r.message, r.ok ? 'ok' : 'err');
  refresh();
}

$('btn-install-wine').addEventListener('click', () => startWineInstall('auto'));
$('btn-install-wine-portable').addEventListener('click', () => startWineInstall('portable'));
$('btn-portable-wine-adv').addEventListener('click', () => startWineInstall('portable'));
$('btn-fix-usb').addEventListener('click', fixUsb);
$('btn-fix-usb-adv').addEventListener('click', fixUsb);

$('btn-install-pcscd').addEventListener('click', async () => {
  showFeedback($('adv-feedback'), 'Installing Smart Card (pcscd + CCID) support...');
  const r = await api('/api/usb/install-pcscd', { method: 'POST' });
  showFeedback($('adv-feedback'), r.message, r.ok ? 'ok' : 'err');
  refresh();
});

$('btn-export-trace').addEventListener('click', () => {
  window.location.href = '/api/trace';
});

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
  const adv = document.body.classList.contains('advanced');
  $('btn-mode').textContent = adv ? 'Simple View' : 'Show Details';
  if (adv) refreshActivity();
});

async function refreshActivity() {
  try {
    const r = await api('/api/activity');
    const ev = r.events || [];
    $('activity-log').textContent = ev.length
      ? ev.join('\n')
      : 'No I/O activity yet. Turn on the Practice Dongle or run 1-Click Quick Test.';
  } catch (e) {}
}

$('btn-refresh-activity').addEventListener('click', refreshActivity);

$('btn-scan-lan').addEventListener('click', async () => {
  const host = $('lan-host').value.trim();
  const out = $('lan-results');
  out.innerHTML = '<div class="muted-empty">Scanning licence servers...</div>';
  try {
    const r = await api('/api/discover?host=' + encodeURIComponent(host));
    const list = r.servers || [];
    if (!list.length) {
      out.innerHTML = '<div class="muted-empty">No Sentinel, CodeMeter, Guardant, WibuKey, or MARX servers replied' + (host ? ' on localhost or ' + host : ' on localhost') + '.</div>';
    } else {
      out.innerHTML = list.map(s =>
        `<div class="row-item"><div><div class="title">${s.name}</div><div class="sub">${s.host}:${s.port} (${s.service})</div></div><span class="pill live">${s.local ? 'Local' : 'LAN'}</span></div>`
      ).join('');
    }
  } catch (e) {
    out.innerHTML = '<div class="muted-empty">Scan failed.</div>';
  }
});

function setSetupTab(active) {
  for (const t of ['services', 'drivers', 'bottles', 'msix', 'subsystems']) {
    $('tab-' + t).classList.toggle('active', t === active);
    $('pane-' + t).style.display = (t === active) ? 'block' : 'none';
  }
  if (active === 'bottles') refreshBottles();
  if (active === 'subsystems') refreshSubsystems();
}
$('tab-services').addEventListener('click', () => setSetupTab('services'));
$('tab-drivers').addEventListener('click', () => setSetupTab('drivers'));
$('tab-bottles').addEventListener('click', () => setSetupTab('bottles'));
$('tab-msix').addEventListener('click', () => setSetupTab('msix'));
$('tab-subsystems').addEventListener('click', () => setSetupTab('subsystems'));

async function refreshSubsystems() {
  try {
    const r = await api('/api/subsystems');
    const el = $('subsystems-list');
    if (!el) return;
    el.innerHTML = (r.subsystems || []).map(s =>
      `<div class="row-item"><div><div class="title">${s.name} <code>${s.id}</code></div>` +
      `<div class="sub">${s.unblocks}</div></div>` +
      `<button class="${s.enabled ? 'primary' : 'secondary'} sm" onclick="toggleSubsystem('${s.id}',${s.enabled ? 0 : 1})">${s.enabled ? 'Active' : 'Disabled'}</button></div>`
    ).join('');
  } catch (e) {}
}

async function toggleSubsystem(id, enabled) {
  const r = await api('/api/subsystems/toggle?id=' + encodeURIComponent(id) + '&enabled=' + enabled, { method: 'POST' });
  showFeedback($('subsystems-feedback'), r.message, r.ok ? 'ok' : 'err');
  refreshSubsystems();
}
window.toggleSubsystem = toggleSubsystem;

async function refreshBottles() {
  try {
    const r = await api('/api/bottles');
    if (r.webview2 && $('webview2-info')) $('webview2-info').textContent = r.webview2.summary;
    if (r.audio && $('audio-info')) $('audio-info').textContent = r.audio.summary;
    if (r.vm_host && $('vm-host-info')) $('vm-host-info').textContent = r.vm_host.ready ? 'Tier 4 VM: Ready' : 'Tier 4 VM: Setup Needed';
    const el = $('bottles-list');
    if (!el) return;
    if (!r.bottles || r.bottles.length === 0) {
      el.innerHTML = '<div class="muted-empty">No isolated app bottles yet. Pick a recipe above (e.g. Finance or CAD) and click Create Bottle.</div>';
    } else {
      el.innerHTML = r.bottles.map(b =>
        `<div class="row-item"><div><div class="title">${b.name}</div><div class="sub">${b.arch} · ${b.windows_version}${b.recipe_id ? ' · ' + b.recipe_id : ''}${b.webview2_fix ? ' · WebView2 OK' : ''}</div></div>` +
        `<div class="btn-row"><button class="secondary sm" onclick="installBottleComp('${b.id}','webview2-fixed')">Fix WebView2</button>` +
        `<button class="secondary sm" onclick="installBottleComp('${b.id}','vcrun2022')">+ VC++</button></div></div>`
      ).join('');
    }
  } catch (e) {}
}

async function installBottleComp(id, comp) {
  showFeedback($('bottle-feedback'), `Applying ${comp} to bottle '${id}'...`);
  const r = await api('/api/bottles/component?id=' + encodeURIComponent(id) + '&comp=' + encodeURIComponent(comp), { method: 'POST' });
  showFeedback($('bottle-feedback'), r.message, r.ok ? 'ok' : 'err');
  refreshBottles();
}
window.installBottleComp = installBottleComp;

$('btn-create-bottle').addEventListener('click', async () => {
  const name = $('bottle-name').value.trim() || 'My App Bottle';
  const recipe = $('bottle-recipe').value;
  showFeedback($('bottle-feedback'), `Creating bottle '${name}' with recipe '${recipe}'...`);
  const r = await api('/api/bottles/create?name=' + encodeURIComponent(name) + '&recipe=' + encodeURIComponent(recipe), { method: 'POST' });
  showFeedback($('bottle-feedback'), r.message, r.ok ? 'ok' : 'err');
  refreshBottles();
});

async function uploadMsix(file) {
  if (!file) return;
  showFeedback($('msix-feedback'), `Safely unpacking ${file.name} (parsing AppxManifest.xml without Microsoft Store)...`);
  const buf = await file.arrayBuffer();
  const r = await api('/api/msix/upload?name=' + encodeURIComponent(file.name), {
    method: 'POST',
    headers: { 'Content-Type': 'application/octet-stream' },
    body: buf
  });
  showFeedback($('msix-feedback'), r.message, r.ok ? 'ok' : 'err');
  refresh();
}
const mdz = $('msix-dropzone');
mdz.addEventListener('click', () => $('msix-input').click());
mdz.addEventListener('dragover', e => { e.preventDefault(); mdz.classList.add('drag'); });
mdz.addEventListener('dragleave', () => mdz.classList.remove('drag'));
mdz.addEventListener('drop', e => {
  e.preventDefault();
  mdz.classList.remove('drag');
  if (e.dataTransfer.files.length) uploadMsix(e.dataTransfer.files[0]);
});
$('msix-input').addEventListener('change', e => {
  if (e.target.files.length) uploadMsix(e.target.files[0]);
});

$('btn-fix-webview2').addEventListener('click', async () => {
  showFeedback($('adv-feedback'), 'Applying Chromium WebView2 Wine sandbox/GPU fix...');
  const r = await api('/api/webview2/setup', { method: 'POST' });
  showFeedback($('adv-feedback'), r.message, r.ok ? 'ok' : 'err');
  refreshBottles();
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

$('btn-browse').addEventListener('click', () => openBrowser(fsState.dir || ''));
$('btn-fs-close').addEventListener('click', () => $('fs-modal').classList.remove('open'));
$('btn-fs-up').addEventListener('click', () => openBrowser(fsState.parent || '/'));
$('btn-fs-home').addEventListener('click', () => openBrowser(fsState.home || '/'));
$('btn-fs-dl').addEventListener('click', () => openBrowser((fsState.home || '') + '/Downloads'));

$('btn-launch').addEventListener('click', async () => {
  const path = $('app-path').value.trim();
  if (!path) {
    showFeedback($('launch-feedback'), 'Pick or enter a Windows .exe program first.', 'err');
    return;
  }
  const bridge = $('chk-bridge-dlls').checked ? '1' : '0';
  showFeedback($('launch-feedback'), 'Starting your Windows program...');
  const r = await api('/api/run-app?path=' + encodeURIComponent(path) + '&bridge=' + bridge, { method: 'POST' });
  showFeedback($('launch-feedback'), r.message, r.ok ? 'ok' : 'err');
});

$('btn-save-app').addEventListener('click', async () => {
  const path = $('app-path').value.trim();
  if (!path) {
    showFeedback($('launch-feedback'), 'Pick a Windows .exe first before saving it to My Apps.', 'err');
    return;
  }
  const bridge = $('chk-bridge-dlls').checked ? '1' : '0';
  const r = await api('/api/apps/save?path=' + encodeURIComponent(path) + '&bridge=' + bridge, { method: 'POST' });
  showFeedback($('launch-feedback'), r.message, r.ok ? 'ok' : 'err');
  refresh();
});

$('btn-vm-plan').addEventListener('click', async () => {
  const iso = $('vm-iso').value.trim();
  const disk = $('vm-disk').value.trim();
  const r = await api('/api/vm/plan?iso=' + encodeURIComponent(iso) + '&disk=' + encodeURIComponent(disk), { method: 'POST' });
  showFeedback($('adv-feedback'), r.message, r.ok ? 'ok' : 'err');
});

$('btn-vm-quickstart').addEventListener('click', async () => {
  const iso = $('vm-iso').value.trim();
  const disk = $('vm-disk').value.trim();
  const r = await api('/api/vm/quickstart?iso=' + encodeURIComponent(iso) + '&disk=' + encodeURIComponent(disk), { method: 'POST' });
  showFeedback($('adv-feedback'), r.message, r.ok ? 'ok' : 'err');
});

$('btn-vm-rdp').addEventListener('click', async () => {
  const app = $('vm-app').value.trim();
  const r = await api('/api/vm/rdp?app=' + encodeURIComponent(app), { method: 'POST' });
  showFeedback($('adv-feedback'), r.message, r.ok ? 'ok' : 'err');
});

$('btn-vm-launch-app').addEventListener('click', async () => {
  const app = $('vm-app').value.trim();
  const r = await api('/api/vm/launch-app?app=' + encodeURIComponent(app), { method: 'POST' });
  showFeedback($('adv-feedback'), r.message, r.ok ? 'ok' : 'err');
});

refresh();
refreshBottles();
setInterval(() => { if (!document.hidden) refresh(); }, 4000);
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

    // Live I/O activity monitor ring buffer (most recent 40 events).
    std::vector<std::string> activity_log;

    void log_activity_locked(const std::string& line) {
        if (activity_log.size() >= 40) activity_log.erase(activity_log.begin());
        activity_log.push_back(line);
    }

    static const char* msg_type_name(ipc::MessageType t) {
        switch (t) {
            case ipc::MessageType::Ping: return "Ping";
            case ipc::MessageType::OpenDevice: return "OpenDevice";
            case ipc::MessageType::Ioctl: return "DeviceIoControl";
            case ipc::MessageType::CloseDevice: return "CloseDevice";
            case ipc::MessageType::EnumInterfaces: return "SetupAPI Enum";
            case ipc::MessageType::ReadFile: return "ReadFile";
            case ipc::MessageType::WriteFile: return "WriteFile";
            case ipc::MessageType::SmartCard: return "WinSCard";
        }
        return "IPC";
    }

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
        log_activity_locked("[dongle] Practice software dongle unplugged");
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
        log_activity_locked("[dongle] Practice software dongle plugged in (SOFT-0001)");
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
                    {
                        std::lock_guard<std::mutex> lk(mu);
                        std::ostringstream ev;
                        ev << "[ipc] " << msg_type_name(msg.type)
                           << " code=0x" << std::hex << msg.ioctl_code << std::dec
                           << " in=" << msg.payload.size() << "B"
                           << " -> out=" << resp.payload.size() << "B"
                           << (resp.status == NtStatus::Success ? " OK" : " ERR");
                        log_activity_locked(ev.str());
                    }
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
        std::string err = "Could not start PlugWine GUI on 127.0.0.1:" +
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
            "<rect x='42' y='20' width='44' height='24' rx='5' fill='#B9E6E2'/>"
            "<rect x='30' y='42' width='68' height='62' rx='18' fill='#FFF'/>"
            "<path d='M64 54 C64 54 78 70 78 79 C78 86.7 71.7 93 64 93 C56.3 93 50 86.7 50 79 C50 70 64 54 64 54 Z' fill='#BE123C'/>"
            "</svg>";
        send_http(fd, 200, "OK", "image/svg+xml", kFavicon);
        return;
    }

    if (method == "GET" && path == "/api/trace") {
        std::string rep = build_diagnostic_report();
        send_http(fd, 200, "OK", "text/plain; charset=utf-8", rep,
                  "Content-Disposition: attachment; filename=\"plugwine-support-report.txt\"\r\n");
        return;
    }

    if (method == "GET" && path == "/api/fs/browse") {
        const char* home_env = std::getenv("HOME");
        fs::path home = home_env && *home_env ? fs::path(home_env) : fs::path("/");
        std::string req_dir = query_param(query, "dir");
        std::error_code ec;
        fs::path cur = req_dir.empty() ? home : fs::path(req_dir);
        if (!fs::exists(cur, ec) || !fs::is_directory(cur, ec)) cur = home;
        fs::path canon = fs::weakly_canonical(cur, ec);
        if (!ec) cur = canon;
        fs::path parent = cur.has_parent_path() ? cur.parent_path() : cur;

        struct FsItem { std::string name; std::string path; bool is_dir; bool is_exe; };
        std::vector<FsItem> items;
        for (const auto& entry : fs::directory_iterator(cur, fs::directory_options::skip_permission_denied, ec)) {
            std::string name = entry.path().filename().string();
            if (name.empty() || name[0] == '.') continue;
            bool is_dir = entry.is_directory(ec);
            bool is_exe = !is_dir && ends_with_ci(name, ".exe");
            bool show = is_dir || is_exe || ends_with_ci(name, ".msi") || ends_with_ci(name, ".zip");
            if (!show) continue;
            items.push_back({name, entry.path().string(), is_dir, is_exe});
            if (items.size() >= 200) break;
        }
        std::sort(items.begin(), items.end(), [](const FsItem& a, const FsItem& b) {
            if (a.is_dir != b.is_dir) return a.is_dir > b.is_dir;
            if (a.is_exe != b.is_exe) return a.is_exe > b.is_exe;
            return a.name < b.name;
        });

        std::ostringstream j;
        j << "{\"dir\":\"" << json_escape(cur.string()) << "\","
          << "\"parent\":\"" << json_escape(parent.string()) << "\","
          << "\"home\":\"" << json_escape(home.string()) << "\","
          << "\"entries\":[";
        for (size_t i = 0; i < items.size(); ++i) {
            if (i) j << ",";
            j << "{\"name\":\"" << json_escape(items[i].name) << "\","
              << "\"path\":\"" << json_escape(items[i].path) << "\","
              << "\"is_dir\":" << (items[i].is_dir ? "true" : "false") << ","
              << "\"is_exe\":" << (items[i].is_exe ? "true" : "false") << "}";
        }
        j << "]}";
        send_http(fd, 200, "OK", "application/json", j.str());
        return;
    }

    if (method == "GET" && path == "/api/status") {
        auto wine_plan = detect_wine_install_plan();
        auto wine_health = inspect_wine_runtime_health();
        auto usb_st = inspect_usb_and_ccid_status();
        auto hidraws = enumerate_hidraw();
        auto parports = enumerate_parports();
        auto compat_db = builtin_compat_db();
        bool wine_ok = wine_plan.wine_installed;
        bool usb_ok = path_exists("/sys/bus/usb/devices");
        bool kvm_ok = path_exists("/dev/kvm");
        bool vfio_ok = path_exists("/dev/vfio/vfio");
        auto devices = enumerate_usb_sysfs();
        DriverStore store(default_store_path());
        auto drivers = store.list();
        auto profiles = known_service_profiles();
        AppLibrary app_lib;
        auto saved_apps = app_lib.list();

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
          << "\"brand\":\"PlugWine\","
          << "\"wine_ok\":" << (wine_ok ? "true" : "false") << ","
          << "\"wine_path\":\"" << json_escape(wine_plan.wine_path) << "\","
          << "\"wine_distro_manager\":\"" << json_escape(wine_plan.distro_manager) << "\","
          << "\"wine_summary\":\"" << json_escape(wine_plan.summary) << "\","
          << "\"wine32_ready\":" << (wine_health.wine32_ready ? "true" : "false") << ","
          << "\"vcrun_present\":" << (wine_health.vcrun_present ? "true" : "false") << ","
          << "\"wine_health_summary\":\"" << json_escape(wine_health.summary) << "\","
          << "\"wine_health_hint\":\"" << json_escape(wine_health.fix_hint) << "\","
          << "\"hidraw_count\":" << hidraws.size() << ","
          << "\"parport_count\":" << parports.size() << ","
          << "\"wine_installing\":" << (wine_installing ? "true" : "false") << ","
          << "\"usb_ok\":" << (usb_ok ? "true" : "false") << ","
          << "\"udev_ok\":" << (usb_st.udev_rule_installed ? "true" : "false") << ","
          << "\"usb_perm_summary\":\"" << json_escape(usb_st.usb_summary) << "\","
          << "\"pcscd_running\":" << (usb_st.pcscd_running ? "true" : "false") << ","
          << "\"pcscd_installed\":" << (usb_st.pcscd_installed ? "true" : "false") << ","
          << "\"ccid_readers\":" << usb_st.ccid_readers << ","
          << "\"pcscd_summary\":\"" << json_escape(usb_st.pcscd_summary) << "\","
          << "\"kvm_ok\":" << (kvm_ok ? "true" : "false") << ","
          << "\"vfio_ok\":" << (vfio_ok ? "true" : "false") << ","
          << "\"software_dongle_running\":" << (dongle_on ? "true" : "false") << ","
          << "\"software_dongle_serial\":\"" << json_escape(dongle_serial) << "\","
          << "\"software_dongle_socket\":\"" << json_escape(dongle_sock) << "\","
          << "\"devices\":[";
        for (size_t i = 0; i < devices.size(); ++i) {
            const auto& d = devices[i];
            auto c = classify(d);
            std::string reason = c.reason;
            if (auto hit = lookup_compat(compat_db, d.vendor_id, d.product_id)) {
                reason = hit->note + " (" + c.reason + ")";
            }
            std::string name = d.manufacturer.empty()
                                   ? (d.product.empty() ? "USB Device" : d.product)
                                   : d.manufacturer + " " + d.product;
            if (i) j << ",";
            j << "{\"name\":\"" << json_escape(name) << "\","
              << "\"tier\":\"" << json_escape(tier_name(c.tier)) << "\","
              << "\"reason\":\"" << json_escape(reason) << "\"}";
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
        j << "],\"apps\":[";
        for (size_t i = 0; i < saved_apps.size(); ++i) {
            const auto& a = saved_apps[i];
            if (i) j << ",";
            j << "{\"id\":\"" << json_escape(a.id) << "\","
              << "\"name\":\"" << json_escape(a.name) << "\","
              << "\"exe_path\":\"" << json_escape(a.exe_path) << "\","
              << "\"wine_prefix\":\"" << json_escape(a.wine_prefix) << "\","
              << "\"bridge_dlls\":" << (a.bridge_dlls ? "true" : "false") << "}";
        }
        j << "]}";
        send_http(fd, 200, "OK", "application/json", j.str());
        return;
    }

    if (method == "GET" && path == "/api/activity") {
        std::vector<std::string> evs;
        {
            std::lock_guard<std::mutex> lk(state_->mu);
            evs = state_->activity_log;
        }
        std::ostringstream j;
        j << "{\"events\":[";
        for (size_t i = 0; i < evs.size(); ++i) {
            if (i) j << ",";
            j << "\"" << json_escape(evs[i]) << "\"";
        }
        j << "]}";
        send_http(fd, 200, "OK", "application/json", j.str());
        return;
    }

    if (method == "GET" && path == "/api/discover") {
        std::vector<std::string> hosts;
        std::string h = query_param(query, "host");
        if (!h.empty()) hosts.push_back(h);
        auto found = discover_licence_servers(hosts, 60);
        std::ostringstream j;
        j << "{\"servers\":[";
        for (size_t i = 0; i < found.size(); ++i) {
            if (i) j << ",";
            j << "{\"host\":\"" << json_escape(found[i].host) << "\","
              << "\"service\":\"" << json_escape(found[i].service) << "\","
              << "\"name\":\"" << json_escape(found[i].name) << "\","
              << "\"port\":" << found[i].port << ","
              << "\"local\":" << (found[i].local ? "true" : "false") << "}";
        }
        j << "]}";
        send_http(fd, 200, "OK", "application/json", j.str());
        return;
    }

    if (method == "POST" && path == "/api/usb/fix-permissions") {
        bool dry = query_param(query, "dry_run") == "1";
        auto r = apply_usb_permissions_fix(dry);
        send_http(fd, 200, "OK", "application/json",
                  std::string("{\"ok\":") + (r.ok ? "true" : "false") +
                      ",\"message\":\"" + json_escape(r.message) + "\"}");
        return;
    }

    if (method == "POST" && path == "/api/usb/install-pcscd") {
        bool dry = query_param(query, "dry_run") == "1";
        auto r = install_pcscd_inline(dry);
        send_http(fd, 200, "OK", "application/json",
                  std::string("{\"ok\":") + (r.ok ? "true" : "false") +
                      ",\"message\":\"" + json_escape(r.message) + "\"}");
        return;
    }

    if (method == "POST" && path == "/api/apps/save") {
        std::string exe = query_param(query, "path");
        if (exe.empty()) {
            send_http(fd, 200, "OK", "application/json",
                      "{\"ok\":false,\"message\":\"Pick a Windows .exe file first.\"}");
            return;
        }
        SavedApp app;
        app.exe_path = exe;
        app.name = query_param(query, "name");
        app.wine_prefix = query_param(query, "prefix");
        app.bridge_dlls = query_param(query, "bridge") != "0";
        AppLibrary lib;
        auto saved = lib.save(std::move(app));
        send_http(fd, 200, "OK", "application/json",
                  "{\"ok\":true,\"id\":\"" + json_escape(saved.id) +
                      "\",\"message\":\"Saved '" + json_escape(saved.name) +
                      "' to My Apps! Launch it anytime in one click.\"}");
        return;
    }

    if (method == "POST" && path == "/api/apps/delete") {
        std::string id = query_param(query, "id");
        AppLibrary lib;
        bool ok = lib.remove(id);
        send_http(fd, 200, "OK", "application/json",
                  std::string("{\"ok\":") + (ok ? "true" : "false") +
                      ",\"message\":\"" +
                      (ok ? "Removed app from My Apps." : "App not found.") + "\"}");
        return;
    }

    if (method == "POST" && path == "/api/apps/shortcut") {
        std::string id = query_param(query, "id");
        AppLibrary lib;
        auto found = lib.find(id);
        if (!found) {
            send_http(fd, 200, "OK", "application/json",
                      "{\"ok\":false,\"message\":\"Saved app not found.\"}");
            return;
        }
        std::error_code ec;
        fs::path self = fs::read_symlink("/proc/self/exe", ec);
        std::string bin = ec || self.empty() ? "plugwine" : self.string();
        std::string err;
        auto desk = create_app_desktop_shortcut(*found, bin, err);
        if (desk.empty()) {
            send_http(fd, 200, "OK", "application/json",
                      "{\"ok\":false,\"message\":\"" + json_escape(err) + "\"}");
            return;
        }
        send_http(fd, 200, "OK", "application/json",
                  "{\"ok\":true,\"message\":\"Added '" + json_escape(found->name) +
                      " (PlugWine)' to your Linux Applications Menu! (" +
                      json_escape(desk.string()) + ")\"}");
        return;
    }

    if (method == "POST" && path == "/api/vm/plan") {
        std::string iso = query_param(query, "iso");
        std::string disk = query_param(query, "disk");
        auto plan = plan_vm_provision(iso, disk, 32);
        if (!plan.problem.empty()) {
            send_http(fd, 200, "OK", "application/json",
                      "{\"ok\":false,\"message\":\"" + json_escape(plan.problem) + "\"}");
            return;
        }
        std::ostringstream m;
        m << "Tier 4 Micro-VM Plan (dry run):\n";
        for (size_t i = 0; i < plan.steps.size(); ++i)
            m << "  " << (i + 1) << ". " << plan.steps[i] << "\n";
        m << "Run in terminal: plugwine vm create --iso " << iso << " --disk " << disk;
        send_http(fd, 200, "OK", "application/json",
                  "{\"ok\":true,\"message\":\"" + json_escape(m.str()) + "\"}");
        return;
    }

    if (method == "POST" && path == "/api/vm/rdp") {
        std::string app = query_param(query, "app");
        auto rp = plan_remoteapp(app, "127.0.0.1", 3389, "PlugWine");
        if (!rp.problem.empty()) {
            send_http(fd, 200, "OK", "application/json",
                      "{\"ok\":false,\"message\":\"" + json_escape(rp.problem) + "\"}");
            return;
        }
        std::ostringstream m;
        m << "Seamless RemoteApp .rdp profile ready:\n" << rp.rdp_file;
        send_http(fd, 200, "OK", "application/json",
                  "{\"ok\":true,\"message\":\"" + json_escape(m.str()) + "\"}");
        return;
    }

    if (method == "POST" && path == "/api/vm/quickstart") {
        VmQuickstartConfig cfg;
        cfg.iso = query_param(query, "iso");
        cfg.disk = query_param(query, "disk");
        bool dry = query_param(query, "dry_run") == "1";
        auto r = run_vm_quickstart(cfg, dry);
        send_http(fd, 200, "OK", "application/json",
                  std::string("{\"ok\":") + (r.ok ? "true" : "false") +
                      ",\"message\":\"" + json_escape(r.message) + "\"}");
        return;
    }

    if (method == "POST" && path == "/api/vm/launch-app") {
        std::string app = query_param(query, "app");
        bool dry = query_param(query, "dry_run") == "1";
        auto r = launch_remoteapp(app, "127.0.0.1", 3389, "PlugWine", dry);
        send_http(fd, 200, "OK", "application/json",
                  std::string("{\"ok\":") + (r.ok ? "true" : "false") +
                      ",\"message\":\"" + json_escape(r.message) + "\"}");
        return;
    }

    if (method == "GET" && path == "/api/bottles") {
        BottleManager mgr;
        auto bottles = mgr.list();
        auto recipes = builtin_app_recipes();
        auto wv = inspect_webview2_status();
        auto aud = inspect_audio_bridge_status();
        auto vmh = inspect_vm_host_readiness();
        std::ostringstream j;
        j << "{\"bottles\":[";
        for (size_t i = 0; i < bottles.size(); ++i) {
            const auto& b = bottles[i];
            if (i) j << ",";
            j << "{\"id\":\"" << json_escape(b.id) << "\","
              << "\"name\":\"" << json_escape(b.name) << "\","
              << "\"prefix_path\":\"" << json_escape(b.prefix_path.string()) << "\","
              << "\"arch\":\"" << json_escape(b.arch) << "\","
              << "\"windows_version\":\"" << json_escape(b.windows_version) << "\","
              << "\"recipe_id\":\"" << json_escape(b.recipe_id) << "\","
              << "\"webview2_fix\":" << (b.webview2_fix ? "true" : "false") << "}";
        }
        j << "],\"recipes\":[";
        for (size_t i = 0; i < recipes.size(); ++i) {
            const auto& r = recipes[i];
            if (i) j << ",";
            j << "{\"id\":\"" << json_escape(r.id) << "\","
              << "\"name\":\"" << json_escape(r.name) << "\","
              << "\"category\":\"" << json_escape(r.category) << "\","
              << "\"arch\":\"" << json_escape(r.arch) << "\","
              << "\"description\":\"" << json_escape(r.description) << "\"}";
        }
        j << "],\"webview2\":{\"fixed_runtime\":"
          << (wv.fixed_runtime_present ? "true" : "false")
          << ",\"fix_active\":" << (wv.reg_workaround_present ? "true" : "false")
          << ",\"summary\":\"" << json_escape(wv.summary) << "\"},"
          << "\"audio\":{\"wineasio\":" << (aud.wineasio_present ? "true" : "false")
          << ",\"summary\":\"" << json_escape(aud.summary) << "\"},"
          << "\"vm_host\":{\"ready\":"
          << ((vmh.kvm_ok && vmh.qemu_ok && vmh.freerdp_ok) ? "true" : "false")
          << ",\"summary\":\"" << json_escape(vmh.summary) << "\"}}";
        send_http(fd, 200, "OK", "application/json", j.str());
        return;
    }

    if (method == "POST" && path == "/api/bottles/create") {
        std::string name = query_param(query, "name");
        std::string recipe = query_param(query, "recipe");
        bool dry = query_param(query, "dry_run") == "1";
        BottleManager mgr;
        auto b = mgr.create(name, recipe, "", "", dry);
        send_http(fd, 200, "OK", "application/json",
                  "{\"ok\":true,\"id\":\"" + json_escape(b.id) +
                      "\",\"message\":\"Created isolated bottle '" + json_escape(b.name) +
                      "' (" + json_escape(b.arch) + ", " + json_escape(b.windows_version) +
                      (b.webview2_fix ? ", WebView2 fix applied" : "") + ").\"}");
        return;
    }

    if (method == "POST" && path == "/api/bottles/component") {
        std::string id = query_param(query, "id");
        std::string comp = query_param(query, "comp");
        bool dry = query_param(query, "dry_run") == "1";
        BottleManager mgr;
        auto r = mgr.install_component(id, comp, dry);
        send_http(fd, 200, "OK", "application/json",
                  std::string("{\"ok\":") + (r.ok ? "true" : "false") +
                      ",\"message\":\"" + json_escape(r.message) + "\"}");
        return;
    }

    if (method == "POST" && path == "/api/webview2/setup") {
        std::string pfx = query_param(query, "prefix");
        bool dry = query_param(query, "dry_run") == "1";
        auto r = configure_webview2_for_prefix(pfx, {}, dry);
        send_http(fd, 200, "OK", "application/json",
                  std::string("{\"ok\":") + (r.ok ? "true" : "false") +
                      ",\"message\":\"" + json_escape(r.message) + "\"}");
        return;
    }

    if (method == "POST" && path == "/api/msix/upload") {
        std::string fname = query_param(query, "name");
        if (fname.empty()) fname = "package.msix";
        std::vector<uint8_t> bytes(body.begin(), body.end());
        auto r = unpack_msix_bytes(bytes, fname, {}, true);
        send_http(fd, 200, "OK", "application/json",
                  std::string("{\"ok\":") + (r.ok ? "true" : "false") +
                      ",\"saved_app_id\":\"" + json_escape(r.saved_app_id) +
                      "\",\"message\":\"" + json_escape(r.message) + "\"}");
        return;
    }

    if (method == "GET" && path == "/api/subsystems") {
        auto items = list_subsystems();
        std::ostringstream j;
        j << "{\"env\":\"" << json_escape(build_plugwine_subsys_env()) << "\",\"subsystems\":[";
        for (size_t i = 0; i < items.size(); ++i) {
            if (i) j << ",";
            j << "{\"id\":\"" << json_escape(items[i].id) << "\","
              << "\"name\":\"" << json_escape(items[i].name) << "\","
              << "\"layer\":\"" << json_escape(items[i].layer) << "\","
              << "\"enabled\":" << (items[i].enabled ? "true" : "false") << ","
              << "\"unblocks\":\"" << json_escape(items[i].unblocks) << "\"}";
        }
        j << "]}";
        send_http(fd, 200, "OK", "application/json", j.str());
        return;
    }

    if (method == "POST" && path == "/api/subsystems/toggle") {
        std::string id = query_param(query, "id");
        bool en = query_param(query, "enabled") != "0";
        bool ok = set_subsystem_enabled(id, en);
        send_http(fd, 200, "OK", "application/json",
                  std::string("{\"ok\":") + (ok ? "true" : "false") +
                      ",\"env\":\"" + json_escape(build_plugwine_subsys_env()) +
                      "\",\"message\":\"" +
                      json_escape(ok ? (std::string(en ? "Enabled '" : "Disabled '") + id +
                                        "' subsystem translator (PLUGWINE_SUBSYS=" +
                                        build_plugwine_subsys_env() + ").")
                                     : ("Unknown subsystem: " + id)) +
                      "\"}");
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
        ipc::Message enum_m{ipc::MessageType::EnumInterfaces, 0, 0, {}};
        auto r0 = test_dongle.handle(enum_m);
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
        auto r6 = test_dongle.handle({ipc::MessageType::WriteFile, 6, 0,
                                      {'P', 'W', '4', '1'}});
        auto r7 = test_dongle.handle({ipc::MessageType::ReadFile, 7, 16, {}});
        auto r8 = test_dongle.handle({ipc::MessageType::SmartCard, 8, 1 /* ListReaders */, {}});
        auto r9 = test_dongle.handle({ipc::MessageType::SmartCard, 9, 3 /* Transmit */,
                                      {0x00, 0xA4, 0x04, 0x00}});
        bool scard_ok = r8.status == NtStatus::Success && !r8.payload.empty() &&
                        r9.status == NtStatus::Success && r9.payload.size() >= 2 &&
                        r9.payload[r9.payload.size() - 2] == 0x90 &&
                        r9.payload[r9.payload.size() - 1] == 0x00;
        bool ok = r0.status == NtStatus::Success && !r0.payload.empty() &&
                  r1.status == NtStatus::Success &&
                  r2.status == NtStatus::Success &&
                  r3.status == NtStatus::Success &&
                  r4.status == NtStatus::Success &&
                  r5.status == NtStatus::Success &&
                  std::string(r5.payload.begin(), r5.payload.end()) == "OK" &&
                  r6.status == NtStatus::Success &&
                  r7.status == NtStatus::Success &&
                  std::string(r7.payload.begin(), r7.payload.end()) == "PW41" &&
                  scard_ok;
        std::string serial(r2.payload.begin(), r2.payload.end());
        {
            std::lock_guard<std::mutex> lk(state_->mu);
            state_->log_activity_locked(
                ok ? "[test] 1-Click Quick Test OK (SetupAPI + IOCTL + WinUSB + HID + Read/WriteFile + WinSCard 90 00)"
                   : "[test] 1-Click Quick Test FAILED");
        }
        std::string msg = ok
            ? "All checks passed!\n• SetupAPI device discovery verified\n• Opened \\\\.\\SyntheticDongle (serial " +
                  serial + ")\n• HID attributes, WinUSB pipes & ReadFile/WriteFile verified\n• WinSCard PC/SC reader & APDU (90 00) verified"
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
                            "Local PlugWine service bridge"};
        auto shim = ServiceShim::tcp_proxy(prof, "127.0.0.1",
                                           static_cast<uint16_t>(port));
        std::string err = shim->start(0);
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
                           ("plugwine-gui-extract-" + fs::path(fname).stem().string());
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
        std::string wine_prefix = query_param(query, "prefix");
        bool bridge = query_param(query, "bridge") != "0";
        std::string app_id = query_param(query, "app_id");
        if (!app_id.empty()) {
            AppLibrary lib;
            if (auto found = lib.find(app_id)) {
                app_path = found->exe_path;
                wine_prefix = found->wine_prefix;
                bridge = found->bridge_dlls;
            }
        }
        if (app_path.empty() || !fs::exists(app_path)) {
            send_http(fd, 200, "OK", "application/json",
                      "{\"ok\":false,\"message\":\"Could not find that .exe file. Click Browse... to choose it.\"}");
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
            std::vector<std::string> args = {self_s, "run"};
            if (bridge) args.push_back("--bridge-dlls");
            if (!wine_prefix.empty()) {
                args.push_back("--prefix");
                args.push_back(wine_prefix);
            }
            args.push_back(app_path);
            std::vector<char*> cargv;
            for (auto& a : args) cargv.push_back(a.data());
            cargv.push_back(nullptr);
            ::execv(self_s.c_str(), cargv.data());
            ::_exit(127);
        }
        send_http(fd, 200, "OK", "application/json",
                  "{\"ok\":true,\"message\":\"Launched " +
                      json_escape(fs::path(app_path).filename().string()) +
                      " under Wine with PlugWine device support!\"}");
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
    std::cout << "PlugWine 1-Click GUI is running at: " << url << "\n"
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
