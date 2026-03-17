#!/usr/bin/env python3
"""
webrecon.py — WebRecon GUI entry point
GTK4 interface for the automated web reconnaissance tool.
Run: python3 webrecon.py
"""

import gi
gi.require_version("Gtk", "4.0")
from gi.repository import Gtk, GLib, Gdk, Pango

import os
import sys
import threading
import subprocess
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from scanner import Scanner
from report  import generate_report

TOOL_DIR    = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR = os.path.join(TOOL_DIR, "reports")

PHASES = [
    ("headers",    "HTTP Headers Grab"),
    ("fingerprint","Technology Fingerprinting"),
    ("cve",        "CVE Lookup (NVD)"),
    ("cms",        "CMS-Specific Probes"),
    ("secheaders", "Security Headers Audit"),
    ("report",     "Report Generation"),
]

ICON = {"pending": "○", "running": "⟳", "done": "✓", "error": "✗", "skipped": "—"}


# ═══════════════════════════════════════════════════════════════════════════════
# CSS
# ═══════════════════════════════════════════════════════════════════════════════

CSS = b"""
window                     { background-color: #0d1117; }

.hdr                       { background-color: #161b22;
                             border-bottom: 1px solid #30363d;
                             padding: 14px 18px; }
.hdr-title                 { color: #58a6ff; font-size: 18px; font-weight: bold; }
.hdr-sub                   { color: #8b949e; font-size: 12px; }

.panel                     { background: #161b22;
                             border: 1px solid #30363d;
                             border-radius: 8px; }
.panel-label               { color: #8b949e; font-size: 11px; font-weight: bold;
                             text-transform: uppercase; letter-spacing: 0.06em; }

entry                      { background: #0d1117; color: #c9d1d9;
                             border: 1px solid #30363d; border-radius: 6px;
                             caret-color: #58a6ff; }

.scan-btn                  { background: #238636; color: white;
                             border: none; border-radius: 6px;
                             padding: 6px 20px; font-weight: bold; font-size: 14px; }
.scan-btn:hover            { background: #2ea043; }
.scan-btn:disabled         { background: #161b22; color: #484f58; }

.phase-name                { color: #c9d1d9; font-size: 13px; }
.icon-pending              { color: #8b949e; font-family: monospace; font-size: 13px; }
.icon-running              { color: #58a6ff; font-family: monospace; font-size: 13px; }
.icon-done                 { color: #3fb950; font-family: monospace; font-size: 13px; }
.icon-error                { color: #f85149; font-family: monospace; font-size: 13px; }
.status-pending            { color: #8b949e; font-size: 12px; }
.status-running            { color: #58a6ff; font-size: 12px; }
.status-done               { color: #3fb950; font-size: 12px; }
.status-error              { color: #f85149; font-size: 12px; }

textview                   { background: #0d1117; color: #c9d1d9;
                             font-family: Consolas, Courier New, monospace;
                             font-size: 12px; }
textview text              { background: #0d1117; color: #c9d1d9; }

.html-btn                  { background: #1f6feb; color: white;
                             border: none; border-radius: 6px;
                             padding: 9px 20px; font-weight: bold; font-size: 13px; }
.html-btn:hover            { background: #388bfd; }
.html-btn:disabled         { background: #161b22; color: #484f58; }

.pdf-btn                   { background: #6e2f8a; color: white;
                             border: none; border-radius: 6px;
                             padding: 9px 16px; font-weight: bold; font-size: 13px; }
.pdf-btn:hover             { background: #8a3aad; }
.pdf-btn:disabled          { background: #161b22; color: #484f58; }
"""


# ═══════════════════════════════════════════════════════════════════════════════
# Application window
# ═══════════════════════════════════════════════════════════════════════════════

class WebReconWindow(Gtk.ApplicationWindow):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.set_title("WebRecon — Automated Recon Tool")
        self.set_default_size(720, 650)

        os.makedirs(REPORTS_DIR, exist_ok=True)

        self._html_path    = None
        self._pdf_path     = None
        self._scan_thread  = None
        self._phase_widgets = {}   # phase_id → (icon_lbl, status_lbl)

        self._apply_css()
        self._build_ui()

    # ── CSS ────────────────────────────────────────────────────────────────────

    def _apply_css(self):
        p = Gtk.CssProvider()
        p.load_from_data(CSS)
        Gtk.StyleContext.add_provider_for_display(
            Gdk.Display.get_default(), p,
            Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
        )

    # ── Build UI ───────────────────────────────────────────────────────────────

    def _build_ui(self):
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.set_child(root)

        # Title bar
        hdr = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        hdr.add_css_class("hdr")
        lbl_t = Gtk.Label(label="⬡  WebRecon", halign=Gtk.Align.START)
        lbl_t.add_css_class("hdr-title")
        lbl_s = Gtk.Label(label="Automated Web Reconnaissance — Lesson 1 Methodology",
                          halign=Gtk.Align.START)
        lbl_s.add_css_class("hdr-sub")
        hdr.append(lbl_t)
        hdr.append(lbl_s)
        root.append(hdr)

        # Content
        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        content.set_margin_top(14)
        content.set_margin_bottom(14)
        content.set_margin_start(14)
        content.set_margin_end(14)
        root.append(content)

        # URL input panel
        url_panel = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        url_panel.add_css_class("panel")
        url_panel.set_margin_start(0)
        _set_padding(url_panel, 12, 14)

        lbl_url = Gtk.Label(label="TARGET URL", halign=Gtk.Align.START)
        lbl_url.add_css_class("panel-label")
        url_panel.append(lbl_url)

        url_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.url_entry = Gtk.Entry()
        self.url_entry.set_placeholder_text("https://example.com")
        self.url_entry.set_hexpand(True)
        self.url_entry.connect("activate", self._on_scan)

        self.scan_btn = Gtk.Button(label="  Scan  ")
        self.scan_btn.add_css_class("scan-btn")
        self.scan_btn.connect("clicked", self._on_scan)

        url_row.append(self.url_entry)
        url_row.append(self.scan_btn)
        url_panel.append(url_row)
        content.append(url_panel)

        # Phases panel
        phases_panel = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        phases_panel.add_css_class("panel")
        _set_padding(phases_panel, 10, 14)

        lbl_ph = Gtk.Label(label="SCAN PHASES", halign=Gtk.Align.START)
        lbl_ph.add_css_class("panel-label")
        phases_panel.append(lbl_ph)

        for phase_id, phase_label in PHASES:
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)

            icon = Gtk.Label(label=ICON["pending"])
            icon.set_width_chars(2)
            icon.add_css_class("icon-pending")

            name = Gtk.Label(label=phase_label, halign=Gtk.Align.START)
            name.set_hexpand(True)
            name.add_css_class("phase-name")

            status = Gtk.Label(label="waiting", halign=Gtk.Align.END)
            status.add_css_class("status-pending")

            row.append(icon)
            row.append(name)
            row.append(status)
            phases_panel.append(row)

            self._phase_widgets[phase_id] = (icon, status)

        content.append(phases_panel)

        # Log panel
        log_panel = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        log_panel.add_css_class("panel")
        log_panel.set_vexpand(True)

        lbl_log = Gtk.Label(label="LIVE LOG", halign=Gtk.Align.START)
        lbl_log.add_css_class("panel-label")
        lbl_log.set_margin_top(10)
        lbl_log.set_margin_start(14)
        lbl_log.set_margin_bottom(4)
        log_panel.append(lbl_log)

        self.log_buf  = Gtk.TextBuffer()
        self.log_view = Gtk.TextView(buffer=self.log_buf)
        self.log_view.set_editable(False)
        self.log_view.set_cursor_visible(False)
        self.log_view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        self.log_view.set_margin_start(8)
        self.log_view.set_margin_end(8)
        self.log_view.set_margin_bottom(8)

        scroll = Gtk.ScrolledWindow()
        scroll.set_child(self.log_view)
        scroll.set_min_content_height(180)
        scroll.set_vexpand(True)
        log_panel.append(scroll)
        content.append(log_panel)

        # Buttons row
        btn_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        btn_row.set_halign(Gtk.Align.CENTER)

        self.html_btn = Gtk.Button(label="🌐  Open Report in Firefox")
        self.html_btn.add_css_class("html-btn")
        self.html_btn.set_sensitive(False)
        self.html_btn.connect("clicked", self._open_html)

        self.pdf_btn = Gtk.Button(label="📄  Open PDF")
        self.pdf_btn.add_css_class("pdf-btn")
        self.pdf_btn.set_sensitive(False)
        self.pdf_btn.connect("clicked", self._open_pdf)

        btn_row.append(self.html_btn)
        btn_row.append(self.pdf_btn)
        content.append(btn_row)

    # ── Scan flow ──────────────────────────────────────────────────────────────

    def _on_scan(self, *_):
        if self._scan_thread and self._scan_thread.is_alive():
            self._log("⚠  Scan already in progress — please wait")
            return

        url = self.url_entry.get_text().strip()
        if not url:
            self._log("⚠  Enter a target URL first")
            return

        # Reset
        self._html_path = None
        self._pdf_path  = None
        self.html_btn.set_sensitive(False)
        self.pdf_btn.set_sensitive(False)
        self.scan_btn.set_sensitive(False)
        self.log_buf.set_text("")
        for pid, _ in PHASES:
            self._set_phase(pid, "pending", "waiting")

        self._log(f"Target: {url}")
        self._log("─" * 52)

        scanner = Scanner(url, self._log_safe, self._phase_safe)
        self._scan_thread = threading.Thread(
            target=self._run_scan, args=(scanner,), daemon=True
        )
        self._scan_thread.start()

    def _run_scan(self, scanner: Scanner):
        try:
            results = scanner.run()
            GLib.idle_add(self._scan_done, results)
        except Exception as e:
            GLib.idle_add(self._log, f"FATAL ERROR: {e}")
            GLib.idle_add(self.scan_btn.set_sensitive, True)

    def _scan_done(self, results: dict):
        self._log("─" * 52)
        self._log("Scan complete. Generating report...")
        self._set_phase("report", "running", "generating…")

        try:
            html_path, pdf_path = generate_report(results, REPORTS_DIR)
            self._html_path = html_path
            self._pdf_path  = pdf_path

            self._log(f"HTML → {html_path}")
            if pdf_path:
                self._log(f"PDF  → {pdf_path}")
            else:
                self._log("PDF skipped (WeasyPrint not available — run install.sh)")

            self._set_phase("report", "done", "complete")
            self.html_btn.set_sensitive(True)
            if pdf_path:
                self.pdf_btn.set_sensitive(True)

        except Exception as e:
            self._log(f"Report error: {e}")
            self._set_phase("report", "error", "failed")

        self.scan_btn.set_sensitive(True)
        self._log("✓ Done.")

    # ── Thread-safe UI helpers ─────────────────────────────────────────────────

    def _log(self, msg: str):
        ts   = datetime.now().strftime("%H:%M:%S")
        text = f"[{ts}] {msg}\n"
        it   = self.log_buf.get_end_iter()
        self.log_buf.insert(it, text)
        # Auto-scroll
        end = self.log_buf.get_end_iter()
        self.log_view.scroll_to_iter(end, 0.0, False, 0.0, 1.0)

    def _log_safe(self, msg: str):
        GLib.idle_add(self._log, msg)

    def _set_phase(self, phase_id: str, status: str, detail: str = ""):
        if phase_id not in self._phase_widgets:
            return
        icon_lbl, status_lbl = self._phase_widgets[phase_id]

        # Update icon
        for s in ICON:
            icon_lbl.remove_css_class(f"icon-{s}")
        icon_lbl.set_text(ICON.get(status, "○"))
        icon_lbl.add_css_class(f"icon-{status}")

        # Update status label
        for s in ("pending", "running", "done", "error", "skipped"):
            status_lbl.remove_css_class(f"status-{s}")
        status_lbl.set_text(detail or status)
        status_lbl.add_css_class(f"status-{status}")

    def _phase_safe(self, phase_id: str, status: str, detail: str = ""):
        GLib.idle_add(self._set_phase, phase_id, status, detail)

    # ── Open reports ───────────────────────────────────────────────────────────

    def _open_html(self, *_):
        if self._html_path and os.path.exists(self._html_path):
            subprocess.Popen(["firefox", self._html_path])

    def _open_pdf(self, *_):
        if self._pdf_path and os.path.exists(self._pdf_path):
            subprocess.Popen(["xdg-open", self._pdf_path])


# ═══════════════════════════════════════════════════════════════════════════════
# Application
# ═══════════════════════════════════════════════════════════════════════════════

class WebReconApp(Gtk.Application):
    def __init__(self):
        super().__init__(application_id="com.webrecon.tool.v1")
        self.connect("activate", self._on_activate)

    def _on_activate(self, app):
        win = WebReconWindow(application=app)
        win.present()


# ── Utility ────────────────────────────────────────────────────────────────────

def _set_padding(widget, top_bottom: int, left_right: int):
    widget.set_margin_top(top_bottom)
    widget.set_margin_bottom(top_bottom)
    widget.set_margin_start(left_right)
    widget.set_margin_end(left_right)


# ═══════════════════════════════════════════════════════════════════════════════

def main():
    app = WebReconApp()
    app.run(sys.argv)


if __name__ == "__main__":
    main()
