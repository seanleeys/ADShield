"""Audit screen — scan progress + results display (keyboard-driven, no buttons)."""

from __future__ import annotations
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.message import Message
from textual.screen import Screen, ModalScreen
from textual.widgets import (
    DataTable, Footer, Header, Label,
    OptionList, ProgressBar, Static,
)
from textual.widgets.option_list import Option
from textual import work
from rich.text import Text

from adshield.core.engine import AuditEngine, CheckContext, ScanResult
from adshield.core.finding import Finding, Severity
from adshield.core.ldap_client import LDAPClient
from adshield.core.ps_bridge import PSBridge
from adshield.core.reporter import Reporter
from adshield.ui.results import FindingDetailModal
from adshield.ui.remediation import RemediationScreen


SEVERITY_COLORS: dict[Severity, str] = {
    Severity.CRITICAL: "bright_red",
    Severity.HIGH:     "red",
    Severity.MEDIUM:   "yellow",
    Severity.LOW:      "cyan",
    Severity.INFO:     "dim",
}


# ------------------------------------------------------------------ #
# Export modal
# ------------------------------------------------------------------ #

class ExportModal(ModalScreen):
    """Keyboard-driven export format picker."""

    BINDINGS = [
        Binding("escape", "dismiss", "Cancel"),
        Binding("q",      "dismiss", "Cancel"),
    ]

    CSS = """
    ExportModal { align: center middle; }
    #export-box {
        width: 50;
        height: 16;
        border: solid $accent;
        background: $surface;
        padding: 1 2;
    }
    #export-title { text-style: bold; color: $accent; margin-bottom: 1; }
    """

    def compose(self) -> ComposeResult:
        with Vertical(id="export-box"):
            yield Static("Export Results", id="export-title")
            yield OptionList(
                Option("JSON",        id="json"),
                Option("CSV",         id="csv"),
                Option("HTML report", id="html"),
                Option("All formats", id="all"),
                Option("Cancel",      id="cancel"),
                id="export-list",
            )

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        choice = event.option.id
        self.dismiss(None if choice == "cancel" else choice)


# ------------------------------------------------------------------ #
# Audit screen
# ------------------------------------------------------------------ #

class AuditScreen(Screen):
    """Runs the audit and shows live + final results."""

    # ---- internal messages (all thread→UI comms go through here) ---- #

    class ProgressUpdate(Message):
        def __init__(self, label: str, pct: int, done: int, total: int) -> None:
            super().__init__()
            self.label = label
            self.pct   = pct
            self.done  = done
            self.total = total

    class FindingFound(Message):
        def __init__(self, finding: Finding) -> None:
            super().__init__()
            self.finding = finding

    class ScanComplete(Message):
        def __init__(self, result: ScanResult) -> None:
            super().__init__()
            self.result = result

    class ScanFailed(Message):
        def __init__(self, error: str) -> None:
            super().__init__()
            self.error = error

    class ScanStopped(Message):
        def __init__(self, result: ScanResult, checks_done: int, total: int) -> None:
            super().__init__()
            self.result      = result
            self.checks_done = checks_done
            self.total       = total

    class ExportDone(Message):
        def __init__(self, paths: dict) -> None:
            super().__init__()
            self.paths = paths

    # ----------------------------------------------------------------- #

    BINDINGS = [
        Binding("enter",  "view_detail",   "Detail"),
        Binding("e",      "export",        "Export"),
        Binding("r",      "remediate",     "Remediate"),
        Binding("p",      "pause_resume",  "Pause/Resume"),
        Binding("s",      "stop_scan",     "Stop"),
        Binding("b",      "go_back",       "Back"),
        Binding("q",      "app.quit",      "Quit"),
        Binding("ctrl+c", "app.quit",      "Quit"),
    ]

    CSS = """
    AuditScreen { background: $surface; }

    #scan-info {
        height: 2;
        padding: 0 2;
        color: $text-muted;
        border-bottom: solid $panel;
    }
    #progress-area {
        height: 4;
        padding: 0 2;
        border-bottom: solid $panel;
    }
    #progress-label { height: 1; color: $text-muted; }
    #findings-table { height: 1fr; }
    #status-bar {
        height: 1;
        padding: 0 2;
        color: $text-muted;
        border-top: solid $panel;
    }
    """

    def __init__(
        self,
        domain:     dict,
        categories: list[str],
        ps_bridge:  PSBridge,
        engine:     AuditEngine,
    ) -> None:
        super().__init__()
        self._domain      = domain
        self._categories  = categories
        self._ps          = ps_bridge
        self._engine      = engine
        self._result:     Optional[ScanResult] = None
        self._findings:   list[Finding]        = []
        self._scanning    = False
        self._paused      = False
        self._stop_event  = threading.Event()
        self._pause_event = threading.Event()
        self._pause_event.set()   # set = running, cleared = paused
        self._checks_done = 0
        self._total_checks = 0
        self._start_time: Optional[datetime] = None

        dns = domain.get("DNSRoot", "")
        self._domain_dns = dns
        self._domain_dn  = (
            ",".join(f"DC={p}" for p in dns.split(".") if p) if dns else ""
        )
        self._dc_host   = domain.get("PDCEmulator", dns)
        self._no_domain = not bool(dns)

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        domain_label = self._domain_dns or "No domain"
        cats_label   = ", ".join(self._categories) if len(self._categories) <= 4 \
                       else f"{len(self._categories)} categories"
        yield Static(
            f"Domain: [bold]{domain_label}[/bold]   "
            f"Categories: [bold]{cats_label}[/bold]",
            id="scan-info",
        )
        with Vertical(id="progress-area"):
            yield Label("Initialising…", id="progress-label")
            yield ProgressBar(total=100, id="progress-bar", show_eta=False)
        yield DataTable(id="findings-table", cursor_type="row")
        yield Static(
            "Scanning…  |  P pause   S stop   E export   B back   Q quit",
            id="status-bar",
        )
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#findings-table", DataTable)
        table.add_columns("ID", "Severity", "Title", "Affected", "Category", "Time")
        self._start_time = datetime.now()
        self._run_scan()

    # ----------------------------------------------------------------- #
    # Background scan worker
    # ----------------------------------------------------------------- #

    @work(thread=True)
    def _run_scan(self) -> None:
        self._scanning = True
        try:
            ldap = LDAPClient(
                domain_dns=self._domain_dns,
                dc_host=self._dc_host,
                username=None,
                password=None,
                use_ssl=False,
                ps_bridge=self._ps,
            )
            if self._domain_dns:
                ldap.connect()

            ctx = CheckContext(
                domain_dns=self._domain_dns,
                domain_dn=self._domain_dn,
                dc_hostname=self._dc_host,
                ldap=ldap,
                ps=self._ps,
                domain_info=self._domain,
            )

            target_modules = [
                m for m in self._engine.modules
                if m.category in self._categories
            ]
            total   = len(target_modules)
            done    = 0
            result  = ScanResult(
                domain=self._domain_dns or "N/A",
                started_at=self._start_time,
            )
            t_start = time.monotonic()

            # Expose result early so export works at any point during scan
            self._result = result

            for module, findings in self._engine.run_stream(ctx, self._categories):
                # Block here while paused; unblocks on resume or stop
                self._pause_event.wait()

                if self._stop_event.is_set():
                    result.elapsed  = time.monotonic() - t_start
                    result.partial  = True
                    if self._domain_dns:
                        ldap.disconnect()
                    self.post_message(self.ScanStopped(result, done, total))
                    return

                done += 1
                pct  = int(done / max(total, 1) * 100)
                self.post_message(self.ProgressUpdate(
                    f"[{done}/{total}]  {module.id} — {module.title}",
                    pct,
                    done,
                    total,
                ))
                if isinstance(findings, str):
                    result.errors.append(f"{module.id}: {findings}")
                else:
                    result.findings.extend(findings or [])
                    for f in (findings or []):
                        self.post_message(self.FindingFound(f))

            result.elapsed = time.monotonic() - t_start
            if self._domain_dns:
                ldap.disconnect()
            self.post_message(self.ScanComplete(result))

        except Exception as exc:
            self.post_message(self.ScanFailed(str(exc)))

    # ----------------------------------------------------------------- #
    # Message handlers (main thread)
    # ----------------------------------------------------------------- #

    def on_audit_screen_progress_update(self, event: ProgressUpdate) -> None:
        self._checks_done  = event.done
        self._total_checks = event.total
        self.query_one("#progress-label", Label).update(event.label)
        self.query_one("#progress-bar", ProgressBar).update(progress=event.pct)

    def on_audit_screen_finding_found(self, event: FindingFound) -> None:
        self._add_finding_row(event.finding)

    def on_audit_screen_scan_complete(self, event: ScanComplete) -> None:
        self._scanning = False
        self._paused   = False
        result = event.result
        self.query_one("#progress-area").display = False

        dur     = _fmt_duration(result.elapsed)
        started = result.started_at.strftime("%H:%M:%S") if result.started_at else "—"
        self.query_one("#scan-info", Static).update(
            f"Domain: [bold]{result.domain}[/bold]   "
            f"Started: [bold]{started}[/bold]   "
            f"Duration: [bold]{dur}[/bold]   "
            f"Findings: [bold]{len(result.findings)}[/bold]"
        )
        self.query_one("#status-bar", Static).update(
            f"Scan complete — {len(result.findings)} finding(s)  |  "
            f"Enter detail   E export   R remediate   B back   Q quit"
        )
        self.notify(
            f"{len(result.findings)} finding(s)  |  Duration: {dur}",
            title="Scan complete",
            timeout=6,
        )

    def on_audit_screen_scan_stopped(self, event: ScanStopped) -> None:
        self._scanning = False
        self._paused   = False
        result = event.result
        self.query_one("#progress-area").display = False
        dur = _fmt_duration(result.elapsed)
        self.query_one("#scan-info", Static).update(
            f"Domain: [bold]{result.domain}[/bold]   "
            f"Stopped: [bold]{event.checks_done}/{event.total}[/bold] checks   "
            f"Duration: [bold]{dur}[/bold]   "
            f"Findings: [bold]{len(result.findings)}[/bold]"
        )
        self.query_one("#status-bar", Static).update(
            f"[yellow]Scan stopped[/yellow] after {event.checks_done}/{event.total} checks — "
            f"{len(result.findings)} finding(s)  |  "
            f"Enter detail   E export   R remediate   B back   Q quit"
        )
        self.notify(
            f"Stopped after {event.checks_done}/{event.total} checks — "
            f"{len(result.findings)} finding(s)",
            title="Scan stopped",
            severity="warning",
            timeout=6,
        )

    def on_audit_screen_scan_failed(self, event: ScanFailed) -> None:
        self._scanning = False
        self._paused   = False
        self.query_one("#progress-area").display = False
        self.query_one("#status-bar", Static).update(
            f"[red]Scan failed:[/red] {event.error[:120]}"
        )
        self.notify(f"Scan error: {event.error}", severity="error", timeout=10)

    def on_audit_screen_export_done(self, event: ExportDone) -> None:
        lines = ["Reports saved:"] + [f"  {fmt.upper()}: {p}" for fmt, p in event.paths.items()]
        self.notify("\n".join(lines), title="Export complete", timeout=8)
        try:
            if "html" in event.paths:
                os.startfile(str(event.paths["html"]))
            elif event.paths:
                os.startfile(str(next(iter(event.paths.values()))))
        except Exception:
            pass

    # ----------------------------------------------------------------- #
    # Table helpers
    # ----------------------------------------------------------------- #

    def _add_finding_row(self, finding: Finding) -> None:
        self._findings.append(finding)
        table = self.query_one("#findings-table", DataTable)
        color = SEVERITY_COLORS.get(finding.severity, "white")
        cat   = finding.id.split("-")[0] if "-" in finding.id else ""
        now   = datetime.now().strftime("%H:%M:%S")
        table.add_row(
            finding.id,
            Text(finding.severity.value, style=f"bold {color}"),
            finding.title,
            str(len(finding.affected_objects)) if finding.affected_objects else "—",
            cat,
            now,
            key=f"row{len(self._findings)}",
        )

    # ----------------------------------------------------------------- #
    # Actions
    # ----------------------------------------------------------------- #

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        idx = event.cursor_row
        if 0 <= idx < len(self._findings):
            self.app.push_screen(FindingDetailModal(self._findings[idx]))

    def action_view_detail(self) -> None:
        table = self.query_one("#findings-table", DataTable)
        idx   = table.cursor_row
        if 0 <= idx < len(self._findings):
            self.app.push_screen(FindingDetailModal(self._findings[idx]))

    def action_pause_resume(self) -> None:
        if not self._scanning:
            return
        if self._paused:
            # Resume
            self._paused = False
            self._pause_event.set()
            done  = self._checks_done
            total = self._total_checks
            self.query_one("#status-bar", Static).update(
                f"Scanning…  [{done}/{total} checks, {len(self._findings)} finding(s)]  |  "
                f"P pause   S stop   E export   B back   Q quit"
            )
            self.notify("Scan resumed", timeout=3)
        else:
            # Pause
            self._paused = True
            self._pause_event.clear()
            done  = self._checks_done
            total = self._total_checks
            self.query_one("#progress-label", Label).update(
                f"[yellow]PAUSED[/yellow] — {done}/{total} checks completed, "
                f"{len(self._findings)} finding(s) so far"
            )
            self.query_one("#status-bar", Static).update(
                f"[yellow]PAUSED[/yellow] after {done}/{total} checks — "
                f"{len(self._findings)} finding(s)  |  "
                f"P resume   S stop   E export (partial)   B back   Q quit"
            )
            self.notify(
                f"Paused after {done}/{total} checks — {len(self._findings)} finding(s)\n"
                f"Press P to resume, S to stop, or E to export partial results.",
                title="Scan paused",
                timeout=8,
            )

    def action_stop_scan(self) -> None:
        if not self._scanning:
            return
        # Unblock the worker if it's waiting on pause, then signal stop
        self._pause_event.set()
        self._stop_event.set()

    def action_export(self) -> None:
        if not self._result:
            self.notify("Scan hasn't started yet.", severity="warning")
            return
        if not self._result.findings and self._scanning and self._checks_done == 0:
            self.notify("No findings yet — scan just started.", severity="warning")
            return
        # Take a snapshot so export doesn't race with the scan thread.
        # Mark as partial if the scan is still running or was stopped early.
        snapshot = ScanResult(
            domain=self._result.domain,
            findings=list(self._result.findings),
            errors=list(self._result.errors),
            elapsed=self._result.elapsed,
            started_at=self._result.started_at,
            partial=self._scanning or self._result.partial,
        )
        self.app.push_screen(ExportModal(), callback=lambda choice: self._on_export_choice(choice, snapshot))

    def action_remediate(self) -> None:
        if self._scanning:
            self.notify("Scan still running — wait for completion or stop first.", severity="warning")
            return
        auto = [f for f in self._findings if f.remediation_type == "AUTO"]
        if not auto:
            self.notify("No automated remediations available in these findings.", severity="warning")
            return
        self.app.push_screen(
            RemediationScreen(
                findings=list(self._findings),
                ps=self._ps,
                domain_dns=self._domain_dns,
                on_rescan=self._restart_scan,
            )
        )

    def _restart_scan(self) -> None:
        """Reset all scan state and re-run the scan on the same domain/categories."""
        self._findings        = []
        self._result          = None
        self._scanning        = False
        self._paused          = False
        self._stop_event      = threading.Event()
        self._pause_event     = threading.Event()
        self._pause_event.set()
        self._checks_done     = 0
        self._total_checks    = 0
        self._start_time      = datetime.now()

        cats_label = (
            ", ".join(self._categories) if len(self._categories) <= 4
            else f"{len(self._categories)} categories"
        )
        self.query_one("#findings-table", DataTable).clear()
        self.query_one("#progress-area").display = True
        self.query_one("#progress-label", Label).update("Initialising…")
        self.query_one("#progress-bar", ProgressBar).update(progress=0)
        self.query_one("#scan-info", Static).update(
            f"Domain: [bold]{self._domain_dns or 'No domain'}[/bold]   "
            f"Categories: [bold]{cats_label}[/bold]"
        )
        self.query_one("#status-bar", Static).update(
            "Scanning…  |  P pause   S stop   E export   B back   Q quit"
        )
        self._run_scan()

    def _on_export_choice(self, choice: str | None, snapshot: ScanResult) -> None:
        if not choice:
            return
        self._do_export(choice, snapshot)

    @work(thread=True)
    def _do_export(self, fmt: str, snapshot: ScanResult) -> None:
        output_dir = Path.cwd() / "reports"
        reporter   = Reporter(output_dir)
        if fmt == "all":
            paths = reporter.save_all(snapshot)
        elif fmt == "json":
            paths = {"json": reporter.save_json(snapshot)}
        elif fmt == "csv":
            paths = {"csv": reporter.save_csv(snapshot)}
        elif fmt == "html":
            paths = {"html": reporter.save_html(snapshot)}
        else:
            paths = reporter.save_all(snapshot)
        self.post_message(self.ExportDone(paths))

    def action_go_back(self) -> None:
        if self._scanning:
            # Unblock pause and signal stop so the worker exits cleanly
            self._pause_event.set()
            self._stop_event.set()
        self.app.pop_screen()


# ------------------------------------------------------------------ #
# Helpers
# ------------------------------------------------------------------ #

def _fmt_duration(seconds: float) -> str:
    """Format elapsed seconds as '1m 23s' or '45s'."""
    s = int(seconds)
    if s < 60:
        return f"{s}s"
    return f"{s // 60}m {s % 60}s"
