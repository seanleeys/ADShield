"""Audit dashboard screen — shown after domain selection.

Displays the main menu (Full Audit / By Category / Export / Back),
drives the scan in a background thread, and shows live results in a
navigable DataTable.  Clicking a finding row opens FindingDetailModal.
"""

from __future__ import annotations
import time
from pathlib import Path
from typing import Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, ScrollableContainer, Vertical
from textual.screen import Screen
from textual.widgets import (
    Button, DataTable, Footer, Header, Label,
    ProgressBar, Static, TabbedContent, TabPane,
)
from textual import work
from rich.text import Text

from adshield.core.engine import AuditEngine, CheckContext, ScanResult
from adshield.core.finding import Finding, Severity
from adshield.core.ldap_client import LDAPClient
from adshield.core.ps_bridge import PSBridge
from adshield.core.reporter import Reporter
from adshield.ui.results import FindingDetailModal
from adshield.ui.category_modal import CategoryModal


# ------------------------------------------------------------------ #
# Colour maps
# ------------------------------------------------------------------ #

SEVERITY_COLORS: dict[Severity, str] = {
    Severity.CRITICAL: "bright_red",
    Severity.HIGH:     "red",
    Severity.MEDIUM:   "yellow",
    Severity.LOW:      "cyan",
    Severity.INFO:     "dim",
}

GRADE_COLORS: dict[str, str] = {
    "A+": "bright_green",
    "A":  "green",
    "B":  "yellow",
    "C":  "dark_orange",
    "D":  "red",
    "F":  "bright_red",
}


class DashboardScreen(Screen):
    """Main audit dashboard."""

    BINDINGS = [
        Binding("b", "go_back",        "Back"),
        Binding("f", "run_full_audit",  "Full Audit"),
        Binding("c", "run_by_category", "By Category"),
        Binding("e", "export_report",   "Export"),
        Binding("q", "app.quit",        "Quit"),
    ]

    CSS = """
    DashboardScreen { background: $surface; }

    /* ── Top bar ─────────────────────────────────────────────────── */
    #top-bar {
        height: 5;
        padding: 0 2;
        border-bottom: solid $panel;
    }
    #top-info { height: 5; }
    #domain-label { color: $accent; text-style: bold; padding-top: 1; }
    #dc-label     { color: $text-muted; }
    #grade-box {
        width: 14;
        height: 5;
        content-align: center middle;
        border: solid $accent;
        margin-right: 2;
        text-style: bold;
    }
    #score-label { color: $text-muted; }

    /* ── Menu bar ────────────────────────────────────────────────── */
    #menu-bar {
        height: 5;
        padding: 1 2;
        border-bottom: solid $panel;
        background: $panel;
    }
    .menu-btn { min-width: 22; margin: 0 1; }

    /* ── Progress area ───────────────────────────────────────────── */
    #progress-area {
        height: 5;
        padding: 0 2;
        border-bottom: solid $panel;
        display: none;
    }
    #progress-label { color: $text-muted; height: 2; }

    /* ── Results tabs ────────────────────────────────────────────── */
    #results-tabs   { height: 1fr; }
    #findings-table { height: 1fr; }
    #summary-pane   { padding: 1 2; }
    #errors-pane    { padding: 1 2; color: $warning; }
    """

    # ---------------------------------------------------------------- #
    # Init
    # ---------------------------------------------------------------- #

    def __init__(self, params: dict, ps_bridge: PSBridge, engine: AuditEngine) -> None:
        super().__init__()
        self._params   = params
        self._ps       = ps_bridge
        self._engine   = engine
        self._result:  Optional[ScanResult] = None
        self._scanning = False

        # Ordered list of findings — index aligns with DataTable row index
        self._findings: list[Finding] = []

        domain_info      = params.get("domain") or {}
        self._domain_dns = domain_info.get("DNSRoot", "")
        self._domain_dn  = (
            ",".join(f"DC={p}" for p in self._domain_dns.split(".") if p)
            if self._domain_dns else ""
        )
        self._dc_host    = domain_info.get("PDCEmulator", self._domain_dns)
        self._no_domain  = not bool(self._domain_dns)

    # ---------------------------------------------------------------- #
    # Compose
    # ---------------------------------------------------------------- #

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)

        # Top bar — domain info + grade
        with Horizontal(id="top-bar"):
            with Vertical(id="top-info"):
                if self._no_domain:
                    yield Static(
                        "[yellow]⚠  No AD domain detected — AD checks will be marked as failed[/yellow]",
                        id="domain-label",
                    )
                    yield Static("DC:      N/A", id="dc-label")
                else:
                    yield Static(
                        f"Domain:  [bold]{self._domain_dns}[/bold]",
                        id="domain-label",
                    )
                    yield Static(f"DC:      {self._dc_host}", id="dc-label")
                yield Static("", id="score-label")
            yield Static("—", id="grade-box")

        # Menu bar
        with Horizontal(id="menu-bar"):
            yield Button("Full Audit  [f]",  id="btn-full",     variant="primary", classes="menu-btn")
            yield Button("By Category  [c]", id="btn-category", variant="default", classes="menu-btn")
            yield Button("Export  [e]",      id="btn-export",   variant="default", classes="menu-btn", disabled=True)
            yield Button("Back  [b]",        id="btn-back",     variant="warning", classes="menu-btn")

        # Progress area (hidden until scan starts)
        with Vertical(id="progress-area"):
            yield Label("Initialising…", id="progress-label")
            yield ProgressBar(total=100, id="progress-bar", show_eta=False)

        # Results tabs
        with TabbedContent(id="results-tabs"):
            with TabPane("Findings", id="tab-findings"):
                yield DataTable(id="findings-table", cursor_type="row")
            with TabPane("Summary", id="tab-summary"):
                yield ScrollableContainer(Static("", id="summary-pane"))
            with TabPane("Errors", id="tab-errors"):
                yield ScrollableContainer(Static("", id="errors-pane"))

        yield Footer()

    def on_mount(self) -> None:
        self._init_findings_table()
        self._update_grade_box("—")

    # ---------------------------------------------------------------- #
    # Table initialisation
    # ---------------------------------------------------------------- #

    def _init_findings_table(self) -> None:
        table = self.query_one("#findings-table", DataTable)
        table.add_columns("ID", "Severity", "Title", "Affected", "Category")

    # ---------------------------------------------------------------- #
    # Grade / score display
    # ---------------------------------------------------------------- #

    def _update_grade_box(self, grade: str) -> None:
        color = GRADE_COLORS.get(grade, "white")
        self.query_one("#grade-box", Static).update(
            Text(f"Grade\n{grade}", style=f"bold {color}")
        )

    def _update_score(self, score: int, elapsed: float) -> None:
        self.query_one("#score-label", Static).update(
            f"Risk score: [bold]{score}[/bold]   Elapsed: {elapsed:.1f}s"
        )

    # ---------------------------------------------------------------- #
    # Button / action handlers
    # ---------------------------------------------------------------- #

    def on_button_pressed(self, event: Button.Pressed) -> None:
        dispatch = {
            "btn-full":     self.action_run_full_audit,
            "btn-category": self.action_run_by_category,
            "btn-export":   self.action_export_report,
            "btn-back":     self.action_go_back,
        }
        handler = dispatch.get(event.button.id)
        if handler:
            handler()

    def action_go_back(self) -> None:
        self.app.pop_screen()

    def action_run_full_audit(self) -> None:
        if self._scanning:
            return
        self._start_scan(categories=None)

    def action_run_by_category(self) -> None:
        if self._scanning:
            return
        cats = self._engine.categories()
        self.app.push_screen(CategoryModal(cats), callback=self._on_categories_selected)

    def _on_categories_selected(self, selected: list[str] | None) -> None:
        if selected:
            self._start_scan(categories=selected)

    def action_export_report(self) -> None:
        if self._result:
            self._do_export()

    # ---------------------------------------------------------------- #
    # Row click → FindingDetailModal
    # ---------------------------------------------------------------- #

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        idx = event.cursor_row
        if 0 <= idx < len(self._findings):
            self.app.push_screen(FindingDetailModal(self._findings[idx]))

    # ---------------------------------------------------------------- #
    # Scan orchestration
    # ---------------------------------------------------------------- #

    def _start_scan(self, categories: Optional[list[str]]) -> None:
        self._scanning = True
        self._findings.clear()

        for btn_id in ("btn-full", "btn-category", "btn-export"):
            self.query_one(f"#{btn_id}", Button).disabled = True

        self.query_one("#findings-table", DataTable).clear()
        prog = self.query_one("#progress-area")
        prog.display = True
        self.query_one("#progress-bar", ProgressBar).update(progress=0, total=100)
        self.query_one("#progress-label", Label).update("Connecting to domain…")

        self._run_scan(categories)

    @work(thread=True)
    def _run_scan(self, categories: Optional[list[str]]) -> None:
        try:
            ldap = LDAPClient(
                domain_dns=self._domain_dns,
                dc_host=self._dc_host,
                username=self._params.get("username"),
                password=self._params.get("password"),
                use_ssl=self._params.get("use_ldaps", False),
            )
            ldap.connect()

            ctx = CheckContext(
                domain_dns=self._domain_dns,
                domain_dn=self._domain_dn,
                dc_hostname=self._dc_host,
                ldap=ldap,
                ps=self._ps,
                username=self._params.get("username"),
                password=self._params.get("password"),
                domain_info=self._params.get("domain", {}),
            )

            target_modules = (
                [m for m in self._engine.modules if m.category in categories]
                if categories
                else self._engine.modules
            )
            total   = len(target_modules)
            done    = 0
            result  = ScanResult(domain=self._domain_dns)
            t_start = time.monotonic()

            for module, findings in self._engine.run_stream(ctx, categories):
                done += 1
                pct = int(done / max(total, 1) * 100)
                self.call_from_thread(
                    self._update_progress,
                    f"[{done}/{total}]  {module.id} — {module.title}",
                    pct,
                )
                if isinstance(findings, str):
                    result.errors.append(f"{module.id}: {findings}")
                else:
                    result.findings.extend(findings or [])
                    for f in (findings or []):
                        self.call_from_thread(self._add_finding_row, f)

            result.elapsed = time.monotonic() - t_start
            ldap.disconnect()
            self._result = result
            self.call_from_thread(self._scan_complete, result)

        except Exception as exc:
            self.call_from_thread(self._scan_error, str(exc))

    # ---------------------------------------------------------------- #
    # UI callbacks (called on main thread via call_from_thread)
    # ---------------------------------------------------------------- #

    def _update_progress(self, label: str, pct: int) -> None:
        self.query_one("#progress-label", Label).update(label)
        self.query_one("#progress-bar", ProgressBar).update(progress=pct)

    def _add_finding_row(self, finding: Finding) -> None:
        self._findings.append(finding)
        table = self.query_one("#findings-table", DataTable)
        color = SEVERITY_COLORS.get(finding.severity, "white")
        cat   = finding.id.split("-")[0] if "-" in finding.id else ""
        table.add_row(
            finding.id,
            Text(finding.severity.value, style=f"bold {color}"),
            finding.title,
            str(len(finding.affected_objects)) if finding.affected_objects else "—",
            cat,
            key=f"row{len(self._findings)}",   # always unique
        )

    def _scan_complete(self, result: ScanResult) -> None:
        self._scanning = False
        self.query_one("#progress-area").display = False
        for btn_id in ("btn-full", "btn-category", "btn-export"):
            self.query_one(f"#{btn_id}", Button).disabled = False

        self._update_grade_box(result.grade)
        self._update_score(result.risk_score, result.elapsed)
        self._refresh_summary(result)
        self._refresh_errors(result)
        self.notify(
            f"Scan complete — {len(result.findings)} finding(s)  Grade: {result.grade}",
            title="ADShield",
            timeout=6,
        )

    def _scan_error(self, msg: str) -> None:
        self._scanning = False
        self.query_one("#progress-area").display = False
        for btn_id in ("btn-full", "btn-category"):
            self.query_one(f"#{btn_id}", Button).disabled = False
        self.notify(f"Scan failed: {msg}", title="Error", severity="error", timeout=10)

    def _refresh_summary(self, result: ScanResult) -> None:
        counts = result.summary_counts()

        # Per-category breakdown
        cat_counts: dict[str, int] = {}
        for f in result.findings:
            cat = f.id.split("-")[0] if "-" in f.id else "OTHER"
            cat_counts[cat] = cat_counts.get(cat, 0) + 1

        lines: list[str] = [
            f"[bold]Domain:[/bold]          {result.domain}",
            f"[bold]Grade:[/bold]           {result.grade}",
            f"[bold]Risk score:[/bold]      {result.risk_score}",
            f"[bold]Scan time:[/bold]       {result.elapsed:.1f}s",
            f"[bold]Total findings:[/bold]  {len(result.findings)}",
            f"[bold]Check errors:[/bold]    {len(result.errors)}",
            "",
            "[bold]By severity:[/bold]",
        ]
        for sev in Severity:
            color = SEVERITY_COLORS[sev]
            cnt   = counts[sev.value]
            lines.append(f"  [{color}]{sev.value:10s}[/{color}]  {cnt}")

        if cat_counts:
            lines += ["", "[bold]By category:[/bold]"]
            for cat, n in sorted(cat_counts.items()):
                lines.append(f"  {cat:12s}  {n}")

        self.query_one("#summary-pane", Static).update("\n".join(lines))

    def _refresh_errors(self, result: ScanResult) -> None:
        text = (
            "\n".join(f"• {e}" for e in result.errors)
            if result.errors
            else "[green]No errors during scan.[/green]"
        )
        self.query_one("#errors-pane", Static).update(text)

    # ---------------------------------------------------------------- #
    # Export (background worker)
    # ---------------------------------------------------------------- #

    @work(thread=True)
    def _do_export(self) -> None:
        if not self._result:
            return
        output_dir = Path.cwd() / "reports"
        reporter   = Reporter(output_dir)
        paths      = reporter.save_all(self._result)
        self.call_from_thread(self._notify_export, paths)

    def _notify_export(self, paths: dict) -> None:
        lines = ["Reports saved:"] + [f"  {fmt.upper()}: {p}" for fmt, p in paths.items()]
        self.notify("\n".join(lines), title="Export complete", timeout=8)
