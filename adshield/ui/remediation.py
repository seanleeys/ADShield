"""Remediation screen — run automated fixes only."""

from __future__ import annotations
import threading
import time
from typing import Callable, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.message import Message
from textual.screen import Screen, ModalScreen
from textual.widgets import (
    DataTable, Footer, Header,
    RichLog, Static,
)
from textual import work
from rich.text import Text

from adshield.core.finding import Finding, Severity
from adshield.core.ps_bridge import PSBridge


SEVERITY_COLORS: dict[Severity, str] = {
    Severity.CRITICAL: "bright_red",
    Severity.HIGH:     "red",
    Severity.MEDIUM:   "yellow",
    Severity.LOW:      "cyan",
    Severity.INFO:     "dim",
}


# ------------------------------------------------------------------ #
# Script View Modal
# ------------------------------------------------------------------ #

class ScriptViewModal(ModalScreen):
    """Shows the impact summary and executable PS script for one finding."""

    BINDINGS = [
        Binding("escape", "dismiss", "Close"),
        Binding("q",      "dismiss", "Close"),
    ]

    CSS = """
    ScriptViewModal { align: center middle; }
    #sv-box {
        width: 84;
        max-height: 36;
        border: solid $accent;
        background: $surface;
        padding: 1 2;
    }
    #sv-title  { text-style: bold; color: $accent; margin-bottom: 1; }
    #sv-impact {
        background: $boost;
        border-left: tall $success;
        padding: 0 1;
        margin-bottom: 1;
    }
    #sv-ps {
        border: solid $panel;
        padding: 1;
        height: auto;
        max-height: 18;
        overflow-y: auto;
        color: $text;
        background: $background;
    }
    #sv-hint { color: $text-muted; margin-top: 1; }
    """

    def __init__(self, finding: Finding) -> None:
        super().__init__()
        self._finding = finding

    def compose(self) -> ComposeResult:
        f = self._finding
        sev_color = SEVERITY_COLORS.get(f.severity, "white")
        with Vertical(id="sv-box"):
            yield Static(
                f"[bold]{f.id}[/bold]  [{sev_color}]{f.severity.value}[/{sev_color}]  "
                f"[green][bold]AUTO[/bold][/green]  {f.title}",
                id="sv-title",
            )
            if f.remediation_impact:
                yield Static(f"[bold]Impact:[/bold] {f.remediation_impact}", id="sv-impact")
            if f.remediation:
                yield Static(f.remediation, id="sv-guidance")
            yield Static("[bold]PowerShell:[/bold]", id="sv-ps-label")
            yield Static(
                f.remediation_ps or "(no script available)",
                id="sv-ps",
            )
            yield Static("[dim]Esc / Q  close[/dim]", id="sv-hint")


# ------------------------------------------------------------------ #
# Impact List Modal
# ------------------------------------------------------------------ #

class ImpactListModal(ModalScreen):
    """Shows the impact list for all selected findings."""

    BINDINGS = [
        Binding("escape", "dismiss", "Close"),
        Binding("q",      "dismiss", "Close"),
    ]

    CSS = """
    ImpactListModal { align: center middle; }
    #il-box {
        width: 80;
        max-height: 32;
        border: solid $warning;
        background: $surface;
        padding: 1 2;
    }
    #il-title  { text-style: bold; color: $warning; margin-bottom: 1; }
    #il-scroll { height: auto; max-height: 22; overflow-y: auto; }
    #il-hint   { color: $text-muted; margin-top: 1; }
    """

    def __init__(self, findings: list[Finding]) -> None:
        super().__init__()
        self._findings = findings

    def compose(self) -> ComposeResult:
        with Vertical(id="il-box"):
            yield Static(
                f"[bold]Impact List — {len(self._findings)} Automated Remediation(s)[/bold]",
                id="il-title",
            )
            with VerticalScroll(id="il-scroll"):
                for i, f in enumerate(self._findings, 1):
                    impact = f.remediation_impact or "(no impact description)"
                    sev_color = SEVERITY_COLORS.get(f.severity, "white")
                    yield Static(
                        f"[bold]{i}.[/bold] [{sev_color}]{f.id}[/{sev_color}] {f.title}\n"
                        f"   [dim]{impact}[/dim]"
                    )
            yield Static("[dim]Esc / Q  close[/dim]", id="il-hint")


# ------------------------------------------------------------------ #
# Confirmation Modal
# ------------------------------------------------------------------ #

class ConfirmationModal(ModalScreen[bool]):
    """Confirms automated remediation execution."""

    BINDINGS = [
        Binding("enter",  "confirm",      "Run"),
        Binding("i",      "view_impacts", "View impacts"),
        Binding("escape", "cancel",       "Cancel"),
        Binding("q",      "cancel",       "Cancel"),
    ]

    CSS = """
    ConfirmationModal { align: center middle; }
    #cm-box {
        width: 72;
        height: auto;
        border: solid $warning;
        background: $surface;
        padding: 1 2;
    }
    #cm-title   { text-style: bold; color: $warning; margin-bottom: 1; }
    #cm-counts  { margin-bottom: 1; }
    #cm-warning {
        background: $error 10%;
        border-left: tall $error;
        padding: 0 1;
        margin-bottom: 1;
    }
    #cm-hint    { color: $text-muted; }
    """

    def __init__(self, findings: list[Finding]) -> None:
        super().__init__()
        self._findings = findings

    def compose(self) -> ComposeResult:
        n = len(self._findings)
        with Vertical(id="cm-box"):
            yield Static("[bold]Confirm Automated Remediation[/bold]", id="cm-title")
            yield Static(
                f"[bold]{n}[/bold] automated finding(s) selected — "
                "PowerShell will execute immediately.",
                id="cm-counts",
            )
            yield Static(
                "[bold]Warning:[/bold] These commands modify your Active Directory.\n\n"
                "Ensure you have a domain backup before proceeding.\n"
                f"Press [bold]I[/bold] to review the full impact list ({n} item(s)).",
                id="cm-warning",
            )
            yield Static(
                "[bold][Enter][/bold] Run   "
                "[bold][I][/bold] Impact list   "
                "[bold][Esc][/bold] Cancel",
                id="cm-hint",
            )

    def action_confirm(self) -> None:
        self.dismiss(True)

    def action_cancel(self) -> None:
        self.dismiss(False)

    def action_view_impacts(self) -> None:
        self.app.push_screen(ImpactListModal(self._findings))


# ------------------------------------------------------------------ #
# Remediation Run Screen
# ------------------------------------------------------------------ #

class RemediationRunScreen(Screen):
    """Full-width live status screen for automated remediations."""

    class RemStep(Message):
        def __init__(self, finding: Finding, status: str, detail: str) -> None:
            super().__init__()
            self.finding = finding
            self.status  = status   # "running" | "done" | "error"
            self.detail  = detail

    class RemComplete(Message):
        pass

    class RemStopped(Message):
        def __init__(self, done: int, total: int) -> None:
            super().__init__()
            self.done  = done
            self.total = total

    BINDINGS = [
        Binding("p",      "pause_resume", "Pause/Resume"),
        Binding("s",      "stop_rem",     "Stop"),
        Binding("r",      "rescan",       "Re-scan", show=False),
        Binding("b",      "go_back",      "Back"),
        Binding("q",      "app.quit",     "Quit"),
        Binding("ctrl+c", "app.quit",     "Quit"),
    ]

    CSS = """
    RemediationRunScreen { background: $surface; }

    #rem-header {
        height: 2;
        padding: 0 2;
        color: $text-muted;
        border-bottom: solid $panel;
    }
    #rem-log-panel {
        height: 1fr;
        padding: 0 1;
    }
    #rem-log-title {
        height: 2;
        text-style: bold;
        color: $success;
        border-bottom: solid $panel;
        padding: 0 1;
    }
    #rem-log { height: 1fr; }
    #rem-status {
        height: 2;
        padding: 0 2;
        color: $text-muted;
        border-top: solid $panel;
    }
    """

    def __init__(
        self,
        findings:    list[Finding],
        ps:          PSBridge,
        domain_dns:  str,
        on_complete: Optional[Callable[[bool], None]] = None,
    ) -> None:
        super().__init__()
        self._findings    = findings
        self._ps          = ps
        self._domain_dns  = domain_dns
        self._on_complete = on_complete
        self._running     = False
        self._paused      = False
        self._done        = False
        self._pause_event = threading.Event()
        self._pause_event.set()
        self._stop_event  = threading.Event()
        self._step_done   = 0

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Static(
            f"Domain: [bold]{self._domain_dns or 'N/A'}[/bold]   "
            f"Findings: [bold]{len(self._findings)}[/bold]",
            id="rem-header",
        )
        with Vertical(id="rem-log-panel"):
            yield Static(
                f"AUTOMATED REMEDIATIONS ({len(self._findings)})",
                id="rem-log-title",
            )
            yield RichLog(id="rem-log", highlight=True, markup=True, wrap=True)
        yield Static(
            "Starting…  |  P pause   S stop   B back   Q quit",
            id="rem-status",
        )
        yield Footer()

    def on_mount(self) -> None:
        if self._findings:
            self._run_remediation()
        else:
            self._done = True
            self._update_status_done(0, 0)

    # ----------------------------------------------------------------- #
    # Worker
    # ----------------------------------------------------------------- #

    @work(thread=True)
    def _run_remediation(self) -> None:
        self._running = True
        total = len(self._findings)
        for idx, finding in enumerate(self._findings):
            self._pause_event.wait()
            if self._stop_event.is_set():
                self.post_message(self.RemStopped(idx, total))
                return
            self.post_message(self.RemStep(finding, "running", ""))
            t0 = time.monotonic()
            try:
                self._ps.run(finding.remediation_ps, as_json=False)
                elapsed = time.monotonic() - t0
                self.post_message(self.RemStep(finding, "done", f"{elapsed:.1f}s"))
            except Exception as exc:
                self.post_message(self.RemStep(finding, "error", str(exc)[:200]))
        self.post_message(self.RemComplete())

    # ----------------------------------------------------------------- #
    # Message handlers
    # ----------------------------------------------------------------- #

    def on_remediation_run_screen_rem_step(self, event: RemStep) -> None:
        log       = self.query_one("#rem-log", RichLog)
        f         = event.finding
        sev_color = SEVERITY_COLORS.get(f.severity, "white")
        total     = len(self._findings)
        if event.status == "running":
            self._step_done += 1
            log.write(
                f"[{self._step_done}/{total}] [yellow]⟳[/yellow] "
                f"[{sev_color}]{f.id}[/{sev_color}] — {f.title}"
            )
            self.query_one("#rem-status", Static).update(
                f"Running {self._step_done}/{total}…  |  P pause   S stop"
            )
        elif event.status == "done":
            log.write(f"  [green]✓ Done[/green] ({event.detail})")
        elif event.status == "error":
            log.write(f"  [red]✗ Error:[/red] {event.detail}")

    def on_remediation_run_screen_rem_complete(self, _event: RemComplete) -> None:
        self._running = False
        self._done    = True
        log = self.query_one("#rem-log", RichLog)
        log.write("")
        log.write("[bold][green]All automated remediations complete.[/green][/bold]")
        self._update_status_done(len(self._findings), len(self._findings))

    def on_remediation_run_screen_rem_stopped(self, event: RemStopped) -> None:
        self._running = False
        self._paused  = False
        self._done    = True
        log = self.query_one("#rem-log", RichLog)
        log.write(f"[yellow]Stopped after {event.done}/{event.total} fixes.[/yellow]")
        self._update_status_done(event.done, event.total, stopped=True)

    def _update_status_done(self, done: int, total: int, stopped: bool = False) -> None:
        state = f"[yellow]Stopped ({done}/{total})[/yellow]" if stopped else "[green]Complete[/green]"
        rescan = "   [bold][R][/bold] re-scan" if self._on_complete else ""
        self.query_one("#rem-status", Static).update(
            f"{state}  |  B back{rescan}   Q quit"
        )

    # ----------------------------------------------------------------- #
    # Actions
    # ----------------------------------------------------------------- #

    def action_pause_resume(self) -> None:
        if not self._running:
            return
        if self._paused:
            self._paused = False
            self._pause_event.set()
            self.query_one("#rem-status", Static).update(
                "Resumed…  |  P pause   S stop"
            )
            self.notify("Remediation resumed", timeout=3)
        else:
            self._paused = True
            self._pause_event.clear()
            self.query_one("#rem-status", Static).update(
                "[yellow]PAUSED[/yellow]  |  P resume   S stop"
            )
            self.notify("Remediation paused", timeout=3)

    def action_stop_rem(self) -> None:
        if not self._running:
            return
        self._pause_event.set()
        self._stop_event.set()

    def action_rescan(self) -> None:
        if not self._done:
            self.notify("Wait for remediation to finish first.", severity="warning")
            return
        self.app.pop_screen()
        if self._on_complete:
            self._on_complete(True)

    def action_go_back(self) -> None:
        if self._running:
            self._pause_event.set()
            self._stop_event.set()
        self.app.pop_screen()
        if self._on_complete:
            self._on_complete(False)


# ------------------------------------------------------------------ #
# Remediation Screen (selection)
# ------------------------------------------------------------------ #

class RemediationScreen(Screen):
    """AUTO-only findings table with selection."""

    BINDINGS = [
        Binding("space",  "toggle_select", "Select"),
        Binding("a",      "select_all",    "All AUTO"),
        Binding("n",      "select_none",   "None"),
        Binding("v",      "view_script",   "View Script"),
        Binding("enter",  "confirm",       "Run Selected"),
        Binding("b",      "go_back",       "Back"),
        Binding("q",      "app.quit",      "Quit"),
        Binding("ctrl+c", "app.quit",      "Quit"),
    ]

    CSS = """
    RemediationScreen { background: $surface; }

    #rem-info {
        height: 2;
        padding: 0 2;
        color: $text-muted;
        border-bottom: solid $panel;
    }
    #findings-table { height: 1fr; }
    #rem-bar {
        height: 2;
        padding: 0 2;
        color: $text-muted;
        border-top: solid $panel;
    }
    """

    def __init__(
        self,
        findings:   list[Finding],
        ps:         PSBridge,
        domain_dns: str,
        on_rescan:  Optional[Callable[[], None]] = None,
    ) -> None:
        super().__init__()
        self._ps         = ps
        self._domain_dns = domain_dns
        self._on_rescan  = on_rescan
        self._selected: set[int] = set()
        self._col_sel_key = None

        # AUTO first (by severity), then MANUAL (by severity) — all findings shown
        _sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
        self._findings = sorted(
            findings,
            key=lambda f: (
                0 if f.remediation_type == "AUTO" else 1,
                _sev_order.get(f.severity.value, 9),
                f.id,
            ),
        )

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        n_auto   = sum(1 for f in self._findings if f.remediation_type == "AUTO")
        n_manual = len(self._findings) - n_auto
        yield Static(
            f"Domain: [bold]{self._domain_dns or 'N/A'}[/bold]   "
            f"[green]{n_auto} AUTO[/green]  [dim]·[/dim]  [yellow]{n_manual} MANUAL[/yellow]   "
            "[dim](only AUTO findings can be selected)[/dim]",
            id="rem-info",
        )
        yield DataTable(id="findings-table", cursor_type="row")
        yield Static(
            "0 selected  |  Space select   A all-AUTO   N none   V view script   "
            "Enter run   B back   Q quit",
            id="rem-bar",
        )
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#findings-table", DataTable)
        col_keys = table.add_columns("Sel", "ID", "Severity", "Title", "Type")
        self._col_sel_key = col_keys[0]
        for idx, f in enumerate(self._findings):
            self._add_row(table, idx, f, selected=False)

    def _add_row(self, table: DataTable, idx: int, f: Finding, selected: bool) -> None:
        is_auto   = f.remediation_type == "AUTO"
        sel_mark  = Text("✓", style="bold green") if selected else Text(" ")
        sev_color = SEVERITY_COLORS.get(f.severity, "white")
        type_text = Text("AUTO", style="bold green") if is_auto else Text("MANUAL", style="yellow dim")
        table.add_row(
            sel_mark,
            Text(f.id, style="" if is_auto else "dim"),
            Text(f.severity.value, style=f"bold {sev_color}" if is_auto else f"dim {sev_color}"),
            Text(
                f.title[:65] + ("…" if len(f.title) > 65 else ""),
                style="" if is_auto else "dim",
            ),
            type_text,
            key=f"rem-{idx}",
        )

    def _refresh_row(self, idx: int) -> None:
        table    = self.query_one("#findings-table", DataTable)
        sel_mark = Text("✓", style="bold green") if idx in self._selected else Text(" ")
        table.update_cell(f"rem-{idx}", self._col_sel_key, sel_mark)

    def _update_status_bar(self) -> None:
        n = len(self._selected)
        self.query_one("#rem-bar", Static).update(
            f"[bold]{n}[/bold] AUTO selected  |  "
            "Space select   A all-AUTO   N none   V view script   "
            "Enter run   B back"
        )

    # ----------------------------------------------------------------- #
    # Actions
    # ----------------------------------------------------------------- #

    def action_toggle_select(self) -> None:
        table = self.query_one("#findings-table", DataTable)
        idx   = table.cursor_row
        if not (0 <= idx < len(self._findings)):
            return
        if self._findings[idx].remediation_type != "AUTO":
            self.notify("Manual findings cannot be automated — view script for steps.", severity="warning", timeout=4)
            return
        if idx in self._selected:
            self._selected.discard(idx)
        else:
            self._selected.add(idx)
        self._refresh_row(idx)
        self._update_status_bar()

    def action_select_all(self) -> None:
        self._selected = {i for i, f in enumerate(self._findings) if f.remediation_type == "AUTO"}
        for i in range(len(self._findings)):
            self._refresh_row(i)
        self._update_status_bar()

    def action_select_none(self) -> None:
        self._selected.clear()
        for i in range(len(self._findings)):
            self._refresh_row(i)
        self._update_status_bar()

    def action_view_script(self) -> None:
        table = self.query_one("#findings-table", DataTable)
        idx   = table.cursor_row
        if 0 <= idx < len(self._findings):
            self.app.push_screen(ScriptViewModal(self._findings[idx]))

    def action_confirm(self) -> None:
        if not self._selected:
            self.notify("No findings selected — Space to select, A for all.", severity="warning")
            return
        selected = [self._findings[i] for i in sorted(self._selected)]
        self.app.push_screen(
            ConfirmationModal(selected),
            callback=lambda confirmed: self._on_confirmed(confirmed, selected),
        )

    def _on_confirmed(self, confirmed: bool, findings: list[Finding]) -> None:
        if not confirmed:
            return
        self.app.push_screen(
            RemediationRunScreen(
                findings=findings,
                ps=self._ps,
                domain_dns=self._domain_dns,
                on_complete=self._on_run_done,
            )
        )

    def _on_run_done(self, rescan: bool) -> None:
        if rescan and self._on_rescan:
            self.app.pop_screen()
            self._on_rescan()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        self.action_confirm()

    def action_go_back(self) -> None:
        self.app.pop_screen()
