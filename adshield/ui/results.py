"""Results detail modal — shows full finding info when a row is selected."""

from __future__ import annotations
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import ScrollableContainer, Vertical
from textual.screen import ModalScreen
from textual.widgets import Footer, Label, Static
from rich.syntax import Syntax
from rich.text import Text

from adshield.core.finding import Finding, Severity

SEVERITY_COLORS = {
    Severity.CRITICAL: "bright_red",
    Severity.HIGH:     "red",
    Severity.MEDIUM:   "yellow",
    Severity.LOW:      "cyan",
    Severity.INFO:     "dim",
}


class FindingDetailModal(ModalScreen):
    """Pop-up that shows the full detail of one Finding."""

    BINDINGS = [
        Binding("escape", "dismiss", "Close"),
        Binding("q",      "dismiss", "Close"),
    ]

    CSS = """
    FindingDetailModal {
        align: center middle;
    }
    #modal-box {
        width: 90;
        height: 36;
        border: solid $accent;
        background: $surface;
        padding: 1 2;
    }
    #modal-title  { text-style: bold; margin-bottom: 1; }
    #modal-sev    { margin-bottom: 1; }
    #modal-desc   { margin-bottom: 1; color: $text-muted; }
    #modal-affected { margin-bottom: 1; }
    #modal-remed  { margin-bottom: 1; }
    #modal-ps     { margin-bottom: 1; border: solid $panel; padding: 0 1; }
    #modal-refs   { color: $text-muted; }
    """

    def __init__(self, finding: Finding):
        super().__init__()
        self._finding = finding

    def compose(self) -> ComposeResult:
        f = self._finding
        color = SEVERITY_COLORS.get(f.severity, "white")
        with Vertical(id="modal-box"):
            yield Static(
                f"[bold]{f.id} — {f.title}[/bold]", id="modal-title"
            )
            yield Static(
                f"Severity: [{color}]{f.severity.value}[/{color}]",
                id="modal-sev"
            )
            yield Static(f.description, id="modal-desc")

            if f.affected_objects:
                obj_text = "\n".join(
                    f"  • {o}" for o in f.affected_objects[:20]
                )
                if len(f.affected_objects) > 20:
                    obj_text += f"\n  … and {len(f.affected_objects) - 20} more"
                yield Static(
                    f"[bold]Affected ({len(f.affected_objects)}):[/bold]\n{obj_text}",
                    id="modal-affected"
                )

            if f.remediation:
                yield Static(
                    f"[bold]Remediation:[/bold]\n{f.remediation}",
                    id="modal-remed"
                )

            if f.remediation_ps:
                yield Static("[bold]PowerShell fix:[/bold]", id="modal-ps-label")
                yield Static(
                    Syntax(f.remediation_ps, "powershell", theme="monokai"),
                    id="modal-ps"
                )

            if f.references:
                refs = "\n".join(f"  • {r}" for r in f.references)
                yield Static(f"[bold]References:[/bold]\n{refs}", id="modal-refs")
