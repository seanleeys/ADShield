"""Category picker screen — keyboard-driven multi-select for audit categories."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import Screen
from textual.widgets import Footer, Header, SelectionList, Static
from textual.widgets.selection_list import Selection


CATEGORIES: list[tuple[str, str, int]] = [
    # (key, display_name, check_count)
    ("accounts",       "Accounts",        7),
    ("kerberos",       "Kerberos",        8),
    ("adcs",           "ADCS",           12),
    ("acl",            "ACL",             5),
    ("gpo",            "GPO",             6),
    ("infrastructure", "Infrastructure",  9),
    ("protocols",      "Protocols",       4),
    ("trusts",         "Trusts",          2),
    ("misc",           "Misc",            4),
]


class CategoryPickerScreen(Screen):
    """Select which audit categories to run."""

    BINDINGS = [
        Binding("enter",   "confirm",      "Start Scan", priority=True),
        Binding("a",       "select_all",   "All"),
        Binding("n",       "select_none",  "None"),
        Binding("b",       "go_back",      "Back"),
        Binding("q",       "app.quit",     "Quit"),
        Binding("ctrl+c",  "app.quit",     "Quit"),
    ]

    CSS = """
    CategoryPickerScreen { background: $surface; }
    #title {
        text-align: center;
        color: $accent;
        text-style: bold;
        padding: 1 4;
        height: 3;
    }
    #domain-info {
        text-align: center;
        color: $text-muted;
        height: 1;
        margin-bottom: 1;
    }
    SelectionList {
        height: auto;
        margin: 0 10;
        border: solid $accent;
    }
    #hint {
        text-align: center;
        color: $text-muted;
        margin-top: 1;
        height: 1;
    }
    """

    def __init__(self, domain: dict, ps_bridge, engine) -> None:
        super().__init__()
        self._domain    = domain
        self._ps        = ps_bridge
        self._engine    = engine

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        domain_name = self._domain.get("DNSRoot", "") or "No domain"
        yield Static(
            f"Select Audit Categories",
            id="title",
        )
        yield Static(
            f"Domain: [bold]{domain_name}[/bold]",
            id="domain-info",
        )
        yield SelectionList(
            *[
                Selection(f"{name:<16}  {count} checks", key, True)
                for key, name, count in CATEGORIES
            ],
            id="cat-list",
        )
        yield Static(
            "Space toggle   A all   N none   Enter start scan   B back   Q quit",
            id="hint",
        )
        yield Footer()

    def action_confirm(self) -> None:
        selected = list(self.query_one("#cat-list", SelectionList).selected)
        if not selected:
            self.notify("Select at least one category.", severity="warning")
            return
        from adshield.ui.audit import AuditScreen
        self.app.push_screen(AuditScreen(
            domain=self._domain,
            categories=selected,
            ps_bridge=self._ps,
            engine=self._engine,
        ))

    def action_select_all(self) -> None:
        sl = self.query_one("#cat-list", SelectionList)
        for i in range(len(CATEGORIES)):
            sl.select(i)

    def action_select_none(self) -> None:
        sl = self.query_one("#cat-list", SelectionList)
        for i in range(len(CATEGORIES)):
            sl.deselect(i)

    def action_go_back(self) -> None:
        self.app.pop_screen()
