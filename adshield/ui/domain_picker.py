"""Domain picker screen — shown at startup.

Detects all domains/subdomains in the forest, lets the user choose which
one to audit, and confirms credentials (uses current logon token by default).
"""

from __future__ import annotations
import threading
from typing import Optional

from textual.app import ComposeResult
from textual.containers import Center, Vertical, Horizontal
from textual.message import Message
from textual.screen import Screen
from textual.widgets import (
    Button, DataTable, Footer, Header, Label, LoadingIndicator,
    Static, Input, Checkbox,
)
from textual.binding import Binding
from textual import work
from rich.text import Text


BANNER = r"""
    _    ____  ____  _     _      _     _     _
   / \  |  _ \/ ___|| |__ (_) ___| | __| |   | |
  / _ \ | | | \___ \| '_ \| |/ _ \ |/ _` |   | |
 / ___ \| |_| |___) | | | | |  __/ | (_| |   |_|
/_/   \_\____/|____/|_| |_|_|\___|_|\__,_|   (_)
"""


class DomainPickerScreen(Screen):
    """Startup screen: detect forest/domains, pick target, confirm creds."""

    # ------------------------------------------------------------------ #
    # Internal messages (thread-safe — posted from @work(thread=True))
    # ------------------------------------------------------------------ #

    class DomainsLoaded(Message):
        def __init__(self, domains: list[dict]) -> None:
            super().__init__()
            self.domains = domains

    class DomainDetectionFailed(Message):
        def __init__(self, error: str) -> None:
            super().__init__()
            self.error = error

    BINDINGS = [
        Binding("q", "app.quit", "Quit"),
        Binding("enter", "select_domain", "Audit Selected"),
    ]

    CSS = """
    DomainPickerScreen {
        background: $surface;
    }
    #banner {
        color: $accent;
        text-align: center;
        padding: 1 2;
    }
    #subtitle {
        text-align: center;
        color: $text-muted;
        margin-bottom: 1;
    }
    #status-label {
        text-align: center;
        color: $warning;
        height: 1;
        margin-bottom: 1;
    }
    #domain-table {
        height: 12;
        border: solid $accent;
        margin: 0 4;
    }
    #creds-section {
        margin: 1 4;
        border: solid $panel;
        padding: 1 2;
        height: auto;
    }
    #creds-title {
        color: $accent;
        margin-bottom: 1;
    }
    .cred-row {
        height: 3;
        margin-bottom: 0;
    }
    .cred-label {
        width: 16;
        padding-top: 1;
    }
    #btn-row {
        align: center middle;
        height: 4;
        margin-top: 1;
    }
    #btn-audit {
        min-width: 20;
        margin: 0 2;
    }
    #btn-refresh {
        min-width: 20;
        margin: 0 2;
    }
    LoadingIndicator {
        height: 3;
    }
    """

    def __init__(self, ps_bridge):
        super().__init__()
        self._ps     = ps_bridge
        self._domains: list[dict] = []
        self._selected_domain: Optional[dict] = None   # {} = no-domain sentinel

    # ------------------------------------------------------------------ #
    # Compose
    # ------------------------------------------------------------------ #

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Static(BANNER, id="banner")
        yield Static("Active Directory Security Auditor", id="subtitle")
        yield Label("Detecting forest domains…", id="status-label")
        yield LoadingIndicator(id="spinner")

        # Domain table (hidden until loaded)
        table = DataTable(id="domain-table", cursor_type="row")
        table.display = False
        yield table

        # Credentials section
        with Vertical(id="creds-section"):
            yield Static("Credentials  (leave blank to use current logon token)", id="creds-title")
            with Horizontal(classes="cred-row"):
                yield Label("Username:", classes="cred-label")
                yield Input(placeholder="DOMAIN\\Administrator  or  user@domain.com",
                            id="inp-username")
            with Horizontal(classes="cred-row"):
                yield Label("Password:", classes="cred-label")
                yield Input(placeholder="Leave blank for Kerberos (current session)",
                            password=True, id="inp-password")
            yield Checkbox("Use LDAPS (port 636)", id="chk-ldaps")

        with Horizontal(id="btn-row"):
            yield Button("Refresh Domains", id="btn-refresh", variant="default")
            yield Button("Start Audit", id="btn-audit", variant="primary", disabled=True)

        yield Footer()

    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #

    def on_mount(self) -> None:
        self._start_loading()

    # ------------------------------------------------------------------ #
    # Domain loading (background worker)
    # ------------------------------------------------------------------ #

    def _start_loading(self) -> None:
        """Set UI to loading state and kick off detection worker."""
        self.query_one("#status-label", Label).update("Enumerating forest domains…")
        self.query_one("#spinner").display = True
        self.query_one("#btn-audit", Button).disabled = True
        self._load_domains()

    @work(thread=True)
    def _load_domains(self) -> None:
        try:
            domains = self._ps.get_forest_domains()
            self._domains = domains
            self.post_message(self.DomainsLoaded(domains))
        except Exception as exc:
            self.post_message(self.DomainDetectionFailed(
                f"Domain detection failed: {exc}\n\n"
                "Ensure you are logged in as a Domain Admin and the AD module is available."
            ))

    def on_domain_picker_screen_domains_loaded(self, event: DomainsLoaded) -> None:
        self._populate_table(event.domains)

    def on_domain_picker_screen_domain_detection_failed(self, event: DomainDetectionFailed) -> None:
        self._show_error(event.error)

    def _populate_table(self, domains: list[dict]) -> None:
        spinner = self.query_one("#spinner")
        spinner.display = False

        table = self.query_one("#domain-table", DataTable)
        table.clear(columns=True)
        table.add_columns("", "DNS Name", "NetBIOS", "Mode", "PDC Emulator", "Forest Root")

        if not domains:
            self.query_one("#status-label", Label).update(
                "[yellow]⚠  No AD domain detected.[/yellow]  "
                "AD-related checks will be marked as failed.  "
                "Press [bold]Start Audit[/bold] to continue anyway."
            )
            self._selected_domain = {}  # null domain sentinel
            self.query_one("#btn-audit", Button).disabled = False
            return

        for domain in domains:
            is_root = "✓" if domain.get("IsForestRoot") else ""
            table.add_row(
                is_root,
                domain.get("DNSRoot", ""),
                domain.get("NetBIOSName", ""),
                domain.get("DomainMode", ""),
                domain.get("PDCEmulator", ""),
                domain.get("Forest", ""),
                key=domain.get("DNSRoot"),
            )

        table.display = True
        # Auto-select first row
        if domains:
            table.move_cursor(row=0)
            self._selected_domain = domains[0]

        self.query_one("#btn-audit", Button).disabled = False
        self.query_one("#status-label", Label).update(
            f"[green]Found {len(domains)} domain(s).[/green]  "
            "Select a domain and press [bold]Start Audit[/bold]."
        )

    def _show_error(self, message: str) -> None:
        self.query_one("#spinner").display = False
        self.query_one("#status-label", Label).update(
            f"[yellow]⚠  {message}[/yellow]\n"
            "No domain context available — AD checks will be marked as failed.  "
            "Press [bold]Start Audit[/bold] to continue anyway."
        )
        self._selected_domain = {}  # null domain sentinel
        self.query_one("#btn-audit", Button).disabled = False

    # ------------------------------------------------------------------ #
    # Event handlers
    # ------------------------------------------------------------------ #

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        idx = event.cursor_row
        if 0 <= idx < len(self._domains):
            self._selected_domain = self._domains[idx]

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        idx = event.cursor_row
        if 0 <= idx < len(self._domains):
            self._selected_domain = self._domains[idx]

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-refresh":
            self.query_one("#domain-table", DataTable).display = False
            self._start_loading()
        elif event.button.id == "btn-audit":
            self._start_audit()

    def action_select_domain(self) -> None:
        self._start_audit()

    def _start_audit(self) -> None:
        # _selected_domain is None only before detection completes;
        # {} means no domain found but user may still proceed.
        if self._selected_domain is None:
            self.query_one("#status-label", Label).update(
                "[yellow]Please wait — domain detection is still running.[/yellow]"
            )
            return

        username = self.query_one("#inp-username", Input).value.strip() or None
        password = self.query_one("#inp-password", Input).value or None
        use_ldaps = self.query_one("#chk-ldaps", Checkbox).value

        self.app.push_screen(
            "dashboard",
            {
                "domain":    self._selected_domain,
                "username":  username,
                "password":  password,
                "use_ldaps": use_ldaps,
            },
        )
