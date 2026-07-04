r"""Welcome screen — OS detection, domain detection, domain selection."""

from __future__ import annotations
import platform
from typing import Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.message import Message
from textual.screen import Screen
from textual.widgets import Footer, Header, Label, LoadingIndicator, OptionList, Static
from textual.widgets.option_list import Option
from textual import work

BANNER = r"""
    _    ____  ____  _     _      _     _     _
   / \  |  _ \/ ___|| |__ (_) ___| | __| |   | |
  / _ \ | | | \___ \| '_ \| |/ _ \ |/ _` |   | |
 / ___ \| |_| |___) | | | | |  __/ | (_| |   |_|
/_/   \_\____/|____/|_| |_|_|\___|_|\__,_|   (_)
Active Directory Security Auditor
"""


class WelcomeScreen(Screen):
    """Startup: OS check → domain detection → domain selection."""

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
        Binding("ctrl+c", "app.quit", "Quit"),
    ]

    CSS = """
    WelcomeScreen { background: $surface; }
    #banner {
        color: $accent;
        text-align: center;
        padding: 1 4;
    }
    #os-status {
        text-align: center;
        height: 1;
        margin-bottom: 1;
    }
    #domain-status {
        text-align: center;
        height: 2;
        margin-bottom: 1;
    }
    LoadingIndicator { height: 3; }
    #domain-list {
        height: 10;
        margin: 0 8;
        border: solid $accent;
    }
    #hint {
        text-align: center;
        color: $text-muted;
        margin-top: 1;
        height: 1;
    }
    """

    def __init__(self, ps_bridge, engine) -> None:
        super().__init__()
        self._ps     = ps_bridge
        self._engine = engine
        self._domains: list[dict] = []

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Static(BANNER, id="banner")
        yield Static("", id="os-status")
        yield Static("Detecting domain membership…", id="domain-status")
        yield LoadingIndicator(id="spinner")
        opt = OptionList(id="domain-list")
        opt.display = False
        yield opt
        yield Static("", id="hint")
        yield Footer()

    def on_mount(self) -> None:
        os_name = platform.system()
        if os_name == "Windows":
            self.query_one("#os-status", Static).update(
                f"[green]OS: {os_name}  ✓[/green]"
            )
        else:
            self.query_one("#os-status", Static).update(
                f"[yellow]⚠  OS: {os_name} — This tool is designed for Windows. "
                f"Run on a Windows machine for full functionality.[/yellow]"
            )
        self._detect_domains()

    @work(thread=True)
    def _detect_domains(self) -> None:
        try:
            domains = self._ps.get_forest_domains()
            self.post_message(self.DomainsLoaded(domains))
        except Exception as exc:
            self.post_message(self.DomainDetectionFailed(str(exc)))

    def on_welcome_screen_domains_loaded(self, event: DomainsLoaded) -> None:
        self.query_one("#spinner").display = False
        self._domains = event.domains
        opt = self.query_one("#domain-list", OptionList)

        if not self._domains:
            self.query_one("#domain-status", Static).update(
                "[yellow]⚠  No AD domain detected.[/yellow]  "
                "AD checks will be marked as failed."
            )
            opt.add_option(Option("(No domain — run checks anyway)", id="__none__"))
        else:
            self.query_one("#domain-status", Static).update(
                f"[green]✓  Domain-joined.  Found {len(self._domains)} domain(s).[/green]"
            )
            for d in self._domains:
                marker = "  ★ Forest Root" if d.get("IsForestRoot") else ""
                opt.add_option(Option(
                    f"{d.get('DNSRoot', '?')}{marker}   [{d.get('DomainMode', '')}]",
                    id=d.get("DNSRoot", "__none__"),
                ))

        opt.display = True
        self.query_one("#hint", Static).update(
            "↑↓ navigate   Enter select domain   Q quit"
        )

    def on_welcome_screen_domain_detection_failed(self, event: DomainDetectionFailed) -> None:
        self.query_one("#spinner").display = False
        self.query_one("#domain-status", Static).update(
            f"[yellow]⚠  Domain detection failed.[/yellow]\n"
            f"{event.error}"
        )
        opt = self.query_one("#domain-list", OptionList)
        opt.add_option(Option("(No domain — run checks anyway)", id="__none__"))
        opt.display = True
        self.query_one("#hint", Static).update(
            "Enter to continue without a domain   Q quit"
        )

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        idx = event.option_index
        domain = self._domains[idx] if 0 <= idx < len(self._domains) else {}
        from adshield.ui.category_picker import CategoryPickerScreen
        self.app.push_screen(CategoryPickerScreen(
            domain=domain,
            ps_bridge=self._ps,
            engine=self._engine,
        ))
