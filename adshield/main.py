r"""ADShield — Active Directory Security Auditor.

Entry point.  Run as domain admin from within the domain.

Usage:
    python -m adshield           # interactive TUI
    python -m adshield --help    # CLI options
"""

from __future__ import annotations
import logging

import typer
from textual.app import App, ComposeResult

from adshield.core.engine import AuditEngine
from adshield.core.ps_bridge import PSBridge
from adshield.ui.welcome import WelcomeScreen

cli = typer.Typer(
    name="adshield",
    help="Active Directory Security Auditor",
    add_completion=False,
)


class ADShieldApp(App):
    """Root Textual application."""

    TITLE     = "ADShield — AD Security Auditor"
    CSS_PATH  = None

    def __init__(self, debug: bool = False):
        super().__init__()
        self._debug  = debug
        self._ps     = PSBridge()
        self._engine = AuditEngine()

    def on_mount(self) -> None:
        self.push_screen(WelcomeScreen(self._ps, self._engine))


@cli.command()
def run(
    debug:    bool = typer.Option(False, "--debug", "-d", help="Enable debug logging"),
    log_file: str  = typer.Option("",    "--log-file",    help="Write logs to file"),
):
    """Launch the ADShield interactive TUI."""
    _configure_logging(debug, log_file)
    app = ADShieldApp(debug=debug)
    app.run()


@cli.command()
def version():
    """Print version and exit."""
    typer.echo("ADShield v0.1.0")


def _configure_logging(debug: bool, log_file: str) -> None:
    level    = logging.DEBUG if debug else logging.WARNING
    handlers: list[logging.Handler] = []
    if log_file:
        handlers.append(logging.FileHandler(log_file, encoding="utf-8"))
    else:
        handlers.append(logging.NullHandler())
    logging.basicConfig(
        level=level,
        format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
        handlers=handlers,
    )


def main():
    cli()


if __name__ == "__main__":
    main()
