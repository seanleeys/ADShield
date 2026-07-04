"""Category selector modal — lets the user choose which check categories to run."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, ScrollableContainer, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Label, Static

# Display label for each category key
CATEGORY_LABELS: dict[str, str] = {
    "accounts":       "Accounts & Authentication     (ACC-001 – ACC-007)",
    "kerberos":       "Kerberos Security             (KRB-001 – KRB-008)",
    "adcs":           "AD Certificate Services       (ADCS-001 – ADCS-012)",
    "acl":            "Access Control Lists          (ACL-001 – ACL-005)",
    "gpo":            "Group Policy Objects          (GPO-001 – GPO-006)",
    "infrastructure": "Infrastructure & DC Health    (INF-001 – INF-009)",
    "protocols":      "Protocol Security             (PROTO-001 – PROTO-004)",
    "trusts":         "Domain Trusts                 (TRUST-001 – TRUST-002)",
    "misc":           "Miscellaneous Hardening       (MISC-001 – MISC-004)",
}


class CategoryModal(ModalScreen):
    """Pop-up that lets the user pick which check categories to run."""

    BINDINGS = [
        Binding("escape", "cancel", "Cancel"),
    ]

    CSS = """
    CategoryModal {
        align: center middle;
    }
    #cat-box {
        width: 72;
        height: auto;
        max-height: 32;
        border: solid $accent;
        background: $surface;
        padding: 1 2;
    }
    #cat-title {
        text-style: bold;
        color: $accent;
        margin-bottom: 1;
    }
    #cat-scroll {
        height: auto;
        max-height: 16;
    }
    .cat-chk {
        margin-bottom: 0;
    }
    #cat-btn-row {
        align: center middle;
        height: 4;
        margin-top: 1;
    }
    .cat-btn { min-width: 16; margin: 0 1; }
    """

    def __init__(self, available_categories: list[str]) -> None:
        super().__init__()
        self._available = available_categories

    # ------------------------------------------------------------------ #
    # Compose
    # ------------------------------------------------------------------ #

    def compose(self) -> ComposeResult:
        with Vertical(id="cat-box"):
            yield Static("Select Categories to Audit", id="cat-title")
            with ScrollableContainer(id="cat-scroll"):
                for cat in self._available:
                    label = CATEGORY_LABELS.get(cat, cat.replace("_", " ").title())
                    yield Checkbox(label, value=True, id=f"chk-{cat}", classes="cat-chk")
            with Horizontal(id="cat-btn-row"):
                yield Button("All",    id="btn-all",    classes="cat-btn", variant="default")
                yield Button("None",   id="btn-none",   classes="cat-btn", variant="default")
                yield Button("Run",    id="btn-run",    classes="cat-btn", variant="primary")
                yield Button("Cancel", id="btn-cancel", classes="cat-btn", variant="warning")

    # ------------------------------------------------------------------ #
    # Events
    # ------------------------------------------------------------------ #

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        if bid == "btn-all":
            for cat in self._available:
                self.query_one(f"#chk-{cat}", Checkbox).value = True
        elif bid == "btn-none":
            for cat in self._available:
                self.query_one(f"#chk-{cat}", Checkbox).value = False
        elif bid == "btn-run":
            selected = [
                cat for cat in self._available
                if self.query_one(f"#chk-{cat}", Checkbox).value
            ]
            self.dismiss(selected or None)
        elif bid == "btn-cancel":
            self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)
