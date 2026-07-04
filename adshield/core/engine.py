"""Core engine — module loader and check runner.

Each check module lives in adshield/modules/<category>/<id>.py and exposes
a single function:

    run(context: CheckContext) -> list[Finding]

The engine discovers all modules, runs them in order (or filtered by
category), and aggregates findings.
"""

from __future__ import annotations
import importlib
import inspect
import logging
import pkgutil
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Generator, List, Optional

from adshield.core.finding import Finding, Severity, SEVERITY_WEIGHT
from adshield.core.ldap_client import LDAPClient
from adshield.core.ps_bridge import PSBridge

log = logging.getLogger(__name__)


# ------------------------------------------------------------------ #
# Context passed into every check module
# ------------------------------------------------------------------ #

@dataclass
class CheckContext:
    """Bundle of shared resources available to every check module."""
    domain_dns:  str
    domain_dn:   str
    dc_hostname:  str
    ldap:        LDAPClient
    ps:          PSBridge
    username:    Optional[str] = None
    password:    Optional[str] = None
    # Extra info populated during startup
    domain_info: dict = field(default_factory=dict)


# ------------------------------------------------------------------ #
# Module descriptor
# ------------------------------------------------------------------ #

@dataclass
class CheckModule:
    id:          str         # e.g. "ACC-001"
    title:       str
    category:    str         # e.g. "accounts"
    module_path: str         # importable dotted path
    run_fn:      Callable    # the run() function


# ------------------------------------------------------------------ #
# Scan result
# ------------------------------------------------------------------ #

@dataclass
class ScanResult:
    domain:     str
    findings:   List[Finding]        = field(default_factory=list)
    errors:     List[str]            = field(default_factory=list)
    elapsed:    float                = 0.0
    started_at: Optional[datetime]  = field(default=None)
    partial:    bool                 = False   # True when scan was stopped early

    # ---------------------------------------------------------------- #
    @property
    def by_severity(self) -> dict[str, list[Finding]]:
        out: dict[str, list[Finding]] = {s.value: [] for s in Severity}
        for f in self.findings:
            out[f.severity.value].append(f)
        return out

    @property
    def risk_score(self) -> int:
        return sum(f.weight for f in self.findings)

    @property
    def grade(self) -> str:
        if self.partial:
            return "—"
        score = self.risk_score
        if score < 50:
            return "A+"
        if score < 150:
            return "A"
        if score < 300:
            return "B"
        if score < 500:
            return "C"
        return "D"

    def summary_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts


# ------------------------------------------------------------------ #
# Engine
# ------------------------------------------------------------------ #

class AuditEngine:
    """Discovers check modules and orchestrates their execution."""

    def __init__(self):
        self._modules: list[CheckModule] = []
        self._load_modules()

    # ---------------------------------------------------------------- #
    # Module discovery
    # ---------------------------------------------------------------- #

    def _load_modules(self) -> None:
        """Walk adshield.modules.* and register every check module."""
        import adshield.modules as mod_pkg
        pkg_path = Path(inspect.getfile(mod_pkg)).parent

        for category_dir in sorted(pkg_path.iterdir()):
            if not category_dir.is_dir() or category_dir.name.startswith("_"):
                continue
            category = category_dir.name
            for finder, mod_name, _ in pkgutil.iter_modules([str(category_dir)]):
                dotted = f"adshield.modules.{category}.{mod_name}"
                try:
                    mod = importlib.import_module(dotted)
                    if not hasattr(mod, "run"):
                        continue
                    check_id    = getattr(mod, "CHECK_ID",    mod_name.upper())
                    check_title = getattr(mod, "CHECK_TITLE", mod_name.replace("_", " ").title())
                    self._modules.append(
                        CheckModule(
                            id=check_id,
                            title=check_title,
                            category=category,
                            module_path=dotted,
                            run_fn=mod.run,
                        )
                    )
                    log.debug("Registered check: %s — %s", check_id, check_title)
                except Exception as exc:
                    log.warning("Failed to load module %s: %s", dotted, exc)

        log.info("Loaded %d check modules across %d categories",
                 len(self._modules),
                 len({m.category for m in self._modules}))

    @property
    def modules(self) -> list[CheckModule]:
        return list(self._modules)

    def categories(self) -> list[str]:
        seen: list[str] = []
        for m in self._modules:
            if m.category not in seen:
                seen.append(m.category)
        return seen

    def modules_for_category(self, category: str) -> list[CheckModule]:
        return [m for m in self._modules if m.category == category]

    # ---------------------------------------------------------------- #
    # Execution
    # ---------------------------------------------------------------- #

    def run_all(
        self,
        ctx: CheckContext,
        categories: Optional[list[str]] = None,
        progress_cb: Optional[Callable[[CheckModule, int, int], None]] = None,
    ) -> ScanResult:
        """Run checks and return a ScanResult.

        Parameters
        ----------
        ctx          : Shared context with LDAP/PS connections.
        categories   : If set, only run modules whose category is in this list.
        progress_cb  : Optional callback(module, current_index, total) for UI updates.
        """
        target_modules = (
            [m for m in self._modules if m.category in categories]
            if categories
            else self._modules
        )

        result    = ScanResult(domain=ctx.domain_dns)
        start     = time.monotonic()
        total     = len(target_modules)

        for idx, module in enumerate(target_modules):
            if progress_cb:
                progress_cb(module, idx, total)
            try:
                log.info("Running %s — %s", module.id, module.title)
                findings = module.run_fn(ctx)
                result.findings.extend(findings or [])
            except Exception as exc:
                msg = f"{module.id} ({module.title}): {exc}"
                log.error("Check failed: %s", msg, exc_info=True)
                result.errors.append(msg)

        result.elapsed = time.monotonic() - start
        return result

    # ---------------------------------------------------------------- #
    # Generator variant for streaming results to the TUI
    # ---------------------------------------------------------------- #

    def run_stream(
        self,
        ctx: CheckContext,
        categories: Optional[list[str]] = None,
    ) -> Generator[tuple[CheckModule, list[Finding] | str], None, None]:
        """Yield (module, findings_or_error_str) as each check completes."""
        target_modules = (
            [m for m in self._modules if m.category in categories]
            if categories
            else self._modules
        )
        for module in target_modules:
            try:
                findings = module.run_fn(ctx)
                yield module, findings or []
            except Exception as exc:
                yield module, str(exc)
