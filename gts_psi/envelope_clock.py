# SPDX-FileCopyrightText: 2026 Guild Technology Solutions
# SPDX-License-Identifier: Apache-2.0
"""SPEC-RB-06 — Monotonic active-exec vs. suspend-gap envelope clock (SEC-BOUND-0004).

Zero-dependency (stdlib-only) deterministic helper that tracks active
subprocess runtime via monotonic deltas and logs ``SUSPEND_GAP_UNCHARGED``
events into a ``reb_trajectory.v1``-shaped accounting list when
``CLOCK_BOOTTIME - CLOCK_MONOTONIC`` (host suspend) or an idle inter-command
wall-clock delta exceeds ``idle_gap_ceiling_s`` (default 1800), while
unconditionally enforcing the envelope's cryptographic ``not_after_utc`` hard
ceiling (TTL <= 1800s for subagent slices).

All clocks are injectable providers (monotonic, boottime, UTC) so the same
code path is exercised offline under deterministic test fakes.

Exit-code contract: ``now_utc >= not_after_utc`` -> fail closed with
:data:`EXIT_LOCAL_POLICY_DENIED` (3) and verdict ``CONTEXT_OR_TENANT_MISMATCH``
/ ``ENVELOPE_EXPIRED``; host suspend never extends ``not_after_utc``.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Mapping

#: CLI exit code for envelope expiry / tenant mismatch denials.
EXIT_LOCAL_POLICY_DENIED: int = 3

#: Default idle-gap ceiling in seconds (subagent TTL ceiling).
DEFAULT_IDLE_GAP_CEILING_S: int = 1800

#: Maximum subagent TTL ceiling in seconds (SEC-BOUND-0004).
MAX_SUBAGENT_TTL_S: int = 1800

_UFC_PATTERN = "%Y-%m-%dT%H:%M:%S"


def _default_monotonic() -> float:
    import time

    return time.monotonic()


def _default_boottime() -> float:
    import time

    try:
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    except (AttributeError, OSError, NotImplementedError):
        # Kernel without CLOCK_BOOTTIME: fall back to monotonic.
        return time.monotonic()


def _default_utc() -> datetime:
    return datetime.now(timezone.utc)


class EnvelopeClockError(Exception):
    """Fail-closed violation raised by the envelope clock helper."""

    def __init__(self, reason: str, exit_code: int, detail: str = "") -> None:
        self.reason = reason
        self.exit_code = exit_code
        self.detail = detail
        super().__init__(f"{reason}: {detail}" if detail else reason)


def parse_utc(value: str) -> datetime:
    """Parse a canonical ``...Z`` UTC timestamp into an aware datetime."""
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise EnvelopeClockError(
            "MALFORMED_TIMESTAMP", EXIT_LOCAL_POLICY_DENIED, str(exc)
        ) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def format_utc(moment: datetime) -> str:
    """Format an aware datetime as a canonical ``...Z`` UTC timestamp."""
    utc = moment.astimezone(timezone.utc)
    text = utc.strftime(_UFC_PATTERN)
    if utc.microsecond:
        text += f".{utc.microsecond:06d}".rstrip("0")
    return text + "Z"


class EnvelopeClock:
    """Deterministic active-exec vs. suspend-gap envelope clock.

    Parameters
    ----------
    not_after_utc:
        Hard cryptographic ceiling (``now_utc >= not_after_utc`` fails closed).
    idle_gap_ceiling_s:
        Idle inter-command wall-clock delta above which a
        ``SUSPEND_GAP_UNCHARGED`` event is logged (default 1800).
    monotonic / boottime / utc:
        Injectable clock providers returning floats/UTC datetimes.  Defaults
        read ``time.monotonic``, ``time.clock_gettime(CLOCK_BOOTTIME)`` and
        ``datetime.now(timezone.utc)``.
    """

    def __init__(
        self,
        not_after_utc: str | datetime,
        *,
        idle_gap_ceiling_s: int = DEFAULT_IDLE_GAP_CEILING_S,
        monotonic: Callable[[], float] | None = None,
        boottime: Callable[[], float] | None = None,
        utc: Callable[[], datetime] | None = None,
    ) -> None:
        if not isinstance(idle_gap_ceiling_s, int) or isinstance(idle_gap_ceiling_s, bool):
            raise EnvelopeClockError(
                "MALFORMED_IDLE_GAP_CEILING",
                EXIT_LOCAL_POLICY_DENIED,
                "idle_gap_ceiling_s must be an integer",
            )
        if idle_gap_ceiling_s < 0:
            raise EnvelopeClockError(
                "NEGATIVE_IDLE_GAP_CEILING",
                EXIT_LOCAL_POLICY_DENIED,
                f"idle_gap_ceiling_s={idle_gap_ceiling_s} < 0",
            )
        self.idle_gap_ceiling_s = idle_gap_ceiling_s
        self._monotonic = monotonic if monotonic is not None else _default_monotonic
        self._boottime = boottime if boottime is not None else _default_boottime
        self._utc = utc if utc is not None else _default_utc

        if isinstance(not_after_utc, datetime):
            self.not_after = not_after_utc.astimezone(timezone.utc)
        else:
            self.not_after = parse_utc(not_after_utc)

        self._last_monotonic_seen = self._monotonic()
        self._last_boottime_seen = self._boottime()
        self._suspend_gap_events: list[dict[str, Any]] = []
        self._active_exec_seconds = 0.0

    # ------------------------------------------------------------------ clocks
    def _default_monotonic(self) -> float:
        return _default_monotonic()

    def _default_boottime(self) -> float:
        return _default_boottime()

    def _default_utc(self) -> datetime:
        return _default_utc()

    # ----------------------------------------------------------------- events
    @property
    def suspend_gap_events(self) -> list[dict[str, Any]]:
        """Logged ``SUSPEND_GAP_UNCHARGED`` events (reb_trajectory accounting)."""
        return list(self._suspend_gap_events)

    @property
    def active_exec_seconds(self) -> float:
        """Total charged active subprocess runtime across the session."""
        return self._active_exec_seconds

    # ------------------------------------------------------------- evaluation
    def check_suspend_gap(self) -> dict[str, Any]:
        """Compare boottime vs monotonic deltas and log suspend gaps.

        Returns ``{"suspend_detected": bool, "boottime_monotonic_delta_s": float,
        "idle_gap_s": float | None}``.  A gap is logged whenever the host
        suspend delta or an idle inter-command wall-clock delta exceeds
        ``idle_gap_ceiling_s``; the gap is never charged to active exec time.
        """
        boot = self._boottime()
        mono = self._monotonic()
        now_utc = self._utc()

        boot_delta = boot - self._last_boottime_seen
        mono_delta = mono - self._last_monotonic_seen
        suspend_gap = boot_delta - mono_delta
        idle_gap = max(boot_delta, mono_delta)

        self._last_boottime_seen = boot
        self._last_monotonic_seen = mono

        if (
            suspend_gap > self.idle_gap_ceiling_s
            or idle_gap > self.idle_gap_ceiling_s
        ):
            event = {
                "event": "SUSPEND_GAP_UNCHARGED",
                "boottime_monotonic_delta_s": round(suspend_gap, 6),
                "idle_gap_s": round(idle_gap, 6),
                "idle_gap_ceiling_s": self.idle_gap_ceiling_s,
                "detected_at_utc": format_utc(now_utc),
            }
            self._suspend_gap_events.append(event)
            return {
                "suspend_detected": True,
                "boottime_monotonic_delta_s": suspend_gap,
                "idle_gap_s": idle_gap,
            }
        return {
            "suspend_detected": False,
            "boottime_monotonic_delta_s": suspend_gap,
            "idle_gap_s": idle_gap,
        }

    def check_envelope(self) -> dict[str, Any]:
        """Enforce the hard ``not_after_utc`` ceiling (fail closed, exit 3).

        Host suspend never extends ``not_after_utc``: evaluation is against
        wall-clock UTC only.
        """
        now_utc = self._utc()
        if now_utc >= self.not_after:
            return {
                "verdict": "ENVELOPE_EXPIRED",
                "exit_code": EXIT_LOCAL_POLICY_DENIED,
                "reason": "CONTEXT_OR_TENANT_MISMATCH",
                "detail": f"now_utc={format_utc(now_utc)} >= not_after_utc="
                f"{format_utc(self.not_after)}",
            }
        return {
            "verdict": "ENVELOPE_VALID",
            "exit_code": 0,
            "reason": "WITHIN_TTL",
        }

    def begin_active_exec(self) -> None:
        """Mark the start of an active subprocess execution window."""
        self._exec_start = self._monotonic()

    def end_active_exec(self) -> float:
        """Close the active exec window and charge its monotonic delta."""
        delta = self._monotonic() - getattr(self, "_exec_start", self._monotonic())
        self._active_exec_seconds += delta
        return delta

    def evaluate(self) -> dict[str, Any]:
        """Run the full deterministic ladder: suspend-gap then hard ceiling.

        Order matters: suspend-gap accounting is logged first (never charged),
        then the envelope ceiling fails closed unconditionally when expired.
        """
        gap = self.check_suspend_gap()
        envelope = self.check_envelope()
        return {
            "suspend_gap": gap,
            "envelope": envelope,
            "verdict": envelope["verdict"],
            "exit_code": envelope["exit_code"],
        }

    def trajectory_events(self) -> list[dict[str, Any]]:
        """Return reb_trajectory-shaped SUSPEND_GAP_UNCHARGED event records."""
        events: list[dict[str, Any]] = []
        for event in self._suspend_gap_events:
            events.append(
                {
                    "event_type": "SUSPEND_GAP_UNCHARGED",
                    "detected_at_utc": event["detected_at_utc"],
                    "boottime_monotonic_delta_s": event["boottime_monotonic_delta_s"],
                    "idle_gap_s": event["idle_gap_s"],
                    "idle_gap_ceiling_s": event["idle_gap_ceiling_s"],
                    "charged_to_active_exec": False,
                }
            )
        return events