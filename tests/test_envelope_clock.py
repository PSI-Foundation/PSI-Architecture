# SPDX-FileCopyrightText: 2026 Guild Technology Solutions
# SPDX-License-Identifier: Apache-2.0
"""SPEC-RB-06 — Monotonic active-exec vs. suspend-gap envelope clock tests."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jsonschema
import pytest

PKG_ROOT = Path(__file__).resolve().parent.parent
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))

from gts_psi import envelope_clock  # noqa: E402


class _FakeClocks:
    def __init__(self, start_utc: datetime) -> None:
        self.mono = 100.0
        self.boot = 100.0
        self.now = start_utc

    def get_mono(self) -> float:
        return self.mono

    def get_boot(self) -> float:
        return self.boot

    def get_utc(self) -> datetime:
        return self.now


def test_logs_suspend_gap_uncharged_without_charging_active_exec() -> None:
    t0 = datetime(2026, 12, 11, 16, 0, 0, tzinfo=timezone.utc)
    clocks = _FakeClocks(t0)
    clk = envelope_clock.EnvelopeClock(
        t0 + timedelta(minutes=30),
        idle_gap_ceiling_s=1800,
        monotonic=clocks.get_mono,
        boottime=clocks.get_boot,
        utc=clocks.get_utc,
    )

    # Simulate 5s active subprocess work
    clk.begin_active_exec()
    clocks.mono += 5.0
    clocks.boot += 5.0
    clocks.now += timedelta(seconds=5)
    charged = clk.end_active_exec()
    assert charged == pytest.approx(5.0)

    # Simulate host suspend of 2,400s (boottime advances, monotonic stays paused)
    # while not_after_utc is still ahead (e.g. shorter ceiling test)
    clk_short = envelope_clock.EnvelopeClock(
        t0 + timedelta(hours=2),
        idle_gap_ceiling_s=1800,
        monotonic=clocks.get_mono,
        boottime=clocks.get_boot,
        utc=clocks.get_utc,
    )
    clocks.boot += 2400.0
    clocks.now += timedelta(seconds=2400)
    res = clk_short.evaluate()
    assert res["suspend_gap"]["suspend_detected"] is True
    assert res["verdict"] == "ENVELOPE_VALID"
    assert res["exit_code"] == 0
    traj = clk_short.trajectory_events()
    assert len(traj) == 1
    assert traj[0]["event_type"] == "SUSPEND_GAP_UNCHARGED"
    assert traj[0]["charged_to_active_exec"] is False


def test_host_suspend_never_extends_not_after_utc_fails_closed_exit_3() -> None:
    t0 = datetime(2026, 12, 11, 16, 0, 0, tzinfo=timezone.utc)
    clocks = _FakeClocks(t0)
    clk = envelope_clock.EnvelopeClock(
        t0 + timedelta(seconds=1800),
        idle_gap_ceiling_s=1800,
        monotonic=clocks.get_mono,
        boottime=clocks.get_boot,
        utc=clocks.get_utc,
    )

    # Host suspends for 2,000s -> wall clock crosses not_after_utc even though monotonic only moved 10s
    clocks.mono += 10.0
    clocks.boot += 2010.0
    clocks.now += timedelta(seconds=2010)

    res = clk.evaluate()
    assert res["verdict"] == "ENVELOPE_EXPIRED"
    assert res["exit_code"] == 3
    assert res["envelope"]["reason"] == "CONTEXT_OR_TENANT_MISMATCH"
    assert len(clk.suspend_gap_events) == 1


def test_envelope_and_reb_schemas_accept_clock_and_suspend_fields() -> None:
    env_v1 = json.loads((PKG_ROOT / "schemas/capability_envelope.v1.schema.json").read_text(encoding="utf-8"))
    reb_v1 = json.loads((PKG_ROOT / "schemas/reb_trajectory.v1.schema.json").read_text(encoding="utf-8"))

    env_fixture = json.loads((PKG_ROOT / "tests/fixtures/valid/capability_envelope.valid.json").read_text(encoding="utf-8"))
    env_fixture["not_after_utc"] = "2026-12-11T16:30:00Z"
    env_fixture["idle_gap_ceiling_s"] = 1800
    jsonschema.Draft202012Validator(env_v1).validate(env_fixture)

    reb_fixture = json.loads((PKG_ROOT / "tests/fixtures/valid/reb_trajectory.valid.json").read_text(encoding="utf-8"))
    reb_fixture["idle_gap_ceiling_s"] = 1800
    reb_fixture["suspend_gap_events"] = [
        {
            "event_type": "SUSPEND_GAP_UNCHARGED",
            "detected_at_utc": "2026-12-11T16:15:00Z",
            "boottime_monotonic_delta_s": 2400.0,
            "idle_gap_s": 2400.0,
            "idle_gap_ceiling_s": 1800,
            "charged_to_active_exec": False,
        }
    ]
    jsonschema.Draft202012Validator(reb_v1).validate(reb_fixture)
