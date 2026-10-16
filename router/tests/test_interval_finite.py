"""A usable poll interval: a real number, not a bool, finite, > 0 and at most
`status.MAX_INTERVAL_S`, in both places that take one (`router/tests/
mutate_interval_finite.py` breaks each rule).

  * `status.health()`: a document whose `interval_s` is not usable is
    UNHEALTHY, however fresh its last poll. NaN, Infinity and a huge finite
    value used to read healthy ("bound nans" / "bound infs"), so a router that
    wrote one document and then died read healthy for ever.
  * `run --interval`: such a value is a usage error before the loop starts,
    so no such document is ever written.
"""
from __future__ import annotations

import contextlib
import io
import json
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from router import __main__ as cli, status as status_mod
from router.util import format_utc_ts

NOW = datetime.now(timezone.utc)
FRESH = format_utc_ts(NOW)
OLD = "2000-01-01T00:00:00Z"


def doc(interval, last=FRESH):
    return json.loads(json.dumps({"interval_s": interval, "last_poll_ts": last}))


class HealthTests(unittest.TestCase):

    def healthy(self, interval, last=FRESH):
        return status_mod.health(doc(interval, last))[0]

    def test_non_finite_is_unhealthy_even_with_a_fresh_poll(self):
        for v in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(v=v):
                ok, why = status_mod.health(doc(v))
                self.assertIs(ok, False)
                self.assertIn("interval_s", why)

    def test_non_finite_with_an_ancient_poll_is_unhealthy(self):
        """The reported case: a year-2000 poll read healthy under NaN or Infinity."""
        for v in (float("nan"), float("inf")):
            with self.subTest(v=v):
                self.assertIs(self.healthy(v, OLD), False)

    def test_above_the_maximum_is_unhealthy(self):
        for v in (status_mod.MAX_INTERVAL_S + 0.5, 1e300, 1.7976931348623157e308):
            with self.subTest(v=v):
                self.assertIs(self.healthy(v), False)
                self.assertIs(self.healthy(v, OLD), False)

    def test_a_huge_int_is_unhealthy_not_an_error(self):
        try:
            ok, why = status_mod.health({"interval_s": 10 ** 400, "last_poll_ts": FRESH})
        except Exception as e:  # noqa: BLE001 -- a wrong outcome must FAIL
            self.fail(f"health() raised {type(e).__name__}: {e}")
        self.assertIs(ok, False)
        self.assertIn("finite", why)

    def test_zero_negative_bool_and_string_are_unhealthy(self):
        for v in (0, -1, True, "5"):
            with self.subTest(v=v):
                self.assertIs(self.healthy(v), False)

    def test_the_bounds_themselves_are_usable(self):
        self.assertIs(self.healthy(status_mod.MAX_INTERVAL_S), True)
        self.assertIs(self.healthy(1), True)
        self.assertIs(self.healthy(0.5), True)

    def test_a_usable_interval_still_judges_age(self):
        self.assertIs(self.healthy(5.0, OLD), False)
        self.assertIs(self.healthy(5.0, format_utc_ts(NOW - timedelta(seconds=10))), True)


class CliTests(unittest.TestCase):

    def run_cli(self, value):
        """(exit code, run_forever's interval or None, stderr)."""
        seen = {}
        err = io.StringIO()

        def run(cfg, interval, **kw):
            seen["interval"] = interval
        code = None
        with mock.patch.object(cli, "load", return_value=mock.Mock(discovery=None, instances={})), \
                mock.patch.object(cli, "acquire_lock", return_value=mock.Mock()), \
                mock.patch.object(cli, "run_forever", side_effect=run), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            try:
                code = cli.main(["--config", "unused.json", "run", "--interval", value])
            except SystemExit as e:
                code = e.code
        return code, seen.get("interval"), err.getvalue()

    def test_an_unusable_interval_is_a_usage_error_before_the_loop(self):
        for value in ("inf", "nan", "-inf", "0", "-1", "86400.5", "1e400", "five"):
            with self.subTest(value=value):
                code, interval, err = self.run_cli(value)
                self.assertEqual(code, 2, err)
                self.assertIsNone(interval, "the loop started")
                self.assertIn("--interval", err)

    def test_a_usable_interval_reaches_the_loop(self):
        for value, want in (("5", 5.0), ("86400", 86400.0), ("0.5", 0.5)):
            with self.subTest(value=value):
                code, interval, err = self.run_cli(value)
                self.assertEqual(interval, want, err)
