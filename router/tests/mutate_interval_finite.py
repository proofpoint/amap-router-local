"""Single-rule mutants for the usable poll interval (`status.interval_problem`,
used by `status.health` and `run --interval`; `router/tests/test_interval_finite.py`),
each run against the test that names it.

Run from the repository root:

    python3 -B router/tests/mutate_interval_finite.py

Same discipline as `mutate_classify.py`: one rule per mutant, bytecode
caching OFF and `__pycache__` cleared before each run, the file restored
after; every named test must pass unmutated first, and a mutant is RED only
when unittest reports a FAILURE of the named test (an ERROR is printed and
is not red). Exit 0 only when every mutant turns every named test red. Not a
test module itself (its name keeps it out of discovery).

EQUIVALENT, and so not listed: "the math.isfinite check dropped". The range
test `0 < value <= MAX_INTERVAL_S` already refuses both non-finite floats:
every comparison with NaN is false, and Infinity exceeds the maximum. The
explicit check stays for the reader, and no row can tell it is there.
"""
import os
import pathlib
import shutil
import subprocess
import sys

P = "router.tests.test_interval_finite."
H, C = P + "HealthTests.", P + "CliTests."
ST = "router/status.py"
MN = "router/__main__.py"

M = [
 ('I1 the upper bound dropped', ST,
  '    if not 0 < value <= MAX_INTERVAL_S:\n',
  '    if not 0 < value:\n',
  [H + 'test_above_the_maximum_is_unhealthy']),
 ('I2 the lower bound dropped', ST,
  '    if not 0 < value <= MAX_INTERVAL_S:\n',
  '    if not value <= MAX_INTERVAL_S:\n',
  [C + 'test_an_unusable_interval_is_a_usage_error_before_the_loop']),
 ('I3 a huge int raises instead of being refused', ST,
  '    try:\n        value = float(interval)\n    except (OverflowError, ValueError):\n'
  '        return "is not a finite number"\n',
  '    value = float(interval)\n',
  [H + 'test_a_huge_int_is_unhealthy_not_an_error']),
 ('I4 a bool accepted as a number', ST,
  '    if isinstance(interval, bool) or not isinstance(interval, (int, float)):\n',
  '    if not isinstance(interval, (int, float)):\n',
  [H + 'test_zero_negative_bool_and_string_are_unhealthy']),
 ('I5 health does not judge the interval', ST,
  '    why = interval_problem(interval)\n',
  '    why = None\n',
  [H + 'test_non_finite_is_unhealthy_even_with_a_fresh_poll',
   H + 'test_non_finite_with_an_ancient_poll_is_unhealthy']),
 ('I6 the CLI takes any float', MN,
  '    p_run.add_argument("--interval", type=_interval, required=True,\n',
  '    p_run.add_argument("--interval", type=float, required=True,\n',
  [C + 'test_an_unusable_interval_is_a_usage_error_before_the_loop']),
]


def _red(r) -> bool:
    out = r.stdout + r.stderr
    return (r.returncode != 0 and "\nFAIL: " in "\n" + out
            and "FAILED (failures=" in out)


def main() -> int:
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    ok = True
    for d in pathlib.Path("router").rglob("__pycache__"):
        shutil.rmtree(d, ignore_errors=True)
    named = sorted({t for *_, tests in M for t in tests})
    clean = subprocess.run([sys.executable, "-B", "-m", "unittest", *named],
                           capture_output=True, text=True)
    if clean.returncode != 0:
        print("the named tests are not green on unmutated code:\n" + clean.stderr[-2000:])
        return 1
    for label, f, old, new, tests in M:
        path = pathlib.Path(f)
        orig = path.read_text()
        if orig.count(old) != 1:
            print(f"{label}: ANCHOR FOUND {orig.count(old)} TIMES")
            ok = False
            continue
        path.write_text(orig.replace(old, new))
        for d in pathlib.Path("router").rglob("__pycache__"):
            shutil.rmtree(d, ignore_errors=True)
        try:
            for t in tests:
                r = subprocess.run([sys.executable, "-B", "-m", "unittest", t],
                                   capture_output=True, text=True)
                red = _red(r)
                ok &= red
                verdict = "RED" if red else ("ERROR only (not RED)" if r.returncode else "GREEN (survived)")
                print(f"{label:52s} {t.split('.')[-1][:60]}: {verdict}")
        finally:
            path.write_text(orig)
    print(f"{len(M)} mutants: " + ("ALL RED" if ok else "SOME SURVIVED OR MISSING"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
