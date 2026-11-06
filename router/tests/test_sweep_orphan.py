"""`router sweep-orphan`: the state a de-enrolment left (`router/reset.py`,
`plan_sweep` / `sweep_orphan`; design RL-ORPHAN-STATE-SWEEP v3.1).

Each refusal is pinned on a byte-identical tree beside a near miss that the
same row lets through, so no row is a blanket. Populated keys come from the
real writers (a drain, a delivery, the audit log's own append), and every
success asserts that something named WAS there before and is gone after, so
a no-op cannot pass.

The mount-identity races are witnessed with an INJECTED fdinfo reader
(`reset._mnt_id`): the sandbox this suite runs in cannot mount, so a real
same-filesystem bind is not available. The injection changes exactly the
value a bind would change, on exactly the fd a bind would affect, at
exactly the moment named.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import stat
import time
from dataclasses import replace
from pathlib import Path
from unittest import mock

from router import audit as audit_mod, firstsight, lock, outbound, registry, reset
from router.__main__ import main
from router.config import AliasEntry, load_obj
from router.peerbind import JOURNAL_DIR
from router.peerjournal import OPEN_DIR
from router.peerlane import PEER_LEDGER_DIR
from router.tests.helpers import RouterTestCase, write_request
from router.tests.peer_helpers import addr
from router.tests.test_aliases import FUTURE, PAST, _Aliases
from router.tests.test_generations import LIDS


def tree(root: Path) -> dict:
    """Every entry under `root`: kind, bytes (sha256) and (dev, ino, mtime).
    The drain lock's own file is left out: `--yes` takes the lock, and
    taking it writes the holder's pid there. It is the lock, not state."""
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for n in sorted(dirnames + filenames):
            p = Path(dirpath) / n
            if Path(dirpath) == root and n == lock.LOCK_NAME:
                continue
            st = os.lstat(p)
            if stat.S_ISREG(st.st_mode):
                body = hashlib.sha256(p.read_bytes()).hexdigest()
            elif stat.S_ISLNK(st.st_mode):
                body = "->" + os.readlink(p)
            else:
                body = None
            out[str(p.relative_to(root))] = (stat.S_IFMT(st.st_mode), body,
                                             st.st_dev, st.st_ino, st.st_mtime_ns)
    return out


class _Sweep(RouterTestCase):
    """alice and bob are enrolled; alice sends bob one message through a real
    drain, then is de-enrolled. `self.cfg` is the config without alice."""

    def setUp(self):
        super().setUp()
        full = self.make_config({"alice": ["bob"], "bob": ["alice"]})
        write_request(full, "alice", "00000000", to=["agent.bob@local"], body_text="hi")
        self.assertEqual(outbound.drain_instance(full, "alice")["accepted"], 1)
        self.full = full
        self.cfg = self.config(["bob"])
        self.key_dir = self.state_dir / "alice"
        self.assertTrue((self.key_dir / "results" / "00000000.json").is_file())

    def config(self, names):
        return load_obj({"state_dir": str(self.state_dir), "instances": {
            n: {"namespace": str(self.tmp / "instances" / n), "peers": []} for n in names}})

    def refused(self, key, text, cfg=None):
        """The named refusal, and NOTHING under state_dir changed."""
        before = tree(self.state_dir)
        with self.assertRaises(reset.SweepRefused) as cm:
            reset.sweep_orphan(cfg or self.cfg, key)
        self.assertIn(text, str(cm.exception))
        self.assertEqual(tree(self.state_dir), before, "a refusal changed state_dir")
        return str(cm.exception)

    def swept(self, key="alice", cfg=None):
        """A sweep that completes. A refusal here is a FAILURE, never an
        error, so a mutant that refuses wrongly is counted red."""
        try:
            s = reset.sweep_orphan(cfg or self.cfg, key)
        except reset.SweepRefused as e:
            self.fail(f"refused: {e}")
        self.assertEqual(s["outcome"], "swept", s)
        return s

    def log(self, key="alice"):
        p = self.state_dir / key / audit_mod.AUDIT_DIR / audit_mod.AUDIT_FILENAME
        return [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []


# ---------------------------------------------------------------------------
# Success, the kept set, audit retention
# ---------------------------------------------------------------------------

class SuccessTests(_Sweep):

    def test_a_drained_orphan_is_swept_to_its_audit_log(self):
        before = sorted(os.listdir(self.key_dir))
        self.assertIn("first-seen.json", before)
        s = self.swept()
        self.assertGreater(s["removed"], 0)
        self.assertEqual(sorted(os.listdir(self.key_dir)), [audit_mod.AUDIT_DIR])
        events = [l["event"] for l in self.log()]
        self.assertEqual(events, [reset.SWEEP_EVENT_BEGIN, reset.SWEEP_EVENT_DONE])
        begin, done = self.log()
        self.assertIn("results/00000000.json", {e["path"] for e in begin["remove"]})
        self.assertIn("results/00000000.json", done["removed"])
        self.assertEqual(begin["created"], ["audit", "audit/log.jsonl"])

    def test_an_existing_audit_log_is_a_prefix_of_the_new_one(self):
        audit_mod.append(self.state_dir, "alice", "reset", durable=True, removed=0)
        old = (self.key_dir / "audit" / audit_mod.AUDIT_FILENAME).read_bytes()
        self.swept()
        new = (self.key_dir / "audit" / audit_mod.AUDIT_FILENAME).read_bytes()
        self.assertTrue(new.startswith(old))
        tail = [json.loads(l) for l in new[len(old):].decode().splitlines()]
        self.assertEqual([l["event"] for l in tail],
                         [reset.SWEEP_EVENT_BEGIN, reset.SWEEP_EVENT_DONE])
        self.assertEqual(tail[0]["created"], [])

    def test_what_reset_keeps_is_kept_byte_for_byte(self):
        (self.key_dir / "transport").mkdir()
        (self.key_dir / "transport" / "next_req_id").write_text("42\n")
        for d in (PEER_LEDGER_DIR, JOURNAL_DIR, OPEN_DIR):
            (self.key_dir / d / "x").mkdir(parents=True)
            (self.key_dir / d / "x" / "rec.json").write_text("{}")
        keep = {n: tree(self.key_dir / n)
                for n in ("transport", PEER_LEDGER_DIR, JOURNAL_DIR, OPEN_DIR)}
        self.swept()
        self.assertEqual(sorted(os.listdir(self.key_dir)),
                         sorted(["audit", "transport", PEER_LEDGER_DIR, JOURNAL_DIR, OPEN_DIR]))
        for n, t in keep.items():
            self.assertEqual(tree(self.key_dir / n), t, n)

    def test_the_global_journal_bookkeeping_still_checks_after_a_sweep(self):
        """The key owned a real journal root, written through the journal
        (its bookkeeping lives in the global peer clock). After the sweep the
        bookkeeping check, which goes blind for the WHOLE router when a listed
        root is missing, still passes."""
        import datetime
        from router import peerjournal
        now = datetime.datetime(2026, 10, 13, 12, 0, 0, tzinfo=datetime.timezone.utc)
        peerjournal.init_store(self.state_dir, now, hop_root=None, peer_roots=())
        peerjournal.take(self.state_dir, "alice", intake="candidates", gen="0" * 32,
                         entry_id="e1", raw=b"{}", now=now)
        self.assertIn("alice", peerjournal.read_meta(self.state_dir)["roots"])
        root = tree(self.key_dir / JOURNAL_DIR)
        self.swept()
        self.assertEqual(tree(self.key_dir / JOURNAL_DIR), root)
        try:
            peerjournal._check_bookkeeping(self.state_dir, peerjournal.read_meta(self.state_dir))
        except peerjournal.JournalBlind as e:
            self.fail(f"the journal bookkeeping went blind: {e}")

    def test_a_kept_name_below_the_top_level_is_removed(self):
        nested = self.key_dir / "results" / "audit"
        nested.mkdir()
        (nested / "log.jsonl").write_text("not the audit log\n")
        self.swept()
        self.assertFalse((self.key_dir / "results").exists())

    def test_reenrolment_after_a_sweep_is_a_first_sight_over_the_kept_counter(self):
        (self.key_dir / "transport").mkdir()
        (self.key_dir / "transport" / "next_req_id").write_text("42\n")
        self.swept()
        self.assertFalse(firstsight.has_been_seen(self.state_dir, "alice"))
        cfg = self.config(["alice", "bob"])
        self.assertEqual(outbound.drain_instance(cfg, "alice")["first_sight"], 1)
        self.assertEqual((self.key_dir / "transport" / "next_req_id").read_text(), "42\n")


# ---------------------------------------------------------------------------
# Refusals, each with its near miss
# ---------------------------------------------------------------------------

class RefusalTests(_Sweep):

    def test_r1_not_a_state_key(self):
        for key in ("../alice", "a/b", "alice\n", "", "-x"):
            with self.subTest(key=key):
                self.refused(key, "not a state key")

    def test_r1_a_logical_id_shaped_key_without_a_registry(self):
        lid = "c3" * 16
        (self.state_dir / lid / "gen-x").mkdir(parents=True)
        self.refused(lid, "needs the registry configured")

    def test_r2_reserved_entries(self):
        for key in ("registry", "aliases", "peer-epochs", "peer-replay", "status.json"):
            with self.subTest(key=key):
                (self.state_dir / key).mkdir(exist_ok=True)
                self.refused(key, "reserved state_dir entry")

    def test_r2_is_derived_from_the_owning_constants(self):
        from router import aliases, peerbind, peerclock, peerepochs, peerjournal, status
        for name in (registry.SEQ_DIR, aliases.STORE_DIR, status.STATUS_FILENAME,
                     peerclock.CLOCK_FILE, peerbind.DECISION_KEY_FILE, peerjournal.VACANT_DIR,
                     peerjournal.REPLAY_DIR, peerepochs.EPOCH_DIR, lock.LOCK_NAME):
            with self.subTest(name=name):
                self.assertIn(name.casefold(), reset._reserved_state_names())

    def test_r3_not_a_directory(self):
        (self.state_dir / "carol").write_text("x")
        self.refused("carol", "not a directory under state_dir")
        self.refused("dave", "not a directory under state_dir")

    def test_a_symlinked_state_dir_is_refused(self):
        link = self.tmp / "state-link"
        link.symlink_to(self.state_dir)
        cfg = replace(self.cfg, state_dir=link)
        self.refused("alice", "state_dir is not a directory", cfg=cfg)

    def test_state_dir_must_be_the_configured_directory(self):
        """The one-time identity check (injected: the configured path
        resolving to another directory than the one opened)."""
        elsewhere = self.tmp / "elsewhere-state"
        elsewhere.mkdir()
        real = os.path.realpath
        with mock.patch.object(reset.os.path, "realpath",
                               lambda p, *a, **kw: str(elsewhere)
                               if Path(p) == self.state_dir else real(p, *a, **kw)):
            self.refused("alice", "state_dir is not the configured directory")

    def test_a_key_swapped_for_a_symlink_after_its_lstat_is_never_followed(self):
        outside = self.tmp / "outside"
        (outside / "results").mkdir(parents=True)
        (outside / "results" / "keep.json").write_text("{}")
        before = tree(outside)
        real = reset._lstat_at
        swapped = []

        def lstat_then_swap(dir_fd, name):
            st = real(dir_fd, name)
            if name == "alice" and not swapped:
                self.key_dir.rename(self.state_dir / "alice.real")
                self.key_dir.symlink_to(outside)
                swapped.append(1)
            return st
        with mock.patch.object(reset, "_lstat_at", lstat_then_swap):
            with self.assertRaises(reset.SweepRefused):
                reset.sweep_orphan(self.cfg, "alice")
        self.assertEqual(tree(outside), before, "the sweep followed the swapped-in symlink")

    def test_r3_a_symlinked_key_is_refused_and_its_target_untouched(self):
        outside = self.tmp / "outside"
        (outside / "results").mkdir(parents=True)
        (outside / "results" / "keep.json").write_text("{}")
        (self.state_dir / "carol").symlink_to(outside)
        before = tree(outside)
        self.refused("carol", "symlink refused")
        self.assertEqual(tree(outside), before)

    def test_r4_a_configured_instance(self):
        self.assertEqual(self.refused("bob", "configured instance"), "configured instance")
        self.swept("alice")                      # the near miss

    def test_r5_a_casefold_twin(self):
        twin = self.state_dir / "BOB"
        (twin / "results").mkdir(parents=True)
        self.refused("BOB", "casefolds to configured instance bob")

    def test_r4_and_r5_look_past_the_first_configured_name(self):
        cfg = self.config(["aaa", "bob", "zed"])
        (self.state_dir / "ZED" / "x").mkdir(parents=True)
        self.refused("zed", "configured instance", cfg=cfg)
        self.refused("ZED", "casefolds to configured instance zed", cfg=cfg)

    def test_r9_work_in_flight_refuses_with_the_route(self):
        pending = self.key_dir / "pending"
        pending.mkdir(exist_ok=True)
        (pending / "00000001.json").write_text("{}")
        why = self.refused("alice", "work in flight: pending/00000001.json")
        self.assertIn(reset.SWEEP_ROUTE, why)
        (pending / "00000001.json").unlink()
        self.swept()                              # empty pending/ does not block

    def test_r9_an_inflight_record_handed_or_not(self):
        d = self.key_dir / "inflight"
        d.mkdir()
        for name in ("00000003.json", "00000003.handed"):
            with self.subTest(name=name):
                (d / name).write_text("{}")
                self.refused("alice", f"inflight/{name}")
                (d / name).unlink()

    def test_r11_kept_entries_of_the_wrong_shape(self):
        outside = self.tmp / "elsewhere"
        outside.mkdir()
        (self.key_dir / "audit").symlink_to(outside)
        self.refused("alice", "kept entry has the wrong shape: audit")
        (self.key_dir / "audit").unlink()
        t = self.key_dir / "transport"
        t.mkdir()
        os.mkfifo(t / "next_req_id")
        self.refused("alice", "kept entry has the wrong shape: transport")
        (t / "next_req_id").unlink()
        for bad in ("0", "01", "x", ""):
            with self.subTest(counter=bad):
                (t / "next_req_id").write_text(bad)
                self.refused("alice", "kept entry has the wrong shape: transport")
        (t / "next_req_id").write_text("7\n")
        self.swept()
        self.assertEqual((t / "next_req_id").read_text(), "7\n")


# ---------------------------------------------------------------------------
# Modes, flags, the lock, the platform
# ---------------------------------------------------------------------------

class ModeTests(_Sweep):

    def run_cli(self, *argv):
        cfg_path = self.tmp / "cfg.json"
        cfg_path.write_text(json.dumps({"state_dir": str(self.state_dir), "instances": {
            "bob": {"namespace": str(self.tmp / "instances" / "bob"), "peers": []}}}))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(["--config", str(cfg_path), "sweep-orphan", *argv])
        return rc, out.getvalue(), err.getvalue()

    def test_dry_run_and_list_change_nothing_not_even_an_audit_dir(self):
        self.assertFalse((self.key_dir / "audit").exists())
        before = tree(self.state_dir)
        self.assertEqual(self.run_cli("alice", "--dry-run")[0], 0)
        self.assertEqual(self.run_cli("--list")[0], 0)
        self.assertEqual(tree(self.state_dir), before)

    def test_dry_run_lists_exactly_what_yes_removes(self):
        rc, out, _ = self.run_cli("alice", "--dry-run")
        self.assertEqual(rc, 0)
        planned = sorted(l.split("remove: ")[1].rsplit(" (", 1)[0]
                         for l in out.splitlines() if "remove: " in l)
        self.assertEqual(self.run_cli("alice", "--yes")[0], 0)
        self.assertEqual(sorted(self.log()[1]["removed"]), planned)

    def test_yes_is_required(self):
        before = tree(self.state_dir)
        rc, _, err = self.run_cli("alice")
        self.assertEqual(rc, 1)
        self.assertIn("refusing without --yes", err)
        self.assertEqual(tree(self.state_dir), before)

    def test_list_names_orphans_only(self):
        (self.state_dir / "BOB" / "x").mkdir(parents=True)        # casefold twin
        (self.state_dir / "registry").mkdir()                     # reserved
        swept = self.state_dir / "carol" / "audit"                # already swept
        swept.mkdir(parents=True)
        (swept / "log.jsonl").write_text("")
        blocked = self.state_dir / "erin" / "pending"
        blocked.mkdir(parents=True)
        (blocked / "1.json").write_text("{}")
        rows = dict(reset.list_orphans(self.cfg))
        self.assertEqual(sorted(rows), ["alice", "erin"])
        self.assertTrue(rows["alice"].startswith("sweepable"))
        self.assertTrue(rows["erin"].startswith("blocked: work in flight"))

    def test_the_drain_lock_held_refuses_at_once(self):
        lk = lock.acquire(self.state_dir)
        self.addCleanup(lk.release)
        t0 = time.monotonic()
        self.refused("alice", "drain lock held")
        self.assertLess(time.monotonic() - t0, 5.0, "waited for the lock")

    def test_yes_off_linux_refuses_and_dry_run_still_runs(self):
        with mock.patch.object(reset, "_linux", return_value=False):
            self.refused("alice", "supported on Linux only")
            self.assertTrue(reset.plan_sweep(self.cfg, "alice").remove)


# ---------------------------------------------------------------------------
# Mount identity, per open fd (INJECTED fdinfo; see the module docstring)
# ---------------------------------------------------------------------------

class _Inject:
    """`reset._mnt_id`, with a different mount ID for the fd naming `target`
    (by inode) from call number `after` on: a bind appearing at that moment."""

    def __init__(self, target_ino: int, after: int = 0):
        self.real, self.ino, self.after, self.seen = reset._mnt_id, target_ino, after, 0

    def __call__(self, fd):
        m = self.real(fd)
        if os.fstat(fd).st_ino == self.ino:
            self.seen += 1
            if self.seen > self.after:
                return m + 1000
        return m


class MountTests(_Sweep):

    def test_a_bind_before_the_walk_opens_a_directory_is_never_entered(self):
        """The Codex race: the plan saw `results/` on the key's mount; a bind
        lands on it before the walk opens it. The walk does not descend."""
        target = self.key_dir / "results"
        before = tree(target)
        with mock.patch.object(reset, "_mnt_id", _Inject(os.stat(target).st_ino, after=1)):
            s = reset.sweep_orphan(self.cfg, "alice")
        self.assertEqual(s["outcome"], "incomplete")
        self.assertIn("mount boundary: results", s["reason"])
        self.assertEqual(tree(target), before, "the walk entered the bound directory")
        self.assertIn("aborted", self.log()[-1])

    def test_a_mount_point_at_plan_time_refuses(self):
        target = self.key_dir / "results"
        with mock.patch.object(reset, "_mnt_id", _Inject(os.stat(target).st_ino)):
            self.refused("alice", "mount point under KEY: results")

    def test_the_key_itself_a_mount_point_refuses(self):
        with mock.patch.object(reset, "_mnt_id", _Inject(os.stat(self.key_dir).st_ino)):
            self.refused("alice", "mount point under KEY: .")

    def test_fdinfo_without_a_mount_id_refuses(self):
        """The real reader, over an fdinfo that carries no `mnt_id:` line."""
        import builtins
        real_open = builtins.open

        def no_mnt(path, *a, **kw):
            if str(path).startswith("/proc/self/fdinfo/"):
                return io.StringIO("pos:\t0\nflags:\t02000000\n")
            return real_open(path, *a, **kw)
        with mock.patch("builtins.open", no_mnt):
            self.refused("alice", "mount identity unreadable")

    def test_an_unreadable_mount_identity_refuses(self):
        def unreadable(fd):
            raise reset.SweepRefused("mount identity unreadable")
        with mock.patch.object(reset, "_mnt_id", unreadable):
            self.refused("alice", "mount identity unreadable")

    def test_a_file_bound_onto_the_log_before_it_opens_refuses(self):
        """Codex v3: lfd's own mount ID. The log file does not exist until the
        open creates it, so the injection keys on the fd being a regular file
        under audit/ (only lfd is)."""
        real = reset._mnt_id

        def file_bind(fd):
            m = real(fd)
            return m + 1000 if stat.S_ISREG(os.fstat(fd).st_mode) else m
        before = tree(self.key_dir / "results")
        with mock.patch.object(reset, "_mnt_id", file_bind):
            with self.assertRaises(reset.SweepRefused) as cm:
                reset.sweep_orphan(self.cfg, "alice")
        self.assertIn("mount point under KEY: audit/log.jsonl", str(cm.exception))
        self.assertEqual(tree(self.key_dir / "results"), before)
        self.assertEqual(self.log(), [], "a record was written through the bound file")

    def test_the_key_mount_is_read_fresh_every_run(self):
        """Run 1 on one mount, run 2's key on another, where it is legitimate:
        a mount ID kept from run 1 would refuse run 2."""
        self.swept("alice")
        carol = self.state_dir / "carol"
        (carol / "results").mkdir(parents=True)
        real = reset._mnt_id
        everywhere = lambda fd: real(fd) + 7           # noqa: E731 -- all of run 2's fds
        with mock.patch.object(reset, "_mnt_id", everywhere):
            self.swept("carol")


# ---------------------------------------------------------------------------
# Name-to-fd identity across both records; durability
# ---------------------------------------------------------------------------

class IdentityTests(_Sweep):

    def test_the_log_replaced_before_begin_refuses(self):
        orig = reset._Audit._open

        def then_replace(self_, kfd, mnt, created):
            orig(self_, kfd, mnt, created)
            log = Path(f"/proc/self/fd/{self_.afd}") / audit_mod.AUDIT_FILENAME
            os.rename(log, str(log) + ".moved")
            log.write_text("")
        with mock.patch.object(reset._Audit, "_open", then_replace):
            with self.assertRaises(reset.SweepRefused) as cm:
                reset.sweep_orphan(self.cfg, "alice")
        self.assertIn("log.jsonl replaced before the sweep began", str(cm.exception))
        self.assertTrue((self.key_dir / "results").exists())

    def test_audit_replaced_after_begin_is_incomplete(self):
        orig = reset._sweep_remove
        moved = []

        def then_replace(parent_fd, name, *a, **kw):
            if not moved:
                audit = self.key_dir / "audit"
                audit.rename(self.key_dir.parent / "audit.moved")
                audit.mkdir()
                moved.append(1)
            return orig(parent_fd, name, *a, **kw)
        with mock.patch.object(reset, "_sweep_remove", then_replace):
            s = reset.sweep_orphan(self.cfg, "alice")
        self.assertEqual(s["outcome"], "incomplete")
        self.assertIn("audit replaced during sweep", s["reason"])
        self.assertEqual(os.listdir(self.key_dir / "audit"), [], "the replacement was written")
        held = (self.key_dir.parent / "audit.moved" / "log.jsonl").read_text().splitlines()
        self.assertEqual(len(held), 2)
        self.assertEqual(json.loads(held[1]).get("aborted"), "audit replaced during sweep",
                         "the completion record does not say the name was replaced")

    def test_the_log_replaced_after_the_completion_record_is_incomplete(self):
        orig, writes = reset._Audit.write, []

        def then_replace(self_, line):
            orig(self_, line)
            writes.append(1)
            if len(writes) == 2:
                log = self.key_dir / "audit" / "log.jsonl"
                log.rename(self.key_dir / "audit" / "log.moved")
                log.write_text("")
        with mock.patch.object(reset._Audit, "write", then_replace):
            s = reset.sweep_orphan(self.cfg, "alice")
        self.assertEqual(s["outcome"], "incomplete")
        self.assertIn("log.jsonl replaced during sweep", s["reason"])

    def test_key_replaced_after_begin_is_incomplete_and_the_replacement_untouched(self):
        orig = reset._sweep_remove
        moved = []

        def then_replace(parent_fd, name, *a, **kw):
            if not moved:
                self.key_dir.rename(self.state_dir / "alice.moved")
                (self.key_dir / "results").mkdir(parents=True)
                moved.append(1)
            return orig(parent_fd, name, *a, **kw)
        with mock.patch.object(reset, "_sweep_remove", then_replace):
            s = reset.sweep_orphan(self.cfg, "alice")
        self.assertEqual(s["outcome"], "incomplete")
        self.assertIn("KEY replaced during sweep", s["reason"])
        self.assertTrue((self.key_dir / "results").is_dir())
        self.assertFalse((self.key_dir / "audit").exists())
        held = (self.state_dir / "alice.moved" / "audit" / "log.jsonl").read_text()
        self.assertEqual(len(held.splitlines()), 2)

    def test_a_second_hard_link_to_the_log_refuses(self):
        (self.key_dir / "audit").mkdir()
        log = self.key_dir / "audit" / "log.jsonl"
        log.write_text("")
        os.link(log, self.tmp / "other-name")
        self.refused("alice", "kept entry has the wrong shape: audit/log.jsonl")

    def test_fsync_order(self):
        events = []
        real_fsync, real_unlink, real_rmdir = os.fsync, os.unlink, os.rmdir

        def fsync(fd):
            st = os.fstat(fd)
            events.append(("fsync", "file" if stat.S_ISREG(st.st_mode) else st.st_ino))
            return real_fsync(fd)

        def unlink(*a, **kw):
            events.append(("unlink",))
            return real_unlink(*a, **kw)

        def rmdir(*a, **kw):
            events.append(("rmdir",))
            return real_rmdir(*a, **kw)
        key_ino = os.stat(self.key_dir).st_ino
        with mock.patch.object(reset.os, "fsync", fsync), \
                mock.patch.object(reset.os, "unlink", unlink), \
                mock.patch.object(reset.os, "rmdir", rmdir):
            self.swept()
        audit_ino = os.stat(self.key_dir / "audit").st_ino
        first_removal = next(i for i, e in enumerate(events) if e[0] in ("unlink", "rmdir"))
        before = events[:first_removal]
        self.assertEqual(before, [("fsync", key_ino), ("fsync", audit_ino), ("fsync", "file")],
                         "created audit/, created log, begin line: all durable before removal")
        tail = events[-3:]
        self.assertEqual(tail, [("fsync", key_ino), ("fsync", "file"), ("fsync", audit_ino)])
        last_rmdir = max(i for i, e in enumerate(events) if e[0] == "rmdir")
        self.assertEqual(events[last_rmdir + 1], ("fsync", key_ino),
                         "the parent of a removed directory is fsynced")

    def test_a_begin_record_that_is_not_durable_refuses_with_nothing_removed(self):
        real = os.fsync

        def fail_on_file(fd):
            if stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError(5, "EIO")
            return real(fd)
        before = tree(self.key_dir / "results")
        with mock.patch.object(reset.os, "fsync", fail_on_file):
            with self.assertRaises(reset.SweepRefused) as cm:
                reset.sweep_orphan(self.cfg, "alice")
        self.assertIn("begin record not durable", str(cm.exception))
        self.assertEqual(tree(self.key_dir / "results"), before)

    def test_a_completion_record_that_is_not_durable_is_incomplete(self):
        real, calls = os.fsync, []

        def fail_second_file(fd):
            if stat.S_ISREG(os.fstat(fd).st_mode):
                calls.append(fd)
                if len(calls) == 2:
                    raise OSError(5, "EIO")
            return real(fd)
        with mock.patch.object(reset.os, "fsync", fail_second_file):
            s = reset.sweep_orphan(self.cfg, "alice")
        self.assertEqual(s["outcome"], "incomplete")
        self.assertIn("completion record not durable", s["reason"])

    def test_a_crash_between_the_records_reruns_to_completion(self):
        def crash(*a, **kw):
            raise KeyboardInterrupt
        with mock.patch.object(reset, "_sweep_remove", crash):
            with self.assertRaises(KeyboardInterrupt):
                reset.sweep_orphan(self.cfg, "alice")
        self.swept()
        self.assertEqual([l["event"] for l in self.log()],
                         [reset.SWEEP_EVENT_BEGIN, reset.SWEEP_EVENT_BEGIN,
                          reset.SWEEP_EVENT_DONE])


# ---------------------------------------------------------------------------
# Under a registry: logical_id keys, generations kept, R6-R10
# ---------------------------------------------------------------------------

def _retire(e):
    e["state"] = "retired"
    e["retired"] = {"seq": 1, "ts": "2026-10-11T04:00:00Z"}


class RegistryTests(_Aliases):
    """alpha delivers to bravo through real polls; then bravo is retired in
    the registry and dropped from the config. Its logical_id is the key."""

    def setUp(self):
        super().setUp()
        self.table()
        write_request(self.cfg, "alpha", "00000001", to=[addr("bravo")], body_text="hi")
        self.poll()
        self.key = LIDS["bravo"]
        self.key_dir = self.state_dir / self.key
        self.assertTrue(any(n.startswith("gen-") for n in os.listdir(self.key_dir)))
        self.put_entry(bravo=_retire)
        self.orphan = replace(self.cfg, instances={"alpha": self.cfg.instances["alpha"]})

    def refused(self, text, cfg=None, key=None):
        before = tree(self.state_dir)
        with self.assertRaises(reset.SweepRefused) as cm:
            reset.sweep_orphan(cfg or self.orphan, key or self.key)
        self.assertIn(text, str(cm.exception))
        self.assertEqual(tree(self.state_dir), before)

    def test_a_retired_logical_id_keeps_its_generations(self):
        gens = {n: tree(self.key_dir / n) for n in os.listdir(self.key_dir)
                if n.startswith("gen-")}
        self.assertTrue(gens)
        removable = [n for n in os.listdir(self.key_dir)
                     if not reset._kept(self.orphan, n)]
        self.assertTrue(removable, "nothing under the key for the sweep to remove")
        s = reset.sweep_orphan(self.orphan, self.key)
        self.assertEqual(s["outcome"], "swept", s)
        for n, t in gens.items():
            self.assertEqual(tree(self.key_dir / n), t, n)
        for n in removable:
            self.assertFalse((self.key_dir / n).exists(), n)

    def test_r6_an_unavailable_registry_refuses(self):
        (self.reg / registry.SNAPSHOT).write_text("{not json")
        self.refused("registry unavailable")

    def test_r7_the_logical_id_of_a_configured_name_refuses(self):
        self.refused("logical_id of configured instance bravo", cfg=self.cfg)

    def test_r8_an_active_entry_not_configured_here_refuses(self):
        self.put_entry()                                   # bravo active again
        self.refused("active registry entry")

    def test_r7_and_r8_look_at_every_entry(self):
        self.put_entry(extra=(("zulu", ["zulu"], "active"),), bravo=_retire)
        zulu = "3" * 32
        (self.state_dir / zulu / "x").mkdir(parents=True)
        self.refused("active registry entry", key=zulu)

    def test_r9_a_generation_inflight_record_refuses(self):
        g = next(n for n in sorted(os.listdir(self.key_dir)) if n.startswith("gen-"))
        d = self.key_dir / g / "inflight"
        d.mkdir(exist_ok=True)
        (d / "00000009.json").write_text("{}")
        self.refused(f"work in flight: {g}/inflight/00000009.json")

    def test_r10_an_alias_that_cannot_be_verified_refuses(self):
        # Mixed case: the local part is compared casefolded.
        self.table(AliasEntry("Bravo@old.example.invalid", addr("alpha"), FUTURE))
        orphan = replace(self.orphan, aliases=self.cfg.aliases)
        with mock.patch("router.aliases.store_row",
                        return_value=("unverified", mock.Mock(tombstones={}), None, "")):
            self.refused("alias table unverifiable: Bravo@old.example.invalid", cfg=orphan)

    def test_dry_run_writes_no_registry_floor(self):
        self.put_entry(bravo=_retire)                       # a seq above the accepted floor
        before = tree(self.state_dir)
        self.assertTrue(reset.plan_sweep(self.orphan, self.key).remove)
        reset.list_orphans(self.orphan)
        self.assertEqual(tree(self.state_dir), before)

    def test_r10_a_live_alias_refuses_and_the_same_alias_expired_does_not(self):
        """By the alias rules an alias naming a retired identity's name is
        never ACTIVE (NAME_REUSED or TARGET_UNKNOWN), so the live case is
        INJECTED here as the decision the alias module would hand back; the
        expired near miss runs on the real decisions."""
        from router import aliases
        self.table(AliasEntry("bravo@old.example.invalid", addr("alpha"), FUTURE))
        orphan = replace(self.orphan, aliases=self.cfg.aliases)
        live = aliases.AliasView("ok", decisions={
            "bravo@old.example.invalid": aliases.Decision(aliases.ACTIVE, target="alpha")})
        with mock.patch("router.aliases.prepare", return_value=live):
            self.refused("alias references KEY: bravo@old.example.invalid", cfg=orphan)
        self.table(AliasEntry("bravo@old.example.invalid", addr("alpha"), PAST))
        self.poll()                                        # settles the store, tombstones
        orphan = replace(self.orphan, aliases=self.cfg.aliases)
        self.assertEqual(reset.sweep_orphan(orphan, self.key)["outcome"], "swept")
