"""Single-rule mutants for `router sweep-orphan` (`router/reset.py`,
`plan_sweep` / `sweep_orphan`; `router/tests/test_sweep_orphan.py`), each
run against the test that names it.

Run from the repository root:

    python3 -B router/tests/mutate_orphan_sweep.py

Same discipline as `mutate_entrypoint.py`: one rule per mutant, bytecode
caching OFF and `__pycache__` cleared before each run, the file restored
after; every named test must pass unmutated first, and a mutant is RED only
when unittest reports a FAILURE of the named test (an ERROR is printed and
is not red). Exit 0 only when every mutant turns every named test red. Not a
test module itself (its name keeps it out of discovery).
"""
import os
import pathlib
import shutil
import subprocess
import sys

R = "router/reset.py"
CLI = "router/__main__.py"
P = "router.tests.test_sweep_orphan."
S, RF, MO, MT, ID, RG = (P + c + "." for c in (
    "SuccessTests", "RefusalTests", "ModeTests", "MountTests", "IdentityTests",
    "RegistryTests"))
KEPT = "        if _kept(cfg, name, blocker=blocker):\n            st = _lstat_at(kfd, name)\n"

M = [
 # R1, R2
 ("O1 R1 grammar not checked", R,
  '        if not config_mod._NAME_RE.fullmatch(key):\n            raise SweepRefused("not a state key")\n',
  '        if False:\n            raise SweepRefused("not a state key")\n',
  [RF + "test_r1_not_a_state_key"]),
 ("O2 a logical_id-shaped key swept with no registry", R,
  "        if registry_mod._ID_SHAPED.fullmatch(key):\n", "        if False:\n",
  [RF + "test_r1_a_logical_id_shaped_key_without_a_registry"]),
 ("O3 R2 reserved entries not refused", R,
  "    if _is_reserved(key):\n", "    if False:\n",
  [RF + "test_r2_reserved_entries"]),
 ("O4 R2 list loses an owning constant", R,
  "        peerjournal.HOST_OWNER, peerepochs.EPOCH_DIR, config_mod.RUNTIME_NS,\n",
  "        peerjournal.HOST_OWNER, config_mod.RUNTIME_NS,\n",
  [RF + "test_r2_is_derived_from_the_owning_constants", RF + "test_r2_reserved_entries"]),
 # R3, pinning
 ("O5 state_dir opened following a symlink", R,
  "        sfd = os.open(str(cfg.state_dir), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)\n",
  "        sfd = os.open(str(cfg.state_dir), os.O_RDONLY | os.O_DIRECTORY)\n",
  [RF + "test_a_symlinked_state_dir_is_refused"]),
 ("O6 state_dir identity check dropped", R,
  "    if want is None or (st.st_dev, st.st_ino) != (want.st_dev, want.st_ino):\n",
  "    if want is None:\n",
  [RF + "test_state_dir_must_be_the_configured_directory"]),
 ("O7 KEY opened following a symlink", R,
  "    kind, kfd = open_child_pinned(sfd, key)\n",
  '    kind, kfd = "dir", os.open(key, os.O_RDONLY | os.O_DIRECTORY, dir_fd=sfd)\n',
  [RF + "test_a_key_swapped_for_a_symlink_after_its_lstat_is_never_followed"]),
 ("O8 a symlinked KEY not refused by name", R,
  '    if stat.S_ISLNK(st.st_mode):\n        raise SweepRefused("symlink refused")\n', "",
  [RF + "test_r3_a_symlinked_key_is_refused_and_its_target_untouched"]),
 # R3b: mount identity
 ("O9 KEY a mount point not refused", R,
  "            if _mnt_id(sfd) != mnt:\n", "            if False:\n",
  [MT + "test_the_key_itself_a_mount_point_refuses"]),
 ("O10 plan-time child mount ID not compared", R,
  "                    if os.fstat(sub).st_dev != dev or (mnt is not None and _mnt_id(sub) != mnt):\n"
  "                        raise SweepRefused(f\"mount point under KEY: {name}\")\n",
  "                    if os.fstat(sub).st_dev != dev:\n"
  "                        raise SweepRefused(f\"mount point under KEY: {name}\")\n",
  [MT + "test_a_mount_point_at_plan_time_refuses"]),
 ("O11 walk: child mount ID not compared (st_dev only)", R,
  "            if _mnt_id(sub) != mnt or os.fstat(sub).st_dev != dev:\n",
  "            if os.fstat(sub).st_dev != dev:\n",
  [MT + "test_a_bind_before_the_walk_opens_a_directory_is_never_entered"]),
 ("O12 walk: mount ID read on the parent, before the child open", R,
  "            if _mnt_id(sub) != mnt or os.fstat(sub).st_dev != dev:\n",
  "            if _mnt_id(parent_fd) != mnt or os.fstat(sub).st_dev != dev:\n",
  [MT + "test_a_bind_before_the_walk_opens_a_directory_is_never_entered"]),
 ("O13 a missing mnt_id treated as equal", R,
  '    raise SweepRefused("mount identity unreadable")\n', "    return 0\n",
  [MT + "test_fdinfo_without_a_mount_id_refuses"]),
 ("O14 --yes allowed off Linux", R,
  "    if not _linux():\n", "    if False:\n",
  [MO + "test_yes_off_linux_refuses_and_dry_run_still_runs"]),
 ("O15 the key mount cached across runs", R,
  "            mnt = _mnt_id(kfd)\n",
  '            mnt = globals().setdefault("_M_CACHED", _mnt_id(kfd))\n',
  [MT + "test_the_key_mount_is_read_fresh_every_run"]),
 # R4, R5
 ("O16 R4 configured name not refused", R,
  "    for name in sorted(cfg.instances):\n        if name == key:\n",
  "    for name in sorted(cfg.instances):\n        if False:\n",
  [RF + "test_r4_a_configured_instance"]),
 ("O17 R5 casefold twin not refused", R,
  "        if name.casefold() == key.casefold():\n", "        if False:\n",
  [RF + "test_r5_a_casefold_twin"]),
 ("O18 R5 looks only at the first configured name", R,
  "    for name in sorted(cfg.instances):\n        if name.casefold() == key.casefold():\n",
  "    for name in sorted(cfg.instances)[:1]:\n        if name.casefold() == key.casefold():\n",
  [RF + "test_r4_and_r5_look_past_the_first_configured_name"]),
 # R6, R7, R8
 ("O19 R6 an unavailable registry not refused", R,
  '    if report.state != "ok":\n', "    if False:\n",
  [RG + "test_r6_an_unavailable_registry_refuses"]),
 ("O20 R7 a configured name's logical_id not refused", R,
  "            if e.logical_id == key and e.name in cfg.instances:\n", "            if False:\n",
  [RG + "test_r7_the_logical_id_of_a_configured_name_refuses"]),
 ("O21 R8 an active entry not refused", R,
  '            if e.logical_id == key and e.state == "active":\n', "            if False:\n",
  [RG + "test_r8_an_active_entry_not_configured_here_refuses"]),
 ("O22 R8 looks only at resolved entries", R,
  '        for e in report.all_entries:\n            if e.logical_id == key and e.state == "active":\n',
  '        for e in report.resolved.values():\n            if e.logical_id == key and e.state == "active":\n',
  [RG + "test_r7_and_r8_look_at_every_entry"]),
 # R10
 ("O23 R10 a live alias ignored", R,
  "        if d.status != aliases_mod.INACTIVE:\n", "        if False:\n",
  [RG + "test_r10_a_live_alias_refuses_and_the_same_alias_expired_does_not"]),
 ("O24 R10 an unverifiable alias treated as inactive", R,
  "        if d is None or d.status == aliases_mod.UNVERIFIABLE:\n", "        if d is None:\n",
  [RG + "test_r10_an_alias_that_cannot_be_verified_refuses"]),
 ("O25 R10 compared case-sensitively", R,
  '        old_local = a.old.split("@")[0].casefold()\n', '        old_local = a.old.split("@")[0]\n',
  [RG + "test_r10_an_alias_that_cannot_be_verified_refuses"]),
 # R9
 ("O26 R9 ignores pending/", R,
  "    entries(kfd, \"\", (inflight_mod.INFLIGHT_DIR,) + registry_mod._IN_FLIGHT_DIRS)\n",
  "    entries(kfd, \"\", (inflight_mod.INFLIGHT_DIR,))\n",
  [RF + "test_r9_work_in_flight_refuses_with_the_route"]),
 ("O27 R9 ignores inflight/ (handed or not)", R,
  "    entries(kfd, \"\", (inflight_mod.INFLIGHT_DIR,) + registry_mod._IN_FLIGHT_DIRS)\n",
  "    entries(kfd, \"\", registry_mod._IN_FLIGHT_DIRS)\n",
  [RF + "test_r9_an_inflight_record_handed_or_not"]),
 ("O28 R9 ignores generations' in-flight dirs", R,
  "    if cfg.registry_dir is not None:\n        for g in _list(kfd):\n",
  "    if False:\n        for g in _list(kfd):\n",
  [RG + "test_r9_a_generation_inflight_record_refuses"]),
 # The kept set, R11
 ("O29 kept names matched at any depth", R,
  '    through that fd, removed, and its parent fsynced."""\n',
  '    through that fd, removed, and its parent fsynced."""\n    if name in _STATE_KEEP:\n        return\n',
  [S + "test_a_kept_name_below_the_top_level_is_removed"]),
 ("O30 a kept entry's shape not checked", R,
  "            if st is not None and not _kept_shape_ok(kfd, name, st, blocker):\n",
  "            if False:\n",
  [RF + "test_r11_kept_entries_of_the_wrong_shape"]),
 ("O31 the journal root removed (the self-found defect)", R, KEPT,
  KEPT.replace("blocker=blocker):", "blocker=blocker) and name != PEER_JOURNAL_DIR:"),
  [S + "test_the_global_journal_bookkeeping_still_checks_after_a_sweep",
   S + "test_what_reset_keeps_is_kept_byte_for_byte"]),
 ("O32 generations removed under a registry", R, KEPT,
  KEPT.replace("blocker=blocker):",
               "blocker=blocker) and not name.startswith(generations_mod.GEN_PREFIX):"),
  [RG + "test_a_retired_logical_id_keeps_its_generations"]),
 ("O33 the transport counter removed", R, KEPT,
  KEPT.replace("blocker=blocker):", "blocker=blocker) and name != inflight_mod.TRANSPORT_STATE_DIR:"),
  [S + "test_what_reset_keeps_is_kept_byte_for_byte",
   S + "test_reenrolment_after_a_sweep_is_a_first_sight_over_the_kept_counter"]),
 # The audit log: identity, durability
 ("O34 lfd's mount ID not checked (st_dev only)", R,
  "        if _mnt_id(self.lfd) != mnt:\n", "        if False:\n",
  [MT + "test_a_file_bound_onto_the_log_before_it_opens_refuses"]),
 ("O35 a hard-linked log accepted", R,
  "        if not (stat.S_ISDIR(a.st_mode) and stat.S_ISREG(l.st_mode) and l.st_nlink == 1\n",
  "        if not (stat.S_ISDIR(a.st_mode) and stat.S_ISREG(l.st_mode)\n",
  [ID + "test_a_second_hard_link_to_the_log_refuses"]),
 ("O36 names not re-checked before begin", R,
  "        broken = log.names_hold(sfd, key, K)\n        if broken is not None:\n",
  "        broken = log.names_hold(sfd, key, K)\n        if False:\n",
  [ID + "test_the_log_replaced_before_begin_refuses"]),
 ("O37 names not re-checked before the completion record", R,
  "    broken = log.names_hold(sfd, key, K)\n    if broken is not None:\n",
  "    broken = log.names_hold(sfd, key, K)\n    if False:\n",
  [ID + "test_audit_replaced_after_begin_is_incomplete"]),
 ("O38 names not re-checked before success", R,
  "    still = log.names_hold(sfd, key, K)\n    if still is not None:\n",
  "    still = log.names_hold(sfd, key, K)\n    if False:\n",
  [ID + "test_the_log_replaced_after_the_completion_record_is_incomplete"]),
 ("O39 the name check never sees a replacement", R,
  "            if not ok:\n                return {key: \"KEY\"}.get(name, name)\n",
  "            if False:\n                return {key: \"KEY\"}.get(name, name)\n",
  [ID + "test_key_replaced_after_begin_is_incomplete_and_the_replacement_untouched"]),
 ("O40 an incomplete sweep reported as swept", R,
  '    summary["outcome"] = "incomplete" if aborted else "swept"\n',
  '    summary["outcome"] = "swept"\n',
  [ID + "test_audit_replaced_after_begin_is_incomplete",
   MT + "test_a_bind_before_the_walk_opens_a_directory_is_never_entered"]),
 ("O41 the begin record omitted", R,
  "            log.write(audit_mod.build_line(SWEEP_EVENT_BEGIN, key, fields))\n",
  "            pass\n",
  [S + "test_a_drained_orphan_is_swept_to_its_audit_log"]),
 ("O42 records not fsynced", R,
  "            view = view[os.write(self.lfd, view):]\n        os.fsync(self.lfd)\n",
  "            view = view[os.write(self.lfd, view):]\n",
  [ID + "test_fsync_order"]),
 ("O43 a created audit/ not made durable in the key", R,
  "            os.fsync(kfd)\n            created.append(audit_mod.AUDIT_DIR)\n",
  "            created.append(audit_mod.AUDIT_DIR)\n",
  [ID + "test_fsync_order"]),
 ("O44 a created log not made durable in audit/", R,
  "            os.fsync(afd)\n            created.append(f\"{audit_mod.AUDIT_DIR}/{_SWEEP_LOG}\")\n",
  "            created.append(f\"{audit_mod.AUDIT_DIR}/{_SWEEP_LOG}\")\n",
  [ID + "test_fsync_order"]),
 ("O45 an emptied directory's parent not fsynced", R,
  "        os.rmdir(name, dir_fd=parent_fd)\n        os.fsync(parent_fd)\n",
  "        os.rmdir(name, dir_fd=parent_fd)\n",
  [ID + "test_fsync_order"]),
 ("O46 the key not fsynced before the completion record", R,
  "    try:\n        os.fsync(kfd)\n    except OSError as e:\n",
  "    try:\n        pass\n    except OSError as e:\n",
  [ID + "test_fsync_order"]),
 ("O47 audit/ not fsynced after the completion record", R,
  "        os.fsync(log.afd)\n", "        pass\n",
  [ID + "test_fsync_order"]),
 ("O48 a completion record that is not durable reported as swept", R,
  '        aborted = aborted or f"completion record not durable: {e}"\n', "        pass\n",
  [ID + "test_a_completion_record_that_is_not_durable_is_incomplete"]),
 # Modes, flags, the lock
 ("O49 --dry-run opens the audit log", R,
  "            return _plan(cfg, key, sfd, kfd, mnt, report)\n",
  "            _Audit(kfd, mnt or 0, []).close()\n            return _plan(cfg, key, sfd, kfd, mnt, report)\n",
  [MO + "test_dry_run_and_list_change_nothing_not_even_an_audit_dir"]),
 ("O50 the registry floor written by a sweep", R,
  "    report = registry_mod.report_for(cfg.registry_dir, cfg.state_dir, cfg.instances,\n"
  "                                     persist=False)\n",
  "    report = registry_mod.report_for(cfg.registry_dir, cfg.state_dir, cfg.instances,\n"
  "                                     persist=True)\n",
  [RG + "test_dry_run_writes_no_registry_floor"]),
 ("O51 --yes not required", CLI,
  "    if not args.yes:\n        print(\"router: sweep-orphan: refusing without --yes",
  "    if False:\n        print(\"router: sweep-orphan: refusing without --yes",
  [MO + "test_yes_is_required"]),
 ("O52 the drain lock not taken", R,
  "    try:\n        lk = lock_mod.acquire(cfg.state_dir)\n    except lock_mod.LockHeldError as e:\n"
  "        raise SweepRefused(f\"drain lock held: {e}\") from e\n",
  "    lk = type(\"NoLock\", (), {\"release\": lambda self: None})()\n",
  [MO + "test_the_drain_lock_held_refuses_at_once"]),
 ("O53 --list offers an already-swept directory", R,
  "        if plan.remove_top:\n", "        if True:\n",
  [MO + "test_list_names_orphans_only"]),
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
                print(f"{label:60s} {t.split('.')[-1][:58]}: {verdict}")
        finally:
            path.write_text(orig)
    print(f"{len(M)} mutants: " + ("ALL RED" if ok else "SOME SURVIVED OR MISSING"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
