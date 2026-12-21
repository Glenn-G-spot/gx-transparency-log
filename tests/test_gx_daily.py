"""Offline regression checks for the public monitor and its freshness signal."""

from datetime import timedelta
import hashlib
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import gx_daily as daily


STAMP = "2026-02-20T03:17:00Z"
NOW = daily.utc(STAMP)
HEAD = "a" * 40


def ledger():
    return {
        "schema": "gx_transparency_max_verify_v2",
        "proof_id": daily.PROOF,
        "generated_at_utc": STAMP,
        "read_only": True,
        "network_fetch_allowed": True,
        "context": {"git": {"head": HEAD}, "local_rpc_allowed": False},
        "checks": [
            *({"id": key, "status": "PASS", "details": {
                "source_bytes": 65, "source_sha256": daily.SOURCE_SHA256}}
              for key in sorted(daily.REQUIRED)),
            *({"id": key, "status": "NOT_VERIFIED"} for key in sorted(daily.UNRESOLVED)),
            {"id": "index:checkout_coverage", "status": "INFO"},
        ],
        "counts": {"pass": 36, "not_verified": 18, "fail": 0, "info": 1},
        "overall": "PARTIAL_NOT_VERIFIED",
    }


class MonitorTest(unittest.TestCase):
    def setUp(self):
        output = patch.object(daily, "print", create=True)
        output.start()
        self.addCleanup(output.stop)


class DailyChecks(MonitorTest):
    def test_partial_is_the_expected_public_baseline(self):
        report = ledger()
        daily.check_ledger(report, HEAD, NOW, NOW, 2)
        self.assertEqual(report["overall"], "PARTIAL_NOT_VERIFIED")

    def test_same_counts_cannot_hide_a_lost_public_check(self):
        report = ledger()
        by_id = {row["id"]: row for row in report["checks"]}
        by_id["opentimestamps:tip_corroboration"]["status"] = "NOT_VERIFIED"
        by_id["opentimestamps:local_full_node"]["status"] = "PASS"
        with self.assertRaises(daily.Alert):
            daily.check_ledger(report, HEAD, NOW, NOW, 2)

    def test_missing_and_duplicate_results(self):
        for edit in ("delete", "duplicate", "rename"):
            with self.subTest(edit=edit), self.assertRaises(daily.Alert):
                report = ledger()
                if edit == "delete":
                    report["checks"].pop()
                elif edit == "duplicate":
                    report["checks"][0] = report["checks"][1]
                else:
                    report["checks"][0]["id"] = "unexpected"
                daily.check_ledger(report, HEAD, NOW, NOW, 2)

    def test_disagreeing_codes_and_failed_checks(self):
        for code in (0, 1, 124):
            with self.subTest(code=code), self.assertRaises(daily.Alert):
                daily.check_ledger(ledger(), HEAD, NOW, NOW, code)
        report = ledger()
        report["checks"][0]["status"] = "FAIL"
        report["counts"].update({"fail": 1, "pass": 35})
        with self.assertRaises(daily.Alert):
            daily.check_ledger(report, HEAD, NOW, NOW, 2)

    def test_wrong_revision_permissions_time_or_counts(self):
        for replacement in [
            {"context": {"git": {"head": "b" * 40}, "local_rpc_allowed": False}},
            {"context": {"git": {"head": HEAD}, "local_rpc_allowed": True}},
            {"counts": {"pass": 54}},
            {"read_only": False},
            {"network_fetch_allowed": False},
            {"generated_at_utc": "2026-02-19T03:17:00Z"},
            {"generated_at_utc": "2026-02-21T03:17:00Z"},
        ]:
            with self.subTest(replacement=replacement), self.assertRaises(daily.Alert):
                daily.check_ledger({**ledger(), **replacement}, HEAD, NOW, NOW, 2)

    def test_missing_calendar_report_stops_the_audit(self):
        with patch.object(daily, "check_checkout", return_value=HEAD), \
                patch.object(daily, "run_tool", return_value=2) as run:
            with self.assertRaises(daily.Alert):
                daily.check_public()
            self.assertEqual(run.call_count, 1)

    def test_changed_evidence_stops_before_network(self):
        with patch.object(daily, "git", side_effect=[
                HEAD, "", f"https://github.com/{daily.REPOSITORY}",
                daily.TAG_OBJECT, b"original"]), patch.dict("os.environ", {"GITHUB_SHA": HEAD}), \
                patch.object(Path, "read_bytes", return_value=b"changed"), \
                patch.object(daily, "run_tool") as run:
            with self.assertRaises(daily.Alert):
                daily.check_public()
            run.assert_not_called()

    def test_issue_source_has_exactly_one_line_feed(self):
        source = b"a" * 64 + b"\n"
        issue = dict(number=1, html_url=f"https://github.com/{daily.REPOSITORY}/issues/1",
                     body="GX_MERKLE_ROOT\r\n" + "a" * 64 + "\r\n")
        with patch.object(daily, "SOURCE_SHA256", hashlib.sha256(source).hexdigest()):
            self.assertEqual(daily.timestamp_source(issue), source)
            for body in ("", "GX_MERKLE_ROOT", issue["body"] * 2, "GX_MERKLE_ROOT\n" + "b"*64,
                         "GX_MERKLE_ROOT\n" + "a"*64 + " ", "GX_MERKLE_ROOT\n" + "A"*64):
                with self.subTest(body=body), self.assertRaises(daily.Alert):
                    daily.timestamp_source(dict(issue, body=body))
            with self.assertRaises(daily.Alert):
                daily.timestamp_source(dict(issue, number=2))

    def test_binding_claim_needs_matching_source(self):
        for field, value in (("source_bytes", 64), ("source_sha256", "0" * 64)):
            report = ledger()
            row = next(r for r in report["checks"] if r["id"].endswith(":content_binding"))
            row["details"][field] = value
            with self.assertRaises(daily.Alert):
                daily.check_ledger(report, HEAD, NOW, NOW, 2)

    def test_supplement_never_counts_a_check_twice_or_proves_own_node(self):
        daily.report_supplement(daily.HISTORY, True)
        daily.print.assert_called_once_with("Passed 39 · Open 15 · Failed 0 · Informational 1")
        daily.print.reset_mock()
        daily.report_supplement(set(), False)
        daily.print.assert_any_call("Passed 36 · Open 18 · Failed 0 · Informational 1")
        daily.print.assert_any_call("::warning::Supplemental checks still open: 3")
        for extra in ({"opentimestamps:local_full_node"}, {"opentimestamps:official_client"},
                      {"rfc3161:digicert:content_binding"}, {"gpg:git_tag"}):
            with self.assertRaises(daily.Alert):
                daily.report_supplement(extra, False)
        with self.assertRaises(daily.Alert):
            daily.report_supplement(set(), "unverified")

    def test_incomplete_supplement_reports_only_fixed_statuses_and_counts(self):
        for missing, line in (
            (41, "Supplemental status · 41 OPEN · 47 PASS · 53 PASS"),
            (47, "Supplemental status · 41 PASS · 47 OPEN · 53 PASS"),
            (53, "Supplemental status · 41 PASS · 47 PASS · 53 OPEN"),
        ):
            with self.subTest(missing=missing):
                daily.print.reset_mock()
                history = {f"rfc3161:{name}:archived_revocation"
                           for n, name in ((47, "digicert"), (53, "globalsign")) if n != missing}
                daily.report_supplement(history, missing != 41)
                self.assertEqual([x.args for x in daily.print.call_args_list], [
                    ("Passed 38 · Open 16 · Failed 0 · Informational 1",),
                    ("::warning::Supplemental checks still open: 1",), (line,),
                ])


class ScheduleChecks(MonitorTest):
    success = {"status": "completed", "conclusion": "success", "created_at": STAMP,
               "event": "schedule", "head_branch": "main"}

    def test_success_expires_after_26_hours(self):
        deadline = NOW + timedelta(hours=26)
        daily.check_schedule([self.success], deadline)
        for when in (deadline + timedelta(seconds=1), NOW - timedelta(seconds=1)):
            with self.subTest(when=when), self.assertRaises(daily.Alert):
                daily.check_schedule([self.success], when)

    def test_manual_runs_and_other_branches_cannot_mask_silence(self):
        for data in ([], [dict(self.success, event="workflow_dispatch")],
                     [dict(self.success, head_branch="test")],
                     [dict(self.success, status="in_progress")]):
            with self.subTest(data=data), self.assertRaises(daily.Alert):
                daily.check_schedule(data, NOW)

    def test_newer_failure_supersedes_success(self):
        failed = dict(self.success, created_at="2026-02-20T03:18:00Z", conclusion="failure")
        for rows in ([self.success, failed], [failed, self.success]):
            with self.subTest(rows=rows), self.assertRaises(daily.Alert):
                daily.check_schedule(rows, NOW + timedelta(hours=1))

    def test_successful_workflow_still_requires_the_verification_step(self):
        run = dict(self.success, id=100, run_attempt=2)
        with patch.object(daily, "check_schedule", return_value=run):
            for result in ("skipped", "failure", "success"):
                step = {"name": daily.STEP, "conclusion": result}
                job = {"name": "verify-public", "conclusion": "success", "steps": [step]}
                replies = [{"state": "active"}, {"workflow_runs": [run]}, {"jobs": [job]}]
                with patch.object(daily, "github", side_effect=replies) as api:
                    if result == "success":
                        daily.check_freshness()
                    else:
                        with self.assertRaises(daily.Alert):
                            daily.check_freshness()
                api.assert_called_with("/actions/runs/100/attempts/2/jobs")

    def test_delayed_yesterday_cannot_cover_today(self):
        yesterday = dict(self.success, created_at="2026-02-19T07:00:00Z")
        daily.check_schedule([yesterday], NOW + timedelta(hours=2))
        with self.assertRaisesRegex(daily.Alert, "missing"):
            daily.check_schedule([yesterday], NOW + timedelta(hours=2, seconds=1))
        daily.check_schedule([yesterday, self.success], NOW + timedelta(hours=3))

    def test_coverage_excludes_manual_starts_and_pre_activation_slots(self):
        now = NOW + timedelta(hours=3)
        rows = [dict(self.success, event="workflow_dispatch"), dict(self.success, head_branch="test")]
        self.assertEqual(daily.missing_starts(rows, NOW - timedelta(minutes=55), now), 1)
        self.assertEqual(daily.missing_starts(rows, NOW + timedelta(minutes=1), now), 0)
        self.assertEqual(daily.missing_starts(rows, NOW - timedelta(days=14), now), 7)

    def test_later_success_does_not_hide_a_gap_or_count_duplicates(self):
        created = NOW - timedelta(days=1, minutes=1)
        now = NOW + timedelta(hours=3)
        self.assertEqual(daily.missing_starts([self.success]*2, created, now), 1)
        late = dict(self.success, created_at="2026-02-20T01:00:00Z")
        self.assertEqual(daily.missing_starts([self.success, late], created, now), 0)

    def test_missing_and_late_starts_are_distinct(self):
        created = NOW - timedelta(days=1, minutes=55)
        now = NOW + timedelta(hours=12)
        late = dict(self.success, created_at="2026-02-20T10:52:14Z")
        ignores = [dict(self.success, event="workflow_dispatch"), dict(self.success, head_branch="test")]
        self.assertEqual(daily.schedule_counts(ignores + [late, late], created, now), (1, 1))
        self.assertEqual(daily.schedule_counts([late, self.success], created, now), (1, 0))
        self.assertEqual(daily.schedule_counts([late], created, NOW + timedelta(hours=3)), (2, 0))

    def test_delay_boundary_matches_the_freshness_grace_period(self):
        grace = dict(self.success, created_at="2026-02-20T05:17:00Z")
        late = dict(self.success, created_at="2026-02-20T05:17:01Z")
        now = NOW + timedelta(hours=4)
        self.assertEqual(daily.schedule_counts([grace], NOW, now), (0, 0))
        self.assertEqual(daily.schedule_counts([late], NOW, now), (0, 1))
        self.assertEqual(daily.schedule_counts([late], NOW, NOW + timedelta(hours=2)), (0, 0))
