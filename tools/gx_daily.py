#!/usr/bin/env python3
"""Check the GX public baseline. Keep raw verifier output in a temporary directory."""

import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import urllib.request

import gx_public_ots
import gx_timestamp_history
import gx_verify_max as verifier


ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "Glenn-G-spot/gx-transparency-log"
API = f"https://api.github.com/repos/{REPOSITORY}"
STEP = "Check public evidence and report partial verification"
BASE_COMMIT = "7d6bbc4fef98100dc92121e016070621262ae197"
TAG_OBJECT = "3e76b332c436502a9df7f9f75e18b74b3469ded3"
PROOF = "20260211T192351Z"
SOURCE_SHA256 = "843bf361a50dc46f15f97ef276df13806e1639568c482ff6ff3c6b71fb6b9ce7"
ISSUERS = ("digicert", "globalsign")
HISTORY = {f"rfc3161:{issuer}:archived_revocation" for issuer in ISSUERS}
SCHEDULE_GRACE = timedelta(hours=2)
PUBLIC_FILES = (
    *verifier.REQUIRED_FILES,
    "GX_PROOF_INDEX.txt",
    "GX_PROOF_INDEX.txt.sha256",
    f"entries/{PROOF}.json",
    f"GX_PROOF_SUMMARY_{PROOF}.txt.asc",
)

# Pin the expected checks by name so a missing result cannot hide behind
# an unchanged count. Review this profile when the evidence set changes.
REQUIRED = {
    "repository:checkout", "repository:worktree", "publication:remote_tag_identity",
    "index:self_checksum", "index:path_safety", "snapshot:entry_binding",
    "merkle_v2:format", "rfc3161:cross_tsa_imprint",
    *(f"artifact:present:{path}" for path in verifier.REQUIRED_FILES),
    *(f"opentimestamps:{item}" for item in (
        "evidence_binding", "proof_parse", "target_binding", "calendar_upgrades",
        "dual_provider_block_headers", "header_hash", "merkle_root", "compact_bits_pow",
        "source_unchanged", "block_attestations", "tip_corroboration",
    )),
    *(f"rfc3161:{issuer}:{item}" for issuer in ISSUERS
      for item in ("structure", "token_chain", "negative_control", "content_binding")),
}
UNRESOLVED = {
    "index:proof_pack_coverage", "index:artifact_digests", "proof_pack:validation",
    "index:required_subset_alignment", "snapshot:proof_pack_binding",
    "dns_anchor:proof_pack_binding", "dns_anchor:publication", "merkle_v2:derivation",
    "gpg:merkle_root", "gpg:dns_anchor", "gpg:snapshot", "gpg:git_tag",
    "opentimestamps:local_full_node", "opentimestamps:official_client",
    *(f"rfc3161:{issuer}:request_binding" for issuer in ISSUERS),
    *HISTORY,
}


class Alert(Exception):
    """Only fixed, safe-to-publish diagnostics may be passed to this exception."""


def require(condition, message):
    if not condition:
        raise Alert(message)


def utc(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def timestamp_source(issue):
    """Reconstruct only the timestamped bytes. This is not the Git Merkle root or a TSQ."""
    require(issue["number"] == 1 and issue["html_url"] == f"https://github.com/{REPOSITORY}/issues/1"
            and isinstance(issue["body"], str), "Unexpected public issue")
    lines = issue["body"].splitlines()
    marker = "GX_MERKLE_ROOT"
    require(lines.count(marker) == 1 and lines[-1] != marker, "Ambiguous public timestamp source")
    value = lines[lines.index(marker) + 1]
    require(re.fullmatch("[0-9a-f]{64}", value), "Malformed public timestamp source")
    data = (value + "\n").encode("ascii")
    require(hashlib.sha256(data).hexdigest() == SOURCE_SHA256, "Public timestamp source changed")
    return data


def git(*args, binary=False):
    result = subprocess.run(
        ["git", "--no-replace-objects", "-C", str(ROOT), *args],
        capture_output=True, check=True, timeout=20,
    )
    return result.stdout if binary else result.stdout.decode("utf-8").strip()


def check_checkout():
    head = git("rev-parse", "HEAD")
    require(head == os.environ.get("GITHUB_SHA", head), "Unexpected checkout revision")
    require(not git("status", "--porcelain"), "Checkout has local changes")
    origin = git("remote", "get-url", "origin").removesuffix(".git")
    require(origin == f"https://github.com/{REPOSITORY}", "Unexpected public origin")
    tag = git("rev-parse", f"refs/tags/{verifier.TAG}")
    require(tag == TAG_OBJECT and verifier.PROOF_ID == PROOF, "Unexpected proof or tag")
    for path in PUBLIC_FILES:
        current = ROOT / path
        require(current.is_file() and not current.is_symlink(), "Missing or linked public file")
        original = git("cat-file", "blob", f"{BASE_COMMIT}:{path}", binary=True)
        require(current.read_bytes() == original, "Public evidence differs from reviewed revision")
    return head


def check_ledger(report, head, started, now, result_code):
    require(report["schema"] == "gx_transparency_max_verify_v2"
            and report["proof_id"] == PROOF, "Unexpected verification report")
    require(report["read_only"] is True and report["network_fetch_allowed"] is True
            and report["context"]["local_rpc_allowed"] is False, "Unexpected verification scope")
    require(report["context"]["git"]["head"] == head, "Report revision mismatch")
    require(started <= utc(report["generated_at_utc"]) <= now, "Stale or future report")
    records = report["checks"]
    states = {row["id"]: row["status"] for row in records}
    require(len(states) == len(records), "Duplicate verification check")
    require(states.keys() == REQUIRED | UNRESOLVED | {"index:checkout_coverage"},
            "Missing or unexpected verification checks")
    counts = Counter(states.values())
    totals = {key.lower(): counts[key] for key in ("PASS", "NOT_VERIFIED", "FAIL", "INFO")}
    require(totals == report["counts"] and sum(totals.values()) == len(records),
            "Invalid verification counts")
    require(result_code == 2 and report["overall"] == "PARTIAL_NOT_VERIFIED"
            and counts["FAIL"] == 0, "Verification result differs from the public profile")
    require(all(states[item] == "PASS" for item in REQUIRED),
            "Public verification degraded or a provider is unavailable")
    require(states["index:checkout_coverage"] == "INFO"
            and all(states[item] == "NOT_VERIFIED" for item in UNRESOLVED),
            "Evidence coverage changed. Review the public profile")
    for row in records:
        if row["id"].endswith(":content_binding"):
            require(row["details"]["source_bytes"] == 65 and
                    row["details"]["source_sha256"] == SOURCE_SHA256,
                    "Timestamp source differs from the reviewed reconstruction")


def report_supplement(history, client):
    """Report a separate union of verified IDs. Leave the raw ledger untouched."""
    require(isinstance(history, set) and history <= HISTORY and type(client) is bool,
            "Invalid supplemental checks")
    extra = history | ({"opentimestamps:official_client"} if client else set())
    require(extra <= UNRESOLVED, "Supplement overlaps a required check")
    print(f"Passed {len(REQUIRED | extra)} · Open {len(UNRESOLVED - extra)} · "
          "Failed 0 · Informational 1")
    if len(extra) != 3:
        print(f"::warning::Supplemental checks still open: {3 - len(extra)}")
        # Fixed check numbers from the reviewed 54-point profile. Never log
        # remote responses, identifiers supplied by providers or file contents.
        supplemental = ((41, "opentimestamps:official_client"),
                        (47, "rfc3161:digicert:archived_revocation"),
                        (53, "rfc3161:globalsign:archived_revocation"))
        print("Supplemental status" + "".join(
            f" · {number} {'PASS' if check in extra else 'OPEN'}" for number, check in supplemental
        ))


def run_tool(name, *args):
    return subprocess.run(
        [sys.executable, "-I", "-B", "-S", str(ROOT / "tools" / name), *args],
        cwd=ROOT, timeout=300, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ).returncode


def check_public():
    started = datetime.now(timezone.utc).replace(microsecond=0)
    head = check_checkout()
    target = ROOT / f"GX_MERKLE_ROOT_{PROOF}.txt"
    with tempfile.TemporaryDirectory(prefix="gx-daily-") as directory:
        evidence = Path(directory) / "timestamps.json"
        output = Path(directory) / "ledger"
        ots_code = run_tool("gx_ots_max.py", "--target", target,
                            "--proof", str(target) + ".ots", "--evidence", evidence)
        require(ots_code == 2 and evidence.is_file(), "OpenTimestamps audit failed")
        raw = evidence.read_bytes()
        ots = json.loads(raw)
        require(ots["schema"] == "gx.ots-max-evidence.v1"
                and ots["overall"]["status"] == "CORROBORATED_PARTIAL_NOT_VERIFIED"
                and ots["overall"]["exit_code"] == ots_code, "Incomplete timestamp corroboration")
        require(started <= utc(ots["started_utc"]) <= utc(ots["finished_utc"])
                <= datetime.now(timezone.utc), "Unexpected timestamp audit time")
        heights = sorted(block["height"] for block in ots["bitcoin_attestations"])
        require(heights == [936149, 936209, 936272], "Unexpected Bitcoin attestation set")
        source = Path(directory) / "reconstruction.txt"
        source.write_bytes(timestamp_source(github("/issues/1")))
        code = run_tool("gx_verify_max.py", "--repo", ROOT, "--output-dir", output,
                        "--allow-network", "--ots-evidence", evidence,
                        "--rfc3161-source", source,
                        "--ca-file", "/etc/ssl/certs/ca-certificates.crt")
        report = json.loads((output / "GX_TRANSPARENCY_MAX_VERIFY_RESULT.json").read_bytes())
        check_ledger(report, head, started, datetime.now(timezone.utc), code)
        require(report["context"]["opentimestamps"]["evidence_sha256"] == hashlib.sha256(raw).hexdigest(),
                "Timestamp audit mismatch")
        history = gx_timestamp_history.verify_history(ROOT, source, report=True)
        client = gx_public_ots.verify_client(ROOT, ots)
        require(check_checkout() == head, "Checkout changed during verification")
        report_supplement(history, client)
    print("Public baseline met. Evidence verdict **PARTIAL_NOT_VERIFIED**. Release remains on hold.")


def due_slot(now):
    """Use UTC calendar slots so a delayed run cannot mask a later missed day."""
    today = now.replace(hour=3, minute=17, second=0, microsecond=0)
    return today if now > today + SCHEDULE_GRACE else today - timedelta(days=1)


def check_schedule(runs, now):
    scheduled = [run for run in runs if run["event"] == "schedule" and run["head_branch"] == "main"
                 and run["status"] == "completed"]
    require(scheduled, "No completed scheduled check")
    latest = max(scheduled, key=lambda run: utc(run["created_at"]))
    require(latest["conclusion"] == "success", "Latest completed scheduled check did not succeed")
    age = now - utc(latest["created_at"])
    require(timedelta(0) <= age <= timedelta(hours=26), "Daily check is stale or future-dated")
    require(utc(latest["created_at"]) >= due_slot(now), "Latest due daily check is missing")
    return latest


def github(path):
    request = urllib.request.Request(API + path, headers={"Cache-Control": "no-cache"})
    with urllib.request.urlopen(request, timeout=15) as response:
        require(response.geturl() == API + path, "Unexpected GitHub redirect")
        data = response.read(2_000_001)
        require(len(data) <= 2_000_000, "GitHub response too large")
        return json.loads(data)


def schedule_counts(runs, created, now):
    """Count missing and late first starts separately for each due UTC slot."""
    latest = due_slot(now)
    starts = [utc(run["created_at"]) for run in runs
              if run["event"] == "schedule" and run["head_branch"] == "main"]
    missed = late = 0
    for n in range(7):
        slot = latest - timedelta(days=n)
        if slot < created:
            break
        first = min((s for s in starts if slot <= s < slot + timedelta(days=1) and s <= now),
                    default=None)
        if first is None:
            missed += 1
        elif first > slot + SCHEDULE_GRACE:
            late += 1
    return missed, late


def missing_starts(runs, created, now):
    return schedule_counts(runs, created, now)[0]


def report_schedule():
    workflow = "/actions/workflows/daily.yml"
    meta = github(workflow)
    require(meta["state"] == "active", "Daily workflow disabled")
    runs = github(workflow + "/runs?event=schedule&branch=main&per_page=100")
    created = datetime.fromisoformat(meta["created_at"].replace("Z", "+00:00"))
    missed, late = schedule_counts(runs["workflow_runs"], created, datetime.now(timezone.utc))
    print(f"{'::warning::' if missed else ''}Missing scheduled starts in the last seven due slots: {missed}")
    print(f"{'::warning::' if late else ''}Scheduled starts over two hours late in the last seven due slots: {late}")


def check_freshness():
    workflow = "/actions/workflows/daily.yml"
    require(github(workflow)["state"] == "active", "Daily workflow disabled")
    runs = github(workflow + "/runs?event=schedule&branch=main&per_page=10")
    latest = check_schedule(runs["workflow_runs"], datetime.now(timezone.utc))
    # A skipped job can leave its workflow green. Check the actual step in
    # the same attempt, even if a maintainer re-ran this particular run.
    jobs = github(f"/actions/runs/{int(latest['id'])}/attempts/{int(latest['run_attempt'])}/jobs")
    verified = any(job["name"] == "verify-public" and job["conclusion"] == "success"
                   and any(step["name"] == STEP and step["conclusion"] == "success"
                           for step in job["steps"]) for job in jobs["jobs"])
    require(verified, "Scheduled verification step missing or unsuccessful")
    print("Scheduled public check completed successfully within 26 hours.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check-freshness", action="store_true",
                      help="Check GitHub's scheduled runs from an independent monitor")
    mode.add_argument("--schedule-report", action="store_true",
                      help="Report missed starts separately from the evidence checks")
    args = parser.parse_args()
    try:
        if args.check_freshness:
            check_freshness()
        elif args.schedule_report:
            report_schedule()
        else:
            check_public()
    except Alert as exc:
        print(f"**ALERT** {exc}")
        return 1
    except (OSError, ValueError, TypeError, KeyError, http.client.HTTPException,
            subprocess.SubprocessError):
        print("**ALERT** Public check unavailable or invalid. Review the checkout, tools and providers.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
