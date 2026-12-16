#!/usr/bin/env python3
"""Run the offline GX suite with bounded parallelism and full test accounting."""

import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import io
import multiprocessing
import os
from pathlib import Path
import sys
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
MOCK_CLASS = "test_gx_verify_local.MockedTagVerificationTests"
REAL_CLASS = "test_gx_verify_local.RealGitGpgTagTests"
REQUIRED_GPG = {
    REAL_CLASS + ".test_real_valid_signature_with_no_public_key_in_uid_is_pass",
    REAL_CLASS + ".test_real_tampered_tag_message_with_no_public_key_in_uid_is_failure",
    REAL_CLASS + ".test_real_empty_public_keyring_is_not_verified",
}
# Relative cost from the number of shell verifier calls in each isolated case.
WEIGHTS = {
    "test_explicit_invalid_status_takes_precedence_over_missing_key": 8,
    "test_capability_words_outside_status_or_diagnostic_are_failure": 5,
    "test_actual_gpg_lock_and_timeout_diagnostics_are_not_verified": 3,
    "test_badsig_with_capability_words_in_signer_uid_is_failure": 3,
}


def default_jobs():
    limit = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count()
    try:
        quota, period = Path("/sys/fs/cgroup/cpu.max").read_text().split()
        if quota != "max":
            limit = min(limit or 1, int(quota) // int(period))
    except (OSError, ValueError, ZeroDivisionError):
        pass
    return max(1, min(4, limit or 1))


def cases(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from cases(item)
        else:
            yield item


def partition(tests, jobs):
    # Only the mock class has independent, per-method fixtures. Keep every
    # other module's remaining tests together, including the shared GPG keyring.
    groups = {}
    for test in tests:
        ident = test.id()
        cls = ident.rpartition(".")[0]
        key = ident if cls == MOCK_CLASS else type(test).__module__
        groups.setdefault(key, []).append(test)

    def cost(key):
        if key.startswith(MOCK_CLASS + "."):
            return WEIGHTS.get(key.rsplit(".", 1)[1], 1)
        return 2 if key == "test_gx_verify_local" else 1

    bins = [[] for _ in range(jobs)]
    loads = [0] * jobs
    for key in sorted(groups, key=cost, reverse=True):
        index = loads.index(min(loads))
        bins[index].extend(groups[key])
        loads[index] += cost(key)
    return [batch for batch in bins if batch]


class AccountingResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.passed = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.passed.append(test.id())


def run_batch(batch):
    stream = io.StringIO()
    result = unittest.TextTestRunner(
        stream=stream, verbosity=2, resultclass=AccountingResult
    ).run(unittest.TestSuite(batch))
    return result.wasSuccessful() and not result.skipped, result.passed, stream.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, choices=range(1, 5), default=default_jobs())
    args = parser.parse_args()
    start = time.monotonic()
    os.chdir(ROOT)
    loader = unittest.TestLoader()
    tests = list(cases(loader.discover("tests")))
    expected = Counter(test.id() for test in tests)
    if loader.errors:
        sys.exit("\n".join(loader.errors))
    if len(expected) < 40 or len(expected) != len(tests):
        sys.exit("Expected at least 40 distinct GX tests with no duplicates")
    missing_gpg = REQUIRED_GPG.difference(expected)
    if missing_gpg:
        sys.exit(f"Missing real Git/GPG checks: {sorted(missing_gpg)}")

    batches = partition(tests, args.jobs) if args.jobs > 1 else [tests]
    if len(batches) == 1:
        results = [run_batch(tests)]
    else:
        # Discovery happens once. Fork only from this single-threaded Linux CLI.
        ctx = multiprocessing.get_context("fork" if sys.platform == "linux" else "spawn")
        with ProcessPoolExecutor(max_workers=len(batches), mp_context=ctx) as pool:
            results = list(pool.map(run_batch, batches))

    passed = Counter()
    for _, ids, output in results:
        sys.stderr.write(output)
        passed.update(ids)
    if not all(ok for ok, _, _ in results) or passed != expected:
        missing = sorted((expected - passed).elements())
        extra = sorted((passed - expected).elements())
        sys.exit(f"GX regression failed. Missing successes: {missing}. Unexpected: {extra}")
    print(f"GX_TESTS_PASS={len(expected)} WORKERS={len(batches)} "
          f"SECONDS={time.monotonic() - start:.3f}")


if __name__ == "__main__":
    main()
