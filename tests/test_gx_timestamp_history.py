"""Offline tests for historical timestamp coverage. No archive requests."""

import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, call, patch
from urllib.error import HTTPError, URLError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import gx_timestamp_history as history


class HistoricalCoverage(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.source = Path(private.name) / "test.txt"
        self.source.write_bytes(b"fixture")
        self.repo = Path(__file__).resolve().parents[1]
        pin = patch.object(history, "SOURCE_SHA256", hashlib.sha256(b"fixture").hexdigest())
        pin.start()
        self.addCleanup(pin.stop)

    def test_missing_source_stays_open_and_changed_source_is_rejected(self):
        with patch.object(history, "_fetch") as fetch:
            self.source.unlink()
            self.assertEqual(history.verify_history(self.repo, self.source), set())
            self.source.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                history.verify_history(self.repo, self.source)
            fetch.assert_not_called()

    def test_an_unavailable_crl_only_affects_its_issuer(self):
        for missing in range(4):
            lists = [b"a", b"b", b"c", b"d"]
            lists[missing] = None
            with self.subTest(missing=missing), patch.object(history, "_fetch", side_effect=lists), \
                    patch.object(history, "_verify") as verify:
                passed = history.verify_history(self.repo, self.source)
                expected = "globalsign" if missing < 2 else "digicert"
                self.assertEqual(passed, {f"rfc3161:{expected}:archived_revocation"})
                verify.assert_called_once()
                self.assertEqual(verify.call_args.args[0], history.ISSUERS[expected])
                self.assertFalse(verify.call_args.args[-1].exists())

    def test_a_verification_error_cannot_be_downgraded_to_unavailability(self):
        with patch.object(history, "_fetch", return_value=b"fixture"), \
                patch.object(history, "_verify", side_effect=ValueError("invalid signature")), \
                self.assertRaisesRegex(ValueError, "invalid signature"):
            history.verify_history(self.repo, self.source)

    def test_network_failures_never_grant_coverage(self):
        for error, attempts in ((TimeoutError(), 3), (URLError(ConnectionResetError()), 3),
                                (HTTPError(history.ARCHIVE, 503, "", {}, None), 3),
                                (HTTPError(history.ARCHIVE, 403, "", {}, None), 1),
                                (HTTPError(history.ARCHIVE, 429, "", {}, None), 1)):
            with self.subTest(error=error), patch.object(history.time, "sleep") as wait, \
                    patch.object(history.urllib.request, "build_opener") as build:
                build.return_value.open.side_effect = error
                self.assertEqual(history.verify_history(self.repo, self.source), set())
                self.assertEqual(build.return_value.open.call_count, 4 * attempts)
                self.assertEqual(wait.call_args_list, [call(2), call(6)] * (4 if attempts == 3 else 0))

    def test_transient_outage_retries_only_the_same_replay(self):
        content = b"test archive body"
        digest = hashlib.sha256(content).hexdigest()
        url = history.ARCHIVE + "fixture"
        response = MagicMock()
        response.__enter__.return_value = response
        response.geturl.return_value = url
        response.status = 200
        response.read.return_value = content
        with patch.object(history.time, "sleep") as wait, \
                patch.object(history.urllib.request, "build_opener") as build:
            request = build.return_value.open
            request.side_effect = [HTTPError(url, 503, "", {"Retry-After": "9"}, None),
                                   URLError(TimeoutError()), response]
            self.assertEqual(history._fetch("fixture", digest), content)
            self.assertEqual(wait.call_args_list, [call(9), call(6)])
            self.assertEqual(request.call_args_list, [call(url, timeout=12)] * 3)
            response.read.assert_called_once_with(4097)
            build.assert_called_once_with(history._NoRedirect)

    def test_only_short_unambiguous_delays_are_accepted(self):
        for value in ("11", "999999999", "-1", "", "2.5", "Sun, 01 Jan 2034 03:17:00 GMT"):
            with self.subTest(value=value), patch.object(history.time, "sleep") as wait, \
                    patch.object(history.urllib.request, "build_opener") as build:
                request = build.return_value.open
                request.side_effect = HTTPError(history.ARCHIVE, 503, "", {"Retry-After": value}, None)
                self.assertIsNone(history._fetch("fixture", "0" * 64))
                request.assert_called_once()
                wait.assert_not_called()

    def test_a_bad_response_after_an_outage_is_final(self):
        with patch.object(history.time, "sleep") as wait, \
                patch.object(history.urllib.request, "build_opener") as build:
            request = build.return_value.open
            response = MagicMock()
            response.__enter__.return_value = response
            response.status = 200
            response.geturl.return_value = history.ARCHIVE + "fixture"
            response.read.return_value = b"changed"
            request.side_effect = [HTTPError(history.ARCHIVE, 502, "", {}, None), response]
            with self.assertRaisesRegex(ValueError, "digest"):
                history._fetch("fixture", "0" * 64)
            self.assertEqual(request.call_count, 2)
            wait.assert_called_once_with(2)

    def test_fetch_is_bounded_and_rejects_misdirection_and_digest_changes(self):
        path, digest = history.ISSUERS["digicert"].lists[0]
        with patch.object(history.urllib.request, "build_opener") as build:
            response = build.return_value.open.return_value.__enter__.return_value
            response.status = 200
            response.geturl.return_value = history.ARCHIVE + path
            response.read.return_value = b"wrong bytes"
            with self.assertRaisesRegex(ValueError, "digest"):
                history._fetch(path, digest)
            build.assert_called_once_with(history._NoRedirect)
            build.return_value.open.assert_called_once_with(history.ARCHIVE + path, timeout=12)
            response.read.assert_called_once_with(4097)
            response.geturl.return_value = "https://example.invalid/"
            with self.assertRaisesRegex(ValueError, "response"):
                history._fetch(path, digest)
            response.read.assert_called_once()

    def test_negative_control_requires_exact_rejection_and_failure_status(self):
        with patch.object(subprocess, "run") as run:
            for code, output in [(0, b"crl signature failure"), (1, b"other"), (-1, b"other")]:
                run.return_value = subprocess.CompletedProcess([], code, b"", output)
                with self.subTest(code=code), self.assertRaises(ValueError):
                    history._openssl("verify", reject=b"crl signature failure")
            run.return_value = subprocess.CompletedProcess([], 1, b"", b"CRL signature failure")
            history._openssl("verify", reject=b"crl signature failure")

    def test_success_exit_alone_is_insufficient_for_crl_signature(self):
        result = subprocess.CompletedProcess([], 0, b"", b"verify failure")
        with patch.object(subprocess, "run", return_value=result), self.assertRaises(ValueError):
            history._openssl("crl", "-verify")
