"""Offline checks for the official client and the scope of its RPC adapter."""

from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import gx_public_ots as ots


def query(method, *params):
    return {"id": 1, "version": "1.1", "method": method, "params": list(params)}


class PublicReadTests(unittest.TestCase):
    def setUp(self):
        self.header = bytes(range(80))
        self.block = sha256(sha256(self.header).digest()).digest()[::-1].hex()
        self.reads = ots.Reads({42: self.block})

    def test_scoped_reads_match_the_header(self):
        with patch.object(ots, "public_read", side_effect=[
                (b"a", 50), (b"b", self.block), (b"c", self.header.hex())]) as provider:
            self.assertEqual(self.reads.forward(query("getblockcount")), b"a")
            self.assertEqual(self.reads.forward(query("getblockhash", 42)), b"b")
            header = query("getblockheader", self.block, False)
            self.assertEqual(self.reads.forward(header), b"c")
            self.assertEqual(self.reads.height, 42)
            with self.assertRaises(ValueError):
                self.reads.forward(header)
            self.assertEqual(provider.call_count, 3)

    def test_reject_out_of_scope_before_read(self):
        with patch.object(ots, "public_read") as provider:
            for step, request in (
                    (0, query("getblockchaininfo")),
                    (0, dict(query("getblockcount"), extra=True)),
                    (0, query("getblockcount", 1)),
                    (1, query("getblockhash", 43)),
                    (2, query("getblockheader", self.block, True)),
                    (2, query("getblockheader", "0" * 64, False))):
                self.reads.step, self.reads.height = step, 42
                with self.subTest(step=step), self.assertRaises(ValueError):
                    self.reads.forward(request)
            provider.assert_not_called()

    def test_reject_short_chain_wrong_hash_and_changed_header(self):
        for step, request, response in (
                (0, query("getblockcount"), 41),
                (1, query("getblockhash", 42), "0" * 64),
                (2, query("getblockheader", self.block, False), "00" * 80)):
            self.reads.step, self.reads.height = step, 42
            with self.subTest(step=step), self.assertRaises(ValueError), \
                    patch.object(ots, "public_read", return_value=(b"", response)):
                self.reads.forward(request)


class PublicClientTests(unittest.TestCase):
    def test_missing_or_relative_client_stays_open(self):
        with patch.dict("os.environ", GX_OTS_CLI="ots"):
            self.assertFalse(ots.verify_client(Path("."), {}))

    def test_changed_input_stops_before_adapter(self):
        evidence = {"inputs": {"target": {"sha256": "0" * 64}}, "bitcoin_attestations": [
            {"height": height, "expected_block_hash": "1" * 64, "status": "PASS"}
            for height in (936149, 936209, 936272)]}
        with tempfile.TemporaryDirectory() as directory, \
                patch.dict("os.environ", GX_OTS_CLI=sys.executable), patch.object(ots, "adapter") as server:
            (Path(directory) / ots.TARGET).write_bytes(b"changed")
            with self.assertRaises(ValueError):
                ots.verify_client(Path(directory), evidence)
            server.assert_not_called()

    def run_client(self, *, changed_exit=1, height=42, steps=3, error=None):
        reads = ots.Reads({42: "1" * 64})

        def simulate(args, **kwargs):
            if "--version" in args:
                return subprocess.CompletedProcess(args, 0, b"v0.8.0")
            if "changed" in args:
                return subprocess.CompletedProcess(args, changed_exit, b"File does not match original!")
            reads.step, reads.height, reads.failure = steps, 42, error
            output = f"Success! Bitcoin block {height} attests existence".encode()
            return subprocess.CompletedProcess(args, 0, output)

        with patch.object(subprocess, "run", side_effect=simulate):
            return ots.check_cli("ots", Path("."), reads)

    def test_requires_rejected_control_rpc_reads_and_matching_success(self):
        self.assertTrue(self.run_client())
        for wrong in ({"changed_exit": 0}, {"height": 43}, {"steps": 0}, {"error": ValueError()}):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                self.run_client(**wrong)

    def test_network_failure_stays_open(self):
        self.assertFalse(self.run_client(error=TimeoutError()))
