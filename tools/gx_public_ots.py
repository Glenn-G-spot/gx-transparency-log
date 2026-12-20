"""Official OTS client check using public Bitcoin reads, never a personal node."""

import base64
from hashlib import sha256
import hmac
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import threading
import urllib.request


TARGET = "GX_MERKLE_ROOT_20260211T192351Z.txt"
PROVIDER = "https://bitcoin-rpc.publicnode.com/"


def require(condition):
    if not condition:
        raise ValueError("Public OTS verification mismatch")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def public_read(query):
    request = urllib.request.Request(PROVIDER, data=json.dumps(query).encode(),
                                     headers={"Content-Type": "application/json"})
    with urllib.request.build_opener(NoRedirect).open(request, timeout=12) as response:
        require(response.status == 200 and response.geturl() == PROVIDER)
        raw = response.read(2049)
    require(len(raw) <= 2048)
    result = json.loads(raw)
    require(isinstance(result, dict))
    if result.get("error") is not None:
        raise OSError("Public RPC unavailable")
    require(type(result.get("id")) is int and result["id"] == query["id"] and "result" in result)
    return raw, result["result"]


class Reads:
    """Only allow the three reads made by the pinned client, in order."""

    def __init__(self, blocks):
        self.blocks = blocks
        self.step = 0
        self.height = None
        self.failure = None

    def forward(self, query):
        require(isinstance(query, dict) and set(query) == {"method", "params", "id", "version"})
        require(query["version"] == "1.1" and type(query["id"]) is int)
        method, params = query["method"], query["params"]
        require(type(params) is list)
        if self.step == 0:
            require(method == "getblockcount" and not params)
            raw, count = public_read(query)
            require(type(count) is int and count >= max(self.blocks))
        elif self.step == 1:
            require(method == "getblockhash" and len(params) == 1 and type(params[0]) is int
                    and params[0] in self.blocks)
            self.height = params[0]
            raw, block = public_read(query)
            require(block == self.blocks[self.height])
        else:
            block = self.blocks[self.height]
            require(self.step == 2 and method == "getblockheader" and len(params) == 2
                    and params[0] == block and params[1] is False)
            raw, header = public_read(query)
            require(isinstance(header, str) and re.fullmatch("[0-9a-f]{160}", header))
            require(sha256(sha256(bytes.fromhex(header)).digest()).digest()[::-1].hex() == block)
        self.step += 1
        return raw


def adapter(reads, password):
    # python-bitcoinlib only accepts HTTP. Keep the credential and listener local.
    auth = "Basic " + base64.b64encode(f"local:{password}".encode()).decode()

    class Endpoint(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            if self.path != "/" or not hmac.compare_digest(self.headers.get("Authorization", ""), auth):
                self.send_error(403)
                return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                require(0 < size <= 512 and reads.failure is None)
                raw = reads.forward(json.loads(self.rfile.read(size)))
            except (OSError, HTTPException, ValueError, TypeError, AttributeError) as error:
                reads.failure = error
                self.send_error(502)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    Endpoint.timeout = 5
    return HTTPServer(("127.0.0.1", 0), Endpoint)


def check_cli(cli, home, reads):
    # Keep proxy and CA settings. Exclude user configuration and CI tokens.
    env = {k: v for k, v in os.environ.items()
           if k.lower() in {"http_proxy", "https_proxy", "no_proxy", "ssl_cert_file", "ssl_cert_dir"}}
    env.update(HOME=str(home), PATH=os.defpath, PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1")

    def run(*args):
        return subprocess.run([cli, *args], cwd=home, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=90)

    version = run("--version")
    if version.returncode:
        return False
    require(version.stdout.strip() == b"v0.8.0")
    wrong = run("--no-cache", "verify", "-f", "changed", "target.ots")
    require(wrong.returncode == 1 and b"File does not match original!" in wrong.stdout
            and reads.step == 0 and reads.failure is None)
    good = run("--no-cache", "verify", "target.ots")
    if reads.failure is not None:
        if isinstance(reads.failure, (OSError, HTTPException)):
            return False
        raise ValueError("Invalid public RPC response") from None
    require(b"Bitcoin verification failed" not in good.stdout)
    if good.returncode and not reads.step:
        # The calendars may be unavailable even after a successful initial audit.
        require(b"does not match" not in good.stdout and b"Invalid timestamp" not in good.stdout)
        return False
    require(good.returncode == 0 and reads.step == 3 and
            f"Success! Bitcoin block {reads.height} attests existence".encode() in good.stdout)
    return True


def verify_client(repo: Path, evidence: dict) -> bool:
    """Check one attestation against a third provider after the public audit."""
    cli = Path(os.environ.get("GX_OTS_CLI", ""))
    if not cli.is_absolute() or not cli.is_file() or not os.access(cli, os.X_OK):
        return False
    rows = evidence["bitcoin_attestations"]
    blocks = {r["height"]: r["expected_block_hash"] for r in rows if r["status"] == "PASS"}
    require(len(rows) == 3 and set(blocks) == {936149, 936209, 936272})
    require(all(isinstance(block, str) and re.fullmatch("[0-9a-f]{64}", block)
                for block in blocks.values()))
    reads = Reads(blocks)
    password = secrets.token_urlsafe(27)
    with tempfile.TemporaryDirectory(prefix="gx-ots-") as directory:
        home = Path(directory)
        for key, suffix in (("target", ""), ("proof", ".ots")):
            data = (repo / (TARGET + suffix)).read_bytes()
            require(sha256(data).hexdigest() == evidence["inputs"][key]["sha256"])
            (home / ("target" + suffix)).write_bytes(data)
        (home / "changed").write_bytes((home / "target").read_bytes() + b"\n")
        with adapter(reads, password) as server:
            config = home / ".bitcoin" / "bitcoin.conf"
            config.parent.mkdir(mode=0o700)
            config.write_text(f"rpcconnect=127.0.0.1\nrpcport={server.server_port}\n"
                              f"rpcuser=local\nrpcpassword={password}\n")
            config.chmod(0o600)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                return check_cli(cli, home, reads)
            except (subprocess.TimeoutExpired, FileNotFoundError):
                return False
            finally:
                server.shutdown()
                worker.join()
