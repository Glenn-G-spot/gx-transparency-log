"""Verify the two public GX timestamps against issuer CRLs valid at signing.

An unavailable archive leaves the corresponding claim open. These checks do
not cover later retroactive revocations or the provenance of the requests.
"""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import http.client
from pathlib import Path
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


SOURCE_SHA256 = "843bf361a50dc46f15f97ef276df13806e1639568c482ff6ff3c6b71fb6b9ce7"
STEM = "GX_MERKLE_SUPER_COMBINED_20260211T192351Z.txt"
ARCHIVE = "https://web.archive.org/web/"
# Per-list socket timeout and pause before a possible next attempt. Slow
# replays get more time without scheduling an unbounded series of requests.
ATTEMPTS = ((12, 2), (16, 6), (22, 12), (25, None))
RETRY_WINDOW = 75
MIN_REQUEST = 8


@dataclass(frozen=True)
class Issuer:
    signed_at: int
    response_sha256: str
    root: str
    root_sha256: str
    # Exact replay paths and DER digests, in order from signer to root.
    lists: tuple[tuple[str, str], ...]


ISSUERS = {
    "digicert": Issuer(
        1770875284,
        "6c45b5b6abe2a134876b764a872a435f8392bb3b493b63276578aa38f8656da7",
        "DigiCert_Trusted_Root_G4.pem",
        "552f7bdcf1a7af9e6ce672017f4f12abf77240c78e761ac203d1d9d20ac89988",
        (("20260207073811id_/http://crl3.digicert.com/DigiCertTrustedG4TimeStampingRSA4096SHA2562025CA1.crl",
          "e3a86596685dc1578c502b88fcc6470f9cd60acf0412ce7bfda78134caa3971c"),
         ("20260207073811id_/http://crl3.digicert.com/DigiCertTrustedRootG4.crl",
          "996b5ef08ff258937d89c385cf578c37c759b9b3f1bbcff9cde0aca0090900c4")),
    ),
    "globalsign": Issuer(
        1770875406,
        "10428cf8693e171d75643d900691e48109afd0b6950a4d41c17a0ec1b3830114",
        "GlobalSign_Root_CA_-_R6.pem",
        "2cabeafe37d06ca22aba7391c0033d25982952c453647349763a3ab5ad6ccf69",
        (("20260208180752id_/http://crl.globalsign.com/ca/gstsacasha384g4.crl",
          "dc7b9239b9bae4a1eaa5fc7f8a2363537395d6de9007594f30dea27665fc36be"),
         ("20260208180752id_/http://crl.globalsign.com/root-r6.crl",
          "a1727743a24f14d78e165ccccd3fc4aed6d74a0f86c4895c7aaca2b11c6c12fb")),
    ),
}


def _require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _pinned(data, expected):
    _require(hashlib.sha256(data).hexdigest() == expected, "Unexpected timestamp input digest")
    return data


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def _fetch(path, digest, counts=None):
    """Retry a transient outage of the exact replay only. Never retry bad bytes."""
    url = ARCHIVE + path
    opener = urllib.request.build_opener(_NoRedirect)
    counts = Counter() if counts is None else counts
    deadline = time.monotonic() + RETRY_WINDOW
    for attempt, (timeout, delay) in enumerate(ATTEMPTS):
        remaining = deadline - time.monotonic()
        if remaining < MIN_REQUEST:
            return None
        if attempt:
            counts["retries"] += 1
        try:
            with opener.open(url, timeout=min(timeout, remaining)) as response:
                _require(response.geturl() == url and response.status == 200, "Unexpected CRL response")
                data = _pinned(response.read(4097), digest)
            counts["downloads"] += 1
            return data
        except urllib.error.HTTPError as error:
            counts["http"] += 1
            retry_after = (error.headers or {}).get("Retry-After")
            error.close()
            if delay is None or error.code not in {408, 500, 502, 503, 504}:
                return None
            if retry_after is not None:
                # Defer long or unrecognised waits to a future check.
                value = retry_after.strip()
                if not re.fullmatch(r"[0-9]{1,2}", value) or int(value) > 10:
                    return None
                delay = max(delay, int(value))
        except (OSError, http.client.HTTPException) as error:
            reason = getattr(error, "reason", error)
            counts["timeouts" if isinstance(reason, TimeoutError) else "transport"] += 1
            if delay is None or not isinstance(reason, (TimeoutError, ConnectionError)):
                return None
        if time.monotonic() + delay + MIN_REQUEST > deadline:
            return None
        time.sleep(delay)


def _openssl(*args, data=b"", reject=None):
    result = subprocess.run(
        ["/usr/bin/openssl", *args], input=data, capture_output=True, timeout=12,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "OPENSSL_CONF": "/dev/null"},
    )
    output = result.stdout + result.stderr
    if reject is not None:
        _require(result.returncode > 0 and reject in output.lower(), "Timestamp negative control failed")
    else:
        _require(result.returncode == 0, "OpenSSL timestamp validation failed")
        if args[0] == "crl" and "-verify" in args:
            _require(b"verify OK" in output, "CRL signature not confirmed")
    return result.stdout


def _epoch(field, output):
    match = re.search(rb"^" + field + rb"(.+)$", output, re.MULTILINE)
    _require(match, "Missing timestamp or CRL date")
    when = datetime.strptime(match[1].decode("ascii"), "%b %d %H:%M:%S %Y GMT")
    return when.replace(tzinfo=timezone.utc).timestamp()


def _verify(issuer, token, body, lists, tmp):
    root = tmp / "root.pem"
    der = _openssl("x509", "-in", Path("/etc/ssl/certs") / issuer.root, "-outform", "DER")
    root_pem = _openssl("x509", "-inform", "DER", data=_pinned(der, issuer.root_sha256))
    root.write_bytes(root_pem)

    response = tmp / "response.tsr"
    response.write_bytes(token)
    info = _openssl("ts", "-reply", "-in", response, "-text")
    _require(_epoch(b"Time stamp: ", info) == issuer.signed_at, "Signing time mismatch")
    signed = _openssl("ts", "-reply", "-in", response, "-token_out")
    pem = _openssl("pkcs7", "-inform", "DER", "-print_certs", data=signed)
    certs = re.findall(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\n", pem, re.S)
    _require(len(certs) == 3, "Unexpected timestamp chain")
    leaf, intermediate = tmp / "signer.pem", tmp / "intermediate.pem"
    leaf.write_bytes(certs[0])
    intermediate.write_bytes(certs[1])

    crls = []
    for data, authority in zip(lists, (intermediate, root), strict=True):
        info = _openssl("crl", "-inform", "DER", "-noout", "-lastupdate", "-nextupdate",
                        "-verify", "-CAfile", authority, data=data)
        _require(_epoch(b"lastUpdate=", info) <= issuer.signed_at < _epoch(b"nextUpdate=", info),
                 "CRL did not cover signing time")
        crls.append(_openssl("crl", "-inform", "DER", "-outform", "PEM", data=data))

    options = ["-attime", str(issuer.signed_at), "-crl_check", "-crl_check_all"]
    bundle, source = tmp / "trust.pem", tmp / "source.txt"

    def verify_chain(values, reject=None):
        bundle.write_bytes(b"".join(values))
        return _openssl("verify", "-no-CApath", "-no-CAstore", "-CAfile", root, "-untrusted",
                        intermediate, "-purpose", "timestampsign", "-x509_strict", "-show_chain",
                        *options, "-CRLfile", bundle, leaf, reject=reject)

    def verify_token(content, values, reject=None):
        bundle.write_bytes(root_pem + b"".join(values))
        source.write_bytes(content)
        return _openssl("ts", "-verify", "-in", response, "-data", source, "-CAfile", bundle,
                        *options, reject=reject)

    chain = verify_chain(crls)
    _require(b": OK" in chain and b"depth=2:" in chain, "Incomplete timestamp chain")
    _require(b"Verification: OK" in verify_token(body, crls), "Timestamp not confirmed")
    for i, original in enumerate(lists):
        verify_token(body, [crls[1 - i]], b"unable to get certificate crl")
        altered = original[:-1] + bytes([original[-1] ^ 1])
        invalid = crls.copy()
        invalid[i] = _openssl("crl", "-inform", "DER", "-outform", "PEM", data=altered)
        verify_chain(invalid, b"crl signature failure")
        verify_token(body, invalid, b"crl signature failure")
    verify_token(body[:-1], crls, b"message imprint mismatch")


def verify_history(repo: Path, source: Path, *, report=False) -> set[str]:
    """Return only the IDs with authenticated, complete historical CRL coverage."""
    if not source.is_file():
        return set()
    body = _pinned(source.read_bytes(), SOURCE_SHA256)
    passed = set()
    counts = Counter()
    for label, issuer in ISSUERS.items():
        token = _pinned((repo / f"{STEM}.{label}.tsr").read_bytes(), issuer.response_sha256)
        lists = [_fetch(path, digest, counts) for path, digest in issuer.lists]
        if None in lists:
            continue
        with tempfile.TemporaryDirectory(prefix="gx-crl-") as directory:
            _verify(issuer, token, body, lists, Path(directory))
        passed.add(f"rfc3161:{label}:archived_revocation")
    if report:
        # Fixed count labels only. Never include remote strings or payloads.
        print(f"Archive downloads {counts['downloads']}/4 · Retries {counts['retries']} · "
              f"HTTP errors {counts['http']} · Timeouts {counts['timeouts']} · "
              f"Other transport errors {counts['transport']}")
    return passed
