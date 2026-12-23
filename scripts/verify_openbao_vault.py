#!/usr/bin/env python3
"""Isolated real KV v2 acceptance, with TLS, separate ACLs and disk restart.

Only the official pinned Linux amd64 archive is accepted. The script creates
its own private state, CA, init/unseal keys and workload tokens. It never uses
a configured existing OpenBao server or token; no real data leaves this host.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.request

ARCHIVE_SHA = "07da74902ea02b35acf06dd5e446e02fd8dd982f82ca06a0ae6c4e27a38d0cd4"
TENANT_A = "fixture-tenant-a".encode().hex()
TENANT_B = "fixture-tenant-b".encode().hex()
RUN_A = "fixture-run-a".encode().hex()
RUN_B = "fixture-run-b".encode().hex()
KEY_A = "runtime-keys/data/keys/" + TENANT_A
KEY_B = "runtime-keys/data/keys/" + TENANT_B
RECORD_PREFIX = "runtime-records/data/records/" + TENANT_A + "/" + RUN_A + "/"
TOKEN_1 = "1" * 32
TOKEN_3 = "3" * 32
ROOT = Path(__file__).resolve().parents[1]


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Fixture:
    def __init__(self, root, archive):
        self.root = root
        with archive.open("rb") as stream:
            check(hashlib.file_digest(stream, "sha256").hexdigest() == ARCHIVE_SHA,
                  "OpenBao archive SHA256 mismatch")
        self.bin = root / "bao"
        with tarfile.open(archive, "r:gz") as tar:
            member = tar.getmember("bao")
            check(member.isfile() and 0 < member.size < 300 * 1024 * 1024, "unexpected archive layout")
            with tar.extractfile(member) as source, self.bin.open("xb") as dest:
                shutil.copyfileobj(source, dest)
        self.bin.chmod(0o700)
        self.process = None
        self.root_token = None
        self.unseal = None
        self.env = {"PATH": os.environ["PATH"], "HOME": str(root), "TMPDIR": str(root), "TZ": "UTC"}
        self.command([str(self.bin), "version"], check_version=True)
        self.go_env = self.go_cache_environment()
        (root / "data").mkdir(mode=0o700)
        # Private CA and TLS leaf, both valid only for this disposable test.
        self.command(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                      "-subj", "/CN=Disposable Runtime Vault CA",
                      "-addext", "basicConstraints=critical,CA:TRUE",
                      "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                      "-keyout", str(root / "ca.key"), "-out", str(root / "ca.crt")])
        self.command(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj",
                      "/CN=127.0.0.1", "-keyout", str(root / "server.key"),
                      "-out", str(root / "server.csr")])
        (root / "server.ext").write_text("basicConstraints=critical,CA:FALSE\n"
                                        "subjectAltName=IP:127.0.0.1\n"
                                        "extendedKeyUsage=serverAuth\n"
                                        "keyUsage=critical,digitalSignature,keyEncipherment\n")
        self.command(["openssl", "x509", "-req", "-in", str(root / "server.csr"),
                      "-CA", str(root / "ca.crt"), "-CAkey", str(root / "ca.key"),
                      "-CAcreateserial", "-days", "1", "-extfile", str(root / "server.ext"),
                      "-out", str(root / "server.crt")])
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.origin = f"https://127.0.0.1:{self.port}"
        config = f'''
disable_mlock = true
api_addr = "{self.origin}"
storage "pebbledb" {{
  path = "{root / "data"}"
}}
listener "tcp" {{
  address = "127.0.0.1:{self.port}"
  tls_cert_file = "{root / "server.crt"}"
  tls_key_file = "{root / "server.key"}"
  tls_min_version = "tls12"
}}
'''
        (root / "server.hcl").write_text(config)
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect(),
            urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(root / "ca.crt"))))

    def command(self, args, check_version=False):
        result = subprocess.run(args, env=self.env, stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, timeout=60)
        check(result.returncode == 0, "fixture setup command failed")
        if check_version:
            check("OpenBao v2.7.4 " in result.stdout, "unexpected OpenBao version")
            print(result.stdout.strip(), flush=True)

    def api(self, method, path, *, token=None, body=None, expected=(200,)):
        headers = {"Accept": "application/json", "X-Vault-Request": "true"}
        if token is not None:
            headers["X-Vault-Token"] = token
        data = None if body is None else json.dumps(body).encode()
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.origin + "/v1/" + path, data=data, headers=headers,
                                     method=method)
        try:
            with self.opener.open(req, timeout=5) as response:
                status = response.status
                content = response.read(1 << 20)
        except urllib.error.HTTPError as exc:
            status = exc.code
            content = b""
            exc.close()
        check(status in expected, f"unexpected fixture API status {status} for {method}")
        return json.loads(content) if content else None

    def start(self, restarted=False):
        self.log = (self.root / ("restart.log" if restarted else "start.log")).open("wb")
        self.process = subprocess.Popen([str(self.bin), "server", "-config=" + str(self.root / "server.hcl")],
                                        env=self.env, stdin=subprocess.DEVNULL, stdout=self.log,
                                        stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            check(self.process.poll() is None, "disposable OpenBao exited before health")
            try:
                self.api("GET", "sys/health", expected=(200, 501, 503))
                return
            except (OSError, urllib.error.URLError):
                time.sleep(0.25)
        raise RuntimeError("disposable OpenBao HTTPS health timed out")

    def stop(self):
        if self.process is not None:
            self.process.terminate()
            try:
                self.process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=10)
            self.process = None
        if getattr(self, "log", None):
            self.log.close()

    def initialize(self):
        init = self.api("PUT", "sys/init", body={"secret_shares": 1, "secret_threshold": 1})
        self.root_token = init["root_token"]
        self.unseal = init["keys_base64"][0]
        self.unseal_server()
        for mount in ("runtime-keys", "runtime-records"):
            self.admin("POST", "sys/mounts/" + mount, {"type": "kv", "options": {"version": "2"}}, (204,))
            self.admin("POST", mount + "/config", {"cas_required": True, "max_versions": 5}, (204,))
        self.admin("POST", KEY_A, {"options": {"cas": 0}, "data": {"key": self.key()}})
        self.admin("POST", KEY_B, {"options": {"cas": 0}, "data": {"key": self.key()}})
        self.add_policy("runtime-key-reader", f'path "{KEY_A}" {{ capabilities = ["read"] }}')
        self.add_policy("runtime-record-writer",
                        f'path "runtime-records/data/records/{TENANT_A}/*" {{ capabilities = ["create", "read"] }}')
        self.tokens = {
            "KEY_TOKEN": self.issue_token("runtime-key-reader"),
            "RECORD_TOKEN": self.issue_token("runtime-record-writer"),
            "REVOKED_TOKEN": self.issue_token("runtime-record-writer"),
        }
        for key, token in self.tokens.items():
            (self.root / key).write_text(token)
        self.admin("POST", "auth/token/revoke", {"token": self.tokens["REVOKED_TOKEN"]}, (204,))

    def unseal_server(self):
        result = self.api("PUT", "sys/unseal", body={"key": self.unseal})
        check(result["sealed"] is False, "disposable OpenBao still sealed")
        self.api("GET", "sys/health")

    def admin(self, method, path, body=None, expected=(200,)):
        return self.api(method, path, token=self.root_token, body=body, expected=expected)

    @staticmethod
    def key():
        return base64.b64encode(os.urandom(32)).decode("ascii")

    def add_policy(self, name, policy):
        self.admin("PUT", "sys/policies/acl/" + name, {"policy": policy}, (204,))

    def issue_token(self, policy):
        result = self.admin("POST", "auth/token/create",
                            {"policies": [policy], "no_default_policy": True,
                             "ttl": "20m", "renewable": False})
        return result["auth"]["client_token"]

    def go_cache_environment(self):
        # Resolve the caller's normal Go cache paths before switching HOME
        # to the disposable directory, including CI where cache env variables
        # are usually unset. Do not read persistent go env config or inherit
        # unrelated service credentials.
        env = dict(self.env)
        env["HOME"] = str(Path.home())
        for k in ("GOCACHE", "GOMODCACHE", "GOTMPDIR", "GOPATH", "GOROOT"):
            if k in os.environ:
                env[k] = os.environ[k]
        env.update(GOTOOLCHAIN="local", GOWORK="off", GOENV="off")
        result = subprocess.run(["go", "env", "-json", "GOCACHE", "GOMODCACHE", "GOTMPDIR", "GOPATH", "GOROOT"],
                                cwd=ROOT, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, timeout=30)
        check(result.returncode == 0, "cannot resolve Go tool/cache paths")
        paths = json.loads(result.stdout)
        check(paths.get("GOCACHE") and paths.get("GOMODCACHE"), "Go cache unavailable")
        return {k: value for k, value in paths.items() if value}

    def go_stage(self, stage, marker):
        # Preserve only Go tool configuration. Never inherit a deployment
        # VAULT/BAO/Runtime token, network proxy, or external service address.
        env = {**self.env, **self.go_env, "GOTOOLCHAIN": "local", "GOWORK": "off", "GOENV": "off"}
        # With dependencies not yet cached, the repository's normal Go module
        # policy applies before invoking this fixture; do not inherit proxy credentials.
        env["RUNTIME_OPENBAO_TEST_STAGE"] = stage
        env["RUNTIME_OPENBAO_TEST_ORIGIN"] = self.origin
        env["RUNTIME_OPENBAO_TEST_CA"] = str(self.root / "ca.crt")
        for key in self.tokens:
            env["RUNTIME_OPENBAO_TEST_" + key] = str(self.root / key)
        result = subprocess.run(
            ["go", "test", "-race", "-count=1", "-v", "-run", "^TestOpenBaoKV2Real$",
             "./internal/dataprotection"], cwd=ROOT, env=env, stdin=subprocess.DEVNULL, capture_output=True,
            text=True, timeout=180)
        # Only the named test's safe marker and actual test status are exposed.
        for line in result.stdout.splitlines():
            if marker in line or line.startswith(("=== RUN", "--- PASS:", "PASS", "ok ", "FAIL", "--- FAIL:")):
                print(line, flush=True)
        if result.returncode != 0:
            # These Go test cases deliberately emit only redacted diagnostics.
            print(result.stdout, flush=True)
            raise RuntimeError(f"OpenBao stage {stage} failed")
        check(marker in result.stdout and "--- PASS: TestOpenBaoKV2Real" in result.stdout, "missing live acceptance marker")

    def verify_record(self, path, expected_key, expected_plaintext):
        result = self.admin("GET", path)["data"]
        fields = result["data"]
        check(set(fields) == {"data_type", "key_id", "nonce", "ciphertext", "expires_at"}, "unexpected stored fields")
        check(fields["data_type"] == "EMAIL" and fields["key_id"] == expected_key, "wrong record metadata")
        ciphertext = base64.b64decode(fields["ciphertext"], validate=True)
        check(len(base64.b64decode(fields["nonce"], validate=True)) == 12 and
              len(ciphertext) == len(expected_plaintext) + 16, "malformed ciphertext/authenticated tag")
        check(result["metadata"]["version"] == 1 and expected_plaintext not in ciphertext and
              expected_plaintext.decode() not in json.dumps(fields), "record not create-only or leaked plaintext")
        return fields

    def run(self):
        self.start()
        self.initialize()
        self.go_stage("initial", "OPENBAO_INITIAL_PASS")
        record1 = self.verify_record(RECORD_PREFIX + TOKEN_1, "kv2-v1", b"opaque-fixture-alice@example.test")
        self.admin("POST", RECORD_PREFIX + TOKEN_1, {"options": {"cas": 0}, "data": record1}, (400,))
        self.api("POST", RECORD_PREFIX + TOKEN_1, token=self.tokens["RECORD_TOKEN"],
                 body={"options": {"cas": 1}, "data": record1}, expected=(403,))
        self.api("DELETE", RECORD_PREFIX + TOKEN_1, token=self.tokens["RECORD_TOKEN"], expected=(403,))
        self.api("GET", "runtime-records/metadata/records/" + TENANT_A,
                 token=self.tokens["RECORD_TOKEN"], expected=(403,))
        self.api("GET", KEY_A, token=self.tokens["RECORD_TOKEN"], expected=(403,))
        self.api("GET", KEY_B, token=self.tokens["KEY_TOKEN"], expected=(403,))
        print("OPENBAO_ACTUAL_ACL_PASS: update/delete/metadata/key/cross-tenant rejected", flush=True)
        self.admin("POST", KEY_A, {"options": {"cas": 1}, "data": {"key": self.key()}})
        self.admin("POST", "runtime-records/data/records/" + TENANT_A + "/" + RUN_B + "/" + TOKEN_1,
                   {"options": {"cas": 0}, "data": record1})
        self.stop()
        self.start(restarted=True)
        self.unseal_server()
        self.go_stage("after-restart", "OPENBAO_RESTART_PASS")
        record3 = self.verify_record(RECORD_PREFIX + TOKEN_3, "kv2-v2", b"opaque-fixture-bob@example.test")
        self.admin("POST", RECORD_PREFIX + TOKEN_3, {"options": {"cas": 1}, "data": record3})
        self.admin("POST", "runtime-keys/destroy/keys/" + TENANT_A, {"versions": [1]}, (204,))
        self.go_stage("tampered", "OPENBAO_TAMPER_PASS")
        self.stop()
        self.go_stage("outage", "OPENBAO_OUTAGE_PASS")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="runtime-openbao-", dir="/tmp") as directory:
        fixture = Fixture(Path(directory), args.archive.resolve())
        try:
            fixture.run()
        finally:
            fixture.stop()
    print("RUNTIME_OPENBAO_KV2_REAL_PASS: actual TLS service, restricted ACLs, persisted records and key rotation, restart, tamper, outage", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, urllib.error.URLError, ValueError, KeyError) as exc:
        # No server response bodies, tokens or unseal keys are logged.
        raise SystemExit(f"disposable OpenBao acceptance failed: {exc}") from None
