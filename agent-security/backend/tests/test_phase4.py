"""Phase 4 enrollment, policy, upload, and chain-head checks."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
AGENT = ROOT / "daemon" / "target" / "debug" / "shieldops-agent"
POLICY = ROOT / "policies" / "examples" / "protect-secrets.yaml"
SAMPLE = ROOT / "policies" / "samples" / "claude-session.jsonl"
BASE = os.environ.get("PHASE4_BASE", "http://127.0.0.1:43149")
ADMIN = os.environ.get("SHIELDOPS_ADMIN_TOKEN", "phase4-admin")


def run(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(AGENT), *args],
        cwd=cwd,
        check=False,
        capture_output=True,
        text=True,
    )


class Phase4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.work = Path(tempfile.mkdtemp(prefix="shieldops-phase4-"))
        cls.trust = cls.work / "trust"
        cls.db = cls.work / "queue.db"
        cls.policy = cls.work / "policy.yaml"
        shutil.copy(POLICY, cls.policy)
        init = run(["trust", "init", "--trust-dir", str(cls.trust)])
        if init.returncode != 0:
            raise RuntimeError(init.stderr)
        signed = run(
            [
                "trust",
                "sign-policy",
                "--policy",
                str(cls.policy),
                "--trust-dir",
                str(cls.trust),
            ]
        )
        if signed.returncode != 0:
            raise RuntimeError(signed.stderr)
        recorded = run(
            [
                "policy",
                "evaluate",
                "--policy",
                str(POLICY),
                "--events",
                str(SAMPLE),
                "--db",
                str(cls.db),
            ]
        )
        if recorded.returncode != 0:
            raise RuntimeError(recorded.stderr)
        env = os.environ.copy()
        env.update(
            {
                "SHIELDOPS_ADMIN_TOKEN": ADMIN,
                "SHIELDOPS_POLICY_PUB": (cls.trust / "policy.pub").read_text().strip(),
                "SHIELDOPS_POLICY_KEY_ID": (cls.trust / "policy.key-id").read_text().strip(),
                "SHIELDOPS_AGENT_BIN": str(AGENT),
                "SHIELDOPS_BACKEND_DB": str(cls.work / "backend.db"),
            }
        )
        cls.server = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "app:app",
                "--host",
                "127.0.0.1",
                "--port",
                "43149",
            ],
            cwd=Path(__file__).resolve().parents[1],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.time() + 20
        while time.time() < deadline:
            if cls.server.poll() is not None:
                err = cls.server.stderr.read() if cls.server.stderr else ""
                raise RuntimeError(f"backend exited: {err}")
            try:
                if httpx.get(f"{BASE}/v1/status", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.2)
        else:
            raise RuntimeError("backend did not start")
        cls.client = httpx.Client(base_url=BASE, timeout=10)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.client.close()
        cls.server.terminate()
        cls.server.wait(timeout=5)
        shutil.rmtree(cls.work, ignore_errors=True)

    def admin(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {ADMIN}"}

    def test_unsigned_and_wrong_key_policies_are_rejected(self) -> None:
        unsigned = POLICY.read_text()
        response = self.client.put("/v1/policy", headers=self.admin(), content=unsigned)
        self.assertEqual(response.status_code, 400, response.text)

        other = self.work / "other-trust"
        other_policy = self.work / "other-policy.yaml"
        shutil.copy(POLICY, other_policy)
        self.assertEqual(run(["trust", "init", "--trust-dir", str(other)]).returncode, 0)
        self.assertEqual(
            run(
                [
                    "trust",
                    "sign-policy",
                    "--policy",
                    str(other_policy),
                    "--trust-dir",
                    str(other),
                ]
            ).returncode,
            0,
        )
        wrong = self.client.put(
            "/v1/policy", headers=self.admin(), content=other_policy.read_text()
        )
        self.assertEqual(wrong.status_code, 400, wrong.text)

    def test_enroll_publish_pull_upload_and_reject_forgery(self) -> None:
        published = self.client.put(
            "/v1/policy", headers=self.admin(), content=self.policy.read_text()
        )
        self.assertEqual(published.status_code, 200, published.text)

        token_response = self.client.post("/v1/enrollment-tokens", headers=self.admin())
        self.assertEqual(token_response.status_code, 200, token_response.text)
        token = token_response.json()["token"]

        enrolled = run(
            [
                "backend",
                "enroll",
                "--url",
                BASE,
                "--token",
                token,
                "--trust-dir",
                str(self.trust),
            ]
        )
        self.assertEqual(enrolled.returncode, 0, enrolled.stderr)

        reused = run(
            [
                "backend",
                "enroll",
                "--url",
                BASE,
                "--token",
                token,
                "--trust-dir",
                str(self.trust),
            ]
        )
        self.assertNotEqual(reused.returncode, 0)

        pulled = self.work / "pulled.yaml"
        pull_db = self.work / "pull.db"
        pull = run(
            [
                "backend",
                "pull-policy",
                "--url",
                BASE,
                "--policy",
                str(pulled),
                "--db",
                str(pull_db),
                "--trust-dir",
                str(self.trust),
            ]
        )
        self.assertEqual(pull.returncode, 0, pull.stderr)
        self.assertTrue(pulled.exists())

        uploaded = run(
            [
                "backend",
                "upload",
                "--url",
                BASE,
                "--db",
                str(self.db),
                "--trust-dir",
                str(self.trust),
            ]
        )
        self.assertEqual(uploaded.returncode, 0, uploaded.stderr)

        listed = self.client.get("/v1/events", headers=self.admin())
        self.assertEqual(listed.status_code, 200, listed.text)
        events = listed.json()["events"]
        self.assertGreater(len(events), 0)
        self.assertEqual(listed.json()["enforcement"], "unavailable")

        forged = self.client.post(
            "/v1/events",
            headers={
                "x-shieldops-device": "dev-missing",
                "x-shieldops-seq": "99",
                "x-shieldops-signature": "00" * 64,
            },
            content=json.dumps({"device_id": "dev-missing", "seq": 99, "events": []}),
        )
        self.assertEqual(forged.status_code, 401, forged.text)

        command = self.client.post("/v1/command", json={"command": "touch /tmp/shieldops-phase4"})
        self.assertEqual(command.status_code, 400, command.text)
        self.assertFalse(command.json()["executed"])
        self.assertFalse(Path("/tmp/shieldops-phase4").exists())

        newer = self.work / "policy-v2.yaml"
        newer.write_text(self.policy.read_text().replace("\nversion: 1\n", "\nversion: 2\n", 1))
        resigned = run(
            [
                "trust",
                "sign-policy",
                "--policy",
                str(newer),
                "--trust-dir",
                str(self.trust),
            ]
        )
        self.assertEqual(resigned.returncode, 0, resigned.stderr)
        published_v2 = self.client.put(
            "/v1/policy", headers=self.admin(), content=newer.read_text()
        )
        self.assertEqual(published_v2.status_code, 200, published_v2.text)
        rollback = self.client.put(
            "/v1/policy", headers=self.admin(), content=self.policy.read_text()
        )
        self.assertEqual(rollback.status_code, 409, rollback.text)

        bad_head = self.client.post(
            "/v1/chain-head",
            headers={
                "x-shieldops-device": "dev-missing",
                "x-shieldops-seq": "1",
                "x-shieldops-signature": "00" * 64,
            },
            content=json.dumps(
                {
                    "device_id": "dev-missing",
                    "records": 1,
                    "head": "00",
                    "signed_at": "2026-12-23T00:00:00Z",
                    "public_key": "00" * 32,
                    "sig": "00" * 64,
                }
            ),
        )
        self.assertEqual(bad_head.status_code, 401, bad_head.text)


if __name__ == "__main__":
    unittest.main()
