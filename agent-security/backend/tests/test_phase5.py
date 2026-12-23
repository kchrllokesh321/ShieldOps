"""Phase 5 dashboard reads, policy dry-run, and observation-only mode."""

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
BASE = os.environ.get("PHASE5_BASE", "http://127.0.0.1:43150")
ADMIN = os.environ.get("SHIELDOPS_ADMIN_TOKEN", "phase5-admin")


def run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(AGENT), *args],
        check=False,
        capture_output=True,
        text=True,
    )


class Phase5Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.work = Path(tempfile.mkdtemp(prefix="shieldops-phase5-"))
        cls.trust = cls.work / "trust"
        cls.db = cls.work / "queue.db"
        cls.policy = cls.work / "policy.yaml"
        shutil.copy(POLICY, cls.policy)
        if run(["trust", "init", "--trust-dir", str(cls.trust)]).returncode != 0:
            raise RuntimeError("trust init failed")
        signed = run(
            ["trust", "sign-policy", "--policy", str(cls.policy), "--trust-dir", str(cls.trust)]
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
                "--target-os",
                "linux",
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
            [sys.executable, "-m", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", "43150"],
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
        cls.client = httpx.Client(base_url=BASE, timeout=20)
        admin = {"Authorization": f"Bearer {ADMIN}"}
        published = cls.client.put("/v1/policy", headers=admin, content=cls.policy.read_text())
        if published.status_code != 200:
            raise RuntimeError(published.text)
        token = cls.client.post("/v1/enrollment-tokens", headers=admin).json()["token"]
        enrolled = run(
            ["backend", "enroll", "--url", BASE, "--token", token, "--trust-dir", str(cls.trust)]
        )
        if enrolled.returncode != 0:
            raise RuntimeError(enrolled.stderr)
        uploaded = run(
            ["backend", "upload", "--url", BASE, "--db", str(cls.db), "--trust-dir", str(cls.trust)]
        )
        if uploaded.returncode != 0:
            raise RuntimeError(uploaded.stderr)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.client.close()
        cls.server.terminate()
        cls.server.wait(timeout=5)
        shutil.rmtree(cls.work, ignore_errors=True)

    def admin(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {ADMIN}"}

    def test_devices_agents_events_and_audit(self) -> None:
        devices = self.client.get("/v1/devices", headers=self.admin())
        self.assertEqual(devices.status_code, 200, devices.text)
        device = devices.json()["devices"][0]
        self.assertEqual(device["mode"], "observe")
        self.assertEqual(device["enforcement"], "unavailable")
        self.assertEqual(device["capabilities"]["enforcement"], "unavailable")
        self.assertEqual(device["chain_status"], "verified")

        detail = self.client.get(f"/v1/devices/{device['device_id']}", headers=self.admin())
        self.assertEqual(detail.status_code, 200, detail.text)
        self.assertGreater(len(detail.json()["timeline"]), 0)

        agents = self.client.get("/v1/agents", headers=self.admin())
        self.assertEqual(agents.status_code, 200, agents.text)
        catalog_ids = {item["id"] for item in agents.json()["catalog"]}
        self.assertIn("claude-code", catalog_ids)
        self.assertTrue(any(item["agent_id"] == "claude-code" for item in agents.json()["instances"]))

        filtered = self.client.get(
            "/v1/events",
            headers=self.admin(),
            params={"agent": "claude-code", "kind": "file.read"},
        )
        self.assertEqual(filtered.status_code, 200, filtered.text)
        self.assertGreater(len(filtered.json()["events"]), 0)
        for row in filtered.json()["events"]:
            self.assertEqual(row["event"]["kind"], "file.read")

        audit = self.client.get("/v1/audit", headers=self.admin())
        self.assertEqual(audit.status_code, 200, audit.text)
        self.assertEqual(audit.json()["devices"][0]["chain_status"], "verified")
        exported = self.client.get("/v1/audit/export", headers=self.admin())
        self.assertEqual(exported.status_code, 200, exported.text)

    def test_policy_dry_run_and_enforcement_stays_unavailable(self) -> None:
        draft = POLICY.read_text()
        valid = self.client.post(
            "/v1/policies/validate",
            headers=self.admin(),
            json={"policy": draft, "target_os": "linux"},
        )
        self.assertEqual(valid.status_code, 200, valid.text)
        self.assertFalse(valid.json()["published"])

        dry = self.client.post(
            "/v1/policies/dry-run",
            headers=self.admin(),
            json={"policy": draft, "target_os": "linux"},
        )
        self.assertEqual(dry.status_code, 200, dry.text)
        body = dry.json()
        self.assertFalse(body["blocked"])
        self.assertFalse(body["executed"])
        self.assertEqual(body["enforcement"], "unavailable")
        self.assertGreater(body["events"], 0)
        self.assertGreater(len(body["decisions"]), 0)
        self.assertTrue(any(item["outcome"] != "allowed" for item in body["decisions"]))

        unsigned = self.client.put("/v1/policy", headers=self.admin(), content=draft)
        self.assertEqual(unsigned.status_code, 400, unsigned.text)

        refused = self.client.post(
            "/v1/mode", headers=self.admin(), json={"mode": "enforce"}
        )
        self.assertEqual(refused.status_code, 409, refused.text)

        command = self.client.post(
            "/v1/policies/dry-run",
            headers=self.admin(),
            json={"policy": draft, "command": "touch /tmp/shieldops-phase5"},
        )
        self.assertEqual(command.status_code, 400, command.text)
        self.assertFalse(Path("/tmp/shieldops-phase5").exists())

        policies = self.client.get("/v1/policies", headers=self.admin())
        self.assertEqual(policies.status_code, 200, policies.text)
        self.assertFalse(policies.json()["signed_by_backend"])
        self.assertGreaterEqual(len(policies.json()["history"]), 1)


if __name__ == "__main__":
    unittest.main()
