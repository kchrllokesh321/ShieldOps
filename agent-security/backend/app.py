"""ShieldOps agent-security backend.

The backend stores signed policy bundles and verifies device signatures. It
does not hold the policy private key, and it has no route that runs a command
on a device. The endpoint still verifies a pulled policy against its pinned
key before installing it.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import subprocess
import tempfile
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse

COMMAND_KEYS = {
    "command",
    "cmd",
    "exec",
    "shell",
    "script",
    "run",
    "argv",
    "powershell",
    "bash",
    "spawn",
}

DB_PATH = Path(os.environ.get("SHIELDOPS_BACKEND_DB", "backend.db"))
ADMIN_TOKEN = os.environ.get("SHIELDOPS_ADMIN_TOKEN", "")
POLICY_PUB = os.environ.get("SHIELDOPS_POLICY_PUB", "")
POLICY_KEY_ID = os.environ.get("SHIELDOPS_POLICY_KEY_ID", "")
AGENT_BIN = os.environ.get("SHIELDOPS_AGENT_BIN", "shieldops-agent")

app = FastAPI(title="ShieldOps Agent Security backend")


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    with connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS enrollment_tokens (
                token_hash TEXT PRIMARY KEY,
                expires_at INTEGER NOT NULL,
                used_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS devices (
                device_id TEXT PRIMARY KEY,
                public_key TEXT NOT NULL,
                hostname TEXT NOT NULL,
                os TEXT NOT NULL,
                last_seq INTEGER NOT NULL DEFAULT 0,
                last_method TEXT,
                last_path TEXT,
                last_body_sha256 TEXT,
                chain_records INTEGER,
                chain_head TEXT,
                enrolled_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS policies (
                policy_id TEXT PRIMARY KEY,
                version INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                body TEXT NOT NULL,
                published_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                body TEXT NOT NULL,
                decision TEXT,
                received_at INTEGER NOT NULL
            );
            """
        )


@app.on_event("startup")
def startup() -> None:
    if not ADMIN_TOKEN or not POLICY_PUB or not POLICY_KEY_ID:
        raise RuntimeError(
            "SHIELDOPS_ADMIN_TOKEN, SHIELDOPS_POLICY_PUB, and SHIELDOPS_POLICY_KEY_ID are required"
        )
    init_db()


def command_payload(value: object) -> bool:
    """Reject a control field on the request itself. Event argv is telemetry."""
    if not isinstance(value, dict):
        return False
    return any(str(key).lower() in COMMAND_KEYS for key in value)


def require_admin(authorization: str | None) -> None:
    if authorization != f"Bearer {ADMIN_TOKEN}":
        raise HTTPException(status_code=401, detail="admin token required")


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def verify_device_sig(public_key_hex: str, message: bytes, signature_hex: str) -> None:
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        key.verify(bytes.fromhex(signature_hex), message)
    except (ValueError, InvalidSignature) as exc:
        raise HTTPException(status_code=401, detail="device signature rejected") from exc


def request_message(device_id: str, seq: int, method: str, path: str, body: bytes) -> bytes:
    digest = hashlib.sha256(body).hexdigest()
    return f"{device_id}\n{seq}\n{method}\n{path}\n{digest}".encode()


def authenticate_device(
    request: Request,
    body: bytes,
    device_id: str | None,
    seq_text: str | None,
    signature: str | None,
) -> sqlite3.Row:
    if not device_id or not seq_text or not signature:
        raise HTTPException(status_code=401, detail="device signature required")
    try:
        seq = int(seq_text)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail="device sequence rejected") from exc
    with connect() as conn:
        device = conn.execute(
            "SELECT * FROM devices WHERE device_id = ?", (device_id,)
        ).fetchone()
    if device is None:
        raise HTTPException(status_code=401, detail="device is not enrolled")
    verify_device_sig(
        device["public_key"],
        request_message(device_id, seq, request.method, request.url.path, body),
        signature,
    )
    body_sha = hashlib.sha256(body).hexdigest()
    last_seq = int(device["last_seq"])
    same_request = (
        seq == last_seq
        and device["last_method"] == request.method
        and device["last_path"] == request.url.path
        and device["last_body_sha256"] == body_sha
    )
    if seq != last_seq + 1 and not same_request:
        raise HTTPException(status_code=409, detail="device sequence replayed or skipped")
    return device


def remember_request(device_id: str, seq: int, method: str, path: str, body: bytes) -> None:
    with connect() as conn:
        conn.execute(
            """
            UPDATE devices
            SET last_seq = ?, last_method = ?, last_path = ?, last_body_sha256 = ?
            WHERE device_id = ?
            """,
            (seq, method, path, hashlib.sha256(body).hexdigest(), device_id),
        )


def verify_policy_file(policy_text: str) -> None:
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as handle:
        handle.write(policy_text)
        path = handle.name
    try:
        result = subprocess.run(
            [
                AGENT_BIN,
                "policy",
                "verify-signature",
                "--policy",
                path,
                "--policy-pub",
                POLICY_PUB,
                "--key-id",
                POLICY_KEY_ID,
            ],
            check=False,
            capture_output=True,
            text=True,
        )
    finally:
        os.unlink(path)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "policy signature rejected").strip()
        raise HTTPException(status_code=400, detail=detail)


def policy_version(policy_text: str) -> tuple[str, int, str]:
    import yaml

    bundle = yaml.safe_load(policy_text)
    if not isinstance(bundle, dict):
        raise HTTPException(status_code=400, detail="policy body is not a bundle")
    policy_id = bundle.get("policy_id")
    version = bundle.get("version")
    if not isinstance(policy_id, str) or not isinstance(version, int):
        raise HTTPException(status_code=400, detail="policy id and version are required")
    digest = hashlib.sha256(policy_text.encode()).hexdigest()
    return policy_id, version, digest


@app.get("/v1/status")
def status() -> dict:
    return {
        "mode": "observe",
        "enforcement": "unavailable",
        "policy_private_key": "not held by the backend",
    }


@app.post("/v1/enrollment-tokens")
def create_token(authorization: str | None = Header(default=None)) -> dict:
    require_admin(authorization)
    token = secrets.token_hex(24)
    expires = int(time.time()) + 3600
    with connect() as conn:
        conn.execute(
            "INSERT INTO enrollment_tokens (token_hash, expires_at) VALUES (?, ?)",
            (token_hash(token), expires),
        )
    return {"token": token, "expires_at": expires}


@app.post("/v1/enroll")
async def enroll(request: Request) -> dict:
    body = await request.json()
    if command_payload(body):
        raise HTTPException(status_code=400, detail="command payload rejected")
    required = ("token", "device_id", "public_key", "hostname", "os", "sig")
    if not isinstance(body, dict) or any(key not in body for key in required):
        raise HTTPException(status_code=400, detail="enrollment body is incomplete")
    message = f"{body['device_id']}\n{body['token']}\n{body['public_key']}".encode()
    verify_device_sig(body["public_key"], message, body["sig"])
    now = int(time.time())
    with connect() as conn:
        row = conn.execute(
            "SELECT expires_at, used_at FROM enrollment_tokens WHERE token_hash = ?",
            (token_hash(body["token"]),),
        ).fetchone()
        if row is None or row["used_at"] is not None or row["expires_at"] < now:
            raise HTTPException(status_code=401, detail="enrollment token rejected")
        existing = conn.execute(
            "SELECT device_id FROM devices WHERE device_id = ?", (body["device_id"],)
        ).fetchone()
        if existing is not None:
            raise HTTPException(status_code=409, detail="device is already enrolled")
        conn.execute(
            "UPDATE enrollment_tokens SET used_at = ? WHERE token_hash = ?",
            (now, token_hash(body["token"])),
        )
        conn.execute(
            """
            INSERT INTO devices (device_id, public_key, hostname, os, enrolled_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (body["device_id"], body["public_key"], body["hostname"], body["os"], now),
        )
    return {"device_id": body["device_id"], "enrolled": True}


@app.put("/v1/policy")
async def publish_policy(
    request: Request, authorization: str | None = Header(default=None)
) -> dict:
    require_admin(authorization)
    policy_text = (await request.body()).decode()
    if not policy_text.strip():
        raise HTTPException(status_code=400, detail="policy body is required")
    verify_policy_file(policy_text)
    policy_id, version, digest = policy_version(policy_text)
    with connect() as conn:
        current = conn.execute(
            "SELECT version, sha256 FROM policies WHERE policy_id = ?", (policy_id,)
        ).fetchone()
        if current is not None and version < current["version"]:
            raise HTTPException(status_code=409, detail="policy rollback rejected")
        if (
            current is not None
            and version == current["version"]
            and digest != current["sha256"]
        ):
            raise HTTPException(status_code=409, detail="policy version bytes changed")
        conn.execute(
            """
            INSERT INTO policies (policy_id, version, sha256, body, published_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(policy_id) DO UPDATE SET
                version = excluded.version,
                sha256 = excluded.sha256,
                body = excluded.body,
                published_at = excluded.published_at
            """,
            (policy_id, version, digest, policy_text, int(time.time())),
        )
    return {"policy_id": policy_id, "version": version, "published": True}


@app.get("/v1/policy")
async def pull_policy(
    request: Request,
    x_shieldops_device: str | None = Header(default=None),
    x_shieldops_seq: str | None = Header(default=None),
    x_shieldops_signature: str | None = Header(default=None),
) -> PlainTextResponse:
    device = authenticate_device(
        request, b"", x_shieldops_device, x_shieldops_seq, x_shieldops_signature
    )
    with connect() as conn:
        policy = conn.execute(
            "SELECT body FROM policies ORDER BY published_at DESC LIMIT 1"
        ).fetchone()
    if policy is None:
        raise HTTPException(status_code=404, detail="no policy is published")
    remember_request(
        device["device_id"],
        int(x_shieldops_seq or "0"),
        request.method,
        request.url.path,
        b"",
    )
    return PlainTextResponse(policy["body"], media_type="text/yaml")


@app.post("/v1/events")
async def ingest_events(
    request: Request,
    x_shieldops_device: str | None = Header(default=None),
    x_shieldops_seq: str | None = Header(default=None),
    x_shieldops_signature: str | None = Header(default=None),
) -> dict:
    raw = await request.body()
    device = authenticate_device(
        request, raw, x_shieldops_device, x_shieldops_seq, x_shieldops_signature
    )
    try:
        body = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail="event batch is not JSON") from exc
    if command_payload(body):
        raise HTTPException(status_code=400, detail="command payload rejected")
    if not isinstance(body, dict) or body.get("device_id") != device["device_id"]:
        raise HTTPException(status_code=400, detail="event batch device does not match")
    events = body.get("events")
    decisions = body.get("decisions") or []
    if not isinstance(events, list) or not isinstance(decisions, list):
        raise HTTPException(status_code=400, detail="event batch is incomplete")
    decision_by_event = {}
    for decision in decisions:
        if isinstance(decision, dict) and isinstance(decision.get("event_id"), str):
            decision_by_event[decision["event_id"]] = decision
    stored = 0
    with connect() as conn:
        for event in events:
            if not isinstance(event, dict) or not isinstance(event.get("id"), str):
                raise HTTPException(status_code=400, detail="event id is required")
            decision = decision_by_event.get(event["id"])
            conn.execute(
                """
                INSERT INTO events (id, device_id, body, decision, received_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(id) DO NOTHING
                """,
                (
                    event["id"],
                    device["device_id"],
                    json.dumps(event),
                    json.dumps(decision) if decision else None,
                    int(time.time()),
                ),
            )
            stored += 1
    remember_request(
        device["device_id"],
        int(x_shieldops_seq or "0"),
        request.method,
        request.url.path,
        raw,
    )
    return {"accepted": stored, "executed": False}


@app.post("/v1/chain-head")
async def ingest_head(
    request: Request,
    x_shieldops_device: str | None = Header(default=None),
    x_shieldops_seq: str | None = Header(default=None),
    x_shieldops_signature: str | None = Header(default=None),
) -> dict:
    raw = await request.body()
    device = authenticate_device(
        request, raw, x_shieldops_device, x_shieldops_seq, x_shieldops_signature
    )
    try:
        head = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail="chain head is not JSON") from exc
    if command_payload(head):
        raise HTTPException(status_code=400, detail="command payload rejected")
    with tempfile.NamedTemporaryFile("wb", suffix=".json", delete=False) as handle:
        handle.write(raw)
        path = handle.name
    try:
        result = subprocess.run(
            [
                AGENT_BIN,
                "audit",
                "verify-head",
                "--head",
                path,
                "--device-id",
                device["device_id"],
                "--public-key",
                device["public_key"],
            ],
            check=False,
            capture_output=True,
            text=True,
        )
    finally:
        os.unlink(path)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "chain head rejected").strip()
        raise HTTPException(status_code=400, detail=detail)
    records = head.get("records")
    head_hash = head.get("head")
    if not isinstance(records, int) or not isinstance(head_hash, str):
        raise HTTPException(status_code=400, detail="chain head is incomplete")
    previous_records = device["chain_records"]
    previous_head = device["chain_head"]
    if previous_records is not None and records < previous_records:
        raise HTTPException(status_code=409, detail="chain head moved backwards")
    if (
        previous_records is not None
        and records == previous_records
        and head_hash != previous_head
    ):
        raise HTTPException(status_code=409, detail="chain head hash changed")
    with connect() as conn:
        conn.execute(
            "UPDATE devices SET chain_records = ?, chain_head = ? WHERE device_id = ?",
            (records, head_hash, device["device_id"]),
        )
    remember_request(
        device["device_id"],
        int(x_shieldops_seq or "0"),
        request.method,
        request.url.path,
        raw,
    )
    return {"accepted": True, "records": records, "head": head_hash}


@app.get("/v1/events")
def list_events(authorization: str | None = Header(default=None)) -> dict:
    require_admin(authorization)
    with connect() as conn:
        rows = conn.execute(
            "SELECT id, device_id, body, decision FROM events ORDER BY received_at DESC, id DESC"
        ).fetchall()
    events = []
    for row in rows:
        events.append(
            {
                "device_id": row["device_id"],
                "event": json.loads(row["body"]),
                "decision": json.loads(row["decision"]) if row["decision"] else None,
            }
        )
    return {"sample": False, "enforcement": "unavailable", "events": events}


@app.api_route("/v1/command", methods=["GET", "POST"])
def command_route() -> JSONResponse:
    return JSONResponse(
        {"error": "the backend cannot execute endpoint commands", "executed": False},
        status_code=400,
    )
