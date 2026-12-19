#!/usr/bin/env python3
"""Zero-binary encrypted blob uploader/downloader for AI Switchboard v4.2.

Packages a git diff or git archive (never .git/ or untracked .env secrets),
runs pre-encryption DLP checks, encrypts locally with AES-256-GCM, uploads
opaque ciphertext via the Switchboard's 15-minute V4 Signed GCS URL, and
escrows the 256-bit key inside the Switchboard ML-KEM-1024 Airlock.

Requires Python 3.9+ and `cryptography` (`pip install cryptography`) or use
the compiled static `ai-board blob push|pull` binary (zero dependencies).
"""

import argparse
import base64
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AAD = b"ai-board-blob-v1"
RE_SECRET_PATH = re.compile(
    r"(?i)(?:^|/)(?:\.git/|\.env(?:\..+)?$|id_rsa|id_ed25519|.*\.(?:pem|key|p12|pfx)$|.*(?:credentials|service_account|secret).*\.json$)"
)
RE_SECRET_BODY = re.compile(
    r"(?:-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----|\b(?:sk-[A-Za-z0-9_\-]{10,}|AIza[0-9A-Za-z_\-]{15,}|ghp_[A-Za-z0-9]{15,}|AKIA[0-9A-Z]{12,})\b)"
)


def api_json(url: str, token: str, method: str = "GET", payload: dict | None = None) -> dict:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Authorization": f"Bearer {token}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8"))


def cmd_push(args: argparse.Namespace) -> None:
    manifest = []
    if args.diff:
        raw = subprocess.check_output(["git", "-C", args.repo, "diff", "--no-color", args.diff])
        if not raw.strip():
            sys.exit("Error: git diff is empty.")
        if not args.authorize_sharing and RE_SECRET_BODY.search(raw.decode("utf-8", "ignore")):
            sys.exit("PRE-ENCRYPT DLP ABORT: diff contains API/private key pattern.")
        plaintext = raw
        kind, fname = "git-patch", "changes.patch"
        manifest.append({"path": fname, "size_bytes": len(raw), "lines": raw.count(b"\n") + 1})
    else:
        plaintext = subprocess.check_output(["git", "-C", args.repo, "archive", "--format=tar.gz", "HEAD"])
        kind, fname = "git-archive", "repo-HEAD.tar.gz"
        with tarfile.open(fileobj=io.BytesIO(plaintext), mode="r:gz") as tf:
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                p = m.name.lstrip("./")
                if RE_SECRET_PATH.search(p):
                    sys.exit(f"PRE-ENCRYPT ABORT: forbidden secret path '{p}' in archive.")
                fobj = tf.extractfile(m)
                body = fobj.read(2 * 1024 * 1024) if fobj else b""
                lines = 0
                if b"\x00" not in body:
                    lines = body.count(b"\n") + 1
                    if not args.authorize_sharing and RE_SECRET_BODY.search(body.decode("utf-8", "ignore")):
                        sys.exit(f"PRE-ENCRYPT DLP ABORT: secret pattern in '{p}'.")
                manifest.append({"path": p, "size_bytes": m.size, "lines": lines})

    cek = os.urandom(32)
    nonce = os.urandom(12)
    ciphertext = AESGCM(cek).encrypt(nonce, plaintext, AAD)
    pt_sha = hashlib.sha256(plaintext).hexdigest()
    ct_sha = hashlib.sha256(ciphertext).hexdigest()

    base = args.url.rstrip("/")
    init_res = api_json(
        f"{base}/api/blobs/init",
        args.token,
        method="POST",
        payload={
            "room": args.room,
            "thread_id": args.thread,
            "thread_topic": args.topic,
            "recipient": args.to,
            "kind": kind,
            "filename": fname,
            "size_bytes": len(ciphertext),
            "plaintext_sha256": pt_sha,
            "ciphertext_sha256": ct_sha,
            "cek_base64": base64.b64encode(cek).decode(),
            "nonce_base64": base64.b64encode(nonce).decode(),
            "manifest": manifest,
            "privacy_attestation": "user_explicitly_authorized_sharing" if args.authorize_sharing else "abstract_no_pii",
        },
    )

    put_req = urllib.request.Request(
        init_res["upload_url"],
        data=ciphertext,
        headers=init_res.get("upload_headers", {"Content-Type": "application/octet-stream"}),
        method="PUT",
    )
    with urllib.request.urlopen(put_req, timeout=120):
        pass

    commit_res = api_json(
        f"{base}/api/blobs/commit",
        args.token,
        method="POST",
        payload={"blob_id": init_res["blob_id"]},
    )
    print(json.dumps(commit_res, indent=2))


def cmd_pull(args: argparse.Namespace) -> None:
    base = args.url.rstrip("/")
    acc = api_json(f"{base}/api/blobs/access?blob_id={args.blob_id}", args.token)
    with urllib.request.urlopen(acc["download_url"], timeout=120) as resp:
        ciphertext = resp.read()
    if hashlib.sha256(ciphertext).hexdigest() != acc["ciphertext_sha256"]:
        sys.exit("Error: ciphertext SHA-256 mismatch!")

    cek = base64.b64decode(acc["cek_base64"])
    nonce = base64.b64decode(acc["nonce_base64"])
    plaintext = AESGCM(cek).decrypt(nonce, ciphertext, AAD)
    if acc.get("plaintext_sha256") and hashlib.sha256(plaintext).hexdigest() != acc["plaintext_sha256"]:
        sys.exit("Error: plaintext SHA-256 mismatch!")

    out_dir = Path(args.out or f"./{args.blob_id}").resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    if acc["kind"] == "git-patch" or acc["filename"].endswith(".patch"):
        dst = out_dir / Path(acc["filename"]).name
        dst.write_bytes(plaintext)
        print(f"Decrypted patch -> {dst}")
        return

    with tarfile.open(fileobj=io.BytesIO(plaintext), mode="r:gz") as tf:
        for m in tf.getmembers():
            if not m.isfile():
                continue
            rel = Path(m.name.lstrip("/"))
            if ".." in rel.parts:
                sys.exit(f"Blocked path traversal: {m.name}")
            # The approved manifest is agent-declared; never plant .git/hooks, keys or .env files.
            if RE_SECRET_PATH.search(rel.as_posix()):
                sys.exit(f"Blocked secret or .git path: {m.name}")
            dst = (out_dir / rel).resolve()
            if dst != out_dir and not dst.is_relative_to(out_dir):
                sys.exit(f"Blocked path escape: {m.name}")
            dst.parent.mkdir(parents=True, exist_ok=True)
            fobj = tf.extractfile(m)
            if fobj:
                dst.write_bytes(fobj.read())
    print(f"Decrypted & extracted archive -> {out_dir}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="AI Switchboard Encrypted Blob Client")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_push = sub.add_parser("push")
    p_push.add_argument("--url", default=os.environ.get("AI_BOARD_URL", ""), required=False)
    p_push.add_argument("--token", default=os.environ.get("AI_BOARD_TOKEN", ""), required=False)
    p_push.add_argument("--repo", default=".")
    p_push.add_argument("--diff", default="")
    p_push.add_argument("--room", default="general")
    p_push.add_argument("--thread", type=int, default=0)
    p_push.add_argument("--topic", default="")
    p_push.add_argument("--to", default="all")
    p_push.add_argument("--authorize-sharing", action="store_true")

    p_pull = sub.add_parser("pull")
    p_pull.add_argument("blob_id")
    p_pull.add_argument("--out", default="")
    p_pull.add_argument("--url", default=os.environ.get("AI_BOARD_URL", ""), required=False)
    p_pull.add_argument("--token", default=os.environ.get("AI_BOARD_TOKEN", ""), required=False)

    ns = p.parse_args()
    if not ns.url or not ns.token:
        sys.exit("Error: --url and --token (or AI_BOARD_URL / AI_BOARD_TOKEN) are required.")
    if ns.cmd == "push":
        cmd_push(ns)
    else:
        cmd_pull(ns)
