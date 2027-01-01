"""Verify per-tenant SHA-256 hash chains and export immutable security_audit to JSONL / S3 WORM."""
from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import hmac
import http.client
import json
import os
import ssl
import urllib.parse
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

import psycopg

GENESIS_HASH = "0" * 64


class AuditChainCorrupted(RuntimeError):
    pass


class WormStorageError(RuntimeError):
    def __init__(self, status_code: int, message: str):
        super().__init__(f"WORM HTTP {status_code}: {message}")
        self.status_code = status_code


def _dsn() -> str:
    return os.environ["AUDIT_EXPORTER_DATABASE_URL"]


@contextmanager
def tx(tenant_id: str) -> Iterator[psycopg.Connection]:
    tenant = str(uuid.UUID(str(tenant_id)))
    with psycopg.connect(_dsn()) as db:
        db.execute("SELECT set_config(%s,%s,true)", ("app.tenant_id", tenant))
        yield db


def list_tenants() -> list[str]:
    with psycopg.connect(_dsn()) as db:
        return [str(row[0]) for row in db.execute("SELECT id FROM app.list_tenant_ids()").fetchall()]


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


class S3WormClient:
    """Minimal stdlib AWS SigV4 path-style client for S3 Object Lock (WORM) buckets."""

    def __init__(
        self,
        endpoint: str,
        bucket: str,
        access_key: str,
        secret_key: str,
        *,
        region: str = "us-east-1",
        allow_http: bool = False,
        timeout: float = 15.0,
    ):
        parsed = urllib.parse.urlparse(endpoint.strip().rstrip("/"))
        if parsed.scheme == "http" and not allow_http:
            raise ValueError("WORM S3 endpoint must use https:// unless AUDIT_WORM_ALLOW_HTTP=1")
        if parsed.scheme not in ("https", "http") or not parsed.hostname:
            raise ValueError("Invalid WORM S3 endpoint URL")
        if not bucket or not access_key or not secret_key:
            raise ValueError("WORM bucket, access_key, and secret_key are required")
        self.scheme = parsed.scheme
        self.hostname = parsed.hostname
        self.default_port = 443 if self.scheme == "https" else 80
        self.port = parsed.port or self.default_port
        self.host_header = (
            self.hostname if self.port == self.default_port else f"{self.hostname}:{self.port}"
        )
        self.bucket = bucket
        self.access_key = access_key
        self.secret_key = secret_key
        self.region = region
        self.timeout = timeout

    def _sign_and_request(
        self,
        method: str,
        path: str,
        *,
        query_params: dict[str, str] | None = None,
        body: bytes = b"",
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        now = datetime.datetime.now(datetime.timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")
        payload_hash = hashlib.sha256(body).hexdigest()

        canonical_uri = urllib.parse.quote(path, safe="/~-._")
        if query_params:
            sorted_q = sorted(
                (urllib.parse.quote(k, safe="-_.~"), urllib.parse.quote(v, safe="-_.~"))
                for k, v in query_params.items()
            )
            canonical_query = "&".join(f"{k}={v}" for k, v in sorted_q)
        else:
            canonical_query = ""

        headers: dict[str, str] = {
            "host": self.host_header,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
        }
        if extra_headers:
            for k, v in extra_headers.items():
                headers[k.lower()] = v.strip()

        sorted_header_keys = sorted(headers.keys())
        canonical_headers = "".join(f"{k}:{headers[k]}\n" for k in sorted_header_keys)
        signed_headers = ";".join(sorted_header_keys)

        canonical_request = "\n".join(
            [method.upper(), canonical_uri, canonical_query, canonical_headers, signed_headers, payload_hash]
        )
        credential_scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                credential_scope,
                hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
            ]
        )
        k_date = _hmac_sha256(f"AWS4{self.secret_key}".encode("utf-8"), date_stamp)
        k_region = _hmac_sha256(k_date, self.region)
        k_service = _hmac_sha256(k_region, "s3")
        k_signing = _hmac_sha256(k_service, "aws4_request")
        signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

        authorization = (
            f"AWS4-HMAC-SHA256 Credential={self.access_key}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )
        target = f"{canonical_uri}?{canonical_query}" if canonical_query else canonical_uri

        conn: http.client.HTTPConnection | None = None
        try:
            if self.scheme == "https":
                conn = http.client.HTTPSConnection(
                    self.hostname,
                    self.port,
                    timeout=self.timeout,
                    context=ssl.create_default_context(),
                )
            else:
                conn = http.client.HTTPConnection(self.hostname, self.port, timeout=self.timeout)
            conn.putrequest(method.upper(), target, skip_host=True, skip_accept_encoding=True)
            for k, v in headers.items():
                conn.putheader(k, v)
            conn.putheader("authorization", authorization)
            if body:
                conn.putheader("content-length", str(len(body)))
            conn.endheaders(body if body else None)
            resp = conn.getresponse()
            resp_body = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return int(resp.status), resp_headers, resp_body
        finally:
            if conn is not None:
                conn.close()

    def ensure_worm_bucket(self) -> None:
        status, _, body = self._sign_and_request(
            "PUT",
            f"/{self.bucket}",
            extra_headers={"x-amz-bucket-object-lock-enabled": "true"},
        )
        if status in (200, 204):
            return
        if status == 409 and b"BucketAlreadyOwnedByYou" in body:
            return
        raise WormStorageError(status, body.decode("utf-8", errors="replace")[:256])

    def verify_worm_bucket(
        self,
        *,
        require_compliance_retention: bool = False,
        min_retention_days: int = 1,
    ) -> dict[str, object]:
        """Verify bucket exists, has Object Lock and versioning enabled, and optionally COMPLIANCE default retention."""
        import xml.etree.ElementTree as ET

        def _strip_ns(tag: str) -> str:
            return tag.rsplit("}", 1)[-1]

        def _find_text(root: ET.Element, name: str) -> str | None:
            for elem in root.iter():
                if _strip_ns(elem.tag) == name and elem.text:
                    return elem.text.strip()
            return None

        status, _, body = self._sign_and_request(
            "GET",
            f"/{self.bucket}",
            query_params={"object-lock": ""},
        )
        if status == 404:
            if b"NoSuchBucket" in body:
                raise WormStorageError(404, f"bucket '{self.bucket}' does not exist")
            raise WormStorageError(404, f"bucket '{self.bucket}' has no object-lock configuration")
        if status == 403:
            raise WormStorageError(403, f"IAM denied reading object-lock configuration for bucket '{self.bucket}'")
        if status != 200:
            raise WormStorageError(status, f"failed reading object-lock config: {body.decode('utf-8', errors='replace')[:200]}")

        try:
            lock_root = ET.fromstring(body)
        except ET.ParseError as exc:
            raise WormStorageError(502, f"malformed object-lock XML response: {exc}") from None

        lock_enabled = _find_text(lock_root, "ObjectLockEnabled")
        if lock_enabled != "Enabled":
            raise WormStorageError(409, f"Object Lock is not enabled on bucket '{self.bucket}' (got {lock_enabled!r})")

        default_mode = _find_text(lock_root, "Mode")
        days_raw = _find_text(lock_root, "Days")
        years_raw = _find_text(lock_root, "Years")
        default_days: int | None = None
        if days_raw is not None:
            default_days = int(days_raw)
        elif years_raw is not None:
            default_days = int(years_raw) * 365

        if require_compliance_retention:
            if default_mode != "COMPLIANCE":
                raise WormStorageError(
                    409,
                    f"bucket '{self.bucket}' default retention mode must be COMPLIANCE (got {default_mode!r})",
                )
            if default_days is None or default_days < max(1, int(min_retention_days)):
                raise WormStorageError(
                    409,
                    f"bucket '{self.bucket}' default retention {default_days!r}d is below required {min_retention_days}d",
                )

        v_status, _, v_body = self._sign_and_request(
            "GET",
            f"/{self.bucket}",
            query_params={"versioning": ""},
        )
        if v_status == 403:
            raise WormStorageError(403, f"IAM denied reading versioning configuration for bucket '{self.bucket}'")
        if v_status != 200:
            raise WormStorageError(v_status, f"failed reading versioning config: {v_body.decode('utf-8', errors='replace')[:200]}")

        try:
            v_root = ET.fromstring(v_body)
        except ET.ParseError as exc:
            raise WormStorageError(502, f"malformed versioning XML response: {exc}") from None

        versioning_status = _find_text(v_root, "Status")
        if versioning_status != "Enabled":
            raise WormStorageError(
                409,
                f"bucket '{self.bucket}' versioning is not Enabled (got {versioning_status!r})",
            )

        return {
            "object_lock_enabled": True,
            "versioning_enabled": True,
            "default_retention_mode": default_mode,
            "default_retention_days": default_days,
        }

    def put_worm_object(
        self,
        key: str,
        data: bytes,
        *,
        content_type: str = "application/octet-stream",
        retention_mode: str = "COMPLIANCE",
        retention_days: int = 30,
    ) -> str | None:
        if retention_mode not in ("COMPLIANCE", "GOVERNANCE"):
            raise ValueError("retention_mode must be COMPLIANCE or GOVERNANCE")
        retain_until = (
            datetime.datetime.now(datetime.timezone.utc)
            + datetime.timedelta(days=max(1, int(retention_days)))
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        md5_b64 = base64.b64encode(hashlib.md5(data).digest()).decode("ascii")
        status, headers, body = self._sign_and_request(
            "PUT",
            f"/{self.bucket}/{key.lstrip('/')}",
            body=data,
            extra_headers={
                "content-type": content_type,
                "content-md5": md5_b64,
                "x-amz-object-lock-mode": retention_mode,
                "x-amz-object-lock-retain-until-date": retain_until,
            },
        )
        if status not in (200, 201, 204):
            raise WormStorageError(status, body.decode("utf-8", errors="replace")[:256])
        return headers.get("x-amz-version-id")

    def get_object(self, key: str) -> bytes:
        status, _, body = self._sign_and_request("GET", f"/{self.bucket}/{key.lstrip('/')}")
        if status != 200:
            raise WormStorageError(status, body.decode("utf-8", errors="replace")[:256])
        return body

    def delete_object(self, key: str, version_id: str | None = None) -> int:
        params = {"versionId": version_id} if version_id else None
        status, _, body = self._sign_and_request(
            "DELETE",
            f"/{self.bucket}/{key.lstrip('/')}",
            query_params=params,
        )
        if status not in (200, 204):
            raise WormStorageError(status, body.decode("utf-8", errors="replace")[:256])
        return status


def _compute_entry_hash(
    tenant_id: str,
    seq_no: int,
    task_id: str | None,
    action: str,
    metadata_text: str,
    occurred_at_iso: str,
    prev_hash: str,
) -> str:
    canonical = (
        f"{tenant_id}|{seq_no}|{task_id or ''}|{action}|{metadata_text}|{occurred_at_iso}|{prev_hash}"
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_audit_chain(tenant_id: str) -> tuple[bool, int]:
    tenant = str(uuid.UUID(str(tenant_id)))
    with tx(tenant) as db:
        rows = db.execute(
            """SELECT seq_no, task_id, action, metadata::text,
                      to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                      prev_hash, entry_hash
               FROM security_audit
               WHERE tenant_id = %s
               ORDER BY seq_no ASC""",
            (tenant,),
        ).fetchall()

    expected_seq = 1
    expected_prev = GENESIS_HASH
    for seq_no, task_id, action, metadata_text, occurred_iso, prev_hash, entry_hash in rows:
        if seq_no != expected_seq:
            raise AuditChainCorrupted(f"Gap or out-of-order seq_no={seq_no}, expected={expected_seq}")
        if prev_hash != expected_prev:
            raise AuditChainCorrupted(f"prev_hash mismatch at seq_no={seq_no}")
        computed = _compute_entry_hash(
            tenant,
            int(seq_no),
            str(task_id) if task_id is not None else None,
            action,
            metadata_text,
            occurred_iso,
            prev_hash,
        )
        if computed != entry_hash:
            raise AuditChainCorrupted(f"entry_hash mismatch at seq_no={seq_no}")
        expected_prev = entry_hash
        expected_seq += 1
    return True, len(rows)


def export_tenant_once(tenant_id: str, output_dir: str | Path) -> int:
    tenant = str(uuid.UUID(str(tenant_id)))
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    target_file = out_path / f"{tenant}.jsonl"

    with tx(tenant) as db:
        cp = db.execute(
            """SELECT last_exported_seq, last_exported_hash
               FROM audit_export_checkpoints
               WHERE tenant_id = %s FOR UPDATE""",
            (tenant,),
        ).fetchone()
        last_seq = int(cp[0]) if cp else 0
        last_hash = cp[1] if (cp and cp[1]) else GENESIS_HASH

        rows = db.execute(
            """SELECT id, seq_no, task_id, action, metadata::text,
                      to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                      prev_hash, entry_hash
               FROM security_audit
               WHERE tenant_id = %s AND seq_no > %s
               ORDER BY seq_no ASC""",
            (tenant, last_seq),
        ).fetchall()
        if not rows:
            return 0

        lines = []
        expected_seq = last_seq + 1
        expected_prev = last_hash
        for audit_id, seq_no, task_id, action, metadata_text, occurred_iso, prev_hash, entry_hash in rows:
            if seq_no != expected_seq or prev_hash != expected_prev:
                raise AuditChainCorrupted(f"Export chain broken at seq_no={seq_no}")
            computed = _compute_entry_hash(
                tenant,
                int(seq_no),
                str(task_id) if task_id is not None else None,
                action,
                metadata_text,
                occurred_iso,
                prev_hash,
            )
            if computed != entry_hash:
                raise AuditChainCorrupted(f"Export hash mismatch at seq_no={seq_no}")
            lines.append(
                json.dumps(
                    {
                        "id": str(audit_id),
                        "tenant_id": tenant,
                        "seq_no": int(seq_no),
                        "task_id": str(task_id) if task_id is not None else None,
                        "action": action,
                        "metadata": json.loads(metadata_text),
                        "occurred_at": occurred_iso,
                        "prev_hash": prev_hash,
                        "entry_hash": entry_hash,
                    },
                    sort_keys=True,
                )
            )
            expected_prev = entry_hash
            expected_seq += 1

        with target_file.open("a", encoding="utf-8") as fh:
            for line in lines:
                fh.write(line + "\n")

        new_seq = expected_seq - 1
        new_hash = expected_prev
        db.execute(
            """INSERT INTO audit_export_checkpoints(tenant_id, last_exported_seq, last_exported_hash, updated_at)
               VALUES (%s, %s, %s, now())
               ON CONFLICT (tenant_id) DO UPDATE
               SET last_exported_seq = EXCLUDED.last_exported_seq,
                   last_exported_hash = EXCLUDED.last_exported_hash,
                   updated_at = now()""",
            (tenant, new_seq, new_hash),
        )
        return len(lines)


def export_tenant_to_worm(
    tenant_id: str,
    s3_client: S3WormClient,
    *,
    retention_mode: str = "COMPLIANCE",
    retention_days: int = 30,
) -> dict[str, object] | None:
    """Verify hash chain and export incremental audit batch + head anchor manifest to S3 WORM."""
    tenant = str(uuid.UUID(str(tenant_id)))
    with tx(tenant) as db:
        cp = db.execute(
            """SELECT last_exported_seq, last_exported_hash
               FROM audit_export_checkpoints
               WHERE tenant_id = %s FOR UPDATE""",
            (tenant,),
        ).fetchone()
        last_seq = int(cp[0]) if cp else 0
        last_hash = cp[1] if (cp and cp[1]) else GENESIS_HASH

        rows = db.execute(
            """SELECT id, seq_no, task_id, action, metadata::text,
                      to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                      prev_hash, entry_hash
               FROM security_audit
               WHERE tenant_id = %s AND seq_no > %s
               ORDER BY seq_no ASC""",
            (tenant, last_seq),
        ).fetchall()
        if not rows:
            return None

        lines: list[str] = []
        first_seq = last_seq + 1
        expected_seq = first_seq
        expected_prev = last_hash
        for audit_id, seq_no, task_id, action, metadata_text, occurred_iso, prev_hash, entry_hash in rows:
            if seq_no != expected_seq or prev_hash != expected_prev:
                raise AuditChainCorrupted(f"WORM export chain broken at seq_no={seq_no}")
            computed = _compute_entry_hash(
                tenant,
                int(seq_no),
                str(task_id) if task_id is not None else None,
                action,
                metadata_text,
                occurred_iso,
                prev_hash,
            )
            if computed != entry_hash:
                raise AuditChainCorrupted(f"WORM export hash mismatch at seq_no={seq_no}")
            lines.append(
                json.dumps(
                    {
                        "id": str(audit_id),
                        "tenant_id": tenant,
                        "seq_no": int(seq_no),
                        "task_id": str(task_id) if task_id is not None else None,
                        "action": action,
                        "metadata": json.loads(metadata_text),
                        "occurred_at": occurred_iso,
                        "prev_hash": prev_hash,
                        "entry_hash": entry_hash,
                    },
                    sort_keys=True,
                )
            )
            expected_prev = entry_hash
            expected_seq += 1

        new_seq = expected_seq - 1
        new_hash = expected_prev
        batch_bytes = ("\n".join(lines) + "\n").encode("utf-8")
        batch_sha256 = hashlib.sha256(batch_bytes).hexdigest()
        batch_key = f"audit/{tenant}/{first_seq:020d}-{new_seq:020d}.jsonl"
        batch_version_id = s3_client.put_worm_object(
            batch_key,
            batch_bytes,
            content_type="application/x-ndjson",
            retention_mode=retention_mode,
            retention_days=retention_days,
        )

        manifest: dict[str, object] = {
            "tenant_id": tenant,
            "first_seq": first_seq,
            "last_seq": new_seq,
            "row_count": len(lines),
            "head_hash": new_hash,
            "batch_key": batch_key,
            "batch_sha256": batch_sha256,
            "batch_version_id": batch_version_id,
            "retention_mode": retention_mode,
            "exported_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        manifest_bytes = (json.dumps(manifest, sort_keys=True) + "\n").encode("utf-8")
        manifest_key = f"audit/{tenant}/anchors/{new_seq:020d}.manifest.json"
        manifest_version_id = s3_client.put_worm_object(
            manifest_key,
            manifest_bytes,
            content_type="application/json",
            retention_mode=retention_mode,
            retention_days=retention_days,
        )

        db.execute(
            """INSERT INTO audit_export_checkpoints(tenant_id, last_exported_seq, last_exported_hash, updated_at)
               VALUES (%s, %s, %s, now())
               ON CONFLICT (tenant_id) DO UPDATE
               SET last_exported_seq = EXCLUDED.last_exported_seq,
                   last_exported_hash = EXCLUDED.last_exported_hash,
                   updated_at = now()""",
            (tenant, new_seq, new_hash),
        )
        manifest["manifest_key"] = manifest_key
        manifest["manifest_version_id"] = manifest_version_id
        return manifest


def verify_against_worm_anchor(tenant_id: str, anchor_manifest: dict[str, object]) -> tuple[bool, int]:
    """Detect tail truncation or history rewrite by comparing DB chain against an external WORM anchor."""
    tenant = str(uuid.UUID(str(tenant_id)))
    verify_audit_chain(tenant)
    anchor_seq = int(anchor_manifest["last_seq"])
    anchor_hash = str(anchor_manifest["head_hash"])
    with tx(tenant) as db:
        max_row = db.execute(
            "SELECT COALESCE(MAX(seq_no), 0) FROM security_audit WHERE tenant_id = %s",
            (tenant,),
        ).fetchone()
        max_seq = int(max_row[0]) if max_row else 0
        if max_seq < anchor_seq:
            raise AuditChainCorrupted(
                f"Tail truncation detected: DB head seq_no={max_seq} is behind WORM anchor seq_no={anchor_seq}"
            )
        anchor_row = db.execute(
            "SELECT entry_hash FROM security_audit WHERE tenant_id = %s AND seq_no = %s",
            (tenant, anchor_seq),
        ).fetchone()
        if anchor_row is None or anchor_row[0] != anchor_hash:
            raise AuditChainCorrupted(
                f"History rewrite detected: DB entry_hash diverges from WORM anchor at seq_no={anchor_seq}"
            )
    return True, max_seq


def _build_worm_client_from_env() -> S3WormClient:
    return S3WormClient(
        endpoint=os.environ["AUDIT_WORM_ENDPOINT"],
        bucket=os.environ["AUDIT_WORM_BUCKET"],
        access_key=os.environ["AUDIT_WORM_ACCESS_KEY"],
        secret_key=os.environ["AUDIT_WORM_SECRET_KEY"],
        region=os.getenv("AUDIT_WORM_REGION", "us-east-1"),
        allow_http=os.getenv("AUDIT_WORM_ALLOW_HTTP") == "1",
    )


def resolve_ensure_bucket(cli_value: bool | None, env_value: str | None) -> bool:
    """Tri-state precedence: explicit CLI flag > AUDIT_WORM_ENSURE_BUCKET env > False."""
    if cli_value is not None:
        return cli_value
    if env_value is None:
        return False
    normalized = env_value.strip().lower()
    if normalized in ("1", "true"):
        return True
    if normalized in ("0", "false", ""):
        return False
    raise ValueError(f"Invalid AUDIT_WORM_ENSURE_BUCKET value: {env_value!r}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify and export security_audit hash chains.")
    parser.add_argument("--once", action="store_true", help="Run a single export pass across all tenants")
    parser.add_argument("--output-dir", default=os.getenv("AUDIT_EXPORT_DIR", "/tmp/audit-export"))
    parser.add_argument("--worm", action="store_true", help="Export to S3 Object Lock (WORM) bucket")
    parser.add_argument(
        "--ensure-bucket",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Explicitly create the WORM bucket if missing (defaults to AUDIT_WORM_ENSURE_BUCKET or false)",
    )
    parser.add_argument(
        "--require-default-retention",
        action="store_true",
        default=False,
        help="Fail unless bucket default retention is COMPLIANCE >= --retention-days",
    )
    parser.add_argument(
        "--retention-mode",
        default=os.getenv("AUDIT_WORM_RETENTION_MODE", "COMPLIANCE"),
        choices=("COMPLIANCE", "GOVERNANCE"),
    )
    parser.add_argument(
        "--retention-days",
        type=int,
        default=int(os.getenv("AUDIT_WORM_RETENTION_DAYS", "30")),
    )
    args = parser.parse_args(argv)

    s3_client = _build_worm_client_from_env() if args.worm else None
    if s3_client is not None:
        if resolve_ensure_bucket(args.ensure_bucket, os.getenv("AUDIT_WORM_ENSURE_BUCKET")):
            s3_client.ensure_worm_bucket()
        s3_client.verify_worm_bucket(
            require_compliance_retention=args.require_default_retention,
            min_retention_days=args.retention_days,
        )

    exported = 0
    for tenant in list_tenants():
        if s3_client is not None:
            manifest = export_tenant_to_worm(
                tenant,
                s3_client,
                retention_mode=args.retention_mode,
                retention_days=args.retention_days,
            )
            if manifest is not None:
                exported += int(manifest["row_count"])
        else:
            exported += export_tenant_once(tenant, args.output_dir)
    print(json.dumps({"exported_rows": exported, "mode": "worm" if args.worm else "jsonl"}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
