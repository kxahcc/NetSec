from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol
from uuid import uuid4


@dataclass(frozen=True, slots=True)
class KnowledgeObjectRef:
    uri: str
    sha256: str
    byte_size: int
    content_type: str


@dataclass(frozen=True, slots=True)
class KnowledgeStoredObject:
    uri: str
    namespace: str
    sha256: str
    byte_size: int
    last_modified: datetime


class KnowledgeObjectStore(Protocol):
    """Immutable content-addressed storage for uploaded and derived documents."""

    def put_bytes(self, data: bytes, *, content_type: str, namespace: str = "raw") -> KnowledgeObjectRef: ...

    def read_bytes(self, uri: str) -> bytes: ...

    def exists(self, uri: str) -> bool: ...

    def list_objects(self) -> tuple[KnowledgeStoredObject, ...]: ...

    def delete(self, uri: str) -> None: ...


class LocalContentAddressedObjectStore:
    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).resolve()

    def put_bytes(self, data: bytes, *, content_type: str, namespace: str = "raw") -> KnowledgeObjectRef:
        digest = hashlib.sha256(data).hexdigest()
        safe_namespace = _safe_namespace(namespace)
        path = self.root / safe_namespace / "sha256" / digest[:2] / digest
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            temporary = path.with_name(f".{path.name}.{os.getpid()}.{uuid4().hex}.tmp")
            temporary.write_bytes(data)
            try:
                temporary.replace(path)
            finally:
                temporary.unlink(missing_ok=True)
        return KnowledgeObjectRef(
            uri=f"cas://{safe_namespace}/sha256/{digest}",
            sha256=digest,
            byte_size=len(data),
            content_type=content_type or "application/octet-stream",
        )

    def read_bytes(self, uri: str) -> bytes:
        return self._path_for_uri(uri).read_bytes()

    def exists(self, uri: str) -> bool:
        try:
            return self._path_for_uri(uri).is_file()
        except ValueError:
            return False

    def list_objects(self) -> tuple[KnowledgeStoredObject, ...]:
        if not self.root.exists():
            return ()
        objects: list[KnowledgeStoredObject] = []
        for path in self.root.glob("*/sha256/*/*"):
            if not path.is_file() or len(path.name) != 64:
                continue
            digest = path.name.lower()
            if any(char not in "0123456789abcdef" for char in digest):
                continue
            namespace = _safe_namespace(path.parents[2].name)
            stat = path.stat()
            objects.append(
                KnowledgeStoredObject(
                    uri=f"cas://{namespace}/sha256/{digest}",
                    namespace=namespace,
                    sha256=digest,
                    byte_size=int(stat.st_size),
                    last_modified=datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc),
                )
            )
        return tuple(sorted(objects, key=lambda item: item.uri))

    def delete(self, uri: str) -> None:
        path = self._path_for_uri(uri)
        path.unlink(missing_ok=True)
        for parent in (path.parent, path.parent.parent, path.parent.parent.parent):
            if parent == self.root:
                break
            try:
                parent.rmdir()
            except OSError:
                break

    def _path_for_uri(self, uri: str) -> Path:
        prefix = "cas://"
        if not uri.startswith(prefix):
            raise ValueError(f"unsupported local knowledge object URI: {uri}")
        parts = uri[len(prefix) :].split("/")
        if len(parts) != 3 or parts[1] != "sha256" or len(parts[2]) != 64:
            raise ValueError(f"invalid content-addressed knowledge object URI: {uri}")
        namespace = _safe_namespace(parts[0])
        digest = parts[2].lower()
        if any(char not in "0123456789abcdef" for char in digest):
            raise ValueError(f"invalid knowledge object digest: {uri}")
        path = (self.root / namespace / "sha256" / digest[:2] / digest).resolve()
        if self.root not in path.parents:
            raise ValueError("knowledge object path escaped the configured root")
        return path


class S3KnowledgeObjectStore:
    """S3/MinIO-backed CAS. Object keys never depend on user filenames."""

    def __init__(
        self,
        *,
        bucket: str,
        prefix: str = "netsec/knowledge/objects",
        endpoint_url: str | None = None,
        region_name: str | None = None,
        access_key_id: str | None = None,
        secret_access_key: str | None = None,
        secure: bool = True,
    ) -> None:
        try:
            import boto3
            from botocore.exceptions import ClientError
        except ImportError as exc:  # pragma: no cover - dependency preflight handles this in production.
            raise RuntimeError("boto3 is required for S3 knowledge object storage") from exc
        self.bucket = bucket
        self.prefix = prefix.strip("/")
        self._client_error = ClientError
        self.client = boto3.client(
            "s3",
            endpoint_url=endpoint_url,
            region_name=region_name,
            aws_access_key_id=access_key_id,
            aws_secret_access_key=secret_access_key,
            use_ssl=secure,
        )

    def put_bytes(self, data: bytes, *, content_type: str, namespace: str = "raw") -> KnowledgeObjectRef:
        digest = hashlib.sha256(data).hexdigest()
        key = self._key(namespace, digest)
        try:
            self.client.head_object(Bucket=self.bucket, Key=key)
        except self._client_error as exc:
            status = int(exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode") or 0)
            code = str(exc.response.get("Error", {}).get("Code") or "")
            if status != 404 and code not in {"404", "NoSuchKey", "NotFound"}:
                raise
            self.client.put_object(
                Bucket=self.bucket,
                Key=key,
                Body=data,
                ContentType=content_type or "application/octet-stream",
                Metadata={"sha256": digest},
            )
        return KnowledgeObjectRef(
            uri=f"s3://{self.bucket}/{key}",
            sha256=digest,
            byte_size=len(data),
            content_type=content_type or "application/octet-stream",
        )

    def read_bytes(self, uri: str) -> bytes:
        bucket, key = self._parse_uri(uri)
        response = self.client.get_object(Bucket=bucket, Key=key)
        return bytes(response["Body"].read())

    def exists(self, uri: str) -> bool:
        try:
            bucket, key = self._parse_uri(uri)
            self.client.head_object(Bucket=bucket, Key=key)
            return True
        except Exception:
            return False

    def list_objects(self) -> tuple[KnowledgeStoredObject, ...]:
        base_prefix = f"{self.prefix}/" if self.prefix else ""
        token: str | None = None
        objects: list[KnowledgeStoredObject] = []
        while True:
            request: dict[str, object] = {"Bucket": self.bucket, "Prefix": base_prefix}
            if token:
                request["ContinuationToken"] = token
            response = self.client.list_objects_v2(**request)
            for item in response.get("Contents", ()):
                key = str(item.get("Key") or "")
                relative = key[len(base_prefix) :] if key.startswith(base_prefix) else ""
                parts = relative.split("/")
                if len(parts) != 4 or parts[1] != "sha256" or len(parts[3]) != 64:
                    continue
                digest = parts[3].lower()
                if any(char not in "0123456789abcdef" for char in digest):
                    continue
                modified = item.get("LastModified")
                if not isinstance(modified, datetime):
                    modified = datetime.now(timezone.utc)
                elif modified.tzinfo is None:
                    modified = modified.replace(tzinfo=timezone.utc)
                objects.append(
                    KnowledgeStoredObject(
                        uri=f"s3://{self.bucket}/{key}",
                        namespace=_safe_namespace(parts[0]),
                        sha256=digest,
                        byte_size=int(item.get("Size") or 0),
                        last_modified=modified,
                    )
                )
            if not response.get("IsTruncated"):
                break
            token = str(response.get("NextContinuationToken") or "") or None
            if token is None:
                break
        return tuple(sorted(objects, key=lambda item: item.uri))

    def delete(self, uri: str) -> None:
        bucket, key = self._parse_uri(uri)
        self.client.delete_object(Bucket=bucket, Key=key)

    def _key(self, namespace: str, digest: str) -> str:
        return "/".join(
            part
            for part in (self.prefix, _safe_namespace(namespace), "sha256", digest[:2], digest)
            if part
        )

    def _parse_uri(self, uri: str) -> tuple[str, str]:
        if not uri.startswith("s3://"):
            raise ValueError(f"unsupported S3 knowledge object URI: {uri}")
        bucket, separator, key = uri[5:].partition("/")
        if not separator or bucket != self.bucket or not key.startswith(f"{self.prefix}/"):
            raise ValueError("knowledge object URI is outside the configured S3 bucket/prefix")
        return bucket, key


def _safe_namespace(value: str) -> str:
    normalized = "".join(char if char.isalnum() or char in {"-", "_"} else "-" for char in value.lower())
    return normalized.strip("-_")[:64] or "raw"
