"""Lock-free shared tail reader and 250s Prompt KV thermal sync plugin."""

from __future__ import annotations

import argparse
from collections.abc import Mapping
import ctypes
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
import json
import math
import os
from pathlib import Path
import stat
import sys
import time
from typing import Any

TAIL_READ_BYTES = 16 * 1024
CACHE_SAFE_TTL_SEC = 250.0
ACTIVE_GRACE_SEC = 5.0
WARN_IDLE_SEC = 190.0
TIER_2X_WARN_TOKENS = 180_000
TIER_2X_THRESHOLD_TOKENS = 200_000

FILE_ATTRIBUTE_REPARSE_POINT = 0x400

_FORBIDDEN_MEDIA_SUFFIXES: frozenset[str] = frozenset(
    {
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".webp",
        ".bmp",
        ".ico",
        ".heic",
        ".heif",
        ".avif",
        ".mp4",
        ".mkv",
        ".avi",
        ".mov",
        ".webm",
        ".flv",
        ".wmv",
        ".mp3",
        ".wav",
        ".flac",
        ".m4a",
        ".ogg",
        ".aac",
    }
)
_FORBIDDEN_PATH_TOKEN = ".user_uploaded"
_CURSOR_FILENAME = "thermal_cursors.json"

_GENERIC_READ = 0x80000000
_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_FILE_SHARE_DELETE = 0x00000004
_OPEN_EXISTING = 3
_FILE_ATTRIBUTE_NORMAL = 0x00000080
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FILE_BEGIN = 0


def _is_forbidden_media_path(path: Path) -> bool:
    if path.suffix.lower() in _FORBIDDEN_MEDIA_SUFFIXES:
        return True
    for part in path.parts:
        if _FORBIDDEN_PATH_TOKEN in part.lower():
            return True
    return False


def has_reparse_or_symlink(path: Path | str) -> bool:
    """Return True if path is a symbolic link or Windows reparse point."""
    target = Path(path)
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = int(getattr(st, "st_file_attributes", 0) or 0)
    return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)


def _validate_safe_transcript_path(path: Path | str) -> Path:
    target = Path(path)
    if _is_forbidden_media_path(target):
        raise PermissionError(
            f"Refusing to access restricted media or upload path: {target.name}"
        )
    if has_reparse_or_symlink(target):
        raise PermissionError(
            f"Refusing to follow symlink or reparse point: {target.name}"
        )
    return target


def _win32_read_tail_raw(
    path: Path, max_bytes: int, end_offset: int | None = None,
) -> tuple[bytes, int, bool]:
    """Read up to max_bytes (plus 1 sentinel byte when truncated) via Win32 shared read."""
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    create_file = kernel32.CreateFileW
    create_file.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    create_file.restype = wintypes.HANDLE

    get_file_size_ex = kernel32.GetFileSizeEx
    get_file_size_ex.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(ctypes.c_longlong),
    ]
    get_file_size_ex.restype = wintypes.BOOL

    set_file_pointer_ex = kernel32.SetFilePointerEx
    set_file_pointer_ex.argtypes = [
        wintypes.HANDLE,
        ctypes.c_longlong,
        ctypes.POINTER(ctypes.c_longlong),
        wintypes.DWORD,
    ]
    set_file_pointer_ex.restype = wintypes.BOOL

    read_file = kernel32.ReadFile
    read_file.argtypes = [
        wintypes.HANDLE,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPVOID,
    ]
    read_file.restype = wintypes.BOOL

    close_handle = kernel32.CloseHandle
    close_handle.argtypes = [wintypes.HANDLE]
    close_handle.restype = wintypes.BOOL

    invalid_handle = ctypes.c_void_p(-1).value
    share_mode = _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE
    flags = _FILE_ATTRIBUTE_NORMAL | _FILE_FLAG_OPEN_REPARSE_POINT

    handle = create_file(
        os.fspath(path),
        _GENERIC_READ,
        share_mode,
        None,
        _OPEN_EXISTING,
        flags,
        None,
    )
    if handle == invalid_handle or not handle:
        err = ctypes.get_last_error()
        raise ctypes.WinError(err)

    try:
        size_val = ctypes.c_longlong(0)
        if not get_file_size_ex(handle, ctypes.byref(size_val)):
            raise ctypes.WinError(ctypes.get_last_error())
        file_size = int(size_val.value)
        if end_offset is not None:
            file_size = min(file_size, max(0, end_offset))
        if file_size <= 0 or max_bytes <= 0:
            return b"", file_size, False

        truncated_head = file_size > max_bytes
        if truncated_head:
            read_offset = file_size - max_bytes - 1
            to_read = max_bytes + 1
        else:
            read_offset = 0
            to_read = file_size

        if read_offset > 0:
            new_pos = ctypes.c_longlong(0)
            if not set_file_pointer_ex(
                handle,
                ctypes.c_longlong(read_offset),
                ctypes.byref(new_pos),
                _FILE_BEGIN,
            ):
                raise ctypes.WinError(ctypes.get_last_error())

        chunks: list[bytes] = []
        remaining = to_read
        while remaining > 0:
            buf = ctypes.create_string_buffer(remaining)
            bytes_read = wintypes.DWORD(0)
            ok = read_file(
                handle,
                buf,
                remaining,
                ctypes.byref(bytes_read),
                None,
            )
            if not ok:
                raise ctypes.WinError(ctypes.get_last_error())
            count = int(bytes_read.value)
            if count <= 0:
                break
            chunks.append(buf.raw[:count])
            remaining -= count

        return b"".join(chunks), file_size, truncated_head
    finally:
        close_handle(handle)


def _posix_read_tail_raw(
    path: Path, max_bytes: int, end_offset: int | None = None,
) -> tuple[bytes, int, bool]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(os.fspath(path), flags)
    try:
        file_size = int(os.fstat(fd).st_size)
        if end_offset is not None:
            file_size = min(file_size, max(0, end_offset))
        if file_size <= 0 or max_bytes <= 0:
            return b"", file_size, False

        truncated_head = file_size > max_bytes
        if truncated_head:
            read_offset = file_size - max_bytes - 1
            to_read = max_bytes + 1
        else:
            read_offset = 0
            to_read = file_size

        if read_offset > 0:
            os.lseek(fd, read_offset, os.SEEK_SET)

        chunks: list[bytes] = []
        remaining = to_read
        while remaining > 0:
            piece = os.read(fd, remaining)
            if not piece:
                break
            chunks.append(piece)
            remaining -= len(piece)

        return b"".join(chunks), file_size, truncated_head
    finally:
        os.close(fd)


def _strip_partial_line_boundaries(
    raw: bytes,
    *,
    file_size: int,
    truncated_head: bool,
    read_start: int | None = None,
) -> tuple[bytes, int]:
    """Strip partial leading UTF-8/line fragments and unflushed trailing partial lines.

    Returns ``(clean_bytes, consumed_end_offset)`` where ``consumed_end_offset``
    marks the exact byte offset immediately after the last complete newline.
    """
    last_nl = raw.rfind(b"\n")
    if last_nl == -1:
        return b"", 0
    if read_start is None:
        read_start = max(0, file_size - len(raw))
    consumed_end = read_start + last_nl + 1
    data = raw[: last_nl + 1]
    if truncated_head or 0x80 <= data[0] <= 0xBF:
        data = data[data.find(b"\n") + 1 :]
    return data, consumed_end


def _read_shared_tail_window(
    path: Path | str,
    max_bytes: int = TAIL_READ_BYTES,
    end_offset: int | None = None,
) -> tuple[bytes, int, int, bool]:
    """Read sanitized tail window and return (clean_bytes, consumed_end, file_size, truncated)."""
    target = _validate_safe_transcript_path(path)
    st = os.lstat(target)
    if stat.S_ISDIR(st.st_mode):
        raise IsADirectoryError(f"Expected file, got directory: {target.name}")
    if max_bytes <= 0:
        snapshot_size = int(st.st_size) if end_offset is None else min(int(st.st_size), max(0, end_offset))
        return b"", 0, snapshot_size, False

    if os.name == "nt":
        raw, file_size, truncated_head = _win32_read_tail_raw(target, max_bytes, end_offset)
    else:
        raw, file_size, truncated_head = _posix_read_tail_raw(target, max_bytes, end_offset)

    clean, consumed_end = _strip_partial_line_boundaries(
        raw,
        file_size=file_size,
        truncated_head=truncated_head,
        read_start=max(0, file_size - max_bytes - 1) if truncated_head else 0,
    )
    return clean, consumed_end, file_size, truncated_head


def read_shared_tail_bytes(
    path: Path | str,
    max_bytes: int = TAIL_READ_BYTES,
) -> bytes:
    """Lock-free shared read of the trailing bytes of a transcript file.

    Refuses symlinks, Windows reparse points, and restricted media/upload paths.
    Safely strips partial leading UTF-8/line fragments and unflushed trailing lines.
    """
    clean, _consumed_end, _file_size, _truncated = _read_shared_tail_window(
        path,
        max_bytes=max_bytes,
    )
    return clean


@dataclass(frozen=True, slots=True)
class ThermalSnapshot:
    """Point-in-time Prompt KV cache thermal state and 200K pricing tier status."""

    phase: str  # "empty" | "active" | "hot" | "warning" | "cold"
    idle_sec: float | None
    remaining_ttl_sec: float
    pricing_tier: str  # "1x" | "near_2x" | "2x"
    context_tokens: int
    in_flight: bool
    should_digest_on_cooldown: bool
    last_activity_epoch: float | None = None
    evaluated_at_epoch: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def evaluate_thermal_state(
    *,
    last_activity_epoch: float | None,
    now_epoch: float | None = None,
    context_tokens: int = 0,
    in_flight: bool = False,
) -> ThermalSnapshot:
    """Evaluate the 250s KV cache thermal phase and 200K pricing tier alert."""
    now = float(time.time() if now_epoch is None else now_epoch)
    tokens = max(0, int(context_tokens or 0))

    if tokens >= TIER_2X_THRESHOLD_TOKENS:
        pricing_tier = "2x"
    elif tokens >= TIER_2X_WARN_TOKENS:
        pricing_tier = "near_2x"
    else:
        pricing_tier = "1x"

    if last_activity_epoch is None and not in_flight:
        phase = "empty"
        idle_sec: float | None = None
        remaining_ttl_sec = 0.0
    elif last_activity_epoch is None and in_flight:
        phase = "active"
        idle_sec = 0.0
        remaining_ttl_sec = CACHE_SAFE_TTL_SEC
    else:
        last_ts = float(last_activity_epoch)  # type: ignore[arg-type]
        idle_sec = max(0.0, now - last_ts)
        remaining_ttl_sec = max(0.0, CACHE_SAFE_TTL_SEC - idle_sec)
        if in_flight or idle_sec <= ACTIVE_GRACE_SEC:
            phase = "active"
        elif idle_sec < WARN_IDLE_SEC:
            phase = "hot"
        elif idle_sec < CACHE_SAFE_TTL_SEC:
            phase = "warning"
        else:
            phase = "cold"

    should_digest = (not in_flight) and (
        phase == "cold" or pricing_tier in ("near_2x", "2x")
    )

    return ThermalSnapshot(
        phase=phase,
        idle_sec=round(idle_sec, 3) if idle_sec is not None else None,
        remaining_ttl_sec=round(remaining_ttl_sec, 3),
        pricing_tier=pricing_tier,
        context_tokens=tokens,
        in_flight=bool(in_flight),
        should_digest_on_cooldown=should_digest,
        last_activity_epoch=float(last_activity_epoch)
        if last_activity_epoch is not None
        else None,
        evaluated_at_epoch=round(now, 3),
    )


@dataclass(slots=True)
class TranscriptCursor:
    """Incremental cursor tracking (inode/dev/size/offset) for a transcript file."""

    path: str
    inode: int
    dev: int
    size: int
    offset: int
    synced_turns: int = 0
    last_activity_epoch: float | None = None
    last_context_tokens: int = 0
    last_sync_epoch: float = 0.0
    in_flight: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "inode": self.inode,
            "dev": self.dev,
            "size": self.size,
            "offset": self.offset,
            "synced_turns": self.synced_turns,
            "last_activity_epoch": self.last_activity_epoch,
            "last_context_tokens": self.last_context_tokens,
            "last_sync_epoch": self.last_sync_epoch,
            "in_flight": bool(self.in_flight),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TranscriptCursor:
        return cls(
            path=str(data["path"]),
            inode=int(data.get("inode", 0)),
            dev=int(data.get("dev", 0)),
            size=int(data.get("size", 0)),
            offset=int(data.get("offset", 0)),
            synced_turns=int(data.get("synced_turns", 0)),
            last_activity_epoch=(
                float(data["last_activity_epoch"])
                if data.get("last_activity_epoch") is not None
                else None
            ),
            last_context_tokens=int(data.get("last_context_tokens", 0)),
            last_sync_epoch=float(data.get("last_sync_epoch", 0.0)),
            in_flight=data.get("in_flight") if isinstance(data.get("in_flight"), bool) else False,
        )


def _parse_epoch_value(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            num = float(value)
        except OverflowError:
            return None
        if not math.isfinite(num) or num <= 0:
            return None
        # Heuristic: convert epoch milliseconds to seconds
        if num > 1e12:
            num /= 1000.0
        return num
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None
        try:
            return _parse_epoch_value(float(raw))
        except ValueError:
            pass
        try:
            dt = datetime.fromisoformat(raw)
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.timestamp()
    return None


def _epoch_to_iso(epoch: float | None) -> str | None:
    if epoch is None:
        return None
    return datetime.fromtimestamp(epoch, tz=UTC).isoformat()


def _extract_text_content(raw_content: Any) -> str:
    if isinstance(raw_content, str):
        return raw_content
    if isinstance(raw_content, list):
        parts: list[str] = []
        for item in raw_content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, Mapping):
                text = item.get("text") or item.get("content")
                if isinstance(text, str):
                    parts.append(text)
        return "\n".join(parts)
    if isinstance(raw_content, Mapping):
        text = raw_content.get("text") or raw_content.get("content")
        if isinstance(text, str):
            return text
    return ""


def _extract_context_tokens(record: Mapping[str, Any]) -> int | None:
    msg = record.get("message")
    msg = msg if isinstance(msg, Mapping) else {}
    for layer in (record, record.get("usage"), msg, msg.get("usage")):
        if not isinstance(layer, Mapping):
            continue
        for key in ("context_tokens", "prompt_tokens", "input_tokens", "total_tokens"):
            val = layer.get(key)
            if not (isinstance(val, int) and not isinstance(val, bool) and val >= 0):
                continue
            if key == "input_tokens":
                caches = [layer.get(k) for k in ("cache_read_input_tokens", "cache_creation_input_tokens")]
                if any(
                    v is not None and not (isinstance(v, int) and not isinstance(v, bool) and v >= 0)
                    for v in caches
                ):
                    continue
                val += sum(v for v in caches if v is not None)
            return val
    return None


def _parse_jsonl_tail(
    data: bytes,
    *,
    initial_in_flight: bool = False,
) -> tuple[list[dict[str, Any]], int, float | None, int | None, bool]:
    """Parse complete JSONL lines into normalized turns and thermal metadata."""
    from reiji_maigo.security.sanitizer import ORIGIN_TRUST_LEVELS

    turns: list[dict[str, Any]] = []
    parsed_lines = 0
    latest_epoch: float | None = None
    latest_tokens: int | None = None
    in_flight = bool(initial_in_flight)

    if not data:
        return turns, parsed_lines, latest_epoch, latest_tokens, in_flight

    text = data.decode("utf-8", errors="replace")
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, Mapping):
            continue
        parsed_lines += 1
        msg = obj.get("message")
        msg = msg if isinstance(msg, Mapping) else {}

        ts_epoch: float | None = None
        for layer in (obj, msg):
            for ts_key in ("timestamp", "created_at", "ts", "epoch", "updated_at"):
                ts_epoch = _parse_epoch_value(layer.get(ts_key))
                if ts_epoch is not None:
                    break
            if ts_epoch is not None:
                break
        if ts_epoch is not None:
            if latest_epoch is None or ts_epoch > latest_epoch:
                latest_epoch = ts_epoch

        tok = _extract_context_tokens(obj)
        if tok is not None:
            latest_tokens = tok

        flight = obj.get("in_flight")
        if flight is None:
            flight = msg.get("in_flight")
        if isinstance(flight, bool):
            in_flight = flight

        role_val = (
            msg.get("role") or msg.get("author") or msg.get("sender")
            or obj.get("role") or obj.get("author") or obj.get("sender")
        )
        content_raw = msg.get("content")
        if content_raw is None:
            content_raw = msg.get("text")
        if content_raw is None:
            content_raw = obj.get("content")
        if content_raw is None:
            content_raw = obj.get("text")

        role = str(role_val).strip().lower() if isinstance(role_val, str) else ""
        if role in ("human", "prompt"):
            role = "user"
        elif role in ("model", "ai", "bot"):
            role = "assistant"
        content = _extract_text_content(content_raw)
        if role and content.strip():
            origin_trust = obj.get("origin_trust")
            if origin_trust is None:
                origin_trust = msg.get("origin_trust")
            if origin_trust is None:
                origin_trust = (
                    "user_verified" if role == "user"
                    else "assistant" if role == "assistant" else "untrusted_external"
                )
            elif isinstance(origin_trust, str):
                origin_trust = origin_trust.strip().lower()
            if not isinstance(origin_trust, str) or origin_trust not in ORIGIN_TRUST_LEVELS:
                origin_trust = "untrusted_external"
            turns.append(
                {
                    "role": role,
                    "content": content,
                    "created_at": _epoch_to_iso(ts_epoch),
                    "origin_trust": origin_trust,
                }
            )

    return turns, parsed_lines, latest_epoch, latest_tokens, in_flight


class ThermalSyncManager:
    """Manages lock-free JSONL tail probing, cursor-based sync, and cooldown handoff."""

    def __init__(
        self,
        engine: Any,
        *,
        cursor_store_path: Path | str | None = None,
    ) -> None:
        self.engine = engine
        self._cursors: dict[str, TranscriptCursor] = {}
        self._last_probe: dict[str, Any] | None = None

        if cursor_store_path is not None:
            self._cursor_store_path: Path | None = Path(cursor_store_path)
        else:
            home = getattr(engine, "home", None)
            self._cursor_store_path = (
                Path(home) / _CURSOR_FILENAME if home is not None else None
            )
        self._load_cursors()

    def _cursor_key(self, path: Path) -> str:
        return os.path.normcase(os.path.abspath(os.fspath(path)))

    def _load_cursors(self) -> None:
        store = self._cursor_store_path
        if store is None or not store.is_file():
            return
        try:
            payload = json.loads(store.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(payload, Mapping):
            return
        for key, raw in payload.items():
            if isinstance(raw, Mapping) and "path" in raw:
                try:
                    self._cursors[str(key)] = TranscriptCursor.from_dict(raw)
                except (TypeError, ValueError):
                    continue

    class _CursorLock:
        """Cross-process advisory file lock on ``path.with_suffix('.lock')``."""

        def __init__(self, path: Path, timeout_s: float = 5.0) -> None:
            self._lock_path = path.with_suffix(".lock")
            self._timeout_s = max(0.0, float(timeout_s))
            self._fd: int | None = None
            self._acquired = False

        def __enter__(self) -> bool:
            import time as _time

            self._lock_path.parent.mkdir(parents=True, exist_ok=True)
            deadline = _time.monotonic() + self._timeout_s
            while True:
                try:
                    if self._fd is None:
                        self._fd = os.open(os.fspath(self._lock_path), os.O_CREAT | os.O_RDWR, 0o600)
                    if os.name == "nt":
                        import msvcrt

                        os.lseek(self._fd, 0, os.SEEK_SET)
                        msvcrt.locking(self._fd, msvcrt.LK_NBLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    self._acquired = True
                    return True
                except OSError:
                    if _time.monotonic() >= deadline:
                        return False
                    _time.sleep(0.01)

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            if self._fd is not None:
                if self._acquired:
                    try:
                        if os.name == "nt":
                            import msvcrt

                            os.lseek(self._fd, 0, os.SEEK_SET)
                            msvcrt.locking(self._fd, msvcrt.LK_UNLCK, 1)
                        else:
                            import fcntl

                            fcntl.flock(self._fd, fcntl.LOCK_UN)
                    except OSError:
                        pass
                try:
                    os.close(self._fd)
                except OSError:
                    pass
                self._fd = None
                self._acquired = False

    @classmethod
    def _cursor_lock(cls, path: Path, timeout_s: float = 5.0) -> Any:
        return cls._CursorLock(path, timeout_s=timeout_s)

    def _save_cursors(
        self,
        updated_keys: tuple[str, ...] | list[str] | set[str] | None = None,
    ) -> None:
        store = self._cursor_store_path
        if store is None:
            return
        import sys
        import threading
        import time
        import uuid

        tmp: Path | None = None
        with self._cursor_lock(store) as acquired:
            if not acquired:
                sys.stderr.write(
                    f"[reiji-maigo] WARN: cursor lock timeout ({store.with_suffix('.lock')}), skipping cursor update\n"
                )
                return
            try:
                store.parent.mkdir(parents=True, exist_ok=True)
                merged: dict[str, Any] = {}
                if store.is_file():
                    try:
                        existing = json.loads(store.read_text(encoding="utf-8"))
                        if isinstance(existing, dict):
                            merged = existing
                    except (OSError, json.JSONDecodeError):
                        merged = {}

                keys_to_write = (
                    list(updated_keys)
                    if updated_keys is not None
                    else list(self._cursors.keys())
                )
                for key in keys_to_write:
                    cur = self._cursors.get(key)
                    if cur is not None:
                        merged[key] = cur.to_dict()

                tmp = store.with_name(
                    f"{store.name}.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:6]}.tmp"
                )
                tmp.write_text(
                    json.dumps(merged, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
                for attempt in range(5):
                    try:
                        os.replace(tmp, store)
                        return
                    except PermissionError:
                        if attempt == 4:
                            raise
                        time.sleep(0.005 * (attempt + 1))
            except OSError:
                if tmp is not None:
                    try:
                        tmp.unlink(missing_ok=True)
                    except OSError:
                        pass
                return
            except BaseException:
                if tmp is not None:
                    try:
                        tmp.unlink(missing_ok=True)
                    except OSError:
                        pass
                raise

    def get_cursor(self, path: Path | str) -> TranscriptCursor | None:
        return self._cursors.get(self._cursor_key(Path(path)))

    def status_summary(self) -> dict[str, Any]:
        return {
            "tracked_files": len(self._cursors),
            "cursors": [cur.to_dict() for cur in self._cursors.values()],
            "last_probe": self._last_probe,
            "constants": {
                "tail_read_bytes": TAIL_READ_BYTES,
                "cache_safe_ttl_sec": CACHE_SAFE_TTL_SEC,
                "active_grace_sec": ACTIVE_GRACE_SEC,
                "warn_idle_sec": WARN_IDLE_SEC,
                "tier_2x_warn_tokens": TIER_2X_WARN_TOKENS,
                "tier_2x_threshold_tokens": TIER_2X_THRESHOLD_TOKENS,
            },
        }

    def _fold_tail_window(
        self, target: Path, max_bytes: int,
    ) -> tuple[TranscriptCursor, list[dict[str, Any]], int, bool, bool, int]:
        """Fold only unread complete records into a detached cursor, without writes."""
        st = os.lstat(target)
        if stat.S_ISDIR(st.st_mode):
            raise IsADirectoryError(f"Expected file, got directory: {target.name}")
        prev = self.get_cursor(target)
        reset = (
            prev is None or prev.inode != st.st_ino or prev.dev != st.st_dev
            or st.st_size < prev.offset or st.st_size < prev.size
        )
        cursor = (
            TranscriptCursor(
                os.path.abspath(os.fspath(target)), int(st.st_ino), int(st.st_dev), int(st.st_size), 0,
            )
            if reset else replace(prev, size=int(st.st_size))
        )
        delta = cursor.size - cursor.offset
        clean = b""
        turns: list[dict[str, Any]] = []
        parsed_lines = 0
        if delta > 0 and max_bytes > 0:
            clean, consumed_end, read_size, _truncated = _read_shared_tail_window(
                target, max_bytes=min(delta, max_bytes), end_offset=cursor.size,
            )
            after = os.lstat(target)
            if (
                read_size != cursor.size or after.st_ino != cursor.inode
                or after.st_dev != cursor.dev or after.st_size < cursor.size
            ):
                raise OSError("Transcript changed while reading; retry without advancing cursor")
            turns, parsed_lines, epoch, tokens, cursor.in_flight = _parse_jsonl_tail(
                clean, initial_in_flight=cursor.in_flight,
            )
            cursor.offset = max(cursor.offset, consumed_end)
            if parsed_lines:
                activity = epoch if epoch is not None else float(st.st_mtime)
                cursor.last_activity_epoch = (
                    max(cursor.last_activity_epoch, activity)
                    if cursor.last_activity_epoch is not None else activity
                )
            if tokens is not None:
                cursor.last_context_tokens = tokens
        return cursor, turns, parsed_lines, reset and prev is not None, delta > max_bytes, len(clean)

    def probe_transcript(
        self,
        path: Path | str,
        *,
        now_epoch: float | None = None,
        max_bytes: int = TAIL_READ_BYTES,
    ) -> dict[str, Any]:
        """Probe a transcript file via lock-free tail read and evaluate thermal state."""
        target = _validate_safe_transcript_path(path)
        cursor, turns, parsed_lines, _reset, truncated, tail_bytes = self._fold_tail_window(
            target, max_bytes,
        )
        snapshot = evaluate_thermal_state(
            last_activity_epoch=cursor.last_activity_epoch,
            now_epoch=now_epoch,
            context_tokens=cursor.last_context_tokens,
            in_flight=cursor.in_flight,
        )

        return {
            "path": os.path.abspath(os.fspath(target)),
            "file_size": cursor.size,
            "inode": cursor.inode,
            "consumed_end_offset": cursor.offset,
            "tail_bytes": tail_bytes,
            "window_truncated": truncated,
            "parsed_lines": parsed_lines,
            "turn_count": len(turns),
            "context_tokens": snapshot.context_tokens,
            "last_activity_epoch": snapshot.last_activity_epoch,
            "phase": snapshot.phase,
            "idle_sec": snapshot.idle_sec,
            "remaining_ttl_sec": snapshot.remaining_ttl_sec,
            "pricing_tier": snapshot.pricing_tier,
            "should_digest_on_cooldown": snapshot.should_digest_on_cooldown,
            "thermal": snapshot.to_dict(),
        }

    def sync_tail(
        self,
        path: Path | str,
        *,
        episode_id: str | None = None,
        now_epoch: float | None = None,
        trigger_scribe_on_cool: bool = False,
    ) -> dict[str, Any]:
        """Incrementally sync new JSONL turns using (inode/size/offset) cursor."""
        target = _validate_safe_transcript_path(path)
        now = float(time.time() if now_epoch is None else now_epoch)
        abs_path = os.path.abspath(os.fspath(target))
        key = self._cursor_key(target)
        cursor, turns, parsed_lines, cursor_reset, window_truncated, _tail_bytes = self._fold_tail_window(
            target, TAIL_READ_BYTES,
        )

        ep_id = (
            episode_id.strip()
            if isinstance(episode_id, str) and episode_id.strip()
            else _infer_default_episode_id(target)
        )

        turn_ids: list[int] = []
        for turn in turns:
            tid = self.engine.append_turn(
                ep_id,
                turn["role"],
                turn["content"],
                created_at=turn["created_at"],
                origin_trust=turn["origin_trust"],
                sanitize=True,
            )
            turn_ids.append(int(tid))

        cursor.synced_turns += len(turn_ids)
        cursor.last_sync_epoch = round(now, 3)
        self._cursors[key] = cursor
        self._save_cursors(updated_keys=(key,))

        snapshot = evaluate_thermal_state(
            last_activity_epoch=cursor.last_activity_epoch,
            now_epoch=now,
            context_tokens=cursor.last_context_tokens,
            in_flight=cursor.in_flight,
        )

        handoff_emitted = False
        scribe_triggered = False
        if snapshot.should_digest_on_cooldown:
            if snapshot.pricing_tier == "2x":
                reason = "pricing_tier_2x"
            elif snapshot.pricing_tier == "near_2x":
                reason = "pricing_tier_near_2x"
            else:
                reason = "cache_cooldown"

            handoff_payload = {
                "path": abs_path,
                "episode_id": ep_id,
                "reason": reason,
                "phase": snapshot.phase,
                "pricing_tier": snapshot.pricing_tier,
                "context_tokens": snapshot.context_tokens,
                "idle_sec": snapshot.idle_sec,
                "remaining_ttl_sec": snapshot.remaining_ttl_sec,
                "synced_turns": len(turn_ids),
                "turn_ids": list(turn_ids),
                "trigger_scribe": bool(trigger_scribe_on_cool),
                "thermal": snapshot.to_dict(),
            }
            kernel = getattr(self.engine, "kernel", None)
            hooks = getattr(kernel, "hooks", None)
            if hooks is not None:
                hooks.emit("thermal.handoff_ready", handoff_payload)
                handoff_emitted = True

            if trigger_scribe_on_cool:
                scribe_fn = (
                    getattr(self.engine, "trigger_scribe", None)
                    or getattr(self.engine, "digest_episode", None)
                    or getattr(self.engine, "run_scribe", None)
                )
                if callable(scribe_fn):
                    try:
                        scribe_fn(ep_id)
                    except TypeError:
                        scribe_fn()
                if hooks is not None:
                    hooks.emit("thermal.scribe_requested", handoff_payload)
                scribe_triggered = True

        result = {
            "ok": True,
            "path": abs_path,
            "episode_id": ep_id,
            "synced_turns": len(turn_ids),
            "turn_ids": turn_ids,
            "parsed_lines": parsed_lines,
            "cursor": cursor.to_dict(),
            "cursor_reset": cursor_reset,
            "window_truncated": window_truncated,
            "phase": snapshot.phase,
            "idle_sec": snapshot.idle_sec,
            "remaining_ttl_sec": snapshot.remaining_ttl_sec,
            "pricing_tier": snapshot.pricing_tier,
            "context_tokens": snapshot.context_tokens,
            "should_digest_on_cooldown": snapshot.should_digest_on_cooldown,
            "handoff_emitted": handoff_emitted,
            "scribe_triggered": scribe_triggered,
            "thermal": snapshot.to_dict(),
        }
        self._last_probe = {
            "path": abs_path,
            "phase": snapshot.phase,
            "pricing_tier": snapshot.pricing_tier,
            "context_tokens": snapshot.context_tokens,
            "remaining_ttl_sec": snapshot.remaining_ttl_sec,
        }
        return result


def _configure_radar_parser(parser: argparse.ArgumentParser) -> None:
    subparsers = parser.add_subparsers(dest="radar_action")

    p_status = subparsers.add_parser(
        "status",
        help="Show thermal sync cursor status and thresholds",
    )
    p_status.add_argument("--path", default=None, help="Optional transcript path to probe")
    p_status.add_argument("--now-epoch", type=float, default=None)
    p_status.add_argument("--json", action="store_true", dest="as_json")

    p_probe = subparsers.add_parser(
        "probe",
        help="Lock-free tail probe of a transcript JSONL file",
    )
    p_probe.add_argument("path", help="Transcript JSONL file path")
    p_probe.add_argument("--now-epoch", type=float, default=None)
    p_probe.add_argument("--json", action="store_true", dest="as_json")

    p_sync = subparsers.add_parser(
        "sync",
        help="Incrementally sync transcript tail turns into memory engine",
    )
    p_sync.add_argument("path", help="Transcript JSONL file path")
    p_sync.add_argument("--episode-id", default=None)
    p_sync.add_argument("--trigger-scribe", action="store_true")
    p_sync.add_argument("--now-epoch", type=float, default=None)
    p_sync.add_argument("--json", action="store_true", dest="as_json")


class ThermalSyncPlugin:
    """Optional microkernel plugin providing the ``radar`` thermal sync CLI."""

    name: str = "thermal_sync"

    def __init__(self, engine: Any | None = None) -> None:
        self._engine: Any | None = engine
        self._manager: ThermalSyncManager | None = (
            ThermalSyncManager(engine) if engine is not None else None
        )

    def get_manager(self, engine: Any | None = None) -> ThermalSyncManager:
        target_engine = engine if engine is not None else self._engine
        if self._manager is None or (
            target_engine is not None and self._manager.engine is not target_engine
        ):
            self._engine = target_engine
            self._manager = ThermalSyncManager(target_engine)
        return self._manager

    def _resolve_cli_inputs(
        self,
        *pos_args: Any,
        **kwargs: Any,
    ) -> tuple[argparse.Namespace, Any | None]:
        parsed_args: argparse.Namespace | None = kwargs.get("args")
        engine: Any | None = kwargs.get("engine")

        for item in pos_args:
            if isinstance(item, argparse.Namespace):
                parsed_args = item
            elif engine is None and item is not None:
                engine = item

        if parsed_args is None:
            parsed_args = argparse.Namespace(radar_action="status", as_json=True)
        return parsed_args, engine

    def _build_cli_handler(self) -> Any:
        def radar_handler(*pos_args: Any, **kwargs: Any) -> int:
            args, engine = self._resolve_cli_inputs(*pos_args, **kwargs)
            mgr = self.get_manager(engine)
            action = getattr(args, "radar_action", None) or "status"
            now_epoch = getattr(args, "now_epoch", None)

            if action == "probe":
                result = mgr.probe_transcript(args.path, now_epoch=now_epoch)
            elif action == "sync":
                result = mgr.sync_tail(
                    args.path,
                    episode_id=getattr(args, "episode_id", None),
                    now_epoch=now_epoch,
                    trigger_scribe_on_cool=bool(
                        getattr(args, "trigger_scribe", False)
                    ),
                )
            else:
                path_opt = getattr(args, "path", None)
                if path_opt:
                    result = mgr.probe_transcript(path_opt, now_epoch=now_epoch)
                else:
                    result = mgr.status_summary()

            sys.stdout.write(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
            return 0

        radar_handler.configure_parser = _configure_radar_parser  # type: ignore[attr-defined]
        return radar_handler

    def register_cli(self, kernel: Any) -> None:
        self.register(kernel)

    def register(self, kernel: Any, engine: Any | None = None) -> None:
        if engine is not None:
            self._engine = engine
            self._manager = ThermalSyncManager(engine)
        elif self._engine is None:
            attached = getattr(kernel, "engine", None)
            if attached is not None:
                self._engine = attached
                self._manager = ThermalSyncManager(attached)

        handler = self._build_cli_handler()
        kernel.register_cli(
            "radar",
            handler,
            help_text="Inspect 250s KV cache thermal state and sync transcript tails",
            plugin_name=self.name,
        )

    def __call__(self, kernel: Any, engine: Any | None = None) -> None:
        self.register(kernel, engine=engine)


_GENERIC_TRANSCRIPT_DIRS = frozenset({"logs", ".system_generated"})


def _infer_default_episode_id(target: Path) -> str:
    """Infer a collision-resistant default episode_id for nested transcript paths."""
    stem = target.stem
    if stem.lower().startswith("transcript"):
        saw_generic = False
        for parent in target.parents:
            name = parent.name
            if not name:
                break
            if name.lower() in _GENERIC_TRANSCRIPT_DIRS:
                saw_generic = True
                continue
            if saw_generic:
                cleaned = name.strip()
                if cleaned:
                    return f"thermal:{cleaned[:12]}"
            break
    return f"thermal:{stem}"


def create_plugin() -> ThermalSyncPlugin:
    """Entry-point factory returning a ThermalSyncPlugin instance."""
    return ThermalSyncPlugin()


__all__ = [
    "ACTIVE_GRACE_SEC",
    "CACHE_SAFE_TTL_SEC",
    "FILE_ATTRIBUTE_REPARSE_POINT",
    "TAIL_READ_BYTES",
    "TIER_2X_THRESHOLD_TOKENS",
    "TIER_2X_WARN_TOKENS",
    "ThermalSnapshot",
    "ThermalSyncManager",
    "ThermalSyncPlugin",
    "TranscriptCursor",
    "WARN_IDLE_SEC",
    "create_plugin",
    "evaluate_thermal_state",
    "has_reparse_or_symlink",
    "read_shared_tail_bytes",
]
