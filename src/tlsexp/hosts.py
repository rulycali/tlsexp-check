"""Host list parsing for the certificate expiry checker."""

from __future__ import annotations

import pathlib
from dataclasses import dataclass

DEFAULT_PORT = 443


class HostListError(ValueError):
    """Raised when a line in the host file cannot be interpreted."""


@dataclass(frozen=True)
class HostEntry:
    host: str
    port: int = DEFAULT_PORT

    @property
    def key(self) -> str:
        return f"{self.host}:{self.port}"


def parse_line(line: str, lineno: int = 0) -> HostEntry | None:
    text = line.strip()
    if not text or text.startswith("#"):
        return None
    port_text = ""
    if text.startswith("["):
        closing = text.find("]")
        if closing == -1:
            raise HostListError(f"line {lineno}: missing closing bracket")
        host = text[1:closing]
        rest = text[closing + 1 :]
        if rest.startswith(":"):
            port_text = rest[1:]
    elif text.count(":") == 1:
        host, port_text = text.split(":", 1)
    else:
        host = text
    if not host:
        raise HostListError(f"line {lineno}: empty host")
    port = DEFAULT_PORT
    if port_text:
        if not port_text.isdigit():
            raise HostListError(f"line {lineno}: invalid port {port_text!r}")
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise HostListError(f"line {lineno}: port out of range")
    return HostEntry(host.lower(), port)


def parse_hosts(text: str) -> list[HostEntry]:
    entries: list[HostEntry] = []
    seen: set[str] = set()
    for lineno, line in enumerate(text.splitlines(), start=1):
        entry = parse_line(line, lineno)
        if entry is None or entry.key in seen:
            continue
        seen.add(entry.key)
        entries.append(entry)
    return entries


def load_hosts(path: str | pathlib.Path) -> list[HostEntry]:
    return parse_hosts(pathlib.Path(path).read_text(encoding="utf-8"))
