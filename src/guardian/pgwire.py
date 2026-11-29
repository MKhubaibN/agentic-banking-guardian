"""A small PostgreSQL client (wire protocol v3, simple-query mode), standard library only.

Used when psycopg is not installed, so the gateway and its integration tests run with nothing but
Python. Production and CI use psycopg; this module mirrors the small part of its API the project
uses: connect(dsn) -> Connection with execute(sql, params) returning a cursor with fetchall/fetchone,
transactions via BEGIN/COMMIT, and %s placeholders. Parameters are quoted on the client, which is
safe with standard_conforming_strings = on (enforced at connect).

Supported authentication: trust, cleartext password, MD5 and SCRAM-SHA-256.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import socket
import struct
from datetime import date, datetime
from decimal import Decimal
from urllib.parse import unquote, urlparse
from uuid import UUID


class Error(Exception):
    def __init__(self, fields: dict):
        self.fields = fields
        self.sqlstate = fields.get("C")
        super().__init__(f"{fields.get('S', 'ERROR')} {self.sqlstate}: {fields.get('M', '')}")


class Json:
    def __init__(self, obj):
        self.obj = obj


def quote(v) -> str:
    if v is None:
        return "NULL"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return repr(v)
    if isinstance(v, Decimal):
        return f"'{v}'::numeric"
    if isinstance(v, (datetime, date)):
        return f"'{v.isoformat()}'"
    if isinstance(v, UUID):
        return f"'{v}'"
    if isinstance(v, (bytes, bytearray, memoryview)):
        return f"'\\x{bytes(v).hex()}'::bytea"
    if isinstance(v, Json):
        return quote(json.dumps(v.obj)) + "::jsonb"
    if isinstance(v, (list, tuple)):
        return "ARRAY[" + ",".join(quote(x) for x in v) + "]" if v else "'{}'"
    s = str(v)
    if "\x00" in s:
        raise ValueError("NUL byte in parameter")
    return "'" + s.replace("'", "''") + "'"


_PH = re.compile(r"%s|%%")


def bind(sql: str, params) -> str:
    if not params:
        return sql.replace("%%", "%")
    it = iter(params)

    def sub(m):
        return "%" if m.group(0) == "%%" else quote(next(it))

    out = _PH.sub(sub, sql)
    if next(it, _END) is not _END:
        raise ValueError("more parameters than placeholders")
    return out


_END = object()


def _parse_array(s: str) -> list:
    inner = s[1:-1]
    if not inner:
        return []
    out, cur, q, esc = [], "", False, False
    for ch in inner:
        if esc:
            cur += ch
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == '"':
            q = not q
        elif ch == "," and not q:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    out.append(cur)
    return [None if x == "NULL" else x for x in out]


def _ts(s: str) -> datetime:
    if re.search(r"[+-]\d\d$", s):
        s += ":00"
    return datetime.fromisoformat(s)


CONVERT = {
    16: lambda s: s == "t",
    20: int,
    21: int,
    23: int,
    26: int,
    700: float,
    701: float,
    1700: Decimal,
    17: lambda s: bytes.fromhex(s[2:]),
    114: json.loads,
    3802: json.loads,
    1184: _ts,
    1114: datetime.fromisoformat,
    1082: date.fromisoformat,
    2950: str,
    1009: _parse_array,
    1015: _parse_array,
}


class Cursor:
    def __init__(self, rows, status):
        self._rows, self.statusmessage = rows, status
        self.rowcount = int(status.split()[-1]) if status and status.split()[-1].isdigit() else -1

    def fetchall(self):
        return list(self._rows)

    def fetchone(self):
        return self._rows[0] if self._rows else None


class Connection:
    def __init__(self, dsn: str, row_factory=None, connect_timeout: float = 5, autocommit: bool = True):
        u = urlparse(dsn)
        self.user = unquote(u.username or os.environ.get("PGUSER", "postgres"))
        self.password = unquote(u.password) if u.password else os.environ.get("PGPASSWORD")
        db = (u.path or "/").lstrip("/") or self.user
        host = unquote(u.hostname or "") or os.environ.get("PGHOST", "localhost")
        q = dict(p.split("=", 1) for p in u.query.split("&") if "=" in p)
        host = unquote(q.get("host", host))
        port = int(u.port or q.get("port") or os.environ.get("PGPORT", 5432))
        if host.startswith("/"):
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(connect_timeout)
            self.sock.connect(f"{host}/.s.PGSQL.{port}")
        else:
            self.sock = socket.create_connection((host, port), timeout=connect_timeout)
        self.sock.settimeout(None)
        self._buf = b""
        params = {
            "user": self.user,
            "database": db,
            "client_encoding": "UTF8",
            "TimeZone": "UTC",
            "application_name": "guardian-pgwire",
        }
        body = (
            struct.pack("!I", 196608)
            + b"".join(k.encode() + b"\0" + v.encode() + b"\0" for k, v in params.items())
            + b"\0"
        )
        self.sock.sendall(struct.pack("!I", len(body) + 4) + body)
        self._auth()
        self.execute("SET standard_conforming_strings = on")

    # -- protocol
    def _recv(self, n):
        while len(self._buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise Error({"M": "server closed the connection"})
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def _msg(self):
        t = self._recv(1)
        (n,) = struct.unpack("!I", self._recv(4))
        return t, self._recv(n - 4)

    def _send(self, t: bytes, body: bytes):
        self.sock.sendall(t + struct.pack("!I", len(body) + 4) + body)

    @staticmethod
    def _fields(body):
        out = {}
        for part in body.split(b"\0"):
            if part:
                out[chr(part[0])] = part[1:].decode()
        return out

    def _auth(self):
        scram = None
        while True:
            t, body = self._msg()
            if t == b"R":
                (code,) = struct.unpack("!I", body[:4])
                if code == 0:
                    continue
                if code == 3:
                    self._send(b"p", (self.password or "").encode() + b"\0")
                elif code == 5:
                    salt = body[4:8]
                    inner = hashlib.md5(((self.password or "") + self.user).encode()).hexdigest()
                    self._send(b"p", b"md5" + hashlib.md5(inner.encode() + salt).hexdigest().encode() + b"\0")
                elif code == 10:
                    nonce = base64.b64encode(os.urandom(18)).decode()
                    first_bare = f"n=,r={nonce}"
                    msg = ("n,," + first_bare).encode()
                    self._send(b"p", b"SCRAM-SHA-256\0" + struct.pack("!I", len(msg)) + msg)
                    scram = (nonce, first_bare)
                elif code == 11:
                    nonce, first_bare = scram
                    server_first = body[4:].decode()
                    attrs = dict(kv.split("=", 1) for kv in server_first.split(","))
                    salted = hashlib.pbkdf2_hmac(
                        "sha256", (self.password or "").encode(), base64.b64decode(attrs["s"]), int(attrs["i"])
                    )
                    ckey = hmac.new(salted, b"Client Key", "sha256").digest()
                    final_bare = f"c=biws,r={attrs['r']}"
                    auth = f"{first_bare},{server_first},{final_bare}".encode()
                    sig = hmac.new(hashlib.sha256(ckey).digest(), auth, "sha256").digest()
                    proof = base64.b64encode(bytes(a ^ b for a, b in zip(ckey, sig))).decode()
                    self._send(b"p", f"{final_bare},p={proof}".encode())
                elif code == 12:
                    continue
                else:
                    raise Error({"M": f"unsupported authentication method {code}"})
            elif t == b"E":
                raise Error(self._fields(body))
            elif t == b"Z":
                return

    def execute(self, sql: str, params=None) -> Cursor:
        self._send(b"Q", bind(sql, params).encode() + b"\0")
        rows, cols, status, err = [], None, "", None
        while True:
            t, body = self._msg()
            if t == b"T":
                (n,) = struct.unpack("!H", body[:2])
                cols, pos = [], 2
                for _ in range(n):
                    end = body.index(b"\0", pos)
                    name = body[pos:end].decode()
                    oid = struct.unpack("!I", body[end + 7 : end + 11])[0]
                    cols.append((name, oid))
                    pos = end + 19
                rows = []
            elif t == b"D":
                (n,) = struct.unpack("!H", body[:2])
                pos, row = 2, {}
                for i in range(n):
                    (ln,) = struct.unpack("!i", body[pos : pos + 4])
                    pos += 4
                    name, oid = cols[i]
                    if ln == -1:
                        row[name] = None
                    else:
                        s = body[pos : pos + ln].decode()
                        pos += ln
                        row[name] = CONVERT.get(oid, str)(s)
                rows.append(row)
            elif t == b"C":
                status = body.rstrip(b"\0").decode()
            elif t == b"E":
                err = Error(self._fields(body))
            elif t == b"Z":
                if err:
                    raise err
                return Cursor(rows, status)

    def close(self):
        try:
            self._send(b"X", b"")
        finally:
            self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def connect(dsn: str, **kw) -> Connection:
    return Connection(dsn, **kw)
