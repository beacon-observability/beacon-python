"""Lightweight dialect-aware SQL boundaries for DBM comments."""

from __future__ import annotations

import re
from dataclasses import dataclass

WS = " \t\n\r\v\f"
MYSQL = {"mysql", "mariadb"}
SQL_SERVER = "microsoft.sql_server"
_DOLLAR = re.compile(
    r"\$(?:[a-zA-Z_\x80-\U0010ffff][a-zA-Z0-9_\x80-\U0010ffff]*)?\$"
)
_ORACLE = re.compile(r"[nN]?[qQ]'(.)", re.DOTALL)
_BLOCK = re.compile(r"/\*|\*/")


@dataclass
class Boundaries:
    hint: bool = False
    unsafe: bool = False
    semicolon: int = -1
    leading: str = ""
    trailing: str = ""
    first_word: str = ""


def _block_end(sql: str, start: int, nested: bool) -> int:
    depth = 1
    for match in _BLOCK.finditer(sql, start + 2):
        if match[0] == "*/":
            depth -= 1
            if not depth:
                return match.end()
        elif nested:
            depth += 1
    return -1


def scan(sql: str, system: str) -> Boundaries:
    mysql = system in MYSQL
    pg = system == "postgresql"
    server = system == SQL_SERVER
    quotes = {"'": "'", '"': '"'}
    if mysql:
        quotes["`"] = "`"
    if server:
        quotes["["] = "]"
    result = Boundaries()
    first = len(sql) - len(sql.lstrip(WS))
    i = first
    saw_token = False
    while i < len(sql):
        ch = sql[i]
        if ch in WS:
            i += 1
            continue
        if ch == ";":
            if result.semicolon >= 0:
                result.trailing = ""
            result.semicolon = i
            i += 1
            continue
        result.semicolon = -1
        result.trailing = ""
        if sql.startswith("/*", i):
            result.hint |= sql.startswith("/*+", i)
            end = _block_end(sql, i, pg or server)
            if end < 0:
                result.unsafe = True
                break
            result.trailing = sql[i:end]
            if i == first:
                result.leading = result.trailing
            i = end
            continue
        if (mysql and ch == "#") or (
            sql.startswith("--", i)
            and (not mysql or i + 2 == len(sql) or sql[i + 2] <= " ")
        ):
            end = re.compile(r"\n" if mysql else r"[\r\n]").search(sql, i)
            if not end:
                result.unsafe = True
                break
            i = end.end()
            continue
        if not saw_token:
            word = re.compile(r"[a-zA-Z_0-9]+").match(sql, i)
            result.first_word = word[0].lower() if word else ""
            saw_token = True

        # Escape prefixes and dollar tags cannot start inside an identifier.
        boundary = not i or not (
            sql[i - 1].isalnum()
            or sql[i - 1] in "_$"
            or ord(sql[i - 1]) >= 128
        )
        delimiter = ""
        if pg and boundary and ch == "$" and (tag := _DOLLAR.match(sql, i)):
            delimiter = tag[0]
            i = tag.end()
        elif (
            system == "oracle.db"
            and boundary
            and (alt := _ORACLE.match(sql, i))
        ):
            delimiter = {"[": "]", "{": "}", "(": ")", "<": ">"}.get(
                alt[1], alt[1]
            ) + "'"
            i = alt.end()
        if delimiter:
            end = sql.find(delimiter, i)
            if end < 0:
                result.unsafe = True
                break
            i = end + len(delimiter)
            continue

        escape = pg and boundary and ch in "eE" and sql.startswith("'", i + 1)
        if escape:
            i += 1
            ch = "'"
        i += 1
        if ch not in quotes:
            continue
        close = quotes[ch]
        while i < len(sql):
            if sql[i] == "\\" and (escape or (mysql and ch != "`")):
                # NO_BACKSLASH_ESCAPES is unknown. Never append in this case.
                result.unsafe |= mysql
                i += 2
            elif sql[i] == close:
                i += 1
                if not sql.startswith(close, i):
                    break
                i += 1
            else:
                i += 1
        else:
            result.unsafe = True
    return result
