#!/usr/bin/env python3
"""Lightweight YAML loader using PyYAML when available, with a pure-stdlib fallback."""

from __future__ import annotations

import re
from typing import Any

try:
    import yaml as _pyyaml  # type: ignore
except ImportError:  # pragma: no cover
    _pyyaml = None


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _split_inline_items(inner: str) -> list[str]:
    items: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for ch in inner:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
        elif not in_single and not in_double:
            if ch in "[{":
                depth += 1
                buf.append(ch)
            elif ch in "]}":
                depth = max(0, depth - 1)
                buf.append(ch)
            elif ch == "," and depth == 0:
                part = "".join(buf).strip()
                if part:
                    items.append(part)
                buf = []
                continue
            else:
                buf.append(ch)
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if val == "" or val in ("null", "Null", "NULL", "~"):
        return None
    if val in ("true", "True", "TRUE"):
        return True
    if val in ("false", "False", "FALSE"):
        return False
    if val == "[]":
        return []
    if val == "{}":
        return {}
    if val.startswith("[") and val.endswith("]"):
        return [_parse_scalar(item) for item in _split_inline_items(val[1:-1])]
    if val.startswith("{") and val.endswith("}"):
        out: dict[str, Any] = {}
        for item in _split_inline_items(val[1:-1]):
            if ":" in item:
                k, v = item.split(":", 1)
                out[_parse_scalar(k)] = _parse_scalar(v)
        return out
    if (val.startswith('"') and val.endswith('"')) or (
        val.startswith("'") and val.endswith("'")
    ):
        inner = val[1:-1]
        if val.startswith('"'):
            inner = (
                inner.replace('\\"', '"')
                .replace("\\n", "\n")
                .replace("\\t", "\t")
                .replace("\\\\", "\\")
            )
        else:
            inner = inner.replace("''", "'")
        return inner
    if re.fullmatch(r"-?[0-9]+", val):
        return int(val)
    if re.fullmatch(r"-?[0-9]+\.[0-9]+", val):
        return float(val)
    return val


def _split_key_value(text: str) -> tuple[str, str] | None:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                key = text[:idx].strip()
                rest = text[idx + 1 :].strip()
                if (key.startswith('"') and key.endswith('"')) or (
                    key.startswith("'") and key.endswith("'")
                ):
                    key = str(_parse_scalar(key))
                return key, rest
    return None


def _tokenize(text: str) -> list[tuple[int, str]]:
    tokens: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        cleaned = _strip_comment(raw_line)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((indent, cleaned.lstrip(" ")))
    return tokens


def _parse_block(tokens: list[tuple[int, str]], idx: int, indent: int) -> tuple[Any, int]:
    if idx >= len(tokens):
        return {}, idx
    _, first = tokens[idx]
    if first.startswith("- ") or first == "-":
        return _parse_seq(tokens, idx, indent)
    return _parse_map(tokens, idx, indent)


def _parse_seq(tokens: list[tuple[int, str]], idx: int, indent: int) -> tuple[list[Any], int]:
    result: list[Any] = []
    while idx < len(tokens):
        cur_indent, text = tokens[idx]
        if cur_indent < indent or not (text.startswith("- ") or text == "-"):
            break
        if cur_indent > indent:
            break
        after = text[1:].strip() if text == "-" else text[2:].strip()
        idx += 1
        if not after:
            if idx < len(tokens) and tokens[idx][0] > cur_indent:
                child, idx = _parse_block(tokens, idx, tokens[idx][0])
                result.append(child)
            else:
                result.append(None)
            continue
        kv = _split_key_value(after)
        if kv is not None:
            k, v = kv
            item: dict[str, Any] = {}
            if v == "":
                if idx < len(tokens) and tokens[idx][0] > cur_indent + 1:
                    child, idx = _parse_block(tokens, idx, tokens[idx][0])
                    item[k] = child
                else:
                    item[k] = {}
            else:
                item[k] = _parse_scalar(v)
            if idx < len(tokens) and tokens[idx][0] > cur_indent:
                child_indent = tokens[idx][0]
                if not (tokens[idx][1].startswith("- ") or tokens[idx][1] == "-"):
                    more, idx = _parse_map(tokens, idx, child_indent)
                    item.update(more)
            result.append(item)
        else:
            result.append(_parse_scalar(after))
    return result, idx


def _parse_map(tokens: list[tuple[int, str]], idx: int, indent: int) -> tuple[dict[str, Any], int]:
    result: dict[str, Any] = {}
    while idx < len(tokens):
        cur_indent, text = tokens[idx]
        if cur_indent < indent:
            break
        if cur_indent > indent:
            break
        if text.startswith("- ") or text == "-":
            break
        kv = _split_key_value(text)
        if kv is None:
            idx += 1
            continue
        k, v = kv
        idx += 1
        if v in ("|", ">", "|-", ">-"):
            block_lines: list[str] = []
            if idx < len(tokens) and tokens[idx][0] > cur_indent:
                block_indent = tokens[idx][0]
                while idx < len(tokens) and tokens[idx][0] >= block_indent:
                    block_lines.append(tokens[idx][1])
                    idx += 1
            joiner = "\n" if v.startswith("|") else " "
            result[k] = joiner.join(block_lines)
        elif v == "":
            if idx < len(tokens) and tokens[idx][0] > cur_indent:
                child, idx = _parse_block(tokens, idx, tokens[idx][0])
                result[k] = child
            else:
                result[k] = {}
        else:
            result[k] = _parse_scalar(v)
    return result, idx


def loads_lite(text: str) -> dict[str, Any]:
    """Parse a YAML subset into a dictionary without external dependencies."""
    tokens = _tokenize(text)
    if not tokens:
        return {}
    parsed, _ = _parse_block(tokens, 0, tokens[0][0])
    if parsed is None:
        return {}
    if not isinstance(parsed, dict):
        raise ValueError("Top-level pathway.yaml document must be a mapping")
    return parsed


def load_yaml(text: str, force_lite: bool = False) -> dict[str, Any]:
    """Load YAML mapping using PyYAML if available, else stdlib fallback."""
    if not force_lite and _pyyaml is not None:
        loaded = _pyyaml.safe_load(text)
        if loaded is None:
            return {}
        if not isinstance(loaded, dict):
            raise ValueError("Top-level pathway.yaml document must be a mapping")
        return loaded
    return loads_lite(text)
