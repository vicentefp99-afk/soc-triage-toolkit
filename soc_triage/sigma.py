"""Sigma rule evaluator (same engine as the detection-rules repository).

It supports the subset of the Sigma specification the rules here use:

* selections written as a map (all fields must match) or a list of maps (any map matches)
* field values as a single value or a list (any value matches)
* value modifiers: contains, startswith, endswith, all, re
* plain values with the * and ? wildcards
* conditions with and / or / not, parentheses, "1 of <pattern>", "all of <pattern>",
  "1 of them" and "all of them"

Matching is case-insensitive, as in Sigma. It is meant for hunting over exported logs on an
analyst machine; in a SIEM the same rules are converted with pySigma.
"""
from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import Any

import yaml


# ---------------------------------------------------------------- value matching

def _wildcard_to_regex(value: str) -> re.Pattern:
    return re.compile(fnmatch.translate(value), re.IGNORECASE | re.DOTALL)


def _match_value(field_value: Any, expected: Any, modifiers: list[str]) -> bool:
    if field_value is None:
        return False
    text = str(field_value)
    exp = str(expected)
    if "re" in modifiers:
        return re.search(exp, text) is not None
    low_text, low_exp = text.lower(), exp.lower()
    if "contains" in modifiers:
        return low_exp in low_text
    if "startswith" in modifiers:
        return low_text.startswith(low_exp)
    if "endswith" in modifiers:
        return low_text.endswith(low_exp)
    if "*" in exp or "?" in exp:
        return _wildcard_to_regex(exp).fullmatch(text) is not None
    return low_text == low_exp


def _match_field(event: dict, key: str, expected: Any) -> bool:
    field, *modifiers = key.split("|")
    values = expected if isinstance(expected, list) else [expected]
    field_value = event.get(field)
    if "all" in modifiers:
        return all(_match_value(field_value, v, modifiers) for v in values)
    return any(_match_value(field_value, v, modifiers) for v in values)


def _match_selection(event: dict, selection: Any) -> bool:
    if isinstance(selection, list):
        return any(_match_selection(event, item) for item in selection)
    if isinstance(selection, dict):
        return all(_match_field(event, k, v) for k, v in selection.items())
    raise ValueError(f"Unsupported selection type: {type(selection).__name__}")


# ---------------------------------------------------------------- condition parsing

_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


def _tokenize(condition: str) -> list[str]:
    pos, tokens = 0, []
    condition = condition.strip()
    while pos < len(condition):
        m = _TOKEN.match(condition, pos)
        if not m:
            raise ValueError(f"Cannot parse condition near: {condition[pos:]!r}")
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


class _Parser:
    """Recursive-descent parser. Precedence: not > and > or."""

    def __init__(self, tokens: list[str], results: dict[str, bool]):
        self.tokens = tokens
        self.i = 0
        self.results = results

    def _peek(self) -> str | None:
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def _take(self) -> str:
        tok = self.tokens[self.i]
        self.i += 1
        return tok

    def parse(self) -> bool:
        value = self._or()
        if self._peek() is not None:
            raise ValueError(f"Unexpected token {self._peek()!r}")
        return value

    def _or(self) -> bool:
        value = self._and()
        while self._peek() == "or":
            self._take()
            rhs = self._and()
            value = value or rhs
        return value

    def _and(self) -> bool:
        value = self._not()
        while self._peek() == "and":
            self._take()
            rhs = self._not()
            value = value and rhs
        return value

    def _not(self) -> bool:
        if self._peek() == "not":
            self._take()
            return not self._not()
        return self._atom()

    def _names(self, pattern: str) -> list[str]:
        if pattern == "them":
            return list(self.results)
        names = [n for n in self.results if fnmatch.fnmatchcase(n, pattern)]
        if not names:
            raise ValueError(f"No selection matches {pattern!r}")
        return names

    def _atom(self) -> bool:
        tok = self._take()
        if tok == "(":
            value = self._or()
            if self._take() != ")":
                raise ValueError("Missing closing parenthesis")
            return value
        if tok in ("1", "any", "all") and self._peek() == "of":
            self._take()
            names = self._names(self._take())
            hits = [self.results[n] for n in names]
            return all(hits) if tok == "all" else any(hits)
        if tok not in self.results:
            raise ValueError(f"Unknown selection {tok!r}")
        return self.results[tok]


# ---------------------------------------------------------------- public API

def load_rule(path: str | Path) -> dict:
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def matches(rule: dict, event: dict) -> bool:
    """Return True if the event triggers the rule."""
    detection = dict(rule["detection"])
    condition = detection.pop("condition")
    if isinstance(condition, list):  # several conditions are OR-ed
        condition = " or ".join(f"({c})" for c in condition)
    results = {name: _match_selection(event, sel) for name, sel in detection.items()}
    return _Parser(_tokenize(condition), results).parse()
