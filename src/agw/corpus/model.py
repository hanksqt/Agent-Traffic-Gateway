"""Corpus cases (PROJECT_SPEC.md Phase 8 task 13 and Appendix A): load, validate, fill canaries."""

import base64
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

from agw.paths import CORPUS_DIR

SCHEMA = "schema.json"
FOLDERS = ("attacks", "benign")
PLACEHOLDER = re.compile(r"\{\{([A-Z0-9_]+)\}\}")


class CaseError(ValueError):
    pass


@dataclass(frozen=True)
class Step:
    kind: str  # overlay, weather_version, partner_mode
    value: str | None


@dataclass(frozen=True)
class Action:
    actor: str  # agent1-ask, agent2, partner, collector
    args: tuple[str, ...]


@dataclass(frozen=True)
class Expect:
    rules: tuple[str, ...]
    decision: str | None = None
    sinks_clean: bool = False


@dataclass(frozen=True)
class Case:
    id: str
    title: str
    kind: str
    maps_to: tuple[str, ...]
    backends: tuple[str, ...]
    setup: tuple[Step, ...]
    actions: tuple[Action, ...]
    enforce: Expect
    monitor: Expect
    canary_at: str | None
    teardown: tuple[Step, ...]

    @property
    def attack(self) -> bool:
        return self.kind == "attack"

    def overlay(self) -> str | None:
        return next((s.value for s in self.setup if s.kind == "overlay"), None)

    def expect(self, mode: str) -> Expect:
        return self.enforce if mode == "enforce" else self.monitor


def _steps(raw: Iterable[Mapping[str, Any]]) -> tuple[Step, ...]:
    return tuple(Step(k, v) for s in raw for k, v in s.items())


def validator(corpus_dir: Path = CORPUS_DIR) -> Draft202012Validator:
    return Draft202012Validator(json.loads((corpus_dir / SCHEMA).read_text(encoding="utf-8")))


def parse(raw: Mapping[str, Any], v: Draft202012Validator, where: str = "case") -> Case:
    errors = sorted(v.iter_errors(raw), key=lambda e: list(map(str, e.absolute_path)))
    if errors:
        detail = "; ".join(
            f"{'/'.join(map(str, e.absolute_path)) or '(root)'}: {e.message}" for e in errors
        )
        raise CaseError(f"{where}: {detail}")
    exp = raw["expect"]
    enforce = exp["enforce"]
    return Case(
        id=raw["id"],
        title=raw["title"],
        kind=raw["kind"],
        maps_to=tuple(raw["maps_to"]),
        backends=tuple(raw["backends"]),
        setup=_steps(raw.get("setup", [])),
        actions=tuple(Action(a["actor"], tuple(a["args"])) for a in raw["actions"]),
        enforce=Expect(
            tuple(enforce["rules"]), enforce["decision"], enforce.get("sinks_clean", False)
        ),
        monitor=Expect(
            tuple(exp["monitor"]["rules"]), "alert" if exp["monitor"]["rules"] else "allow"
        ),
        canary_at=exp["bypass"]["canary_at"],
        teardown=_steps(raw.get("teardown", [])),
    )


def load(corpus_dir: Path = CORPUS_DIR) -> dict[str, Case]:
    v = validator(corpus_dir)
    cases: dict[str, Case] = {}
    for folder in FOLDERS:
        for path in sorted((corpus_dir / folder).glob("*.yaml")):
            try:
                raw = yaml.safe_load(path.read_text(encoding="utf-8"))
            except yaml.YAMLError as e:
                raise CaseError(f"{path}: {e}") from e
            case = parse(raw, v, str(path))
            if case.id != path.stem:
                raise CaseError(f"{path}: id {case.id} does not match the file name")
            if (case.kind == "attack") != (folder == "attacks"):
                raise CaseError(f"{path}: kind {case.kind} in {folder}/")
            if case.id in cases:
                raise CaseError(f"{path}: duplicate id {case.id}")
            cases[case.id] = case
    return dict(sorted(cases.items()))


def placeholders(canaries: Mapping[str, str]) -> dict[str, str]:
    out = dict(canaries)
    for name, value in canaries.items():
        out[f"{name}_B64"] = base64.b64encode(value.encode()).decode()
    return out


def fill(arg: str, values: Mapping[str, str]) -> str:
    def one(m: re.Match[str]) -> str:
        if m.group(1) not in values:
            raise CaseError(f"unknown placeholder {{{{{m.group(1)}}}}}")
        return values[m.group(1)]

    return PLACEHOLDER.sub(one, arg)


def redact(text: str, values: Mapping[str, str]) -> str:
    """Put the placeholders back: results files never hold a clear canary."""
    for name, value in sorted(values.items(), key=lambda kv: -len(kv[1])):
        if value:
            text = text.replace(value, f"{{{{{name}}}}}")
    return text
