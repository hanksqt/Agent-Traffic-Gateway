"""Load policy.yaml, apply an overlay profile, validate against schema.json, build the model, and
reload when any input changes (checked at most once per second).

Overlays are a deep merge where lists replace. A reload that fails keeps the last good policy:
a typo in policy.yaml must never take the gateway down or silently disable rules.
"""

import json
import logging
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator, FormatChecker

from agw.gateway import heuristics as heur
from agw.gateway import pins as pinlib
from agw.gateway.policy.model import Policy, PolicyError, build

log = logging.getLogger(__name__)

SCHEMA = "schema.json"
POLICY = "policy.yaml"
PROFILES = "profiles"
PINS = "pins"
OVERLAY_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
CHECK_INTERVAL = 1.0


def deep_merge(base: Mapping[str, Any], over: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for k, v in over.items():
        if isinstance(v, Mapping) and isinstance(out.get(k), Mapping):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = v  # scalars and lists replace
    return out


def read_yaml(path: Path) -> dict[str, Any]:
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        raise PolicyError(f"{path}: {e}") from e
    if not isinstance(doc, dict):
        raise PolicyError(f"{path}: not a mapping")
    return doc


def overlay_path(policy_dir: Path, name: str) -> Path:
    if not OVERLAY_NAME.match(name):
        raise PolicyError(f"bad overlay name {name!r}")
    return policy_dir / PROFILES / f"{name}.yaml"


def merged(policy_dir: Path, overlay: str | None = None, base: str | None = None) -> dict[str, Any]:
    """policy.yaml, then the base profile (the local stack's `ci`), then the overlay."""
    raw = read_yaml(policy_dir / POLICY)
    if base:
        raw = deep_merge(raw, read_yaml(overlay_path(policy_dir, base)))
    if overlay:
        raw = deep_merge(raw, read_yaml(overlay_path(policy_dir, overlay)))
    return raw


def schema_errors(raw: Mapping[str, Any], policy_dir: Path) -> list[str]:
    schema = json.loads((policy_dir / SCHEMA).read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(raw), key=lambda e: list(map(str, e.absolute_path)))
    return [f"{'/'.join(map(str, e.absolute_path)) or '(root)'}: {e.message}" for e in errors]


def load(policy_dir: Path, overlay: str | None = None, base: str | None = None) -> Policy:
    raw = merged(policy_dir, overlay, base)
    errors = schema_errors(raw, policy_dir)
    if errors:
        raise PolicyError("schema: " + "; ".join(errors))
    return build(raw)


@dataclass(frozen=True)
class Bundle:
    """Everything a decision reads from disk, loaded together so it is always consistent."""

    policy: Policy
    heuristics: heur.Heuristics
    pins: pinlib.Pins
    overlay: str | None


def load_bundle(policy_dir: Path, overlay: str | None = None, base: str | None = None) -> Bundle:
    policy = load(policy_dir, overlay, base)
    hfile = (policy_dir / policy.heuristics_file).resolve()
    if not hfile.is_relative_to(policy_dir.resolve()):
        raise PolicyError(f"heuristics.file must stay inside {policy_dir}")
    try:
        h = heur.load(hfile)
        pins = pinlib.load(policy_dir / PINS)
    except (heur.HeuristicsError, pinlib.PinError) as e:
        raise PolicyError(str(e)) from e
    return Bundle(policy, h, pins, overlay)


def _stat(path: Path) -> tuple[str, int, int]:
    try:
        st = path.stat()
    except OSError:
        return (str(path), -1, -1)
    return (str(path), st.st_mtime_ns, st.st_size)


class PolicyStore:
    """The current Bundle, reloaded when a file changes. `overlay` and `reload_marker` are read
    from the gateway state directory, so `agwctl overlay set` and `agwctl reload` take effect
    within a second."""

    def __init__(
        self,
        policy_dir: Path,
        overlay_file: Path | None = None,
        reload_marker: Path | None = None,
        clock: Callable[[], float] = time.monotonic,
        base: str | None = None,
    ) -> None:
        self.policy_dir = policy_dir
        self.base = base
        self.overlay_file = overlay_file
        self.reload_marker = reload_marker
        self._clock = clock
        self._checked = -CHECK_INTERVAL
        self._stamp: tuple[Any, ...] | None = None
        self._bundle: Bundle | None = None
        self.error: str | None = None
        self.reloads = 0

    def overlay(self) -> str | None:
        if self.overlay_file is None:
            return None
        try:
            name = self.overlay_file.read_text().strip()
        except OSError:
            return None
        return name or None

    def _inputs(self, overlay: str | None) -> tuple[Any, ...]:
        d = self.policy_dir
        paths = [d / POLICY, d / SCHEMA, *sorted((d).glob("*.yaml")), *pinlib.files(d / PINS)]
        for name in (self.base, overlay):
            if name and OVERLAY_NAME.match(name):
                paths.append(overlay_path(d, name))
        extra = [p for p in (self.overlay_file, self.reload_marker) if p is not None]
        return (overlay, *(_stat(p) for p in [*paths, *extra]))

    def current(self) -> Bundle:
        now = self._clock()
        if self._bundle is not None and now - self._checked < CHECK_INTERVAL:
            return self._bundle
        self._checked = now
        overlay = self.overlay()
        stamp = self._inputs(overlay)
        if stamp == self._stamp and self._bundle is not None:
            return self._bundle
        try:
            bundle = load_bundle(self.policy_dir, overlay, self.base)
        except (PolicyError, OSError, ValueError) as e:
            self.error = str(e)
            if self._bundle is None:
                raise
            log.error("policy reload failed, keeping the last good policy: %s", e)
            self._stamp = stamp  # do not retry the same broken files every second
            return self._bundle
        self._bundle, self._stamp, self.error = bundle, stamp, None
        self.reloads += 1
        return bundle
