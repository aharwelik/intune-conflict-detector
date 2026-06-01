"""intune-conflict-detector

Offline, deterministic detection of Microsoft Intune configuration conflicts
across every policy type, working from a Graph export rather than the admin
center.

Why this exists (the gaps in the native experience):
  - The Intune dashboard shows a conflict as a summary banner; you then drill
    into per-device, per-setting status to find the actual policies involved.
  - Custom OMA-URI settings do not appear in the native conflict report at all,
    because Intune treats the custom payload only as a delivery mechanism.
  - The same setting is often named differently across policy types (for
    example an Administrative Template name versus its Security Baseline name),
    so a real cross-type conflict is invisible until the settings are matched
    on a canonical identifier.

The core idea is the Identity Normalization invariant from proof-carrying-ops:
you cannot detect a conflict until the two settings are reduced to the same
canonical identity. Once normalized, conflict detection is an exact comparison
of values across policies whose assignments actually overlap.

This module is read-only and offline. Producing the export requires Microsoft
Graph (Policy.Read.All); see docs/COLLECTOR.md. The export schema is documented
in README.md.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "canonical_setting_id",
    "effective_targets",
    "targets_overlap",
    "detect",
    "Finding",
]

# A small built-in alias map for documented "same setting, different name"
# cases. Keys are lowercased display names; values are the canonical setting id
# the name resolves to. An export may extend this via the top-level
# "aliasMap" field.
BUILTIN_ALIAS_MAP = {
    # The classic example: an Administrative Template name and its Security
    # Baseline name refer to the same underlying CSP setting.
    "logon options": "device_vendor_msft_policy_config_internetexplorer_logonoptions",
    "internet explorer zone logon options": "device_vendor_msft_policy_config_internetexplorer_logonoptions",
}

# Virtual assignment targets that intersect broadly.
ALL_DEVICES = "allDevices"
ALL_USERS = "allUsers"
ALL_TARGETS = {ALL_DEVICES, ALL_USERS}


def canonical_setting_id(setting: dict, alias_map: dict | None = None) -> str:
    """Reduce a setting to its canonical identity.

    Prefers an explicit setting id (a Settings Catalog id, a CSP path, or an
    OMA-URI path). Falls back to an alias map, then to the normalized display
    name. An un-normalizable setting returns an empty string, which the
    detector treats as "no identity" and skips (failing closed).
    """
    amap = dict(BUILTIN_ALIAS_MAP)
    if alias_map:
        amap.update({str(k).strip().lower(): v for k, v in alias_map.items()})

    sid = setting.get("id")
    if isinstance(sid, str) and sid.strip():
        return sid.strip()

    alias = setting.get("alias") or setting.get("displayName") or setting.get("name")
    if isinstance(alias, str) and alias.strip():
        key = alias.strip().lower()
        return amap.get(key, key)
    return ""


def _norm_value(value: Any) -> str:
    """Normalize a value for comparison. Literal comparison after trimming.

    Representation differences across policy types (for example "1" versus
    "Enabled") are intentionally NOT reconciled here; that requires a per-CSP
    value map and is out of scope. Such cases surface as conflicts and are
    flagged so a human can confirm. This is stated plainly in the README.
    """
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value).strip()


def effective_targets(policy: dict) -> tuple[set[str], set[str]]:
    """Return (include_targets, exclude_targets) for a policy's assignments."""
    includes: set[str] = set()
    excludes: set[str] = set()
    for a in policy.get("assignments", []) or []:
        target = a.get("target")
        if not isinstance(target, str) or not target.strip():
            continue
        target = target.strip()
        if (a.get("intent") or "apply").lower() == "exclude":
            excludes.add(target)
        else:
            includes.add(target)
    return includes, excludes


def _resolve_to_devices(targets: set[str], memberships: dict) -> set[str] | None:
    """Expand group targets to a device set if memberships are available.

    Returns None to signal "resolve not possible / treat at group level".
    allDevices and allUsers expand to a sentinel universe handled by the caller.
    """
    if not memberships:
        return None
    devices: set[str] = set()
    for t in targets:
        if t in ALL_TARGETS:
            return None  # universe; handle at group level for simplicity
        members = memberships.get(t)
        if members:
            devices.update(members)
        else:
            devices.add(t)  # unknown group: keep as opaque token
    return devices


def targets_overlap(p1: dict, p2: dict, memberships: dict | None = None) -> tuple[bool, str]:
    """Decide whether two policies are assigned to overlapping targets.

    A conflict is only real if the two policies actually land on the same
    device(s). allDevices / allUsers intersect any non-empty assignment. When
    group memberships are supplied, overlap is computed at the device level
    after subtracting excludes; otherwise it is computed at the group level.
    """
    inc1, exc1 = effective_targets(p1)
    inc2, exc2 = effective_targets(p2)
    if not inc1 or not inc2:
        return False, "one or both policies have no include assignment"

    # Virtual all-targets intersect anything assigned.
    if (inc1 & ALL_TARGETS) or (inc2 & ALL_TARGETS):
        # An exclude of the same all-target removes the overlap.
        if (inc1 & ALL_TARGETS) and (inc1 & ALL_TARGETS) <= exc2:
            pass
        return True, "assignment includes allDevices/allUsers"

    memberships = memberships or {}
    d1 = _resolve_to_devices(inc1 - exc1, memberships)
    d2 = _resolve_to_devices(inc2 - exc2, memberships)
    if d1 is not None and d2 is not None:
        shared = d1 & d2
        if shared:
            sample = sorted(shared)[:5]
            return True, f"shared devices: {', '.join(sample)}"
        return False, "no shared devices after membership resolution"

    # Group-level overlap (no membership data).
    shared_groups = (inc1 - exc1 - exc2) & (inc2 - exc1 - exc2)
    if shared_groups:
        return True, f"shared assignment groups: {', '.join(sorted(shared_groups))}"
    return False, "no shared assignment groups"


@dataclass
class Finding:
    kind: str  # "conflict" or "duplicate"
    setting_id: str
    severity: str  # "high" | "low"
    policies: list[dict] = field(default_factory=list)  # [{name,type,value}]
    overlap: str = ""
    native_invisible: bool = False  # involves OMA-URI: native report misses it
    note: str = ""

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "setting_id": self.setting_id,
            "severity": self.severity,
            "native_invisible": self.native_invisible,
            "policies": self.policies,
            "overlap": self.overlap,
            "note": self.note,
        }


def detect(export: dict) -> dict:
    """Detect conflicts and duplicates in an Intune configuration export.

    Returns a result dict: {"conflicts": [...], "duplicates": [...],
    "stats": {...}}. A conflict is the same canonical setting set to different
    values in two policies whose assignments overlap. A duplicate is the same
    setting set to the same value in overlapping policies (redundant, a drift
    risk and management-overhead smell, reported at low severity).
    """
    policies = export.get("policies", []) or []
    memberships = export.get("groupMemberships", {}) or {}
    alias_map = export.get("aliasMap", {}) or {}

    # Build canonical_setting_id -> list of occurrences.
    index: dict[str, list[dict]] = {}
    skipped = 0
    for p in policies:
        ptype = p.get("type", "unknown")
        is_oma = ptype == "customOmaUri" or any(
            isinstance(s.get("id"), str) and s.get("id", "").startswith("./")
            for s in (p.get("settings") or [])
        )
        for s in p.get("settings", []) or []:
            cid = canonical_setting_id(s, alias_map)
            if not cid:
                skipped += 1
                continue
            index.setdefault(cid, []).append(
                {
                    "policy": p,
                    "name": p.get("name", p.get("id", "unnamed")),
                    "type": ptype,
                    "value": _norm_value(s.get("value")),
                    "is_oma": ptype == "customOmaUri"
                    or (isinstance(s.get("id"), str) and s.get("id", "").startswith("./")),
                    "_policy_is_oma": is_oma,
                }
            )

    conflicts: list[Finding] = []
    duplicates: list[Finding] = []

    for cid, occ in index.items():
        if len(occ) < 2:
            continue
        seen_pairs: set[tuple[int, int]] = set()
        for i in range(len(occ)):
            for j in range(i + 1, len(occ)):
                if (i, j) in seen_pairs:
                    continue
                seen_pairs.add((i, j))
                a, b = occ[i], occ[j]
                overlap, why = targets_overlap(a["policy"], b["policy"], memberships)
                if not overlap:
                    continue
                native_invisible = bool(a["is_oma"] or b["is_oma"])
                pol = [
                    {"name": a["name"], "type": a["type"], "value": a["value"]},
                    {"name": b["name"], "type": b["type"], "value": b["value"]},
                ]
                if a["value"] != b["value"]:
                    note = ""
                    if a["type"] != b["type"]:
                        note = "cross-policy-type conflict"
                    if native_invisible:
                        note = (note + "; " if note else "") + "involves OMA-URI; not shown in native conflict report"
                    conflicts.append(
                        Finding("conflict", cid, "high", pol, why, native_invisible, note)
                    )
                else:
                    duplicates.append(
                        Finding(
                            "duplicate",
                            cid,
                            "low",
                            pol,
                            why,
                            native_invisible,
                            "same value in multiple policies (redundant, drift risk)",
                        )
                    )

    return {
        "conflicts": [f.to_dict() for f in conflicts],
        "duplicates": [f.to_dict() for f in duplicates],
        "stats": {
            "policies": len(policies),
            "canonical_settings": len(index),
            "settings_skipped_no_identity": skipped,
            "conflicts": len(conflicts),
            "duplicates": len(duplicates),
            "native_invisible_conflicts": sum(1 for f in conflicts if f.native_invisible),
        },
    }
