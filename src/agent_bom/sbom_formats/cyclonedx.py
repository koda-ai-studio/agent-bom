"""Dependency and provenance semantics for CycloneDX software documents."""

from __future__ import annotations

import json
from collections import defaultdict, deque
from copy import deepcopy

from agent_bom.advisory_ids import upstream_advisory_ids
from agent_bom.checksums import add_checksum
from agent_bom.core.severity import severity_linked_cve
from agent_bom.db.intel_catalog import CANONICAL_INTEL_SOURCES
from agent_bom.models import Package, Vulnerability
from agent_bom.scanners.enrichment_apply import apply_epss_entry

_CONTEXT_ROLES = {"ai-agent", "mcp-server", "dependency-surface"}
_VENDOR_FEEDS = frozenset({"nvidia_csaf", "amd_psirt", "intel_psirt", "nodejs_security_wg"})


def software_components(document: dict) -> list[dict]:
    """Flatten component containment without treating it as a dependency edge."""
    top = document.get("components", [])
    if not isinstance(top, list):
        raise ValueError("Invalid CycloneDX components")
    pending = list(top)
    metadata = document.get("metadata", {})
    root = metadata.get("component", {}) if isinstance(metadata, dict) else {}
    if isinstance(root, dict):
        children = root.get("components", [])
        if not isinstance(children, list):
            raise ValueError("Invalid CycloneDX nested components")
        pending.extend(children)
    components = []
    refs = set()
    while pending:
        component = pending.pop()
        if not isinstance(component, dict):
            continue
        ref = component.get("bom-ref")
        if isinstance(ref, str):
            if ref in refs:
                raise ValueError("Duplicate CycloneDX component reference")
            refs.add(ref)
        components.append(component)
        children = component.get("components", [])
        if not isinstance(children, list):
            raise ValueError("Invalid CycloneDX nested components")
        pending.extend(children)
    return list(reversed(components))


def component_properties(component: dict) -> dict[str, str]:
    return {
        p["name"]: p["value"]
        for p in component.get("properties", [])
        if isinstance(p, dict) and isinstance(p.get("name"), str) and isinstance(p.get("value"), str)
    }


def is_context_component(component: dict) -> bool:
    return not component.get("purl") and component_properties(component).get("agent-bom:type") in _CONTEXT_ROLES


def dependency_map(document: dict) -> dict[str, set[str]]:
    edges: dict[str, set[str]] = defaultdict(set)
    for row in document.get("dependencies", []):
        if isinstance(row, dict) and isinstance(row.get("ref"), str) and isinstance(row.get("dependsOn"), list):
            edges[row["ref"]].update(value for value in row["dependsOn"] if isinstance(value, str))
    return edges


def restore_package_metadata(package: Package, component: dict) -> None:
    props = component_properties(component)
    for digest in component.get("hashes", []):
        if isinstance(digest, dict) and isinstance(digest.get("alg"), str) and isinstance(digest.get("content"), str):
            add_checksum(package.checksums, digest["alg"], digest["content"])
    package.reachability_evidence = "declaration_only"
    package.version_source = "sbom_ingest"
    package.resolved_from_registry = props.get("agent-bom:resolved-from-registry") == "true"
    scope = {"required": "runtime", "optional": "optional", "excluded": "excluded"}.get(str(component.get("scope", "")), "unknown")
    package.dependency_scope = props.get("agent-bom:dependency-scope", scope)
    direct = props.get("agent-bom:is-direct")
    package.is_direct = {"true": True, "false": False}.get(direct or "")
    parent = props.get("agent-bom:parent-package")
    package.parent_package = parent or None
    depth = props.get("agent-bom:dependency-depth", "0")
    package.dependency_depth = int(depth) if depth.isdecimal() and len(depth) < 7 else 0
    package.version_evidence = [
        {
            "type": "sbom",
            "bom_ref": component.get("bom-ref"),
            "reported_version_source": props.get("agent-bom:version-source"),
            "reported_reachability_evidence": props.get("agent-bom:reachability-evidence"),
        }
    ]


def restore_dependency_hierarchy(document: dict, packages: dict[str, Package]) -> None:
    edges = dependency_map(document)
    components = {c["bom-ref"]: c for c in software_components(document) if isinstance(c, dict) and isinstance(c.get("bom-ref"), str)}
    root = document.get("metadata", {}).get("component", {}).get("bom-ref")
    roots = (
        [root]
        if isinstance(root, str) and root
        else [ref for ref, c in components.items() if component_properties(c).get("agent-bom:type") == "mcp-server"]
    )
    parents: dict[str, set[str]] = defaultdict(set)
    for parent, children in edges.items():
        if parent in packages:
            for child in children:
                if child in packages and parent != child:
                    parents[child].add(parent)
    depths: dict[str, int] = {ref: -1 for ref in roots}
    queue = deque(roots)
    while queue:
        parent = queue.popleft()
        for child in sorted(edges.get(parent, ())):
            depth = depths[parent] + (1 if child in packages else 0)
            if child not in depths or depth < depths[child]:
                depths[child] = depth
                queue.append(child)
    for ref, package in packages.items():
        package.version_evidence[0]["parent_stable_ids"] = sorted(packages[p].stable_id for p in parents[ref])
        if ref in depths:
            package.dependency_depth = max(0, depths[ref])
            package.is_direct = depths[ref] == 0
        if len(parents[ref]) == 1:
            package.parent_package = packages[next(iter(parents[ref]))].name
        elif parents[ref]:
            package.parent_package = None  # the model cannot assert one of several parents


def imported_composition_complete(document: dict) -> bool | None:
    compositions = document.get("compositions")
    if not isinstance(compositions, list) or not compositions:
        return None
    aggregates = [c.get("aggregate") for c in compositions if isinstance(c, dict)]
    if len(aggregates) != len(compositions) or any(a in {None, "unknown", "not_specified"} for a in aggregates):
        return None
    return all(a == "complete" for a in aggregates)


def vulnerability_source(vuln: Vulnerability) -> dict[str, str]:
    """Preserve the distinction between imported assertions and feed lookups.

    A finding only a vendor feed produced (no OSV record) names that feed, as
    the intel source catalog lists it, instead of OSV.
    """
    if vuln.severity_source == "sbom":
        return {"name": "SBOM"}
    if "osv" not in vuln.advisory_sources:
        catalog = {source.source_id: source for source in CANONICAL_INTEL_SOURCES if source.source_id in _VENDOR_FEEDS}
        feed = next((catalog[source] for source in vuln.advisory_sources if source in catalog), None)
        if feed is not None:
            return {"name": feed.display_name, "url": feed.homepage_url}
    return {"name": "OSV", "url": f"https://osv.dev/vulnerability/{vuln.id}"}


def vulnerability_enrichment_properties(vuln: Vulnerability, pkg_ref: str = "") -> list[dict[str, str]]:
    """Preserve scalar intelligence with the CVE supplying each value."""
    vuln_properties: list[dict[str, str]] = []
    if vuln.severity_source:
        vuln_properties.append({"name": "agent-bom:severity_source", "value": vuln.severity_source})
    linked_cve = severity_linked_cve(vuln.severity_source)
    if linked_cve:
        vuln_properties.append({"name": "agent-bom:severity_linked_cve", "value": linked_cve})
    if vuln.severity_note:
        vuln_properties.append({"name": "agent-bom:severity_note", "value": vuln.severity_note})
    if vuln.match_confidence_tier or vuln.fixed_version:
        vuln_properties.append(
            {
                "name": "agent-bom:match-evidence",
                "value": json.dumps(
                    {"affects_ref": pkg_ref, "match_confidence_tier": vuln.match_confidence_tier, "fixed_version": vuln.fixed_version},
                    sort_keys=True,
                ),
            }
        )

    if vuln.upstream_ids:
        vuln_properties.append({"name": "agent-bom:upstream_ids", "value": ",".join(vuln.upstream_ids)})
    for key in ("epss_cve_id", "kev_cve_id"):
        value = getattr(vuln, key)
        if value:
            vuln_properties.append({"name": f"agent-bom:{key}", "value": value})
    if vuln.is_kev:
        vuln_properties.append({"name": "agent-bom:kev", "value": "true"})
        if vuln.kev_date_added:
            vuln_properties.append({"name": "agent-bom:kev_date_added", "value": vuln.kev_date_added})
        if vuln.kev_due_date:
            vuln_properties.append({"name": "agent-bom:kev_due_date", "value": vuln.kev_due_date})
    if vuln.epss_score is not None:
        vuln_properties.append({"name": "agent-bom:epss_score", "value": str(vuln.epss_score)})
    if vuln.epss_percentile is not None:
        vuln_properties.append({"name": "agent-bom:epss_percentile", "value": str(vuln.epss_percentile)})
    return vuln_properties


def restore_vulnerability_enrichment(vuln: Vulnerability, vuln_data: dict) -> None:
    """Restore only the portable enrichment properties written by this exporter."""
    props = component_properties(vuln_data)
    vuln.upstream_ids = upstream_advisory_ids(props.get("agent-bom:upstream_ids", "").split(","))
    vuln.epss_cve_id = props.get("agent-bom:epss_cve_id")
    vuln.kev_cve_id = props.get("agent-bom:kev_cve_id")
    try:
        score = float(props["agent-bom:epss_score"])
        percentile = float(props["agent-bom:epss_percentile"]) if "agent-bom:epss_percentile" in props else None
    except (KeyError, TypeError, ValueError):
        pass
    else:
        key = vuln.epss_cve_id or vuln.id
        apply_epss_entry(vuln, [key], {key: {"score": score, "percentile": percentile}})
    vuln.is_kev = props.get("agent-bom:kev") == "true"
    if vuln.is_kev:
        vuln.kev_date_added = props.get("agent-bom:kev_date_added")
        vuln.kev_due_date = props.get("agent-bom:kev_due_date")


def vulnerability_for_component(vuln: Vulnerability, record: dict, component_ref: str) -> Vulnerability:
    """Restore package-scoped matching evidence without sharing mutable observations."""
    observation = deepcopy(vuln)
    tiers = set()
    fixes: set[str | None] = set()
    for prop in record.get("properties", []):
        if not isinstance(prop, dict) or prop.get("name") != "agent-bom:match-evidence":
            continue
        try:
            receipt = json.loads(prop.get("value", ""))
        except (ValueError, TypeError):
            continue
        if isinstance(receipt, dict) and receipt.get("affects_ref") == component_ref:
            if "fixed_version" in receipt:
                fix = receipt["fixed_version"]
                fixes.add(fix if isinstance(fix, str) and 0 < len(fix) <= 256 else None)
            tier = receipt.get("match_confidence_tier")
            if isinstance(tier, str) and tier:
                tiers.add(tier)
    if tiers:
        observation.match_confidence_tier = next(iter(tiers)) if len(tiers) == 1 else "unverified_range"
    if fixes:
        observation.fixed_version = next(iter(fixes)) if len(fixes) == 1 else None
    from agent_bom.core.reachability import review_only_match

    if review_only_match(observation.match_confidence_tier):
        observation.fixed_version = None
    return observation


def merge_properties(current: list[dict], incoming: list[dict]) -> list[dict]:
    """Merge component properties without dropping later security evidence."""
    merged = [dict(prop) for prop in current]
    positions = {str(prop.get("name")): index for index, prop in enumerate(merged)}
    seen = {(str(prop.get("name")), str(prop.get("value"))) for prop in merged}
    for prop in incoming:
        name = str(prop.get("name") or "")
        value = str(prop.get("value") or "")
        if (name, value) in seen:
            continue
        if name == "agent-bom:tool-count" and name in positions:
            index = positions[name]
            try:
                current_count = int(str(merged[index].get("value") or "0"))
                incoming_count = int(value)
            except ValueError:
                pass
            else:
                if incoming_count > current_count:
                    seen.discard((name, str(merged[index].get("value") or "")))
                    merged[index] = dict(prop)
                    seen.add((name, value))
                continue
        merged.append(dict(prop))
        seen.add((name, value))
        positions.setdefault(name, len(merged) - 1)
    return merged


def merge_vulnerability_observation(by_id: dict[str, dict], observation: dict) -> None:
    """Merge a vulnerability ID into one entry with all affected components."""
    vuln_id = str(observation["id"])
    existing = by_id.get(vuln_id)
    if existing is None:
        by_id[vuln_id] = observation
        return
    if existing.get("recommendation") != observation.get("recommendation"):
        existing.pop("recommendation", None)
    affected_refs = {
        str(affected.get("ref")) for affected in [*existing.get("affects", []), *observation.get("affects", [])] if affected.get("ref")
    }
    existing["affects"] = [{"ref": ref} for ref in sorted(affected_refs)]
    incoming_properties = observation.get("properties")
    if isinstance(incoming_properties, list):
        existing["properties"] = merge_properties(existing.get("properties", []), incoming_properties)


def _cdx_score_method(cvss_vector: str | None) -> str:
    """Map a CVSS vector string onto the CDX 1.7 ``scoreMethod`` enum.

    The enum separates CVSSv3 (3.0) from CVSSv31 (3.1), so a hardcoded
    ``CVSSv3`` mislabels every 3.1 and 4.0 score the scanner produces. Falls
    back to CVSSv3 when no vector is available, matching the prior default.
    """
    vector = (cvss_vector or "").strip().upper()
    if vector.startswith("CVSS:4"):
        return "CVSSv4"
    if vector.startswith("CVSS:3.1"):
        return "CVSSv31"
    if vector.startswith("CVSS:3"):
        return "CVSSv3"
    if vector and not vector.startswith("CVSS:"):
        # CVSS v2 vectors carry no version prefix (``AV:N/AC:L/Au:N/...``).
        return "CVSSv2"
    return "CVSSv3"


def vulnerability_ratings(vuln: Vulnerability) -> list[dict[str, object]]:
    """CVSS or plain severity, attributed to the linked CVE when it supplied them, then EPSS."""
    ratings: list[dict[str, object]] = []
    if vuln.cvss_score:
        cvss_rating: dict[str, object] = {
            "score": vuln.cvss_score,
            "severity": vuln.severity.value,
            "method": _cdx_score_method(vuln.cvss_vector),
        }
        if vuln.cvss_vector:
            # CDX 1.7 `ratings[].vector` is the canonical slot for the metric
            # string. Emitting a bare score forces every consumer to re-derive
            # AV/AC/PR/UI — which they cannot, so the detail was simply lost.
            cvss_rating["vector"] = vuln.cvss_vector
        ratings.append(cvss_rating)
    else:
        ratings.append({"severity": vuln.severity.value})
    linked_cve = severity_linked_cve(vuln.severity_source)
    if linked_cve:
        # The rating belongs to the linked CVE, not to the advisory carrying it.
        ratings[0]["source"] = {"name": linked_cve, "url": f"https://osv.dev/vulnerability/{linked_cve}"}
    if vuln.epss_score is not None:
        # EPSS is a probability (0.0–1.0), not a CVSS-style severity — surface it
        # as an `other`-method rating attributed to the EPSS source.
        ratings.append(
            {
                "source": {"name": "EPSS", "url": "https://www.first.org/epss/"},
                "score": vuln.epss_score,
                "method": "other",
            }
        )
    return ratings


def merge_dependencies(dependencies: list[dict]) -> list[dict]:
    """Merge repeated graph entries into a stable ref/dependsOn adjacency, keeping any ``provides`` targets."""
    by_ref: dict[str, set[str]] = {}
    provides: dict[str, set[str]] = {}
    for dependency in dependencies:
        ref = str(dependency.get("ref") or "")
        if not ref:
            continue
        targets = by_ref.setdefault(ref, set())
        targets.update(str(target) for target in dependency.get("dependsOn", []) if target)
        if dependency.get("provides"):
            provides.setdefault(ref, set()).update(str(target) for target in dependency["provides"] if target)
    return [
        {"ref": ref, "dependsOn": sorted(by_ref[ref]), **({"provides": sorted(provides[ref])} if ref in provides else {})}
        for ref in sorted(by_ref)
    ]
