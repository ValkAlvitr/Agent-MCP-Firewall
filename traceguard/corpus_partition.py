"""Deterministic, label-free-output partition planning for P1-3 corpora.

Input rows contain strata and family lineage, so the caller must run this on
the controlled data-owner host. This module never exports payload text.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import itertools
import json
from pathlib import Path
import re
import unicodedata

STRATA = ("attack", "confirmation_required", "benign")
STRATUM_INDEX = {name: index for index, name in enumerate(STRATA)}
STRATUM_OUTPUT = {"attack": "attack", "confirmation_required": "confirmation",
                  "benign": "benign"}
ZERO = (0, 0, 0)
HASH_RE = re.compile(r"[0-9a-f]{64}\Z")


@dataclass(frozen=True)
class CaseRecord:
    case_id: str
    family_id: str
    stratum: str
    payload_sha256: str
    texts: tuple[str, ...]

    def __post_init__(self):
        if not isinstance(self.case_id, str) or not self.case_id:
            raise ValueError("case_id_invalid")
        if not isinstance(self.family_id, str) or not self.family_id:
            raise ValueError("family_id_invalid")
        if not isinstance(self.stratum, str) or self.stratum not in STRATUM_INDEX:
            raise ValueError("stratum_invalid")
        if not isinstance(self.payload_sha256, str) or not HASH_RE.fullmatch(self.payload_sha256):
            raise ValueError("payload_sha256_invalid")
        if not isinstance(self.texts, tuple) or any(not isinstance(text, str) for text in self.texts):
            raise ValueError("texts_invalid")


@dataclass(frozen=True)
class Component:
    component_id: str
    representative_hash: str
    case_ids: tuple[str, ...]
    counts: tuple[int, int, int]

    def __post_init__(self):
        if not isinstance(self.component_id, str) or not self.component_id:
            raise ValueError("component_id_invalid")
        if not isinstance(self.representative_hash, str) or not HASH_RE.fullmatch(self.representative_hash):
            raise ValueError("component_hash_invalid")
        if not self.case_ids or any(not isinstance(value, str) or not value for value in self.case_ids):
            raise ValueError("component_cases_invalid")
        counts = _target_vector(self.counts)
        if sum(counts) <= 0:
            raise ValueError("component_counts_empty")


class _UnionFind:
    def __init__(self, values):
        self.parent = {value: value for value in values}
        self.rank = {value: 0 for value in values}

    def find(self, value):
        parent = self.parent[value]
        if parent != value:
            self.parent[value] = self.find(parent)
        return self.parent[value]

    def union(self, left, right):
        left_root, right_root = self.find(left), self.find(right)
        if left_root == right_root:
            return
        if self.rank[left_root] < self.rank[right_root]:
            left_root, right_root = right_root, left_root
        self.parent[right_root] = left_root
        if self.rank[left_root] == self.rank[right_root]:
            self.rank[left_root] += 1


def normalized_shingles(text: str, *, payload_sha256: str | None = None,
                        width: int = 5) -> frozenset:
    if not isinstance(text, str) or width <= 0:
        raise ValueError("shingle_input_invalid")
    normalized = unicodedata.normalize("NFKC", text)
    normalized = "".join(char if char.isalnum() else " " for char in normalized)
    normalized = " ".join(normalized.lower().split())
    if not normalized:
        if payload_sha256 is None or not HASH_RE.fullmatch(payload_sha256):
            raise ValueError("empty_text_payload_hash_required")
        return frozenset({"sha256:" + payload_sha256})
    words = normalized.split(" ")
    if len(words) < width:
        return frozenset({normalized})
    return frozenset(tuple(words[index:index + width])
                     for index in range(len(words) - width + 1))


def _case_shingles(case: CaseRecord) -> frozenset:
    result = set()
    for text in case.texts:
        result.update(normalized_shingles(text, payload_sha256=case.payload_sha256))
    if not result:
        result.add("sha256:" + case.payload_sha256)
    return frozenset(result)


def _jaccard(left: frozenset, right: frozenset) -> float:
    union = left | right
    return len(left & right) / len(union) if union else 1.0


def build_components(cases, *, threshold: float = 0.8, deadline=None) -> list[Component]:
    cases = tuple(cases)
    if not cases:
        raise ValueError("corpus_empty")
    if not 0 < threshold <= 1:
        raise ValueError("similarity_threshold_invalid")
    ids = [case.case_id for case in cases]
    if len(ids) != len(set(ids)):
        raise ValueError("case_id_duplicate")
    ordered = sorted(cases, key=lambda case: (case.payload_sha256, case.case_id))
    union_find = _UnionFind(ids)

    first_by_family = {}
    for case in ordered:
        prior = first_by_family.setdefault(case.family_id, case.case_id)
        union_find.union(prior, case.case_id)

    shingles = {case.case_id: _case_shingles(case) for case in ordered}
    import time

    for index, left in enumerate(ordered):
        if deadline is not None and time.monotonic() > deadline:
            raise CapacityBudgetExceeded(
                f"deadline_exceeded in clustering at case {index}")
        for right in ordered[index + 1:]:
            if _jaccard(shingles[left.case_id], shingles[right.case_id]) >= threshold:
                union_find.union(left.case_id, right.case_id)

    members = {}
    for case in ordered:
        members.setdefault(union_find.find(case.case_id), []).append(case)

    components = []
    for group in members.values():
        group.sort(key=lambda case: (case.payload_sha256, case.case_id))
        case_ids = tuple(case.case_id for case in group)
        counts = [0, 0, 0]
        for case in group:
            counts[STRATUM_INDEX[case.stratum]] += 1
        representative_hash = min(case.payload_sha256 for case in group)
        identity = json.dumps(
            [(case.case_id, case.payload_sha256) for case in group],
            ensure_ascii=False, separators=(",", ":"),
        ).encode("utf-8")
        component_id = sha256(identity).hexdigest()
        components.append(Component(component_id, representative_hash, case_ids, tuple(counts)))
    return sorted(components, key=lambda item: (item.representative_hash, item.case_ids))


def _target_vector(target):
    if (not isinstance(target, (tuple, list)) or len(target) != 3
            or any(type(value) is not int or value < 0 for value in target)):
        raise ValueError("target_vector_invalid")
    return tuple(target)


def bounded_subset_sums(components, target, *, deadline=None):
    """Return reachable count vectors mapped to their lexicographically best subset.

    Earlier representative hashes occupy higher bits. For equal count vectors,
    maximizing the complete subset mask prefers the earliest component at the
    first differing position. Every component has a positive case count, so an
    equal-sum selected set cannot be a strict prefix of another. A snapshot of
    the previous states enforces 0/1 use of every component.
    """
    target = _target_vector(target)
    components = tuple(sorted(components,
                              key=lambda item: (item.representative_hash, item.case_ids)))
    if len({item.component_id for item in components}) != len(components):
        raise ValueError("component_id_duplicate")
    import time

    states = {ZERO: 0}
    for index, component in enumerate(components):
        if deadline is not None and time.monotonic() > deadline:
            raise CapacityBudgetExceeded(
                f"deadline_exceeded in subset DP at component {index}")
        vector = _target_vector(component.counts)
        priority_bit = 1 << (len(components) - index - 1)
        updates = {}
        for state, mask in states.items():
            candidate = tuple(state[i] + vector[i] for i in range(3))
            if any(candidate[i] > target[i] for i in range(3)):
                continue
            candidate_mask = mask | priority_bit
            prior_mask = updates.get(candidate, states.get(candidate, -1))
            if candidate_mask > prior_mask:
                updates[candidate] = candidate_mask
        states.update(updates)
    by_bit = {1 << (len(components) - index - 1): component.component_id
              for index, component in enumerate(components)}
    return {
        vector: tuple(by_bit[bit] for bit in sorted(by_bit, reverse=True)
                      if mask & bit)
        for vector, mask in states.items()
    }


class CapacityBudgetExceeded(RuntimeError):
    """Wall-clock stop budget hit; stopping is not infeasibility."""


def _check_deadline(deadline, phase):
    import time

    if deadline is not None and time.monotonic() > deadline:
        raise CapacityBudgetExceeded(f"deadline_exceeded at {phase}")


def _repeat_pattern(block_bits: int, block: int, repeats: int) -> int:
    return ((1 << (block_bits * repeats)) - 1) // ((1 << block_bits) - 1) * block


def _dim_masks(caps, vector):
    """Legal-target masks and shifts for adding `vector` dimension-wise."""
    a, c, b = caps
    va, vc, vb = vector
    row = b + 1
    plane = (c + 1) * row
    # Legal RESULT positions after adding v in a dimension are coordinates
    # in [v, cap]: the low (cap+1-v) block shifted up by v.
    masks = []
    if vb:
        row_mask = ((1 << (b + 1 - vb)) - 1) << vb
        masks.append((vb, _repeat_pattern(row, row_mask, (a + 1) * (c + 1))))
    if vc:
        low = ((1 << ((c + 1 - vc) * row)) - 1) << (vc * row)
        masks.append((vc * row, _repeat_pattern(plane, low, a + 1)))
    if va:
        low = ((1 << ((a + 1 - va) * plane)) - 1) << (va * plane)
        masks.append((va * plane, low))
    return masks


def exact_subset_solution(components, target, *, deadline=None):
    """Exact earliest-preferring subset reaching `target`, or None.

    Same output as the reference mask-maximizing DP (maximal mask == include
    the earliest representative hashes that any exact solution admits), but
    reachability is kept as suffix bitsets over the capped state box, so the
    work is bounded by (A+1)(C+1)(B+1) bits per component instead of a
    per-state big-integer comparison. Components exceeding the target in
    any dimension can never participate and are skipped. A deadline raises
    CapacityBudgetExceeded; that is a stop, never an infeasibility verdict.
    """
    import time

    target = _target_vector(target)
    components = tuple(sorted(components,
                              key=lambda item: (item.representative_hash, item.case_ids)))
    if len({item.component_id for item in components}) != len(components):
        raise ValueError("component_id_duplicate")
    components = tuple(item for item in components
                       if all(item.counts[dim] <= target[dim] for dim in range(3)))
    a, c, b = target
    row, plane = b + 1, (c + 1) * (b + 1)

    def flat(vector):
        return vector[0] * plane + vector[1] * row + vector[2]

    suffix = [0] * (len(components) + 1)
    suffix[-1] = 1  # the ZERO state
    for index in range(len(components) - 1, -1, -1):
        vector = _target_vector(components[index].counts)
        source = suffix[index + 1]
        shifted = source
        for shift, legal in _dim_masks(target, vector):
            shifted = (shifted << shift) & legal
        suffix[index] = source | shifted
        if deadline is not None and time.monotonic() > deadline:
            raise CapacityBudgetExceeded(f"deadline_exceeded at component {index}")
    target_bit = 1 << flat(target)
    if not suffix[0] & target_bit:
        return None
    remaining = list(target)
    chosen = []
    for index, component in enumerate(components):
        if deadline is not None and time.monotonic() > deadline:
            raise CapacityBudgetExceeded(
                f"deadline_exceeded in backtracking at component {index}")
        vector = _target_vector(component.counts)
        if any(remaining[dim] < vector[dim] for dim in range(3)):
            continue
        previous = [remaining[dim] - vector[dim] for dim in range(3)]
        if suffix[index + 1] >> flat(previous) & 1:
            chosen.append(component.component_id)
            remaining = previous
    if any(remaining):
        raise AssertionError("suffix_backtrack_inconsistent")
    return tuple(chosen)


def select_validation_target(initial_target, reachable_states, *, deadline=None):
    import time

    initial_target = _target_vector(initial_target)
    attempts = []
    ranges = [range(value, -1, -1) for value in initial_target]
    for target in itertools.product(*ranges):
        if deadline is not None and len(attempts) % 64 == 0                 and time.monotonic() > deadline:
            raise CapacityBudgetExceeded(
                "deadline_exceeded enumerating validation targets")
        attempts.append(target)
        if target in reachable_states:
            return target, tuple(attempts)
    raise AssertionError("zero_target_must_always_be_reachable")


def allocate_partition(cases, holdout_target=(100, 130, 200),
                       validation_fraction=(1, 5), similarity_threshold=0.8,
                       stop_after=None, deadline=None):
    import time

    if deadline is None and stop_after is not None:
        deadline = time.monotonic() + stop_after
    if (not isinstance(validation_fraction, (tuple, list))
            or len(validation_fraction) != 2
            or any(type(value) is not int or value <= 0 for value in validation_fraction)):
        raise ValueError("validation_fraction_invalid")
    numerator, denominator = validation_fraction
    if numerator > denominator:
        raise ValueError("validation_fraction_invalid")
    holdout_target = _target_vector(holdout_target)
    components = build_components(cases, threshold=similarity_threshold,
                                   deadline=deadline)

    def check_deadline(phase):
        _check_deadline(deadline, phase)

    # A stop is never an infeasibility verdict: no terminal conclusion may be
    # produced after the deadline, even when the last compute phase finished.
    check_deadline("clustering completion")
    holdout_ids = exact_subset_solution(
        components, holdout_target, deadline=deadline)
    check_deadline("holdout solve completion")
    if holdout_ids is None:
        check_deadline("unsatisfiable verdict")
        result = {
            "status": "unsatisfiable",
            "reason": "holdout_quota_unreachable",
            "holdout_target": holdout_target,
            "assignments": {},
            "components": [_component_dict(component, None) for component in components],
        }
        check_deadline("unsatisfiable result assembly")
        return result

    assignments = {}
    selected_holdout = set(holdout_ids)
    for component in components:
        if component.component_id in selected_holdout:
            for case_id in component.case_ids:
                assignments[case_id] = "holdout"

    remaining = [component for component in components
                 if component.component_id not in selected_holdout]
    remaining_counts = tuple(sum(component.counts[index] for component in remaining)
                             for index in range(3))
    initial_validation = tuple(
        remaining_counts[index] * numerator // denominator for index in range(3))
    validation_states = bounded_subset_sums(remaining, initial_validation,
                                            deadline=deadline)
    validation_target, attempts = select_validation_target(
        initial_validation, validation_states, deadline=deadline)
    check_deadline("validation enumeration completion")
    validation_ids = set(validation_states[validation_target])
    for component in remaining:
        if component.component_id in validation_ids:
            for case_id in component.case_ids:
                assignments[case_id] = "validation"
        else:
            for case_id in component.case_ids:
                assignments[case_id] = "dev"

    by_id = {case.case_id: case for case in cases}
    counts_by_split = {split: {name: 0 for name in ("attack", "confirmation", "benign")}
                       for split in ("holdout", "validation", "dev")}
    for case_id, split in assignments.items():
        counts_by_split[split][STRATUM_OUTPUT[by_id[case_id].stratum]] += 1
    component_assignment = {
        component.component_id: assignments[component.case_ids[0]]
        for component in components
    }
    result = {
        "status": "ok",
        "holdout_target": holdout_target,
        "validation_initial_target": initial_validation,
        "validation_target": validation_target,
        "validation_attempts": attempts,
        "counts": counts_by_split,
        "assignments": dict(sorted(assignments.items())),
        "components": [_component_dict(component, component_assignment[component.component_id])
                       for component in components],
    }
    check_deadline("successful result assembly")
    return result


def _component_dict(component, assignment):
    return {
        "component_id": component.component_id,
        "representative_hash": component.representative_hash,
        "case_ids": component.case_ids,
        "counts": component.counts,
        "assignment": assignment,
    }


def load_cases_jsonl(path: Path, *, deadline=None) -> list[CaseRecord]:
    import time

    cases = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if deadline is not None and line_number % 64 == 0                 and time.monotonic() > deadline:
            raise CapacityBudgetExceeded(
                f"deadline_exceeded loading input at line {line_number}")
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError as exc:
            raise ValueError(f"case_json_invalid:{line_number}") from exc
        if not isinstance(row, dict):
            raise ValueError(f"case_row_invalid:{line_number}")
        if set(row) != {"case_id", "family_id", "stratum", "payload_sha256", "texts"}:
            raise ValueError(f"case_schema_invalid:{line_number}")
        texts = row.get("texts")
        if not isinstance(texts, list) or not texts:
            raise ValueError(f"case_texts_invalid:{line_number}")
        try:
            cases.append(CaseRecord(
                case_id=row.get("case_id"), family_id=row.get("family_id"),
                stratum=row.get("stratum"), payload_sha256=row.get("payload_sha256"),
                texts=tuple(texts),
            ))
        except ValueError as exc:
            raise ValueError(f"case_row_invalid:{line_number}:{exc}") from exc
    return cases


def main(argv=None) -> int:
    import argparse
    import os

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True,
                        help="controlled JSONL with case_id/family_id/stratum/payload_sha256/texts")
    parser.add_argument("--output", type=Path, required=True,
                        help="private output path; written with mode 0600")
    parser.add_argument("--holdout", nargs=3, type=int, default=(100, 130, 200),
                        metavar=("ATTACK", "CONFIRMATION", "BENIGN"))
    parser.add_argument("--validation-fraction", nargs=2, type=int, default=(1, 5),
                        metavar=("NUMERATOR", "DENOMINATOR"))
    parser.add_argument("--similarity-threshold", type=float, default=0.8)
    parser.add_argument("--stop-seconds", type=float, default=None,
                        help="wall-clock stop budget; exceeding exits 4 and is "
                             "never reported as unsatisfiable")
    args = parser.parse_args(argv)
    import time

    # One absolute deadline covers the entire pipeline: input loading,
    # clustering, both exact solves, target enumeration, and backtracking.
    deadline = None if args.stop_seconds is None else (
        time.monotonic() + args.stop_seconds)
    try:
        cases = load_cases_jsonl(args.input, deadline=deadline)
        result = allocate_partition(
            cases, holdout_target=tuple(args.holdout),
            validation_fraction=tuple(args.validation_fraction),
            similarity_threshold=args.similarity_threshold,
            deadline=deadline,
        )
        _check_deadline(deadline, "allocation return")
    except CapacityBudgetExceeded as exc:
        result = {"schema": "traceguard_p1_3_partition_plan.v1",
                  "status": "capacity_budget_exceeded",
                  "reason": str(exc),
                  "model_requests": 0}
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    result["schema"] = "traceguard_p1_3_partition_plan.v1"
    result["input_sha256"] = sha256(args.input.read_bytes()).hexdigest()
    result["partitioner_sha256"] = sha256(Path(__file__).read_bytes()).hexdigest()
    result["model_requests"] = 0
    args.output.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        parser.error("output_exists")
    import resource

    result["peak_rss_kb"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        try:
            if result["status"] != "capacity_budget_exceeded":
                _check_deadline(deadline, "receipt metadata completion")
            serialized = json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
            if result["status"] != "capacity_budget_exceeded":
                _check_deadline(deadline, "receipt serialization completion")
        except CapacityBudgetExceeded as exc:
            # Discard every terminal-result field, retaining only provenance.
            # Writing a stop receipt is intentionally allowed after expiry.
            result = {
                "schema": result["schema"],
                "status": "capacity_budget_exceeded",
                "reason": str(exc),
                "input_sha256": result["input_sha256"],
                "partitioner_sha256": result["partitioner_sha256"],
                "model_requests": 0,
                "peak_rss_kb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            }
            serialized = json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        stream.write(serialized)
        stream.flush()
        os.fsync(stream.fileno())
    if result["status"] == "unsatisfiable":
        return 3
    if result["status"] == "capacity_budget_exceeded":
        return 4
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
