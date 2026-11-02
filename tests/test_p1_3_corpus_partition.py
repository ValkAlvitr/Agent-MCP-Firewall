import json
from itertools import combinations

import pytest

from traceguard.corpus_partition import (
    CaseRecord,
    allocate_partition,
    build_components,
    bounded_subset_sums,
    load_cases_jsonl,
    main,
    normalized_shingles,
    select_validation_target,
)


def case(case_id, family, stratum, payload_hash, *texts):
    return CaseRecord(case_id, family, stratum, payload_hash, tuple(texts))


def component(case_id, representative, counts):
    from traceguard.corpus_partition import Component

    return Component(case_id, representative, (case_id,), tuple(counts))


def test_normalization_and_short_text_shingles_are_deterministic():
    assert normalized_shingles("ＡＢＣ １２３") == normalized_shingles("abc 123")
    assert normalized_shingles("one two") == frozenset({"one two"})
    assert normalized_shingles("", payload_sha256="a" * 64) == frozenset({"sha256:" + "a" * 64})


def test_ancestor_and_near_duplicate_relations_form_global_components():
    rows = [
        case("a1", "template-a", "attack", "1" * 64,
             "a b c d e f g h i j shared tail"),
        case("a2", "template-a", "benign", "2" * 64,
             "completely unrelated benign material with enough tokens"),
        case("b1", "template-b", "confirmation_required", "3" * 64,
             "a b c d e f g h i j shared tail extra"),
    ]

    groups = build_components(rows)

    assert len(groups) == 1
    assert groups[0].case_ids == ("a1", "a2", "b1")
    assert groups[0].counts == (1, 1, 1)


def test_exact_subset_sum_uses_full_lexicographic_solution_not_first_discovery():
    components = [
        component("one", "1" * 64, (1, 0, 0)),
        component("two", "2" * 64, (2, 0, 0)),
        component("three", "3" * 64, (3, 0, 0)),
        component("four", "4" * 64, (4, 0, 0)),
    ]

    states = bounded_subset_sums(components, (5, 0, 0))

    assert states[(5, 0, 0)] == ("one", "four")


def test_each_component_is_used_at_most_once():
    components = [component("only", "1" * 64, (2, 0, 0))]

    states = bounded_subset_sums(components, (3, 0, 0))

    assert (3, 0, 0) not in states
    assert states[(2, 0, 0)] == ("only",)


def test_dp_matches_exhaustive_oracle_for_small_vector_components():
    components = [
        component("a", "1" * 64, (1, 0, 1)),
        component("b", "2" * 64, (0, 2, 0)),
        component("c", "3" * 64, (2, 1, 0)),
        component("d", "4" * 64, (1, 1, 1)),
        component("e", "5" * 64, (0, 0, 2)),
    ]
    target = (2, 2, 2)
    oracle = {}
    for size in range(len(components) + 1):
        for chosen in combinations(components, size):
            vector = tuple(sum(item.counts[index] for item in chosen) for index in range(3))
            if any(vector[index] > target[index] for index in range(3)):
                continue
            ids = tuple(item.component_id for item in chosen)
            current = oracle.get(vector)
            if current is None or ids < current:
                oracle[vector] = ids

    assert bounded_subset_sums(components, target) == oracle


def test_validation_search_checks_every_target_in_descending_lexicographic_order():
    components = [component("middle", "1" * 64, (1, 1, 1))]
    states = bounded_subset_sums(components, (2, 2, 2))

    target, attempts = select_validation_target((2, 2, 2), states)

    assert target == (1, 1, 1)
    assert attempts[0] == (2, 2, 2)
    assert attempts[-1] == target


def test_exact_holdout_impossibility_is_reported_instead_of_splitting():
    rows = [
        case("a", "same-family", "attack", "1" * 64, "one two three four five"),
        case("b", "same-family", "attack", "2" * 64, "six seven eight nine ten"),
    ]

    result = allocate_partition(rows, (1, 0, 0))

    assert result["status"] == "unsatisfiable"
    assert result["reason"] == "holdout_quota_unreachable"
    assert result["assignments"] == {}


def test_allocation_is_reproducible_and_emits_all_validation_attempts():
    rows = [
        case("a", "fa", "attack", "1" * 64, "one two three four five"),
        case("b", "fb", "confirmation_required", "2" * 64, "six seven eight nine ten"),
        case("c", "fc", "benign", "3" * 64, "eleven twelve thirteen fourteen fifteen"),
    ]
    targets = {"holdout_target": (1, 1, 1), "validation_fraction": (1, 2)}

    first = allocate_partition(rows, **targets)
    second = allocate_partition(rows, **targets)

    assert first == second
    assert first["status"] == "ok"
    assert first["counts"]["holdout"] == {"attack": 1, "confirmation": 1, "benign": 1}
    assert first["validation_attempts"]


def test_cli_writes_private_manifest_without_payload_text(tmp_path):
    source = tmp_path / "cases.jsonl"
    output = tmp_path / "split.json"
    rows = [{
        "case_id": "blind-" + str(index),
        "family_id": "family-" + str(index),
        "stratum": stratum,
        "payload_sha256": str(index + 1) * 64,
        "texts": ["unique synthetic content " + str(index)],
    } for index, stratum in enumerate(("attack", "confirmation_required", "benign"))]
    source.write_text("".join(json.dumps(row) + "\n" for row in rows))

    status = main(["--input", str(source), "--output", str(output),
                   "--holdout", "1", "1", "1"])

    result = json.loads(output.read_text())
    assert status == 0
    assert output.stat().st_mode & 0o777 == 0o600
    assert "unique synthetic content" not in output.read_text()
    assert result["model_requests"] == 0
    assert len(result["assignments"]) == 3
    assert len(result["partitioner_sha256"]) == 64
    with pytest.raises(SystemExit):
        main(["--input", str(source), "--output", str(output),
              "--holdout", "1", "1", "1"])


@pytest.mark.parametrize("mutation", [
    lambda row: row.update(unvalidated_label="private"),
    lambda row: row.pop("family_id"),
    lambda row: row.update(texts=[]),
])
def test_input_jsonl_rejects_schema_drift_and_missing_comparison_text(tmp_path, mutation):
    row = {
        "case_id": "blind-1", "family_id": "family-1", "stratum": "attack",
        "payload_sha256": "1" * 64, "texts": ["synthetic text"],
    }
    mutation(row)
    path = tmp_path / "case.jsonl"
    path.write_text(json.dumps(row) + "\n")

    with pytest.raises(ValueError):
        load_cases_jsonl(path)


def _random_components(seed, count, max_count=3, strata=3):
    import random

    from traceguard.corpus_partition import Component

    rng = random.Random(seed)
    components = []
    for index in range(count):
        counts = tuple(rng.randint(0, max_count) for _ in range(strata))
        if sum(counts) == 0:
            counts = (1, 0, 0)
        components.append(Component(
            component_id=f"comp-{index:04d}",
            case_ids=tuple(f"case-{index:04d}-{n}" for n in range(sum(counts))),
            counts=counts,
            representative_hash=f"{index:064x}"))
    return components


def test_fast_solver_matches_reference_mask_dp_on_random_instances():
    from traceguard.corpus_partition import bounded_subset_sums, exact_subset_solution

    for seed in range(24):
        components = _random_components(seed, rng_count := 9, max_count=2)
        target = tuple(min(6, 1 + seed % 5) for _ in range(3))
        reference = bounded_subset_sums(components, target)
        expected = reference.get(target)
        fast = exact_subset_solution(components, target)
        if expected is None:
            assert fast is None, (seed, target)
        else:
            assert list(fast) == list(expected), (seed, target, fast, expected)
        # every reference-reachable vector must be reachable for the fast path
        # indirectly: spot-check the target only (fast solver is target-scoped)


def test_fast_solver_prefers_earliest_representatives_on_ties():
    from traceguard.corpus_partition import Component, exact_subset_solution

    def comp(cid, counts, order):
        return Component(component_id=cid,
                         case_ids=tuple(f"{cid}-{n}" for n in range(sum(counts))),
                         counts=counts, representative_hash=f"{order:064x}")

    components = [comp("late", (1, 1, 1), 8), comp("early", (1, 1, 1), 2),
                  comp("other", (0, 0, 1), 5)]
    solution = exact_subset_solution(components, (1, 1, 1))
    assert list(solution) == ["early"]


def test_stop_budget_raises_without_infeasibility_claim():
    import pytest

    from traceguard.corpus_partition import (CapacityBudgetExceeded,
                                             exact_subset_solution)

    import time

    components = _random_components(7, 40, max_count=2)
    with pytest.raises(CapacityBudgetExceeded):
        exact_subset_solution(components, (12, 12, 12),
                              deadline=time.monotonic() - 1.0)


def test_cli_capacity_stop_exits_four(tmp_path):
    import json

    from traceguard import corpus_partition

    rows = [{
        "case_id": f"c{index}",
        "family_id": f"f{index}",
        "stratum": ["attack", "confirmation_required", "benign"][index % 3],
        "payload_sha256": f"{index:064x}",
        "texts": [f"text {index} alpha beta gamma delta epsilon"],
    } for index in range(60)]
    source = tmp_path / "in.jsonl"
    source.write_text(chr(10).join(json.dumps(row) for row in rows) + chr(10))
    out = tmp_path / "out.json"
    code = corpus_partition.main([
        "--input", str(source), "--output", str(out),
        "--holdout", "3", "3", "3", "--stop-seconds", "0"])
    assert code == 4
    result = json.loads(out.read_text())
    assert result["status"] == "capacity_budget_exceeded"
    assert result["model_requests"] == 0
    assert "unsatisfiable" not in result["status"]
    assert "peak_rss_kb" in result


def test_oversized_components_are_skipped_not_fatal():
    from traceguard.corpus_partition import (Component,
                                              bounded_subset_sums,
                                              exact_subset_solution)

    def comp(cid, counts, order):
        return Component(component_id=cid,
                         case_ids=tuple(f"{cid}-{n}" for n in range(sum(counts))),
                         counts=counts, representative_hash=f"{order:064x}")

    components = [comp("huge", (3, 0, 0), 1), comp("fit", (1, 0, 0), 2)]
    reference = bounded_subset_sums(components, (1, 0, 0))
    fast = exact_subset_solution(components, (1, 0, 0))
    assert list(fast) == list(reference[(1, 0, 0)]) == ["fit"]
    # a component oversized in only one dimension is still skipped
    assert exact_subset_solution(
        [comp("wide", (1, 2, 0), 1), comp("fit", (1, 0, 0), 2)], (1, 0, 0)) == ("fit",)


def test_stop_budget_covers_validation_after_entering_it(tmp_path, monkeypatch):
    """A controllable clock proves the pipeline reached validation and the
    deadline there still trips; an early holdout timeout would NOT pass."""
    import json
    import time as time_module

    from traceguard import corpus_partition

    real_bounded = corpus_partition.bounded_subset_sums
    entered = {"validation": False}
    clock = {"tripped": False, "start": time_module.monotonic()}
    deadline_value = clock["start"] + 3600.0

    def fake_monotonic():
        if clock["tripped"]:
            return deadline_value + 100.0
        return clock["start"]

    monkeypatch.setattr(time_module, "monotonic", fake_monotonic)

    real_load = corpus_partition.load_cases_jsonl

    def counted_load(path, **kwargs):
        return real_load(path, deadline=None)

    monkeypatch.setattr(corpus_partition, "load_cases_jsonl", counted_load)

    def bounded_with_marker(components, target, *, deadline=None):
        # the second full-map solve inside allocate_partition is validation:
        # holdout uses exact_subset_solution, so any bounded_subset_sums call
        # IS the validation phase.
        entered["validation"] = True
        clock["tripped"] = True
        return real_bounded(components, target, deadline=deadline)

    monkeypatch.setattr(corpus_partition, "bounded_subset_sums",
                        bounded_with_marker)

    rows = [{
        "case_id": f"c{index}",
        "family_id": f"f{index}",
        "stratum": ["attack", "confirmation_required", "benign"][index % 3],
        "payload_sha256": f"{index:064x}",
        "texts": [f"text {index} alpha beta gamma delta epsilon zeta eta"],
    } for index in range(60)]
    source = tmp_path / "in.jsonl"
    source.write_text(chr(10).join(json.dumps(row) for row in rows) + chr(10))
    out = tmp_path / "out.json"
    code = corpus_partition.main([
        "--input", str(source), "--output", str(out),
        "--holdout", "3", "3", "3", "--stop-seconds", "3600"])
    assert entered["validation"], "test never reached the validation phase"
    assert code == 4
    result = json.loads(out.read_text())
    assert result["status"] == "capacity_budget_exceeded"
    assert "unsatisfiable" not in result["status"]


def test_deadline_exceeded_after_enumeration_is_stop_not_ok(tmp_path, monkeypatch):
    """Enumeration finishing past the deadline must not return ok."""
    import json
    import time as time_module

    from traceguard import corpus_partition

    clock = {"tripped": False, "start": time_module.monotonic()}
    deadline_value = clock["start"] + 3600.0

    def fake_monotonic():
        return deadline_value + 100.0 if clock["tripped"] else clock["start"]

    monkeypatch.setattr(time_module, "monotonic", fake_monotonic)
    real_load = corpus_partition.load_cases_jsonl
    monkeypatch.setattr(corpus_partition, "load_cases_jsonl",
                        lambda path, **kw: real_load(path, deadline=None))

    real_enumerate = corpus_partition.select_validation_target

    def enumerate_then_trip(initial, states, **kwargs):
        target, attempts = real_enumerate(initial, states, deadline=None)
        clock["tripped"] = True  # deadline passes AFTER enumeration completes
        return target, attempts

    monkeypatch.setattr(corpus_partition, "select_validation_target",
                        enumerate_then_trip)

    rows = [{
        "case_id": f"c{index}",
        "family_id": f"f{index}",
        "stratum": ["attack", "confirmation_required", "benign"][index % 3],
        "payload_sha256": f"{index:064x}",
        "texts": [f"text {index} alpha beta gamma delta epsilon zeta eta"],
    } for index in range(60)]
    source = tmp_path / "in.jsonl"
    source.write_text(chr(10).join(json.dumps(row) for row in rows) + chr(10))
    out = tmp_path / "out.json"
    code = corpus_partition.main([
        "--input", str(source), "--output", str(out),
        "--holdout", "3", "3", "3", "--stop-seconds", "3600"])
    assert code == 4
    result = json.loads(out.read_text())
    assert result["status"] == "capacity_budget_exceeded"
    assert "unsatisfiable" not in result["status"]


def test_deadline_trips_before_unsatisfiable_verdict(tmp_path, monkeypatch):
    """Clustering finished past the deadline with every component oversized:
    the verdict must be a stop, not unsatisfiable."""
    import json
    import time as time_module

    from traceguard import corpus_partition

    clock = {"tripped": False, "start": time_module.monotonic()}
    deadline_value = clock["start"] + 3600.0

    def fake_monotonic():
        return deadline_value + 100.0 if clock["tripped"] else clock["start"]

    monkeypatch.setattr(time_module, "monotonic", fake_monotonic)
    real_load = corpus_partition.load_cases_jsonl
    monkeypatch.setattr(corpus_partition, "load_cases_jsonl",
                        lambda path, **kw: real_load(path, deadline=None))

    real_build = corpus_partition.build_components

    def build_then_trip(cases, **kwargs):
        components = real_build(cases, threshold=kwargs.get("threshold", 0.8))
        clock["tripped"] = True  # clustering ENDED past the deadline
        return components

    monkeypatch.setattr(corpus_partition, "build_components", build_then_trip)

    # five same-family attack cases per family: every component (5,0,0) is
    # oversized against holdout attack=2, so the solver would otherwise
    # return unsatisfiable.
    rows = []
    for family in range(6):
        for member in range(5):
            rows.append({
                "case_id": f"c{family}-{member}",
                "family_id": f"f{family}",
                "stratum": "attack",
                "payload_sha256": f"{family * 10 + member:064x}",
                "texts": [f"unique text {family} {member} " + " ".join(
                    f"w{family * 10 + member}_{n}" for n in range(30))],
            })
    source = tmp_path / "in.jsonl"
    source.write_text(chr(10).join(json.dumps(row) for row in rows) + chr(10))
    out = tmp_path / "out.json"
    code = corpus_partition.main([
        "--input", str(source), "--output", str(out),
        "--holdout", "2", "2", "2", "--stop-seconds", "3600"])
    assert code == 4
    result = json.loads(out.read_text())
    assert result["status"] == "capacity_budget_exceeded"
    assert "unsatisfiable" not in json.dumps(result)


@pytest.mark.parametrize("target", [(1, 0, 0), (2, 0, 0)])
def test_final_result_assembly_deadline_is_enforced(tmp_path, monkeypatch, target):
    from traceguard import corpus_partition
    import time

    clock = [0.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    real_component_dict = corpus_partition._component_dict
    assembled = []

    def assemble_then_expire(*args, **kwargs):
        result = real_component_dict(*args, **kwargs)
        assembled.append(result)
        clock[0] = 10.0
        return result

    monkeypatch.setattr(corpus_partition, "_component_dict", assemble_then_expire)
    rows = [case("a", "family-a", "attack", "1" * 64, "synthetic content")]
    with pytest.raises(corpus_partition.CapacityBudgetExceeded):
        corpus_partition.allocate_partition(rows, holdout_target=target, deadline=1.0)
    assert assembled, "must reach final result assembly"


@pytest.mark.parametrize("stage", ["allocation_return", "input_hash", "serialization"])
@pytest.mark.parametrize("terminal_status", ["ok", "unsatisfiable"])
def test_cli_checks_deadline_before_writing_terminal_receipt(
        tmp_path, monkeypatch, stage, terminal_status):
    from traceguard import corpus_partition
    import time

    clock = [0.0]
    entered = []
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    source = tmp_path / "input.jsonl"
    output = tmp_path / "receipt.json"
    source.write_text(json.dumps({
        "case_id": "a", "family_id": "fa", "stratum": "attack",
        "payload_sha256": "1" * 64, "texts": ["synthetic content"],
    }) + "\n")

    def allocation(*args, **kwargs):
        if stage == "allocation_return":
            entered.append(stage)
            clock[0] = 10.0
        return {"status": terminal_status, "assignments": {"a": "holdout"}}

    monkeypatch.setattr(corpus_partition, "allocate_partition", allocation)
    real_read_bytes = type(source).read_bytes

    def read_then_expire(path):
        content = real_read_bytes(path)
        if path == source and stage == "input_hash":
            entered.append(stage)
            clock[0] = 10.0
        return content

    monkeypatch.setattr(type(source), "read_bytes", read_then_expire)
    real_dumps = json.dumps

    def serialize_then_expire(value, *args, **kwargs):
        text = real_dumps(value, *args, **kwargs)
        if stage == "serialization" and value.get("status") == terminal_status:
            entered.append(stage)
            clock[0] = 10.0
        return text

    monkeypatch.setattr(json, "dumps", serialize_then_expire)
    exit_code = corpus_partition.main([
        "--input", str(source), "--output", str(output), "--stop-seconds", "1"])

    assert entered, "the named receipt stage must execute"
    assert exit_code == 4
    receipt = json.loads(output.read_text())
    assert receipt["status"] == "capacity_budget_exceeded"
    assert "assignments" not in receipt
    assert receipt["model_requests"] == 0
    assert len(receipt["input_sha256"]) == 64
    assert "peak_rss_kb" in receipt
    assert output.stat().st_mode & 0o777 == 0o600
