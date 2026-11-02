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
