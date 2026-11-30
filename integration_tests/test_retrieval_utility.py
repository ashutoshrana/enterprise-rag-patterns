import pytest

from benchmarks.retrieval_utility import benchmark


def test_fixed_candidate_budget_measures_starvation_separately_from_safety():
    rows = {(r["path"], r["top_k"]): r for r in benchmark()["results"]}
    assert len(rows) == 12

    bypass = rows["bypass", 2]
    assert bypass["candidate_ids"] == ["restricted-one", "restricted-two"]
    assert bypass["restricted_prompt_ids"] == ["restricted-one", "restricted-two"]

    gate = rows["gate", 2]
    assert gate["candidate_ids"] == bypass["candidate_ids"]
    assert gate["restricted_prompt_ids"] == []
    assert gate["authorized_relevant_in_candidates"] == 0
    assert gate["end_to_end_authorized_recall"] == 0.0
    assert gate["candidate_authorized_retention"] is None

    combined = rows["combined", 2]
    assert combined["candidate_ids"] == ["allowed-one", "allowed-two"]
    assert combined["end_to_end_authorized_recall"] == 1.0
    assert combined["candidate_authorized_retention"] == 1.0
    assert combined["restricted_prompt_ids"] == []

    assert rows["gate", 4]["end_to_end_authorized_recall"] == 1.0
    assert rows["gate", 4]["candidate_authorized_retention"] == 1.0
    for row in rows.values():
        assert len(row["candidate_ids"]) <= row["top_k"]
        assert row["end_to_end_authorized_recall"] <= row["maximum_recall_at_k"]
        if row["path"] in {"gate", "combined"}:
            assert row["restricted_prompt_ids"] == []
    assert rows["combined", 1]["end_to_end_authorized_recall"] == 0.5


@pytest.mark.parametrize("budgets", [(), (0,), (5,), (True,)])
def test_invalid_budgets_are_rejected(budgets):
    with pytest.raises(ValueError, match="integer candidate budgets"):
        benchmark(budgets)
