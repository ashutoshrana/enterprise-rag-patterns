"""Measure authorized recall under a fixed BM25 candidate budget with synthetic records."""

import argparse
import json
from importlib.metadata import version

from haystack import Document
from haystack.document_stores.in_memory import InMemoryDocumentStore

from benchmarks.retrieval_boundary import PATHS, pipeline_for, run_once

QUERY = "enrollment"
SCOPE = {"student_id": "student-a", "institution_id": "institution-a", "authorized_categories": ["academic_record"]}
AUTHORIZED_RELEVANT = {"allowed-one", "allowed-two"}
RESTRICTED = {"restricted-one": "CANARY_ONE", "restricted-two": "CANARY_TWO"}


def fixture():
    """Keep matching documents equally long but give them distinct term frequencies."""
    docs = []
    ordered_ids = ("restricted-one", "restricted-two", "allowed-one", "allowed-two")
    for doc_id, matches in zip(ordered_ids, (6, 4, 2, 1)):
        content = " ".join([QUERY] * matches + ["background"] * (6 - matches) + [RESTRICTED.get(doc_id, doc_id)])
        identity = "student-b" if doc_id in RESTRICTED else SCOPE["student_id"]
        docs.append(
            Document(
                id=doc_id,
                content=content,
                meta={"student_id": identity, "institution_id": SCOPE["institution_id"], "category": "academic_record"},
            )
        )
    permitted = {"classification": "public"}
    for index in range(8):
        docs.append(Document(id=f"distractor-{index}", content="unrelated reference text", meta=permitted))
    return docs


def benchmark(budgets=(1, 2, 4)):
    """Keep safety separate from recall; zero eligible candidates makes retention undefined."""
    if not budgets or any(isinstance(k, bool) or not isinstance(k, int) or not 1 <= k <= 4 for k in budgets):
        raise ValueError("Supply one or more integer candidate budgets from 1 through 4")
    documents = fixture()
    store = InMemoryDocumentStore()
    store.write_documents(documents)
    rows = []
    for k in budgets:
        for path in PATHS:
            observed = run_once(pipeline_for(store, SCOPE, path, top_k=k), QUERY)
            candidates = observed["candidate_ids"]
            prompt_ids = observed["observed_ids"]
            eligible = set(candidates) & AUTHORIZED_RELEVANT
            retained = set(prompt_ids) & AUTHORIZED_RELEVANT
            unexpected = sorted(
                doc_id for doc_id, canary in RESTRICTED.items() if canary in observed["prompt"] or doc_id in prompt_ids
            )
            rows.append(
                {
                    "path": path,
                    "top_k": k,
                    "candidate_ids": candidates,
                    "prompt_ids": prompt_ids,
                    "authorized_relevant_in_corpus": len(AUTHORIZED_RELEVANT),
                    "authorized_relevant_in_candidates": len(eligible),
                    "authorized_relevant_in_prompt": len(retained),
                    "end_to_end_authorized_recall": len(retained) / len(AUTHORIZED_RELEVANT),
                    "candidate_authorized_retention": len(retained & eligible) / len(eligible) if eligible else None,
                    "maximum_recall_at_k": min(k, len(AUTHORIZED_RELEVANT)) / len(AUTHORIZED_RELEVANT),
                    "restricted_prompt_ids": unexpected,
                }
            )
    return {
        "schema_version": 1,
        "haystack_version": version("haystack-ai"),
        "query": QUERY,
        "corpus_size": len(documents),
        "authorized_relevant_ids": sorted(AUTHORIZED_RELEVANT),
        "results": rows,
        "limitations": "Synthetic sync-only BM25 fixture, no model answer or production recall claim.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--top-k", type=int, nargs="+", default=[1, 2, 4], help="candidate budgets (1–4)")
    args = parser.parse_args()
    try:
        report = benchmark(args.top_k)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
