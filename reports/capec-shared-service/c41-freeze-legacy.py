"""Freeze scorer outputs from the pinned pre-migration commit, without checkout.

Run from repository root. Refuses to overwrite the fixture. No benchmark labels.
"""
import hashlib
import json
import subprocess
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from vuln2action.domain import CapecRecord

REVISION = "407dc05f692b990e7067f94cdfd6cfe00050ae36"
hashes = {}


def historical(path, name):
    raw = subprocess.check_output(["git", "show", f"{REVISION}:{path}"], cwd=ROOT)
    hashes[path] = hashlib.sha256(raw).hexdigest()
    module = types.ModuleType(name)
    module.__file__ = str(ROOT / path)
    sys.modules[name] = module
    exec(compile(raw, path, "exec"), module.__dict__)  # noqa: S102 - trusted pinned Git source
    return module


# Scorer imports below are unchanged dependency files; verify before using them.
for dependency in ["src/vuln2action/mapping/corpus.py", "src/vuln2action/mapping/ranking.py",
                   "src/vuln2action/retrieval/text.py"]:
    old = subprocess.check_output(["git", "show", f"{REVISION}:{dependency}"], cwd=ROOT)
    current = (ROOT / dependency).read_bytes().replace(b"\r\n", b"\n")
    assert old.replace(b"\r\n", b"\n") == current, dependency
    hashes[dependency] = hashlib.sha256(old).hexdigest()

flask = historical("src/vuln2action/mapping/tfidf.py", "c41_legacy_flask")
fastapi = historical("src/vuln2action/retrieval/capec.py", "c41_legacy_fastapi")
unified = historical("reports/capec-ranking-evaluation/evaluate_capec_ranking.py", "c41_legacy_c3")
records = {
    "CAPEC-2": CapecRecord(capec_id="CAPEC-2", name="SQL Injection", description="queryManipulation SQL commands", related_cwe_ids=["CWE-89"]),
    "CAPEC-10": CapecRecord(capec_id="CAPEC-10", name="SQL Injection", description="queryManipulation SQL commands", related_cwe_ids=["CWE-89"]),
    "CAPEC-11": CapecRecord(capec_id="CAPEC-11", name="Missing description", description="", related_cwe_ids=["CWE-89"]),
    "CAPEC-99": CapecRecord(capec_id="CAPEC-99", name="Background query", description="SQL injection unrelated corpus document", related_cwe_ids=["CWE-20"]),
}
selector = flask.TfidfCapecSelector(records)
index = fastapi.build_capec_index([fastapi.CapecDocument(capec_id=cid, name=r.name,
    description=r.description, cwe_ids=r.related_cwe_ids) for cid, r in records.items()])
scorer = unified.UnifiedTfidf(records)
cases = []
for query in ["SQL injection", "queryManipulation", "ＳＱＬ injection", "", "the and", "???", "unknownzz"]:
    for cwes in [["CWE-89", "CWE-89"], [], ["CWE-99999"]]:
        ids = index.candidates_for_cwes(cwes)
        fs = selector.scores(query, ids)
        ranked = fastapi.rank_candidates(query, cwes, index=index)
        us = scorer.score(query, ids)
        cases.append({"query": query, "cwes": cwes, "candidates": ids,
                      "scores": {"flask_tfidf_legacy": fs, "fastapi_tfidf_legacy": dict(ranked),
                                 "unified_tfidf": us, "direct_relationship": dict.fromkeys(ids, 0.0)},
                      "legacy_fastapi_positive_order": [cid for cid, _ in ranked]})
path = ROOT / "tests/fixtures/capec_c41_legacy.json"
with path.open("x", encoding="utf-8") as handle:
    json.dump({"revision": REVISION, "source_hashes": hashes,
               "records": {cid: r.model_dump() for cid, r in records.items()}, "cases": cases},
              handle, indent=2, ensure_ascii=False, allow_nan=False)
print(f"Frozen {len(cases)} cases x 4 methods: {path.name}")
