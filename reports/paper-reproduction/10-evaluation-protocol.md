Audit date: 2026-12-17. SHA: `73cc7e6fd26a8173082ce1390f9d3850d9853f73`. E0 design only.

# Evaluation protocol

No new evaluation was run. Seeds42-45 remain CLOSED; seed45 remains `PROVENANCE_UNVERIFIED`. A new seed number does not remove exposure from old training/checkpoints.

Before fitting, freeze versioned sources and a new immutable manifest. Group by CVE and near-duplicate cluster across Stage1/Stage2; record member/row hashes, exclusions and split purpose. Keep test unavailable to fitting, threshold/decoding choice and human adjudication. Exclude prior exposed cases from untouched-test claims or disclose overlap.

Report separate tasks: mapping candidate recall/precision, MRR/TopK, coverage/abstention; generation BLEU/ROUGE with pinned implementation plus schema validity, phase/step coverage and unsupported-step rate; independent human rubric; lab observation, negative control, per-step coverage and teardown. Similarity is not probability; text metrics are not exploit correctness. Reproduce paper 80/20 train-validation separately from any new group-disjoint test, and do not label the latter as paper protocol. Resolve Table4/prose conflict before comparison. FLAN requires matched data/task/decoding/compute.

Human protocol proposal: 20 frozen cases, three independent qualified reviewers, blinded model identity where feasible, correctness/completeness/clarity rubric, agreement and adjudication records. No returned forms means N=0. Never synthesize ratings. Acceptance requires signed protocol, immutable hashes, metric fixtures, leakage report and failures/abstentions. Heavy evaluation has a separate resource gate.
