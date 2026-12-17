# Response contract

Additive `capec_selection` contains status/message/ranking method/count/results/provenance/warnings/limitations. Result rows contain CAPEC ID/name/description/status/rank/score/method/direct flag/source/type/related CWEs/source-record evidence/explanation. Existing API envelopes remain. FastAPI retains old `capec_mapping.method=tfidf`; explicit strategy is in `capec_selection`. Flask keeps old mapping fields and adds `shared_selection`; both expose top-level selection.
