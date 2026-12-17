# C.4.1 — T5 isolation validation

Historical reports 00–13 are unchanged. Earlier cross-API executions may have discovered a local T5 checkpoint; those executions do not prove absence of model loading or inference. The later historical claim based on an absent checkpoint also was not a constructor/inference spy proof. C.4.1 evidence is separate.

The cross-API fixture installs guards **before importing the application factories**:

- Replaces the T5 module constructor and checkpoint provenance entry point with a failing Mock, checked for zero calls at teardown.
- Rejects imports of torch, transformers, sentence_transformers and gensim. Sets Hugging Face/Transformers offline flags.
- Explicitly supplies `enable_generation=False` to Flask. This new optional argument defaults to True for existing callers and suppresses both checkpoint discovery and injected generators when disabled.
- Injects a known RuleBasedGenerator into FastAPI's pipeline factory and replaces context retrieval with an empty test context. No T5 or hidden model provider can be selected by configuration. Rule-based workflow construction remains ordinary deterministic application logic, not model inference.
- Spies on external socket connection attempts, subprocess.Popen and os.system. Windows asyncio's internal loopback socketpair is permitted; external connections and create_connection are forbidden.

Four method-parametrized isolation tests place a fake model.safetensors marker in a discoverable directory and supply an injected Mock generator. Initialization, GUI rendering, valid requests and invalid-ID error requests complete without calls to the injected generator or T5 guard. Shared service construction and missing-source error requests occur under the same guards throughout the cross-API suite.

The regression runner additionally patches the real T5 class constructor, _ensure_loaded, generate and generate_flow, rejecting model-library imports, network and child processes. Existing GUI tests use explicit fake generators; those are not real T5 inference. Windows platform detection is supplied via the OS API to avoid Python's shell-based `ver` fallback in test-runner initialization.

Initial network guards also blocked Windows asyncio's internal loopback socketpair. That harness failure is retained in c41-remediation-tests.txt and corrected; it was not an application networking call. The final test evidence, not execution speed, establishes isolation. Real model loading, inference, checkpoint validity and generation quality are intentionally not verified.
