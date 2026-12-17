"""Run the related offline regression scope with model/network/process tripwires."""
import builtins
import os
import platform
import socket
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]
os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"
os.environ["V2A_ENABLE_NVD_LOOKUP"] = "false"
os.environ["V2A_GUI_CHECKPOINT"] = str(ROOT / ".tmp/c41-no-checkpoint")

import pytest

from vuln2action.generation.t5 import T5Generator

forbidden = Mock(side_effect=AssertionError("Real T5 constructor/loading/inference forbidden"))
network = Mock(side_effect=AssertionError("External network forbidden"))
execution = Mock(side_effect=AssertionError("Child process forbidden"))
original_import = builtins.__import__
original_connect = socket.socket.connect


def guarded_import(name, *args, **kwargs):
    if name.split(".")[0] in {"torch", "transformers", "sentence_transformers", "gensim"}:
        raise AssertionError(f"Model library import forbidden: {name}")
    return original_import(name, *args, **kwargs)


def guarded_connect(sock, address):
    if isinstance(address, tuple) and address[0] in {"127.0.0.1", "::1"}:
        return original_connect(sock, address)
    return network(address)


with pytest.MonkeyPatch.context() as patch:
    # Python's Windows platform fallback shells out to `ver`; use the OS API.
    if sys.platform == "win32":
        version = sys.getwindowsversion()
        patch.setattr(platform, "_syscmd_ver", lambda *a, **kw: (
            "Windows", "", f"{version.major}.{version.minor}.{version.build}"))
    patch.setattr(builtins, "__import__", guarded_import)
    for method in ["__init__", "_ensure_loaded", "generate", "generate_flow"]:
        patch.setattr(T5Generator, method, forbidden)
    patch.setattr(socket.socket, "connect", guarded_connect)
    patch.setattr(socket, "create_connection", network)
    patch.setattr(subprocess, "Popen", execution)
    patch.setattr(os, "system", execution)
    code = pytest.main([
        "tests/unit/test_capec_mapping.py", "tests/unit/test_capec_selection.py",
        "tests/integration/test_capec_pipeline.py", "tests/unit/test_gui.py",
        "tests/unit/test_gui_fixture.py", "tests/unit/test_gui_fresh_clone.py",
        "tests/unit/test_exploitdb_api.py", "tests/unit/test_exploitdb_gui_integration.py",
        "tests/unit/test_cve_resolution.py", "tests/unit/test_cve_resolution_api.py",
        "-k", "not word2vec", "-q", "--tb=short", "-p", "no:cacheprovider",
        *sys.argv[1:],
    ])
    forbidden.assert_not_called()
    network.assert_not_called()
    execution.assert_not_called()
print("Tripwires: T5=0 external_network=0 child_process=0")
raise SystemExit(code)
