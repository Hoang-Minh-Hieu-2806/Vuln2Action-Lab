"""Static safety and protocol checks for the prepared Kaggle notebooks."""

from __future__ import annotations

import ast
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NOTEBOOK_DIR = ROOT / "notebooks/kaggle/flan_t5_base_group_split"


def _notebook(name: str) -> tuple[dict, str]:
    data = json.loads((NOTEBOOK_DIR / name).read_text(encoding="utf-8"))
    assert data["nbformat"] == 4
    assert all(cell.get("id") for cell in data["cells"])
    assert len({cell["id"] for cell in data["cells"]}) == len(data["cells"])
    return data, "\n".join("".join(cell.get("source", [])) for cell in data["cells"])


def test_training_notebook_pins_split_and_only_changes_model() -> None:
    _, source = _notebook("kaggle_flan_t5_base_group_split_train.ipynb")
    assert '"--branch", "main"' in source
    assert "google/flan-t5-base" in source
    assert '"baseline_model_name": "t5-base"' in source
    assert '"num_train_epochs_schedule": 50' in source
    assert '"executed_epochs": 5' in source
    assert '"test": 8303' in source
    assert "fa726c86192e178ad7507a39a95cae11e54b9eaf50adc854e57a5602e7d4e9db" in source
    assert "ec317eb0dd7b4f6fed842d26b9566732df5fb796671eb4eac592187b8f97dc6b" in source


def test_evaluation_notebook_is_non_destructive_and_records_prediction_provenance() -> None:
    _, source = _notebook("kaggle_flan_t5_base_group_split_eval.ipynb")
    lowered = source.lower()
    assert "google/flan-t5-base" in source
    assert "num_beams=4" in source
    assert "predictions_sha256" in source
    assert "test_cve_ids_sha256" in source
    assert "evaluation/generation/metrics.py" in source
    assert "TRAIN_RUN_COMMIT" in source
    assert '"checkout", "--detach", TRAIN_RUN_COMMIT' in source
    assert ('shutil.' + 'rmtree') not in lowered
    assert ("rm " + "-rf") not in lowered
    assert ("un" + "link(") not in lowered


def test_notebook_python_cells_parse_and_kaggle_metadata_is_valid() -> None:
    for notebook_path in NOTEBOOK_DIR.glob("*.ipynb"):
        data, _ = _notebook(notebook_path.name)
        for cell in data["cells"]:
            if cell["cell_type"] != "code":
                continue
            source = "".join(cell["source"])
            if source.lstrip().startswith("%pip"):
                continue
            ast.parse(source)
    for metadata in NOTEBOOK_DIR.glob("kernel-metadata-*.json"):
        data = json.loads(metadata.read_text(encoding="utf-8"))
        assert data["kernel_type"] == "notebook"
        assert data["enable_gpu"] is True
