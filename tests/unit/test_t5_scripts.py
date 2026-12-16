from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from scripts.evaluate_t5 import _build_eval_parser, _resolve_checkpoint, _write_eval_manifest
from scripts.train_t5 import _latest_checkpoint, _training_arguments, _write_output_manifest


class _OldTrainingArguments:
    def __init__(self, output_dir: str, evaluation_strategy: str = "") -> None:
        self.output_dir = output_dir
        self.evaluation_strategy = evaluation_strategy


class _NewTrainingArguments:
    def __init__(self, output_dir: str, eval_strategy: str = "") -> None:
        self.output_dir = output_dir
        self.eval_strategy = eval_strategy


def test_training_arguments_supports_old_and_new_transformers_names():
    old = _training_arguments(_OldTrainingArguments, {"output_dir": "old"})
    new = _training_arguments(_NewTrainingArguments, {"output_dir": "new"})

    assert old.evaluation_strategy == "steps"
    assert new.eval_strategy == "steps"


def test_training_arguments_can_disable_evaluation():
    old = _training_arguments(_OldTrainingArguments, {"output_dir": "old"}, "no")
    new = _training_arguments(_NewTrainingArguments, {"output_dir": "new"}, "no")

    assert old.evaluation_strategy == "no"
    assert new.eval_strategy == "no"


def test_latest_checkpoint_uses_numeric_step_order(tmp_path: Path):
    (tmp_path / "checkpoint-100").mkdir()
    (tmp_path / "checkpoint-500").mkdir()
    (tmp_path / "checkpoint-50").mkdir()

    assert _latest_checkpoint(tmp_path) == str(tmp_path / "checkpoint-500")
    assert _latest_checkpoint(tmp_path / "missing") is None


def test_output_manifest_hashes_checkpoint_files(tmp_path: Path) -> None:
    final_dir = tmp_path / "final"
    final_dir.mkdir()
    (tmp_path / "training_config.json").write_text("{}", encoding="utf-8")
    (final_dir / "model.safetensors").write_bytes(b"weights")
    (final_dir / "config.json").write_text("{}", encoding="utf-8")
    (final_dir / "tokenizer.json").write_text("{}", encoding="utf-8")
    (final_dir / "tokenizer_config.json").write_text("{}", encoding="utf-8")

    manifest = _write_output_manifest(tmp_path, {"global_step": 4158})

    assert manifest["status"] == "COMPLETE"
    assert manifest["global_step"] == 4158
    assert (
        manifest["files"]["final/model.safetensors"]["sha256"]
        == hashlib.sha256(b"weights").hexdigest()
    )
    assert (tmp_path / "checkpoint_manifest.json").is_file()


def test_output_manifest_rejects_missing_weights(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        _write_output_manifest(tmp_path, {})


def test_evaluate_t5_accepts_fixed_test_split() -> None:
    args = _build_eval_parser().parse_args(["--checkpoint", "ckpt", "--split", "test"])
    assert args.split == "test"


def test_evaluate_t5_preserves_huggingface_model_ids(tmp_path: Path) -> None:
    local = tmp_path / "local-checkpoint"
    local.mkdir()

    assert _resolve_checkpoint("google/flan-t5-small") == "google/flan-t5-small"
    assert _resolve_checkpoint(str(local)) == str(local)


def test_eval_manifest_records_split_and_input_hash(tmp_path: Path) -> None:
    output_dir = tmp_path / "eval"
    output_dir.mkdir()
    for name in ("metrics.json", "predictions.jsonl", "eval_status.json"):
        (output_dir / name).write_text(name, encoding="utf-8")
    split_file = tmp_path / "flow_test.jsonl"
    split_file.write_text('{"cve_id": "CVE-1"}\n', encoding="utf-8")

    path = _write_eval_manifest(
        output_dir,
        tmp_path / "checkpoint",
        "test",
        "target_exploit_techniques",
        False,
        split_file,
    )
    manifest = json.loads(path.read_text(encoding="utf-8"))

    assert manifest["split"] == "test"
    assert manifest["target_field"] == "target_exploit_techniques"
    assert manifest["include_capec"] is False
    assert manifest["input"]["sha256"] == hashlib.sha256(split_file.read_bytes()).hexdigest()
    assert set(manifest["files"]) == {"metrics.json", "predictions.jsonl", "eval_status.json"}
