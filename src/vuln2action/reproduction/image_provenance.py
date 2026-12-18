"""Offline inspection of the lab's simple Dockerfiles; never builds or executes.

This deliberately supports single-stage local COPY recipes only. Unsupported
syntax blocks completeness rather than guessing Docker/BuildKit behavior.
"""

from __future__ import annotations

import ast
import hashlib
import re
import shlex
import sys
from datetime import datetime
from pathlib import Path

from vuln2action.reproduction.image_lock import DIGEST, MANIFEST_TYPES, PLATFORM

BASE_DIGEST = re.compile(r"[^\s@]+@sha256:[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
VERSIONS = {"vulnerable": "2.4.49", "patched": "2.4.51"}


def _local_file(root: Path, relative: str) -> Path:
    path = root / relative
    if any(part.is_symlink() for part in [path, *path.parents] if part != root.parent):
        raise ValueError("Unsafe build source")
    if not path.resolve().is_relative_to(root.resolve()) or not path.is_file():
        raise ValueError("Missing or unsafe build source")
    return path


def inspect_build_provenance(lab_dir: Path, compose: dict, lock: dict) -> dict:
    """Return source observations separately from unverified artifact claims."""
    lab_dir = Path(lab_dir).resolve()
    inventory = {}
    for name, service in compose.get("services", {}).items():
        diagnostics = []
        record = {
            "diagnostics": diagnostics,
            "artifact_version_status": "IMAGE_CONTENT_NOT_VERIFIED",
        }
        inventory[name] = record
        try:
            build = service.get("build", {})
            if not isinstance(build, dict) or build.get("context") != ".":
                raise ValueError("Unsupported build context")
            dockerfile = _local_file(lab_dir, build.get("dockerfile", "Dockerfile"))
            text = dockerfile.read_text(encoding="utf-8")
            args = build.get("args", {})
            if not isinstance(args, dict):
                raise TypeError("Unsupported build arguments")
            inputs = {
                dockerfile.relative_to(lab_dir).as_posix(): hashlib.sha256(
                    dockerfile.read_bytes()
                ).hexdigest()
            }
            copies = re.findall(r"^COPY\s+(.+)$", text, re.MULTILINE | re.IGNORECASE)
            external_imports = set()
            for copy in copies:
                words = shlex.split(copy)
                if len(words) < 2 or any(word.startswith(("--", "[")) for word in words):
                    raise ValueError("Unsupported COPY syntax")
                for relative in words[:-1]:
                    source = _local_file(lab_dir, relative)
                    inputs[source.relative_to(lab_dir).as_posix()] = hashlib.sha256(
                        source.read_bytes()
                    ).hexdigest()
                    if source.suffix == ".py":
                        tree = ast.parse(source.read_text(encoding="utf-8"))
                        for node in ast.walk(tree):
                            if isinstance(node, ast.Import):
                                external_imports.update(
                                    alias.name.split(".")[0] for alias in node.names
                                )
                            elif isinstance(node, ast.ImportFrom) and node.module:
                                external_imports.add(node.module.split(".")[0])
            external_imports -= sys.stdlib_module_names
            bases = re.findall(r"^FROM\s+(\S+)\s*$", text, re.MULTILINE | re.IGNORECASE)
            if len(bases) != 1:
                raise ValueError("Unsupported FROM syntax or stages")
            base = bases[0]
            variable = re.fullmatch(r"\$\{([A-Z0-9_]+)\}", base)
            if variable:
                base = args.get(variable[1], "")
            if not isinstance(base, str) or not BASE_DIGEST.fullmatch(base):
                diagnostics.append("UNPINNED_BASE_IMAGE")
                if base and "${" not in base:
                    diagnostics.append("MUTABLE_BASE_TAG")
            version = args.get("APACHE_VERSION_EXPECTED") if name in VERSIONS else None
            if name in VERSIONS:
                if not version:
                    diagnostics.append("SOFTWARE_VERSION_MISSING")
                elif version != VERSIONS[name]:
                    diagnostics.append("SOFTWARE_VERSION_MISMATCH")
            else:
                # Only a concrete python tag supplies source-level release intent;
                # a digest alone needs separately authenticated version evidence.
                selected = re.search(r"(?:^|/)python:(\d+\.\d+\.\d+)(?:[-@]|$)", str(base))
                version = selected[1] if selected else None
                if not version:
                    diagnostics.append("PYTHON_VERSION_MISSING")
            installs = bool(
                re.search(
                    r"\b(?:pip3?|apt-get|apk|dnf|yum)\s+(?:[^\n]*\s)?install\b|\bapk\s+add\b", text
                )
            )
            locks = [
                path
                for path in inputs
                if Path(path).name
                in {"requirements.lock", "uv.lock", "poetry.lock", "packages.lock"}
            ]
            if (installs or external_imports) and not locks:
                diagnostics.append("DEPENDENCY_LOCK_MISSING")
            random_bytes = "/dev/urandom" in text or "/dev/random" in text
            if re.search(r"\b(?:curl|wget)\b|\bgit\s+clone\b", text):
                diagnostics.append("BUILD_NETWORK_INPUT_UNVERIFIED")
            if random_bytes:
                diagnostics.append("NONDETERMINISTIC_BUILD_INPUT")
            record.update(
                dockerfile=dockerfile.relative_to(lab_dir).as_posix(),
                context=".",
                source_files=inputs,
                build_arguments=args,
                declared_base=base or None,
                intended_version=version,
                source_version_status="SOURCE_VERSION_CONFIRMED"
                if version and "SOFTWARE_VERSION_MISMATCH" not in diagnostics
                else "VERSION_UNVERIFIED",
                build_configuration_status="BUILD_CONFIGURATION_CONFIRMED",
                dependency_lock_status="PRESENT"
                if locks
                else "MISSING"
                if installs or external_imports
                else "NOT_REQUIRED_STDLIB_ONLY_OR_NO_ADDED_PACKAGES",
                added_packages_status="INSTALL_COMMANDS_PRESENT"
                if installs
                else "NONE_DECLARED; inherited packages unverified",
                external_python_imports=sorted(external_imports),
                reproducibility="NOT_REPRODUCIBLE" if random_bytes else "PARTIALLY_REPRODUCIBLE",
            )
            entry = lock.get("images", {}).get(name, {})
            source_identity = entry.get("source_identity")
            artifact = entry.get("artifact_identity")
            if not isinstance(source_identity, dict) or not COMMIT.fullmatch(
                str(source_identity.get("source_commit", ""))
            ):
                diagnostics.append("SOURCE_PROVENANCE_MISSING")
            elif any(
                source_identity.get(key) != record[key]
                for key in (
                    "dockerfile",
                    "context",
                    "source_files",
                    "build_arguments",
                    "intended_version",
                )
            ):
                diagnostics.append("SOURCE_MANIFEST_MISMATCH")
            required = {
                "manifest_digest",
                "digest_type",
                "platform",
                "build_id",
                "builder_id",
                "built_at",
                "provenance_source",
                "source_commit",
                "source_files",
                "software_version",
                "base_reference",
            }
            if not isinstance(artifact, dict) or any(not artifact.get(key) for key in required):
                diagnostics.append("BUILD_METADATA_INCOMPLETE")
            else:
                if (
                    not DIGEST.fullmatch(str(artifact["manifest_digest"]))
                    or artifact["digest_type"] not in MANIFEST_TYPES
                    or artifact["digest_type"] != entry.get("digest_type")
                    or not PLATFORM.fullmatch(str(artifact["platform"]))
                    or not str(artifact["provenance_source"]).startswith("https://")
                ):
                    diagnostics.append("BUILD_METADATA_INVALID")
                try:
                    if datetime.fromisoformat(artifact["built_at"]).tzinfo is None:
                        raise ValueError("Timezone required")
                except (ValueError, TypeError):
                    diagnostics.append("BUILD_METADATA_INVALID")
                if artifact["manifest_digest"] != entry.get("digest") or artifact[
                    "platform"
                ] != entry.get("architecture"):
                    diagnostics.append("ARTIFACT_MANIFEST_MISMATCH")
                if (
                    not isinstance(source_identity, dict)
                    or artifact["source_commit"] != source_identity.get("source_commit")
                    or artifact["source_files"] != inputs
                ):
                    diagnostics.append("ARTIFACT_SOURCE_MISMATCH")
                if artifact["software_version"] != version:
                    diagnostics.append("ARTIFACT_VERSION_MISMATCH")
                if (
                    not BASE_DIGEST.fullmatch(str(artifact["base_reference"]))
                    or artifact["base_reference"] != base
                ):
                    diagnostics.append("ARTIFACT_BASE_MISMATCH")
            record["provenance_status"] = (
                "BUILD_PROVENANCE_DECLARATION_COMPLETE"
                if not diagnostics
                else "BUILD_PROVENANCE_BLOCKED"
            )
        except (OSError, ValueError, TypeError, KeyError, AttributeError, SyntaxError):
            diagnostics.append("BUILD_SOURCE_UNAVAILABLE_OR_UNSUPPORTED")
            record.update(
                reproducibility="SOURCE_UNAVAILABLE", provenance_status="BUILD_PROVENANCE_BLOCKED"
            )
    return {
        "services": inventory,
        "execution_status": "EXECUTION_NOT_IMPLEMENTED",
        "limitations": [
            "Offline recipe and declaration checks only; no build, signature verification or image-content inspection."
        ],
    }
