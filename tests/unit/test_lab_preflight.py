from vuln2action.reproduction.lab_preflight import inspect_lab_preflight


def test_apache_static_preflight_reports_digest_blocker_without_docker():
    result = inspect_lab_preflight("cve-2021-41773-apache")

    assert result["status"] == "LAB_IMAGE_UNVERIFIED"
    assert result["checks"]["internal_networks"] == ["lab"]
    assert result["checks"]["docker_invoked"] is False
    assert result["checks"]["runtime_verified"] is False
    assert not result["checks"]["all_images_digest_pinned"]
    assert len(result["blockers"]) == 3


def test_static_preflight_blocks_public_port_host_network_and_missing_limits(tmp_path):
    lab_dir = tmp_path / "test-lab"
    lab_dir.mkdir()
    (lab_dir / "lab.yaml").write_text(
        "schema_version: 1\nlab_id: test-lab\nvulnerability_id: CVE-2021-41773\ncompose_file: docker-compose.yml\n",
        encoding="utf-8",
    )
    (lab_dir / "docker-compose.yml").write_text(
        "services:\n  target:\n    image: target@sha256:" + "a" * 64 + "\n"
        '    ports: ["8080:80"]\n    network_mode: host\n'
        "    volumes: [../host:/etc, {type: bind, source: /secrets, target: /data}]\n"
        "networks:\n  lab:\n    internal: true\n",
        encoding="utf-8",
    )
    result = inspect_lab_preflight("test-lab", tmp_path)

    assert result["status"] == "LAB_PREFLIGHT_BLOCKED"
    assert any("publishes ports" in message for message in result["blockers"])
    assert any("no explicit isolated network" in message for message in result["blockers"])
    assert any("lacks resource limits" in message for message in result["blockers"])
    assert any("host-path mounts" in message for message in result["blockers"])
    assert result["checks"]["docker_invoked"] is False
