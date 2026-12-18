# Static lab preflight

No Docker command was invoked. Runtime capabilities remain NOT_RUN.

```json
{
  "timestamp": "2026-12-18T07:53:49.314548+00:00",
  "configuration_sha256": "cf0ae071455c6b9a8a76654c684ef20aa640f6e2271939ac95ee57929bab35be",
  "image_lock_sha256": "7accbf6df993472607a1f53b7393ef54012684d6c388e661054354dc423fc4cd",
  "image_lock": {
    "status": "LAB_IMAGE_UNVERIFIED",
    "diagnostics": [
      "IMAGE_DIGEST_UNVERIFIED: patched missing, invalid or placeholder digest",
      "IMAGE_REFERENCE_MISMATCH: patched",
      "SOURCE_UNVERIFIED: patched",
      "IMAGE_DIGEST_UNVERIFIED: verifier missing, invalid or placeholder digest",
      "IMAGE_REFERENCE_MISMATCH: verifier",
      "SOURCE_UNVERIFIED: verifier",
      "IMAGE_DIGEST_UNVERIFIED: vulnerable missing, invalid or placeholder digest",
      "IMAGE_REFERENCE_MISMATCH: vulnerable",
      "SOURCE_UNVERIFIED: vulnerable"
    ],
    "inventory": [
      {
        "service": "patched",
        "image": "vuln2action/apache-41773-patched:${V2A_LAB_RUN_ID:?V2A_LAB_RUN_ID is required}",
        "repository": "vuln2action/apache-41773-patched",
        "digest": null,
        "expected_version": "2.4.51",
        "architecture": null,
        "verification_status": "DIGEST_NOT_AVAILABLE",
        "upstream_source": "https://httpd.apache.org/security/vulnerabilities_24.html",
        "verification_source": null,
        "verified_at": null,
        "notes": "Locally built derivative; base and final image identity require verification. No image was downloaded."
      },
      {
        "service": "verifier",
        "image": "vuln2action/apache-41773-verifier:${V2A_LAB_RUN_ID:?V2A_LAB_RUN_ID is required}",
        "repository": "vuln2action/apache-41773-verifier",
        "digest": null,
        "expected_version": "python-runtime",
        "architecture": null,
        "verification_status": "DIGEST_NOT_AVAILABLE",
        "upstream_source": "https://www.python.org/",
        "verification_source": null,
        "verified_at": null,
        "notes": "Locally built derivative; base and final image identity require verification. No image was downloaded."
      },
      {
        "service": "vulnerable",
        "image": "vuln2action/apache-41773-vulnerable:${V2A_LAB_RUN_ID:?V2A_LAB_RUN_ID is required}",
        "repository": "vuln2action/apache-41773-vulnerable",
        "digest": null,
        "expected_version": "2.4.49",
        "architecture": null,
        "verification_status": "DIGEST_NOT_AVAILABLE",
        "upstream_source": "https://httpd.apache.org/security/vulnerabilities_24.html",
        "verification_source": null,
        "verified_at": null,
        "notes": "Locally built derivative; base and final image identity require verification. No image was downloaded."
      }
    ],
    "limitations": [
      "Declared verification records require owner review; no registry or daemon was queried."
    ]
  },
  "adapter_registry_version": "apache-metadata-v1",
  "adapter_status": "ACTION_REVIEW_REQUIRED",
  "runtime_status": "NOT_RUN",
  "warnings": [
    "Target startup and health checks require separate runtime approval."
  ],
  "status": "LAB_IMAGE_UNVERIFIED",
  "lab_id": "cve-2021-41773-apache",
  "vulnerability_id": "CVE-2021-41773",
  "checks": {
    "compose_present": true,
    "internal_networks": [
      "lab"
    ],
    "services": {
      "vulnerable": {
        "networks": [
          "lab"
        ],
        "external_networks": [],
        "ports_published": false,
        "host_network": false,
        "privileged": false,
        "read_only": true,
        "non_root_user_declared": true,
        "cap_drop_all": true,
        "resource_limits": {
          "mem_limit": "256m",
          "cpus": 0.5,
          "pids_limit": 64
        },
        "healthcheck_declared": false
      },
      "patched": {
        "networks": [
          "lab"
        ],
        "external_networks": [],
        "ports_published": false,
        "host_network": false,
        "privileged": false,
        "read_only": true,
        "non_root_user_declared": true,
        "cap_drop_all": true,
        "resource_limits": {
          "mem_limit": "256m",
          "cpus": 0.5,
          "pids_limit": 64
        },
        "healthcheck_declared": false
      },
      "verifier": {
        "networks": [
          "lab"
        ],
        "external_networks": [],
        "ports_published": false,
        "host_network": false,
        "privileged": false,
        "read_only": true,
        "non_root_user_declared": true,
        "cap_drop_all": true,
        "resource_limits": {
          "mem_limit": "128m",
          "cpus": 0.25,
          "pids_limit": 32
        },
        "healthcheck_declared": false
      }
    },
    "digest_inputs": [
      "${V2A_APACHE_249_BASE_IMAGE:?provide an immutable Apache 2.4.49 base image}",
      "${V2A_APACHE_251_BASE_IMAGE:?provide an immutable Apache 2.4.51 base image}",
      "${V2A_VERIFIER_BASE_IMAGE:?provide an immutable Python base image}"
    ],
    "all_images_digest_pinned": false,
    "docker_invoked": false,
    "runtime_verified": false
  },
  "blockers": [
    "Service vulnerable image reference is not digest-pinned.",
    "Service patched image reference is not digest-pinned.",
    "Service verifier image reference is not digest-pinned."
  ],
  "limitations": [
    "Static configuration review only; Docker daemon and runtime state were not queried.",
    "Digest placeholders are not proof that an owner supplied the expected immutable image identities."
  ]
}
```
