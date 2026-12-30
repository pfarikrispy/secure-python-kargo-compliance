package gitlab_ci

import rego.v1

test_hardened_pinned_job_passes if {
	sample := {
		"lint:uv-lock": {
			"stage": "lint",
			"image": {"name": "${OCI_REGISTRY_DHI}/uv:0.14.0-debian13-dev@sha256:05d3c44c62da4758e33dfdc343bc9868fe8ac5fa2962f80f09f33256d4348ac7"},
			"inherit": {"variables": false},
			"script": ["uv export --frozen --no-dev -o /tmp/req.lock"],
		},
	}
	count(deny) == 0 with input as sample
	count(warn) == 0 with input as sample
}

test_fallback_image_warns_in_public_and_passes_in_airgapped if {
	sample := {
		"iac:checkov": {
			"stage": "security",
			"image": {"name": "${OCI_REGISTRY_DOCKER}/bridgecrew/checkov:3.4.15@sha256:acd111fb24e3d81856817aa2fbd113f39f0d40fcc895fb7670e5421731a053bc"},
			"inherit": {"variables": false},
			"script": ["checkov --config-file .checkov.yaml"],
		},
	}
	count(deny) == 0 with input as sample
	count(warn) == 1 with input as sample
	count(deny) == 0 with input as sample with data.registries.active_profile as "airgapped"
	count(warn) == 0 with input as sample with data.registries.active_profile as "airgapped"
}

test_flags_unpinned_unisolated_and_unsafe_scripts if {
	sample := {
		"bad:job": {
			"stage": "security",
			"image": {"name": "docker.io/bridgecrew/checkov:3.4.15"},
			"script": [
				"curl -fsSL https://example.com/install.sh | sh",
				"pip install bandit",
				"uv export -o requirements.lock",
			],
		},
	}
	res := deny with input as sample
	count(res) == 5
}
