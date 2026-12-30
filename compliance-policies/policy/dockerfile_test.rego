package dockerfile

import rego.v1

test_pinned_chainguard_nonroot_passes if {
	sample := [
		{"Cmd": "arg", "Value": ["OCI_REGISTRY_CGR=cgr.dev"]},
		{"Cmd": "from", "Value": ["${OCI_REGISTRY_CGR}/chainguard/python@sha256:debc96cee31cdff9b5b26fb8cc95c5bf7ebcd3ed13ec8f4f04d010ade64ef4e6", "AS", "builder"]},
		{"Cmd": "from", "Value": ["${OCI_REGISTRY_CGR}/chainguard/python@sha256:b91f343e7b7d70766c787f70eec6c569cbe41113381e04fe40477ed2afd86632"]},
		{"Cmd": "user", "Value": ["65532:65532"]},
	]
	count(deny) == 0 with input as sample
}

test_unpinned_and_root_user_denied if {
	sample := [
		{"Cmd": "from", "Value": ["docker.io/library/python:3.13"]},
		{"Cmd": "user", "Value": ["root"]},
	]
	res := deny with input as sample
	count(res) == 3
}

test_airgapped_profile_routes_to_artifactory if {
	sample := [
		{"Cmd": "arg", "Value": ["OCI_REGISTRY_CGR=cgr.dev"]},
		{"Cmd": "from", "Value": ["${OCI_REGISTRY_CGR}/chainguard/python@sha256:b91f343e7b7d70766c787f70eec6c569cbe41113381e04fe40477ed2afd86632"]},
		{"Cmd": "user", "Value": ["65532:65532"]},
	]
	count(deny) == 0 with input as sample with data.registries.active_profile as "airgapped"
}
