package dockerfile

import rego.v1

# ------------------------------------------------------------------------------
# Helpers: resolve ARG defaults & build stage aliases in Conftest Dockerfile AST
# ------------------------------------------------------------------------------

arg_defaults[k] := v if {
	some i
	input[i].Cmd == "arg"
	parts := split(input[i].Value[0], "=")
	count(parts) == 2
	k := parts[0]
	v := trim(parts[1], "\"'")
}

stage_aliases contains lower(alias) if {
	some i
	input[i].Cmd == "from"
	count(input[i].Value) >= 3
	lower(input[i].Value[1]) == "as"
	alias := input[i].Value[2]
}

expand_img(raw) := expanded if {
	# Replace ${OCI_REGISTRY_CGR} using profile override or ARG default
	profile := object.get(data.registries, "active_profile", "public")
	prof_reg := object.get(object.get(data.registries.profiles, profile, {}), "oci_registry_cgr", "")
	fallback_reg := object.get(arg_defaults, "OCI_REGISTRY_CGR", "cgr.dev")
	reg := _first_non_empty(prof_reg, fallback_reg)
	expanded := replace(raw, "${OCI_REGISTRY_CGR}", reg)
}

_first_non_empty(a, _) := a if {
	a != ""
}

_first_non_empty("", b) := b

is_external_from(img) if {
	lower(img) != "scratch"
	not lower(img) in stage_aliases
}

# ------------------------------------------------------------------------------
# DOCKERFILE-DIGEST-001: Every external FROM must pin an immutable @sha256 digest
# ------------------------------------------------------------------------------
deny contains msg if {
	some i
	input[i].Cmd == "from"
	raw := input[i].Value[0]
	is_external_from(raw)
	not regex.match(`@sha256:[0-9a-f]{64}$`, raw)
	msg := sprintf(
		"DOCKERFILE-DIGEST-001: Unpinned base image '%s' in Dockerfile. All FROM instructions must pin an immutable @sha256:<64-hex> digest.",
		[raw],
	)
}

# ------------------------------------------------------------------------------
# DOCKERFILE-REG-001: Base images must come from trusted hardened or internal registry
# ------------------------------------------------------------------------------
_effective_trusted_registries := [sprintf("%s/", [trim_right(internal, "/")])] if {
	profile := object.get(data.registries, "active_profile", "public")
	internal := object.get(object.get(data.registries.profiles, profile, {}), "approved_internal_registry", "")
	internal != ""
} else := data.registries.trusted_registries

_is_trusted(img) if {
	some prefix in _effective_trusted_registries
	startswith(img, prefix)
}

deny contains msg if {
	some i
	input[i].Cmd == "from"
	raw := input[i].Value[0]
	is_external_from(raw)
	img := expand_img(raw)
	not _is_trusted(img)
	msg := sprintf(
		"DOCKERFILE-REG-001: Untrusted Dockerfile base image '%s'. Allowed prefixes: %v.",
		[img, _effective_trusted_registries],
	)
}

# ------------------------------------------------------------------------------
# DOCKERFILE-USER-001: Final runtime stage must run as a non-root USER
# ------------------------------------------------------------------------------
_user_indices := [i | input[i].Cmd == "user"]

_last_from_index := max([i | input[i].Cmd == "from"])

_final_stage_users := [input[i].Value[0] |
	some i in _user_indices
	i > _last_from_index
]

deny contains msg if {
	count(_final_stage_users) == 0
	msg := "DOCKERFILE-USER-001: Final Dockerfile stage is missing a non-root USER instruction."
}

deny contains msg if {
	count(_final_stage_users) > 0
	last_user := lower(_final_stage_users[count(_final_stage_users) - 1])
	last_user in {"root", "0", "0:0", "root:root"}
	msg := sprintf("DOCKERFILE-USER-001: Final Dockerfile stage must not run as root ('%s').", [last_user])
}
