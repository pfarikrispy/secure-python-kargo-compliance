package gitlab_ci

import rego.v1

reserved_keys := {"stages", "variables", "default", "workflow", "include"}
static_stages := {"lint", "security", "test", "ci-compliance"}

# ------------------------------------------------------------------------------
# Helpers: profile-aware variable expansion & job extraction
# ------------------------------------------------------------------------------
_profile := object.get(data.registries, "active_profile", "public")

_profile_vars := object.get(data.registries.profiles, _profile, {})

expand_ci_image(raw) := out if {
	s1 := replace(raw, "${OCI_REGISTRY_CGR}", object.get(_profile_vars, "oci_registry_cgr", "cgr.dev"))
	s2 := replace(s1, "${OCI_REGISTRY_DHI}", object.get(_profile_vars, "oci_registry_dhi", "dhi.io"))
	out := replace(s2, "${OCI_REGISTRY_DOCKER}", object.get(_profile_vars, "oci_registry_docker", "docker.io"))
}

_approved_internal := trim_right(object.get(_profile_vars, "approved_internal_registry", ""), "/")

_effective_trusted := [sprintf("%s/", [_approved_internal])] if {
	_approved_internal != ""
} else := data.registries.trusted_registries

_effective_fallbacks := {} if {
	_approved_internal != ""
} else := data.registries.approved_fallbacks

_is_trusted(img) if {
	some prefix in _effective_trusted
	startswith(img, prefix)
}

_fallback_reason(img) := reason if {
	repo := split(split(img, "@")[0], ":")[0]
	some prefix, reason in _effective_fallbacks
	repo == prefix
}

jobs[name] := cfg if {
	some name, cfg in input
	not name in reserved_keys
	not startswith(name, ".")
	is_object(cfg)
}

job_image(cfg) := img if {
	is_string(cfg.image)
	img := expand_ci_image(cfg.image)
}

job_image(cfg) := img if {
	is_object(cfg.image)
	img := expand_ci_image(cfg.image.name)
}

# ------------------------------------------------------------------------------
# TRUSTED-REG-001 (deny) & TRUSTED-REG-002 (warn): Registry compliance
# ------------------------------------------------------------------------------
deny contains msg if {
	some name, cfg in jobs
	img := job_image(cfg)
	not _is_trusted(img)
	not _fallback_reason(img)
	msg := sprintf(
		"TRUSTED-REG-001: Job '%s' uses untrusted image '%s'. Allowed prefixes: %v.",
		[name, img, _effective_trusted],
	)
}

warn contains msg if {
	some name, cfg in jobs
	img := job_image(cfg)
	not _is_trusted(img)
	reason := _fallback_reason(img)
	msg := sprintf(
		"TRUSTED-REG-002: Job '%s' uses approved fallback image '%s' (%s).",
		[name, img, reason],
	)
}

# ------------------------------------------------------------------------------
# CI-PIN-001: Every CI job image must be pinned by @sha256:<64-hex>
# ------------------------------------------------------------------------------
deny contains msg if {
	some name, cfg in jobs
	img := job_image(cfg)
	not regex.match(`@sha256:[0-9a-f]{64}$`, img)
	msg := sprintf(
		"CI-PIN-001: Job '%s' image '%s' must be pinned by an immutable @sha256:<64-hex> digest.",
		[name, img],
	)
}

# ------------------------------------------------------------------------------
# CI-ISOLATE-001: Static scan jobs using fallback images must set inherit: variables: false
# ------------------------------------------------------------------------------
deny contains msg if {
	some name, cfg in jobs
	cfg.stage in static_stages
	img := job_image(cfg)
	not _is_trusted(img)
	object.get(object.get(cfg, "inherit", {}), "variables", true) != false
	msg := sprintf(
		"CI-ISOLATE-001: Static job '%s' (stage '%s') uses external fallback image '%s' without `inherit: { variables: false }`.",
		[name, cfg.stage, img],
	)
}

# ------------------------------------------------------------------------------
# CI-SCRIPT-001 & CI-SCRIPT-002: Supply-chain safe script rules
# ------------------------------------------------------------------------------
_job_scripts(cfg) := scripts if {
	before := object.get(cfg, "before_script", [])
	main := object.get(cfg, "script", [])
	after := object.get(cfg, "after_script", [])
	scripts := array.concat(array.concat(before, main), after)
}

deny contains msg if {
	some name, cfg in jobs
	some line in _job_scripts(cfg)
	is_string(line)
	regex.match(`\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|ash|dash|zsh|ksh|python[23]?)\b`, line)
	msg := sprintf("CI-SCRIPT-001: Job '%s' pipes remote download into a shell/interpreter: %s", [name, line])
}

deny contains msg if {
	some name, cfg in jobs
	some line in _job_scripts(cfg)
	is_string(line)
	regex.match(`\bpip3?\s+install\b`, line)
	not contains(line, "--require-hashes")
	not _is_local_editable_pip(line)
	msg := sprintf("CI-SCRIPT-002: Job '%s' runs `pip install` without `--require-hashes`: %s", [name, line])
}

_is_local_editable_pip(line) if {
	contains(line, "--no-deps")
	contains(line, "-e .")
}

_is_local_editable_pip(line) if {
	contains(line, "--no-deps")
	contains(line, "--editable .")
}

deny contains msg if {
	some name, cfg in jobs
	some line in _job_scripts(cfg)
	is_string(line)
	regex.match(`\buv\s+(?:sync|run|export|lock)\b`, line)
	not contains(line, "--frozen")
	not contains(line, "--locked")
	msg := sprintf("CI-SCRIPT-002: Job '%s' runs `uv` without `--frozen` or `--locked`: %s", [name, line])
}
