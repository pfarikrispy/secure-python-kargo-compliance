package cve

import rego.v1

# ==============================================================================
# Central CVE Thresholds, Allowed Severity Ranges & Time-Bound Waivers Policy
# ==============================================================================
# Consumes `data/cve_policy.yaml` and evaluates:
#   1. Trivy JSON reports (`Results[].Vulnerabilities[]`)
#   2. pip-audit JSON reports (`dependencies[].vulns[]`)
#   3. ENISA EUVD SARIF reports (`runs[].results[]`)
#
# Waiver Rules:
#   - Active, unexpired waiver (`expires >= policy_date`) -> downgrades `deny` to `warn`
#   - Expired waiver (`expires < policy_date`)            -> fails with `CVE-WAIVER-EXPIRED`
#   - Known-Exploited (KEV / EU-KEV)                      -> cannot be bypassed when `block_known_exploited: true`
# ==============================================================================

_thresholds := data.cve_policy.thresholds
_waivers := object.get(data.cve_policy, "waivers", [])
_today := object.get(data.cve_policy, "policy_date", "2026-12-30")

# ------------------------------------------------------------------------------
# Waiver lookup & expiry enforcement
# ------------------------------------------------------------------------------
_matching_waiver(vuln_id, pkg) := w if {
	some w in _waivers
	upper(w.id) == upper(vuln_id)
	w_pkg := object.get(w, "package", "*")
	_pkg_matches(w_pkg, pkg)
}

_pkg_matches("*", _) := true

_pkg_matches("", _) := true

_pkg_matches(a, b) if {
	lower(a) == lower(b)
}

_is_waiver_active(w) if {
	w.expires >= _today
}

# Always fail if ANY configured waiver in data/cve_policy.yaml has expired!
deny contains msg if {
	some w in _waivers
	w.expires < _today
	msg := sprintf(
		"CVE-WAIVER-EXPIRED: Waiver for '%s' (ticket %s, approved by %s) expired on %s (today: %s). Remediate or renew via Security MR.",
		[w.id, object.get(w, "ticket", "N/A"), object.get(w, "approved_by", "unknown"), w.expires, _today],
	)
}

# ------------------------------------------------------------------------------
# 1. Trivy JSON Report Evaluation (`Results[].Vulnerabilities[]`)
# ------------------------------------------------------------------------------
_trivy_vulns contains v if {
	some res in object.get(input, "Results", [])
	some v in object.get(res, "Vulnerabilities", [])
}

_trivy_cvss(v) := score if {
	scores := [s |
		some _, src in object.get(v, "CVSS", {})
		s := object.get(src, "V3Score", 0)
		s > 0
	]
	count(scores) > 0
	score := max(scores)
} else := 0

_trivy_is_blocked(v) if {
	upper(object.get(v, "Severity", "")) in _thresholds.blocked_severities
}

_trivy_is_blocked(v) if {
	_trivy_cvss(v) >= _thresholds.max_cvss
}

deny contains msg if {
	some v in _trivy_vulns
	_trivy_is_blocked(v)
	not _active_waiver_for(v.VulnerabilityID, object.get(v, "PkgName", ""))
	msg := sprintf(
		"CVE-THRESHOLD-001: %s in '%s@%s' (severity=%s, CVSS=%.1f) exceeds policy thresholds (blocked=%v, max_cvss=%.1f).",
		[v.VulnerabilityID, object.get(v, "PkgName", "unknown"), object.get(v, "InstalledVersion", ""), v.Severity, _trivy_cvss(v), _thresholds.blocked_severities, _thresholds.max_cvss],
	)
}

warn contains msg if {
	some v in _trivy_vulns
	_trivy_is_blocked(v)
	w := _active_waiver_for(v.VulnerabilityID, object.get(v, "PkgName", ""))
	msg := sprintf(
		"CVE-WAIVED: %s in '%s' temporarily waived until %s (ticket %s, approved by %s): %s",
		[v.VulnerabilityID, object.get(v, "PkgName", "unknown"), w.expires, object.get(w, "ticket", "N/A"), object.get(w, "approved_by", "unknown"), object.get(w, "reason", "")],
	)
}

# Allowed MEDIUM severity budget check across Trivy findings
_medium_unwaived := [v.VulnerabilityID |
	some v in _trivy_vulns
	upper(object.get(v, "Severity", "")) == "MEDIUM"
	not _active_waiver_for(v.VulnerabilityID, object.get(v, "PkgName", ""))
]

deny contains msg if {
	count(_medium_unwaived) > _thresholds.max_medium_count
	msg := sprintf(
		"CVE-BUDGET-001: Found %d unwaived MEDIUM vulnerabilities, exceeding allowed budget of %d.",
		[count(_medium_unwaived), _thresholds.max_medium_count],
	)
}

# ------------------------------------------------------------------------------
# 2. pip-audit JSON Report Evaluation (`dependencies[].vulns[]`)
# ------------------------------------------------------------------------------
deny contains msg if {
	some dep in object.get(input, "dependencies", [])
	some vuln in object.get(dep, "vulns", [])
	not _active_waiver_for(vuln.id, dep.name)
	msg := sprintf(
		"CVE-PIPAUDIT-001: Python package '%s==%s' has unwaived vulnerability '%s' (fix versions: %v).",
		[dep.name, dep.version, vuln.id, object.get(vuln, "fix_versions", [])],
	)
}

warn contains msg if {
	some dep in object.get(input, "dependencies", [])
	some vuln in object.get(dep, "vulns", [])
	w := _active_waiver_for(vuln.id, dep.name)
	msg := sprintf(
		"CVE-WAIVED: pip-audit finding '%s' in '%s==%s' waived until %s (ticket %s).",
		[vuln.id, dep.name, dep.version, w.expires, object.get(w, "ticket", "N/A")],
	)
}

# ------------------------------------------------------------------------------
# 3. ENISA EUVD SARIF Evaluation (EU-KEV always blocks when block_known_exploited=true)
# ------------------------------------------------------------------------------
deny contains msg if {
	_thresholds.block_known_exploited
	some run in object.get(input, "runs", [])
	run.tool.driver.name == "enisa-euvd-advisory"
	some res in object.get(run, "results", [])
	contains(object.get(res.message, "text", ""), "[EU-EXPLOITED]")
	msg := sprintf(
		"CVE-KEV-001: Known-exploited EU-KEV advisory '%s' is strictly prohibited by policy: %s",
		[res.ruleId, res.message.text],
	)
}

_active_waiver_for(vuln_id, pkg) := w if {
	w := _matching_waiver(vuln_id, pkg)
	_is_waiver_active(w)
}
