package cve

import rego.v1

test_high_cve_blocked_without_waiver if {
	trivy := {
		"Results": [{
			"Vulnerabilities": [{
				"VulnerabilityID": "CVE-2026-90001",
				"PkgName": "flask",
				"InstalledVersion": "3.1.3",
				"Severity": "HIGH",
				"CVSS": {"nvd": {"V3Score": 8.1}},
			}],
		}],
	}
	count(deny) == 1 with input as trivy
}

test_active_waiver_downgrades_deny_to_warn if {
	trivy := {
		"Results": [{
			"Vulnerabilities": [{
				"VulnerabilityID": "CVE-2026-90001",
				"PkgName": "flask",
				"InstalledVersion": "3.1.3",
				"Severity": "HIGH",
				"CVSS": {"nvd": {"V3Score": 8.1}},
			}],
		}],
	}
	active_waivers := [{
		"id": "CVE-2026-90001",
		"package": "flask",
		"expires": "2027-03-31",
		"ticket": "SEC-101",
		"approved_by": "@security-lead",
		"reason": "Mitigated by WAF; fix pending upstream.",
	}]
	count(deny) == 0 with input as trivy with data.cve_policy.waivers as active_waivers
	count(warn) == 1 with input as trivy with data.cve_policy.waivers as active_waivers
}

test_expired_waiver_fails_ci if {
	expired_waivers := [{
		"id": "CVE-2026-11111",
		"package": "pyyaml",
		"expires": "2026-01-01",
		"ticket": "SEC-001",
		"approved_by": "@security-lead",
		"reason": "Old exception",
	}]
	res := deny with input as {} with data.cve_policy.waivers as expired_waivers
	count(res) == 1
}

test_eu_kev_advisory_always_blocked if {
	euvd_sarif := {
		"runs": [{
			"tool": {"driver": {"name": "enisa-euvd-advisory"}},
			"results": [{
				"ruleId": "EUVD-2026-99999",
				"message": {"text": "gunicorn==27.0.1: EUVD-2026-99999 [CVSS 9.1] [EU-EXPLOITED]"},
			}],
		}],
	}
	count(deny) == 1 with input as euvd_sarif
}
