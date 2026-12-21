{{- /* Standard JUnit XML template for Trivy multi-scanner checks (vuln, misconfig, secret, license) */ -}}
<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="trivy">
{{- range . }}
{{- $target := .Target }}
{{- if or .Vulnerabilities (eq .Class "os-pkgs") (eq .Class "lang-pkgs") }}
{{- $vulnCount := len .Vulnerabilities }}
  <testsuite name="{{ escapeXML $target }} (vulnerabilities)" tests="{{ $vulnCount }}" failures="{{ $vulnCount }}" errors="0" skipped="0">
  {{- range .Vulnerabilities }}
    <testcase classname="{{ escapeXML .PkgName }}-{{ escapeXML .InstalledVersion }}" name="[{{ .Severity }}] {{ escapeXML .VulnerabilityID }}">
      <failure message="{{ escapeXML .Title }}" type="{{ .Severity }}">Package: {{ escapeXML .PkgName }} ({{ escapeXML .InstalledVersion }})
Fixed Version: {{ escapeXML .FixedVersion }}
Vulnerability: {{ escapeXML .VulnerabilityID }} ({{ .Severity }})
URL: {{ escapeXML .PrimaryURL }}</failure>
    </testcase>
  {{- end }}
  </testsuite>
{{- end }}
{{- if or .MisconfSummary .Misconfigurations (eq .Class "config") }}
{{- if .MisconfSummary }}
  <testsuite name="{{ escapeXML $target }} (misconfigurations)" tests="{{ add .MisconfSummary.Successes .MisconfSummary.Failures }}" failures="{{ .MisconfSummary.Failures }}" errors="0" skipped="0">
{{- else }}
  <testsuite name="{{ escapeXML $target }} (misconfigurations)" tests="{{ len .Misconfigurations }}" failures="{{ len .Misconfigurations }}" errors="0" skipped="0">
{{- end }}
  {{- range .Misconfigurations }}
    <testcase classname="{{ escapeXML .Type }}" name="[{{ .Severity }}] {{ escapeXML .ID }}">
    {{- if (eq .Status "FAIL") }}
      <failure message="{{ escapeXML .Title }}" type="{{ .Severity }}">Target: {{ escapeXML $target }}
Rule: {{ escapeXML .ID }} ({{ .Severity }})
Message: {{ escapeXML .Message }}
Resolution: {{ escapeXML .Resolution }}
URL: {{ escapeXML .PrimaryURL }}</failure>
    {{- end }}
    </testcase>
  {{- end }}
  </testsuite>
{{- end }}
{{- if .Secrets }}
{{- $secretCount := len .Secrets }}
  <testsuite name="{{ escapeXML $target }} (secrets)" tests="{{ $secretCount }}" failures="{{ $secretCount }}" errors="0" skipped="0">
  {{- range .Secrets }}
    <testcase classname="{{ escapeXML .RuleID }}" name="[{{ .Severity }}] {{ escapeXML .Title }}">
      <failure message="{{ escapeXML .Title }}" type="{{ .Severity }}">Target: {{ escapeXML $target }} (lines {{ .StartLine }}-{{ .EndLine }})
Category: {{ escapeXML .Category }}
Match: {{ escapeXML .Match }}</failure>
    </testcase>
  {{- end }}
  </testsuite>
{{- end }}
{{- if .Licenses }}
{{- $licenseCount := len .Licenses }}
  <testsuite name="{{ escapeXML $target }} (licenses)" tests="{{ $licenseCount }}" failures="{{ $licenseCount }}" errors="0" skipped="0">
  {{- range .Licenses }}
    <testcase classname="{{ escapeXML .PkgName }}" name="[{{ .Severity }}] {{ escapeXML .Name }}">
      <failure message="{{ escapeXML .Name }}" type="{{ .Severity }}">Package: {{ escapeXML .PkgName }}
License: {{ escapeXML .Name }} ({{ escapeXML .Category }}, {{ .Severity }})</failure>
    </testcase>
  {{- end }}
  </testsuite>
{{- end }}
{{- end }}
</testsuites>
