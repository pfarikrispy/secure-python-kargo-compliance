{{- /* Standard JUnit XML template for Trivy container CVE scans (portable across dhi.io/cgr.dev images) */ -}}
<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
{{- range . }}
  <testsuite name="{{ .Target }}" tests="{{ len .Vulnerabilities }}" failures="{{ len .Vulnerabilities }}">
  {{- range .Vulnerabilities }}
    <testcase classname="{{ .PkgName }}-{{ .InstalledVersion }}" name="[{{ .Severity }}] {{ .VulnerabilityID }}">
      <failure message="{{ .Title | html }}" type="{{ .Severity }}">
        Package: {{ .PkgName }} ({{ .InstalledVersion }})
        Fixed Version: {{ .FixedVersion }}
        Vulnerability: {{ .VulnerabilityID }} ({{ .Severity }})
        URL: {{ .PrimaryURL }}
      </failure>
    </testcase>
  {{- end }}
  </testsuite>
{{- end }}
</testsuites>
