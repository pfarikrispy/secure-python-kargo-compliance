Feature: GitLab CI pipeline compliance for kargo-promotion-config
  In order to enforce GitOps promotion governance
  As a platform security engineer
  I want .gitlab-ci.yml to validate Kustomize builds and run IaC, SAST, and secret scans

  Scenario: All security jobs publish JUnit and SARIF artifacts
    Given a GitLab CI configuration
    When a job is in stage "security" or "ci-compliance"
    Then it must define artifacts with when "always"
    And it must publish JUnit and SARIF reports
