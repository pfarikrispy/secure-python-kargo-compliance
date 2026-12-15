Feature: GitLab CI pipeline compliance for guestbook-app
  In order to enforce secure supply-chain and auditability standards
  As a platform security engineer
  I want .gitlab-ci.yml to enforce pinned images, security gates, and JUnit/SARIF reporting

  Scenario: All security and linting jobs publish JUnit and SARIF artifacts
    Given a GitLab CI configuration
    When a job is in stage "lint", "security", or "container-scan"
    Then it must define artifacts with when "always"
    And it must publish JUnit and SARIF reports

  Scenario: Production deployment jobs only run on controlled triggers
    Given a GitLab CI configuration
    When a job is in stage "deploy"
    Then it must define explicit rules restricting execution
    And it must declare an environment
