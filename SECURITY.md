# Security policy

Tatami SSH is experimental. There is no supported production release. The
[provider audit](docs/crypto-provider-audit.md#post-10b-lockfile-review) and
[historical OpenSSH CVE review](docs/openssh-cve-review.md) are not a security
certification. The latter must be signed off before early access or announcement.

**Reporting:** No private reporting channel has been verified for this repository.
Ask the repository maintainer for a private contact using only a non-sensitive
request. Confirm the recipient before sending details. Do not post vulnerabilities,
keys, captures or reproductions in public issues, PRs or Actions logs.

The maintainer owns triage, remediation, coordinated disclosure and any temporary
exceptions. Changes to the [workflow](.github/workflows/dependency-audit.yml),
[checker](scripts/dependency_audit.py) and [exception list](scripts/audit-exceptions.json)
require maintainer review. See the [monitoring checklist](docs/dependency-monitoring.md)
for coverage, notification checks and remaining decisions.
