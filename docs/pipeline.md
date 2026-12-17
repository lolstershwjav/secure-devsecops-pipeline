# Security pipeline

The default GitHub workflow runs 33 regression tests and the local policy gate on every push and pull request. It fails if an assertion fails or a policy violation is found. The seven gate tests prove that controlled mutations trigger blocking findings. The gate is deliberately narrow, not a replacement for SAST/SCA or secret scanners.

The separate manual extended workflow is an integration candidate for Bandit (SAST), pip-audit (dependency vulnerability data), Gitleaks (secret scanning), Trivy (container CVEs), and ZAP (passive web checks against disposable loopback target only). These scanners require external registries and vulnerability feeds. They were not executed locally. Tool/image tags in the candidate workflow should be reviewed and pinned to trusted digests before relying on it; scanner failures should be triaged, not bypassed. ZAP baseline only sees unauthenticated public routes; authenticated authorization is covered by local regression tests, not ZAP.

Sources: [pip-audit](https://github.com/pypa/pip-audit), [Trivy exit codes](https://trivy.dev/docs/latest/configuration/others/), [ZAP passive baseline](https://www.zaproxy.org/docs/docker/baseline-scan/), [Gitleaks](https://github.com/gitleaks/gitleaks).

## Security gate demonstrations
Temporary test copies introduce a dynamic SQL call, dynamic execution, unsafe DOM sink, unpinned dependency, root user, and a constructed pretend key pattern. The original source is not modified, no genuine credentials are included, and no vulnerable behavior is executed.
