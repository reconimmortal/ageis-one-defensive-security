# AEGIS ONE — Central Configurations & Baseline Policies (`configs/`)

## Responsibility
The `configs/` directory houses out-of-the-box defensive policies, detection rule sets, and compliance benchmark mappings.

## Submodules
- `policies/`: Default enterprise defensive security policies:
  - `endpoint_baseline.yaml`: FIM monitored directories, process execution rules.
  - `network_baseline.yaml`: Ingress/egress port rules, DNS sinkhole definitions.
  - `identity_baseline.yaml`: Password complexity, session timeouts, MFA enforcement.
- `rules/`:
  - `sigma/`: Sigma rule definitions mapping threat behaviors to MITRE ATT&CK techniques.
  - `yara/`: Curated YARA signatures for malicious binary and script detection.
- `compliance/`: Policy mappings to NIST CSF 2.0, ISO/IEC 27001, and CIS Benchmarks.
