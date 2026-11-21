# AEGIS ONE — External Defensive Integrations (`integrations/`)

## Responsibility
The `integrations/` directory provides standardized, decoupled adapters for mature open-source defensive cybersecurity tools, avoiding reinvention of proven technologies.

## Submodules & Adapters
- `wazuh_adapter/`: Ingests Wazuh agent security events and maps Wazuh rules to AEGIS ONE alerts.
- `suricata_adapter/`: Tails and parses Suricata EVE JSON network security events; manages emerging threat rule sets.
- `zeek_adapter/`: Normalizes Zeek connection, DNS, and HTTP transaction logs.
- `clamav_yara/`: Interacts with `clamd` daemon for on-demand file scanning and compiles custom YARA signature rules.
- `threat_intel/`: Ingests STIX/TAXII threat intelligence indicators from MISP and OpenCTI instances.

## Boundary Rules
- Adapters encapsulate all third-party dependencies. If an integrated tool is absent from the host, the adapter gracefully disables itself without affecting core platform functionality.
