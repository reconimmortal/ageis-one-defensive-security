# AEGIS ONE — AI Security Operations (`ai_security/`)

## Responsibility
The `ai_security/` directory contains the dual-focus AI operations framework:
1. **AI for Cybersecurity:** Machine-learning models for anomaly detection, threat correlation, and risk prioritization.
2. **Cybersecurity for AI:** Defensive guardrails protecting AI/LLM pipelines against prompt injection, model poisoning, and data exfiltration.

## Submodules
- `ai_for_cyber/`:
  - `anomaly_detector/`: Unsupervised behavioral anomaly models on host and network telemetry.
  - `alert_correlator/`: Multi-source event correlation to reduce SOC alert fatigue.
  - `risk_scorer/`: Dynamic asset risk calculator based on active threat severity.
- `cyber_for_ai/`:
  - `prompt_guard/`: Input sanitization and heuristic detection for prompt injection attacks.
  - `leak_shield/`: Regex and token classification to block sensitive credential or PII leaks in LLM responses.
- `explainability/`:
  - Feature attribution engines generating human-readable explanations for all AI-assisted detections.

## Safety Constraint
- AI models generate recommendations and alert scores. Destructive remediations (quarantine, kill, isolate) strictly require Human-in-the-Loop authorization.
