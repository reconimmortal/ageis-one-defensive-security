# AEGIS ONE — AI Integration & Governance Architecture

**Document Version:** 1.0.0  
**Phase:** Phase 2 (Technical Design)  
**Status:** In Review / Design Baseline  
**Alignment:** Section 11.2 (AI Governance) & NIST AI Risk Management Framework (AI RMF 1.0)

---

## 1. Dual-Focus AI Framework

AEGIS ONE maintains a strict architectural separation between **AI for Cybersecurity** (using machine learning to enhance threat detection) and **Cybersecurity for AI** (protecting artificial intelligence pipelines from adversarial manipulation):

```mermaid
graph TD
    subgraph AI for Cybersecurity [Detection & Prioritization]
        RawEvents["Normalized OCSF Events"] --> AnomalyModel["Unsupervised Anomaly Model (Isolation Forest)"]
        RawEvents --> Correlator["Alert Correlator (Graph ML)"]
        AnomalyModel --> RiskScorer["Risk Prioritization Engine"]
        Correlator --> RiskScorer
        RiskScorer --> Explainer["Explainable AI Explainer (Feature Attribution)"]
    end

    subgraph Governance & Safety Gate [Mandatory Human Verification]
        Explainer --> ExplainCard["Human-Readable Incident Explanation"]
        ExplainCard --> HITL_Gate{"Human-in-the-Loop Gateway"}
        HITL_Gate -->|Operator Signs Action| Execution["Execute Defensive Response"]
    end

    subgraph Cybersecurity for AI [AI Pipeline Protection]
        LLM_Input["External Prompt / Query to LLM"] --> PromptGuard["Prompt Injection Shield"]
        PromptGuard --> ModelInfer["Authorized LLM Model Inference"]
        ModelInfer --> LeakShield["Sensitive Data Leak Shield (PII / Keys)"]
        LeakShield --> SanitizedOut["Safe Sanitized Output"]
    end
```

---

## 2. AI for Cybersecurity: Detection & Explainability

1. **Unsupervised Anomaly Detection:**
   - Evaluates host and network telemetry using lightweight, CPU-optimized models (Isolation Forest, Autoencoders via ONNX Runtime).
   - Identifies outliers in process execution frequency, unusual parent-child process relationships, and anomalous outbound port traffic.
2. **Alert Correlation & Fatigue Reduction:**
   - Clusters related alerts occurring within temporal windows into a single unified incident graph.
   - Mitigates SOC alert fatigue by consolidating 50 raw alerts into 1 coherent attack story.
3. **Explainable AI (XAI) Standards:**
   - Every AI-generated threat prediction generates a structured explanation record:
     ```json
     {
       "incident_id": "inc-2026-0042",
       "anomaly_score": 0.89,
       "model_version": "v1.2.0-onnx",
       "top_contributing_features": [
         {"feature": "process_lineage", "value": "powershell.exe spawned by winword.exe", "weight": 0.45},
         {"feature": "outbound_network", "value": "unrecognized destination port 4444", "weight": 0.32},
         {"feature": "execution_time", "value": "outside typical business hours (02:14 UTC)", "weight": 0.12}
       ],
       "confidence": "HIGH"
     }
     ```

---

## 3. Cybersecurity for AI: Guardrails & Defenses

1. **Prompt Injection Protection (`PromptGuard`):**
   - Sanitizes and tokenizes incoming inputs to AI assistants and LLM agents.
   - Detects jailbreak signatures, system prompt override attempts (e.g. *"Ignore previous instructions"*), and multi-turn adversarial injection.
2. **Sensitive Data Leakage Shield (`LeakShield`):**
   - Scans outgoing model completions for exposed private keys (`BEGIN PRIVATE KEY`), AWS/GCP API tokens, hashed credentials, and PII.
   - Automatically redacts or suppresses responses containing sensitive data before delivery to operators.
3. **Model Integrity & Supply Chain Security:**
   - Model weights must be cryptographically signed using SHA-256 digests. Models are verified upon load to prevent model tampering or backdoor insertion.

---

## 4. Mandatory Human-in-the-Loop (HITL) Enforcement

**Strict Engineering Law:** AI models in AEGIS ONE **never** execute destructive containment actions autonomously.
- AI provides: Alert prioritization, confidence scores, incident graphing, and draft remediation recommendations.
- Execution requires: A human security analyst must review the explainability card and cryptographically sign an authorization token using MFA before the platform issues an instruction to quarantine, kill, or isolate.
