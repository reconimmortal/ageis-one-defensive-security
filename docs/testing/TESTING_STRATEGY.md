# AEGIS ONE — Multi-Tier Testing & QA Strategy

**Document Version:** 1.0.0  
**Status:** Approved  
**Quality Benchmark:** ISO/IEC 25010 & OWASP ASVS v4.0.3

---

## 1. Testing Pyramid & Test Types

AEGIS ONE employs five complementary testing layers to guarantee platform resilience:

```text
       /\
      /  \     Layer 5: Chaos & Reliability Testing (Watchdog recovery, network drops)
     /----\
    /      \   Layer 4: Security Validation (SAST, SCA, DAST, contract fuzzing)
   /--------\
  /          \ Layer 3: Integration Tests (API + DB + Redis + Engine pipelines)
 /------------\
/  Unit Tests  \ Layer 1 & 2: Fast isolated unit tests (85%+ branch coverage)
----------------
```

---

## 2. Test Execution Standards & Tools

| Tier | Tool / Framework | Target Scope | Pass Criteria |
| :--- | :--- | :--- | :--- |
| **Unit Testing** | `pytest`, `pytest-cov`, `vitest` | Individual functions, schemas, hashing, token verification. | 100% passing; $\ge 85\%$ branch coverage. |
| **Integration Testing**| `pytest-asyncio`, `httpx.AsyncClient` | Full API routes, PostgreSQL transactions, Redis stream ingestion. | 100% passing; clean rollback of test fixtures. |
| **Security SAST** | `bandit`, `semgrep` | Python and TypeScript source code. | Zero High or Critical severity findings. |
| **Dependency SCA** | `pip-audit`, `npm audit` | Third-party packages in virtualenv / node_modules. | Zero known vulnerabilities with available patches. |
| **Contract Fuzzing** | `schemathesis` | OpenAPI REST schemas. | Zero 500 Internal Server Errors under mutated inputs. |
| **Chaos & Recovery** | Custom fault injection | Service watchdog crash recovery, database connection drops. | Automatic service recovery in $< 10\text{ seconds}$. |

---

## 3. Test Fixture Isolation & Database Rules

- Tests run against isolated, ephemeral test databases or SQLite in-memory mirrors for speed.
- Tests must never touch production data stores or production Redis instances.
- Every test suite must clean up temporary sockets, mocks, and filesystem artifacts upon completion.
