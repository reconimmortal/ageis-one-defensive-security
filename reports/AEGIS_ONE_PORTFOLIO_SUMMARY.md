# AEGIS ONE — Portfolio Summary & Resume Bullets

**Honesty Note:** All bullets below reflect **verified** codebase capabilities and automated test evidence (`656 passed, 5 skipped, 0 failed`; `ruff`, `mypy`, `bandit`, and React/TypeScript/Vite build passing). Live external integrations (PostgreSQL 16 RLS, Redis, Docker, Suricata, Zeek, Wazuh, MISP, OpenCTI, ClamAV, YARA) are **not claimed as live-verified** in this environment.

## Project Overview

**AEGIS ONE** is a modular defensive cybersecurity platform built with **FastAPI (Python 3.12)**, **SQLAlchemy Async**, **React 18 / TypeScript / Vite / Tailwind CSS**, and multi-dialect SQL migrations (PostgreSQL 16 + SQLite). It covers 16 core defensive security domains plus 3 hands-on labs (`soc_lab`, `phishing_lab`, `ir_lab`).

## Resume-Ready Bullets — SOC Analyst

- Built **AEGIS ONE**, a full-stack defensive security platform spanning SIEM, Threat Intelligence, NDR, Endpoint/FIM, Audit Governance, Orchestration/HITL approvals, and 3 investigation labs (`soc_lab`, `phishing_lab`, `ir_lab`).
- Implemented idempotent database migration tooling with SHA-256 tamper detection, multi-dialect SQL parsing, and fail-closed isolated test harnesses (**656 automated unit and integration tests passing**).
- Designed Human-in-the-Loop (HITL) approval workflows and tamper-evident audit logging to ensure no destructive response actions run autonomously.

## Resume-Ready Bullets — Penetration Tester / AppSec Engineer

- Engineered and verified defensive controls across FastAPI services and React UI, passing **Bandit** (`0` medium/high findings), **Mypy** (`0` type errors), **Ruff** (`0` lint findings), and **ESLint** (`--max-warnings 0`).
- Implemented fail-closed test database isolation guards preventing automated test runs from touching protected application/development databases (`aegis_one_db`, `aegis_one_dev.db`).
- Documented PostgreSQL 16 Row-Level Security (RLS) verification, RBAC least-privilege boundaries, and disposable lab enablement procedures for multi-tenant isolation testing.
