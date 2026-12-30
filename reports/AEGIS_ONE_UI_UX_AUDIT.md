# AEGIS ONE — UI/UX Consistency Audit (Read-Only)

**Date:** 2026-12-26  
**Scope:** Read-only audit of `frontend/src/components/` (dark enterprise SOC identity, sidebar navigation, shared state components).  
**Changes Made:** **None** (awaiting approval before implementation).

---

## Prioritized Findings & Proposed Changes

### Critical
*None identified* — core auth gate (`AuthRequiredState`), dark SOC palette (`slate-900`/`cyan-400`/`rose-400`), and error boundaries are intact.

### High
1. **Sidebar Grouping & Visual Overload** — `frontend/src/components/layout/SidebarShell.tsx`
   - **Finding:** *Detection & Telemetry* group contains **18 items** in a single flat list (mixing core telemetry, GRC/compliance, backup, fleet, and 3 labs).
   - **Proposed Change:** Split into logical sub-groups (`Detection & Telemetry`, `Security Domains`, `Security Labs`, `Operations & Recovery`) and add collapsible section toggles.
2. **Badge Semantics Inconsistency** — `frontend/src/components/layout/SidebarShell.tsx`
   - **Finding:** Internal roadmap codes (`DOM-D`, `DOM-E`, `DOM-F`, `DOM-G`, `DOM-I`, `DOM-J`, `DOM-K`, `DOM-L`, `DOM-M`, `DOM-N`) appear alongside operational badges (`RO`, `LAB`, `Roadmap`).
   - **Proposed Change:** Standardize badge styles (muted slate for domain codes, cyan for `LAB`, amber for `RO` read-only) and add `title` tooltips explaining each badge.

### Medium
3. **Accessibility & Keyboard Focus on Shared States** — `frontend/src/components/common/StateBanner.tsx`
   - **Finding:** `LoadingState` and `ErrorState` lack `role="status"` / `role="alert"` and `aria-live` attributes; buttons lack explicit `type="button"` and `focus-visible:ring-2` styles.
   - **Proposed Change:** Add `role="status"` / `aria-live="polite"` to `LoadingState`, `role="alert"` to `ErrorState`, `type="button"`, and `focus-visible:ring-2 focus-visible:ring-cyan-400` to action buttons.
4. **Actionable Empty States Across Reference Modules**
   - **Finding:** When live external engines (Suricata/Zeek/Wazuh/MISP/OpenCTI) are disconnected, modules show empty lists without clarifying whether the backend is empty vs. external sensor offline.
   - **Proposed Change:** Reuse a standardized `EmptyState` variant distinguishing `No records yet` from `External sensor not connected` (without fabricating telemetry).

### Low
5. **Sidebar Label Consistency & Truncation** — `frontend/src/components/layout/SidebarShell.tsx`
   - **Finding:** Long labels + badges (e.g., `Cloud Security (CSPM) [DOM-E]`, `Incident Response Lab [LAB]`) can crowd narrow viewports.
   - **Proposed Change:** Add `truncate` + `title` attribute on label spans and `shrink-0` on badges.
6. **Chart Legends & Responsive Tooltips** — `frontend/src/components/network/SvgDonutChart.tsx`, `SvgTimeSeriesChart.tsx`
   - **Proposed Change:** Add consistent keyboard-focusable legends and explicit `DEMO DATA` / `LIVE DB` provenance labels.

---

## Preservation Notice
No frontend source files, backend APIs, database schemas, RBAC, RLS, HITL, or authentication/session code were modified. Reply **"Approve UI changes"** if you want me to implement these targeted UI/UX refinements.
