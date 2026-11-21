# AEGIS ONE — Technical Debt Register

> **Canonical Technical Debt Register.** Mirrored with [`docs/tracking/TECHNICAL_DEBT.md`](file:///C:/Users/acer/OneDrive/Attachments/AGEIS_ONE/docs/tracking/TECHNICAL_DEBT.md).

---

## Active Technical Debt Inventory

| Debt ID | Module / Component | Description | Severity | Consequence | Remediation Plan | Target Phase |
| :---: | :--- | :--- | :---: | :--- | :--- | :---: |
| **DEBT-001** | Repository Location | Repository resides in `OneDrive\Attachments\AGEIS_ONE`. OneDrive background indexing can introduce file access locks. | Medium | Potential build delays, transient lock errors on Windows. | Monitor performance. If file-lock errors occur during compilation, migrate repository to `C:\dev\aegis-one`. | Phase 3 |
| **DEBT-002** | Folder Naming | Workspace root folder is named `AGEIS_ONE` (transposed E/I) while product is `AEGIS ONE`. | Low | Minor cosmetic inconsistency. | Keep internal package names, repository metadata, and module names standardized strictly as `aegis_one`. | Phase 1 |
| **DEBT-003** | Python 3.14 Compatibility | Host environment runs Python 3.14.6, which is newer than the standard compiled ecosystem for certain security C-extensions. | High | Inability to install certain compiled binary packages without local C++ build tools. | Pin virtual environment to Python 3.11/3.12 or verify pure-python / modern wheel availability. | Phase 3 |
