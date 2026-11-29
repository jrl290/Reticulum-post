# Archive: design records

These are the records Reticulum-post was designed and fixed with. They moved
here unchanged on 2026-11-29, when the protocol as it runs was written down in
one place, [`../spec/`](../spec/). The spec is what the code follows; these
files are history. Where a record and the spec differ, the spec is right.

| File | What it is |
|---|---|
| `REGISTRATION.md` | The design of signed registration and POST connections. Since 2026-10-05 it is the roadmap for Stages 2 and 3, of which only the minimal Stage 2 was built: PHP peers and the gateway sign their registration (deployed 2026-10-16). Its sections on the gateway's servers list (2026-11-28) are built too. The rest is not built. |
| `REGISTRATION-STAGE1.md` | Stage 1 as built: browsers sign their registration, the encrypted session token, the challenge, the browser's backoff and stops. |
| `PHP_TRANSPORT_FIXES.md` | Fixes to the PHP node's transport behaviour, 2026-07-13, each checked against the Python reference at the time. |
| `PHP_TRANSPORT_SPEC_AUDIT.md` | An audit of the PHP node, 2026-07-13, against a third party's description of Reticulum. Kept as a record only. |
| `SPEC_COMPLIANCE_FIX_PLAN.md` | The plan of fixes that followed that audit. |
| `BROWSER_TO_BROWSER_CHECKLIST.md` | A test checklist for messages between two browsers through PHP nodes, 2026-10-14. |

The records were written at the root of this repository, so their relative
links are as they were there: `../DESIGN_PRINCIPLES.md`, for example, meant
the workspace's engineering rules beside the repository, and paths such as
`php/src/index.php` are from the repository root. Code comments that cite a
record now cite it here, as `archive/REGISTRATION-STAGE1.md`.
