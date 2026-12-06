# CLAUDE.md

## Rules

### No guessing — verify against the specs
- Every protocol behavior (AVPs, result codes, message flows, state handling, timers, encodings) must be verified against the governing 3GPP TS or IETF RFC before it is implemented or changed.
- Cite the exact spec and clause (e.g. TS 29.272 §5.2.5.1.3, RFC 6733 §7.1.5) in code comments where relevant and in commit messages.
- Do not rely on memory, other implementations, or "common practice" as the source of truth. Only the spec counts.
- If the spec cannot be found, is ambiguous, or does not cover the case: **stop and ask the user**. Do not pick an interpretation silently.
- Do not add behavior the spec does not define.

### Branch and commits
- Work on the `dev` branch.
- One commit per fix. The commit message names the interface (`cx:`, `rx:`, `gx:`, `s6a:`, `swx:`, …), the result codes involved, and the spec clause.

### Fix list
- The fix list lives at `/usr/src/vectorcore-IMS/temp/core-fix-list.md` (not in git). Only the HSS and PCRF sections apply to this repo.
- When a fix is committed, update its entry in that file: mark it **FIXED**, with the date and the short commit hash it was fixed in.
