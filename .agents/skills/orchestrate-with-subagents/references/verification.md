# Verification and E2E

A gate needs fresh evidence, never a self-report. The reviewer verifies the guarantee, not the tier
that produced the work.

## Evidence by domain

| Work | Evidence |
|---|---|
| Logic | Real test output: run it, read it |
| UI | The real app driven and screenshotted by `e2e-tester` |
| Data / security (migrations, RLS, auth) | Proof of the guarantee, e.g. a cross-tenant read that is blocked |
| Builds | The production compile or bundle succeeding, not just a dev server booting |
| Mechanical (`·` rows) | The named check passing, plus the batched `reviewer-mechanical` review |

Phrase review tasks as "are there any bugs in this?" rather than "does this compile without errors?".
Keep base64 blobs and raw logs out of every report. For a lesser-known language or DSL, link its
docs in the brief.

## E2E: the orchestrator writes the brief, `e2e-tester` runs it

Driving a browser or device floods the context with snapshots and logs, so E2E never runs in the
orchestrator. Dispatch to `e2e-tester`. Split independent flows across 2–3 testers only when they
share no state (one browser instance is shared state).

The brief contains:

1. **Setup** — entry URL or app, account/tenant, seed data or how to create it, required env state,
   which tool reaches the surface, known tooling gotchas.
2. **Cases** — one row per acceptance criterion: steps, expected result, evidence to capture. Add
   negative cases the acceptance implies (wrong role, empty state, cross-tenant access).
3. **Constraints** — what must never happen (real emails or messages, mutating shared production
   data, destructive confirms) and the cleanup to run at the end.
4. **Return format** — a table: case ID · result · one-line observation · evidence path, plus
   anything unexpected seen outside the cases. No raw snapshots or log dumps.

Evidence per case:

- Screenshots in light and dark only where the change touches themed styling (colors, surfaces,
  contrast, new components).
- A behavioral case (URL state, request payload, sort order, console, SQL) gets a targeted check and
  at most one screenshot; its result does not depend on the theme.

Tell the tester how to keep its own context small, because every image and full snapshot it views is
re-read on each later request:

- Save screenshots straight to the evidence path (chrome-devtools MCP: `take_screenshot` with
  `filePath`) and open one only when the expected result is purely visual.
- Assert behavior with a targeted check — a script evaluation, the network request, the console
  list, a SQL SELECT — instead of a fresh full snapshot.
- Take a page snapshot only to find the elements to act on, once per page state.

For a mobile app on a headless Android device: `adb exec-out screencap -p > shot.png`, and
`adb shell input keyevent 46` twice to force a reload.

## After the run

The tester reports; it does not decide whether a failure matters and fixes code only if the brief
says so. The orchestrator classifies each failure (real defect / environment / brief was wrong),
routes the fix to the executor that owns the area, and sends the re-run to the same tester.
