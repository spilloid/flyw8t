# Flyw8t engineering convention

Treat a push to `alpha/flywat` as a deployment request for [Flywat](https://flywat.spillerstech.us). Require explicit deployment authorization. Keep the alpha lineage, migrations, parity checks and image provenance intact. Verify the running build ID and digest after promotion. Release publication requires separate authorization.

**MCP parity is a release invariant.** New or changed technician and administrator workflows ship with equivalent typed MCP behavior, discovery and call tests in the same change. Both interfaces share domain operations, authorization, tenant boundaries, validation, consent, audit and outcome semantics. Every intentional human step is explicit. Every existing gap is visible. CI rejects unaccounted changes and regressions.

Use the [canonical parity contract](docs/mcp-parity.md). Define the operation, allowed caller, expected result, failure and recovery. Exercise real protocol discovery and calls through the built adapter. Independently inspect the resulting state or receipt and add regression coverage. Preserve existing exclusions and require separate review for new human boundaries.

**Test and inspect what we expect.** Before asking an operator to verify anything, identify the strongest result you can independently observe and assert it. A submitted command, successful HTTP response or sent keystroke only establishes submission. Report missing evidence as unknown.

- Give each meaningful user-facing feature a repeatable behavioral test of the intended workflow. Exercise visible, reachable controls. Check accessible names, keyboard and pointer focus, intermediate states, failures, explanations, recovery and cleanup. Reserve direct setup for preconditions.
- Prefer independent evidence from the receiving side. Correlate it with this attempt and its receipts. Reject stale, ambiguous or missing observations. Keep secrets, screen contents and user input out of test artifacts.
- Reproduce regressions and add the smallest practical check that would have caught each one. Prove it fails for the fault, fix the cause and rerun the affected path autonomously within the authorized environment. Never retry real jobs or consent requests as a test shortcut.
- Reuse existing fixtures. Run cheap deterministic checks frequently. Check the test count and feature flags. Prefer the real browser and simulated endpoint for routine desktop changes. Use a focused installed-agent or multi-machine run when the change warrants it. Keep one-off checks proportionate.
- Check prerequisites before reserving human time. Batch genuine decisions, consent, sign-in, physical interactions and subjective assessments. Cue each action once per attempt, keep the pending cue across interruptions, observe completion and advance without asking for confirmation already provided by telemetry. Record unexpected outcomes and leave the intended check pending.
- Preserve enrollment, permissions, MFA, approval, audit, revocation and local Stop. Never automate genuine consent or change an account to make a test pass. Use disposable test state and restore what the test changed.
- Report expected and observed behavior, evidence source, skipped checks and remaining human work. For failures include the last safe state and a focused rerun command. See [desktop QA](scripts/desktop-qa/README.md).
