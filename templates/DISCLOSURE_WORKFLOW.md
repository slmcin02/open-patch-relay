# Coordinated Disclosure Workflow

1. **Confirm Policy:** Verify the target project's `SECURITY.md` and preferred private contact channel before testing.
2. **Reproduce Locally:** Validate the candidate in an isolated local checkout or container with zero live target interaction.
3. **Prepare Minimal Patch + Test:** Pair every confirmed report with a minimal fix and deterministic regression test.
4. **Private Handoff:** Send concise, factual evidence through the maintainer's private channel without exaggerated severity claims.
5. **Embargo & Publication:** Publish sanitized case studies or aggregate metrics only after the fix is released and the maintainer permits disclosure.
