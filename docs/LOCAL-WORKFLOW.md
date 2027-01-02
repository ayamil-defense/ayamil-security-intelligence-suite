# Local defensive evidence workflow (rc4)

The suite is a **local, single-authorized-scope evidence review tool**, not a scanner or safety verdict. This guide uses the bundled synthetic fixtures only. Keep real personal details, credentials, private keys, medical or other confidential data out of the application.

## 1. Start the offline console

Install dependencies in a virtual environment as described in the [README](../README.md), then run:

```bash
python run.py
```

Open the exact loopback URL printed by the launcher. Do not bind or expose this service publicly. The runtime shows **OFFLINE · public lookup disabled**.

## 2. Practice with synthetic evidence

1. Select Domain intelligence.
2. Choose Load synthetic example; this sets `example.test` as the example scope.
3. Read the declaration and confirm authorization for the synthetic example.
4. Select Run evidence review. Each result distinguishes observations, review prompts, attention and unknown evidence.
5. Switch to another offline module, load that module's synthetic example, and review it.

For authorized offline evidence, enter the scope **before** importing or pasting evidence. Changing scope clears previous raw input, expected digest, authorization, local-only result details and redacted history. A module switch clears the current input/output; it preserves completed redacted history only while the scope stays unchanged.

During a local text import or bundled certificate example read, the Run evidence review action is temporarily disabled. Switch panel, edit input, load a new example, clear or reset to discard the pending read. A late completion or error from the discarded operation cannot overwrite the new context. No local file content is written by the console; this does not guarantee erasure from browser memory, OS memory or other trusted-device components.

## 3. Review the complete redacted history

Select Evidence report. The history shows **redacted evidence facts**, all finding levels and the evidence limitations for each retained review. In rendered reports, null means Not supplied, false means No, true means Yes. A zero is a number, not missing evidence. Do not interpret an observation or absent evidence as proof of security.

Only the latest 30 completed reviews are retained. The retention line in the report shows capacity, count retained, count completed since history clear, and oldest reviews discarded by the limit. The dashboard count is the retained count, and the finding metrics are retained findings. Errors and unfinished reads do not count as completed reviews.

Export JSON retains typed native values and contains an additive `history` field in schema version 1. HTML export displays the same retention counts and limitations, with formatted values. Review both before sharing, since redacted aggregate facts can still be context-sensitive. Raw evidence and local-only detail are not exported.

## 4. Clear the workspace

- Clear input removes the active input, invalidates pending reads and clears current output; prior completed redacted reviews remain.
- Clear reports clears retained redacted history and all its counters; the authorized scope stays selected.
- Changing scope clears old input, current output, authorization and all prior history.
- Reset session clears the browser-local session and review numbering. An optional pre-existing public scope lock, if enabled, remains until the launcher restarts.

The application does not authenticate provenance, perform external lookups by default, or provide medical, identity, threat-feed or attack services. This release made no changes to the existing opt-in public provider mode.

## 5. Regression checks

```bash
python -m unittest discover -s tests -v
python tests/browser_qa.py
```

The optional browser runner requires Playwright and Chromium (see README). It uses synthetic local inputs and an injected mock provider only. `SCREENSHOT_DIR` lets you write captures outside the repository; `CHROMIUM_PATH` selects an installed Chromium executable.
