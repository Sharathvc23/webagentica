# Live proof: a NANDA chapter's agent, run from its web page

Recorded 2026-12-08 at 12:43 PM Pacific (20:43 UTC) by
`chrome-agent-browser/scripts/e2e-chapter-live.mjs`, against the deployed
Bay Area chapter. Nothing here is a fixture: the page, the package, the
runtime and the model were the live ones.

What the run did, in order:

1. Opened `https://bayarea-agent-production.up.railway.app/agent` in Chrome
   for Testing 158 with the built extension loaded. The page's
   `<link rel="agent-package">` was found (`screens/1-discovered.png`).
2. Downloaded `agent.pkg` (0.1.1, sha256 `eee75bab…e535`) and verified its
   signature. Before trust it reads "signed, publisher unknown"; the signer
   fingerprint matched the one printed on the chapter page
   (`screens/2-inspected.png`).
3. Trusted that key, pressed "Use this agent", and got a ready run plan that
   binds the `ask-chapter` tool with a saved tool login
   (`screens/3-authorized.png`).
4. Ran it. The one tool call went to the chapter's agent on
   `runtime.stellarminds.ai`, carrying the login as a bearer token. The answer
   names the chapter's did and the sha256 of the facts it used
   (`screens/4-answer.png`, `run/answer.md`, `run/source.json`).

Checks the harness asserted (all in `report.json`): the run completed; exactly
one tool request, to the ask endpoint; the answer names the chapter and its
facts hash; the audit chain (24 events) verifies; and the tool login appears
nowhere in the exported run.

What this does not show: that the answer is correct beyond the chapter's own
facts, that the runtime agent is the only thing that could have produced it,
or that the publisher key belongs to the chapter operator in any sense beyond
"the chapter page prints it". The package is signed with a key held by whoever
built it, not with the chapter's did:key.
