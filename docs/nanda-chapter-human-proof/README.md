# NANDA chapter agent: the human path, recorded 2026-12-08

Two runs of `chrome-agent-browser/scripts/e2e-chapter-human.mjs` in headless Chrome 
against the live chapter page `https://bayarea-agent-production.up.railway.app/agent`
(package 0.1.2) and the chapter agent on `runtime.stellarminds.ai`. The extension was
built from this branch, including commit cff37dc (the "not logged in" line).

Every setup step and every decision went through the extension's own buttons and
fields. The script never sent the extension a message to set anything. It read
state only (`run.get`, `run.export`, `authorization.get`) to write this report.

## The one step that was not a click

Chrome's host-permission dialog can't be driven headless. The three origins a person
would allow (the chapter, `runtime.stellarminds.ai`, `api.anthropic.com`) were granted
in the build, as every harness in this repository does.

## What was clicked (`human-path/report.json` → `clicks`)

1. **Set one** next to *No passphrase*, then typed the passphrase twice and pressed **Set passphrase**.
2. **Models** → Anthropic card: ticked **Enabled**, typed the key, then pressed **Save key**, **Test connection** and **Make default** on the Haiku model.
3. **Services** → Tool logins: typed `https://runtime.stellarminds.ai` and the login, then pressed **Save login**.
4. Pressed **Open** in the sidebar, typed the chapter's `/agent` address and pressed **Open**.
5. Pressed **Inspect agent package**, then **Trust this publisher key** and **Press again to trust this key**.
6. Pressed **Use this agent**, typed the question and pressed **Run**.

## Results

| Step | Human path | No login (control) |
|---|---|---|
| Passphrase set and store unlocked | ok | ok |
| Haiku is the default model | ok | ok |
| Login listed by origin | ok | not saved, by design |
| The page advertises `/agent.pkg` | ok | ok |
| Signer key shown matches the page's fingerprint | ok (both ends) | ok |
| Trust, two presses | ok | ok |
| The plan binds `ask-chapter` | ready, login configured | ready, no login |
| The run | **completed** | **failed**, `tool_error` / `tool_unavailable` |
| The answer | did `did:key:z6Mkjg3y…Wi6x`, `facts.source: live`, trace id `4b841e24ee412ac302d0f887b2bfcbfa` | n/a |
| What the run view says | ✓ Run completed | "Not logged in: the tool's site answered HTTP 401. Save a login for that site in Settings → Services → Tool logins …" |

The human-path run's exported artifacts are in `human-path/run/`: `answer.md`,
`source.json`, the audit and the run plan. Before they were saved, every exported
file and both reports were checked for the model key and the login. Neither appears.

## Friction a person meets (findings)

- **The fingerprint is shortened.** Next to *Trust this publisher key* the extension shows
  `sha256:3e3f7dc4be4d2…688a`, while the `/agent` page prints all 64 hex digits. A person
  can compare only the two ends unless they open *Technical details*.
- **No login, no warning.** Without a tool login the plan still reads *Ready*. The person
  learns a login was needed only after pressing Run, and the 401 line now says so plainly.
  A warning before the run would be better.
- **The origin is typed by hand.** The tool login form needs the person to type the origin
  (`https://runtime.stellarminds.ai`) exactly. The `/agent` page names it, but nothing
  carries it over.
- **The way back from Settings is the sidebar.** Settings has no "back" control. The
  sidebar's *Open* returns to the address bar.
- **No Customize step was needed this time.** With the default Balanced preset, *Use this
  agent* produced a ready plan that bound `ask-chapter` with the login. The earlier
  `permission_denied` (the tool never approved) did not recur in this profile.
