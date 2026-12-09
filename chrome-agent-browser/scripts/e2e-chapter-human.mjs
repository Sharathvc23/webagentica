#!/usr/bin/env node
/**
 * NANDA chapter, the human path: the same walk as `e2e-chapter-live.mjs`, but every setup step and
 * every decision is made through the extension's visible controls, by clicking buttons and typing
 * into fields, as a person would. Nothing is set through the extension's messages: the page helper
 * can only *read* state (run.get, run.export, authorization.get) for the report.
 *
 *   passphrase  "Set one" next to "No passphrase" → New passphrase, Repeat → "Set passphrase"
 *   model       Settings → Models → Anthropic: enable, API key → "Save key" → "Make default" (haiku)
 *   tool login  Settings → Services → Tool logins: origin + login → "Save login"
 *   the agent   address bar → the chapter's /agent → Open → Inspect agent package → Trust (two
 *               presses) → Use this agent → (tick ask-chapter under Customize if asked) → question → Run
 *
 * The one step that is not a person's click: Chrome's native host-permission dialog cannot be
 * driven headless, so the three origins a person would allow (the chapter, the runtime, the model
 * provider) are granted in the build (`grantedBuild`), as in every harness here.
 *
 * `--no-login` is the negative control: the same walk without saving the tool login. The run must
 * fail, and the run view must say plainly that the tool's site wanted a login.
 *
 *   ANTHROPIC_API_KEY=… CHAPTER_TOKEN=… node scripts/e2e-chapter-human.mjs [--no-login] \
 *     [--site URL] [--question "…"] [--out-dir DIR]
 *
 * Keys are typed into masked fields of a throwaway profile and written nowhere; the report is
 * checked for them before it is saved, and the profile is removed.
 */
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { Cdp, sleep } from "./lib/cdp.mjs";
import { grantedBuild } from "./lib/granted-build.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const PROJECT = resolve(here, "..");
const EXTENSION = join(PROJECT, "dist", "extension");
const RUN_TIMEOUT_MS = 5 * 60 * 1000;

const args = {
  chrome: process.env.CHROME_PATH || "/opt/pw-browsers/chromium-1243/chrome-linux64/chrome",
  site: "https://bayarea-agent-production.up.railway.app/agent",
  model: null,
  question: "How do I join the Bay Area chapter, and what will the chapter know about me?",
  outDir: null,
  noLogin: false,
  loginLate: false,
};
for (let index = 2; index < process.argv.length; index += 1) {
  const argument = process.argv[index];
  if (argument === "--chrome") args.chrome = process.argv[(index += 1)];
  else if (argument === "--site") args.site = process.argv[(index += 1)];
  else if (argument === "--model") args.model = process.argv[(index += 1)];
  else if (argument === "--question") args.question = process.argv[(index += 1)];
  else if (argument === "--out-dir") args.outDir = resolve(process.argv[(index += 1)]);
  else if (argument === "--no-login") args.noLogin = true;
  else if (argument === "--login-late") args.loginLate = true;
  else if (argument === "--same-page") args.samePage = true;
  else {
    console.error(`unknown argument ${argument}`);
    process.exit(2);
  }
}
for (const name of ["ANTHROPIC_API_KEY", "CHAPTER_TOKEN"]) {
  if (!process.env[name]) {
    console.error(`${name} must be set`);
    process.exit(2);
  }
}
if (!existsSync(join(EXTENSION, "manifest.json"))) {
  console.error("dist/extension/manifest.json is missing; run `npm run build` first");
  process.exit(2);
}
const startedAt = new Date();
const outDir = args.outDir ?? join(PROJECT, "..", "examples", `chrome-chapter-human-${startedAt.toISOString().replace(/[:.]/gu, "-")}`);
mkdirSync(join(outDir, "screens"), { recursive: true });
const log = (text) => process.stderr.write(`[${Math.round((Date.now() - startedAt.getTime()) / 1000)}s] ${text}\n`);

const HELPERS = String.raw`
window.__ab = {
  buttons(scope) { return [...(scope || document).querySelectorAll("button")]; },
  click(label, scope) {
    const button = this.buttons(scope).find((b) => b.textContent.trim() === label && !b.disabled);
    if (!button) return false;
    button.scrollIntoView({ block: "center" });
    button.click();
    return true;
  },
  clickStarts(prefix, scope) {
    const button = this.buttons(scope).find((b) => b.textContent.trim().startsWith(prefix) && !b.disabled);
    if (!button) return false;
    button.click();
    return true;
  },
  labels() { return this.buttons().filter((b) => b.offsetParent !== null).map((b) => b.textContent.trim()).filter(Boolean); },
  setInput(selector, value) {
    const node = document.querySelector(selector);
    if (!node) return false;
    node.focus();
    const proto = node instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(proto, "value").set.call(node, value);
    node.dispatchEvent(new Event("input", { bubbles: true }));
    node.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
  },
  tick(selector, on) {
    const node = document.querySelector(selector);
    if (!node) return false;
    if (node.checked !== on) node.click();
    return true;
  },
  text(selector, scope) { const node = (scope || document).querySelector(selector); return node ? node.textContent.trim() : null; },
  body() { return (document.querySelector("main") || document.body).innerText; },
  runState() { const node = document.querySelector(".ab-run"); return node ? node.dataset.state : null; },
  runButton() { const node = document.querySelector(".ab-run-button"); return node ? { disabled: node.disabled, label: node.textContent, reason: document.querySelector(".ab-run-reason")?.textContent ?? null } : null; },
  session() { return document.querySelector("article.ab-agent")?.dataset.session ?? null; },
  trust() { return document.querySelector("article.ab-agent")?.dataset.trust ?? null; },
  /** Reads only: run.get, run.export, authorization.get, settings.get. Nothing here changes state. */
  async read(request) {
    if (!["run.get", "run.list", "run.export", "run.observations", "authorization.get", "settings.get", "package.get"].includes(request.type)) throw new Error("not a read: " + request.type);
    return chrome.runtime.sendMessage(request);
  },
};
true;
`;

const report = { recordedAt: startedAt.toISOString(), site: args.site, mode: args.noLogin ? "negative control: no tool login saved" : "human path", nonHumanSteps: ["Chrome's host-permission dialog for the chapter, runtime.stellarminds.ai and api.anthropic.com (granted in the build; it cannot be clicked headless)"], chrome: null, clicks: [], steps: {}, findings: [], failures: [], passed: false };
const check = (step, name, condition, detail) => {
  report.steps[step] ??= {};
  report.steps[step][name] = condition ? "ok" : { failed: detail ?? null };
  if (!condition) report.failures.push(`${step}: ${name}${detail === undefined ? "" : ` (${JSON.stringify(detail).slice(0, 400)})`}`);
};
const SECRETS = [process.env.ANTHROPIC_API_KEY, process.env.CHAPTER_TOKEN].filter(Boolean);
const scrub = (text) => SECRETS.reduce((out, secret) => out.split(secret).join("<redacted>"), text);

async function main() {
  const profile = mkdtempSync(join(tmpdir(), "chrome-agent-browser-human-"));
  const site = new URL(args.site);
  const chrome = spawn(args.chrome, ["--headless=new", "--remote-debugging-pipe", "--enable-unsafe-extension-debugging", `--user-data-dir=${profile}`, "--no-first-run", "--no-default-browser-check", "--window-size=1280,1800", "about:blank"], { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });
  const cdp = new Cdp(chrome);
  let page = null;
  const shot = async (name) => {
    const { data } = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true }, page);
    writeFileSync(join(outDir, "screens", `${name}.png`), Buffer.from(data, "base64"));
  };
  const js = (expression) => cdp.evaluate(page, expression);
  /** A click on a visible button by its exact label; a missing control is a finding, not a workaround. */
  const press = async (label, scope = "document", timeout = 20_000) => {
    await cdp.waitFor(page, `__ab.click(${JSON.stringify(label)}, ${scope})`, `the "${label}" button`, timeout);
    report.clicks.push(label);
    await sleep(400);
  };
  const type = async (selector, value, what) => {
    await cdp.waitFor(page, `__ab.setInput(${JSON.stringify(selector)}, ${JSON.stringify(value)})`, `the ${what} field`, 20_000);
    report.clicks.push(`type ${what}`);
  };
  try {
    report.chrome = (await cdp.send("Browser.getVersion")).product;
    const granted = grantedBuild(EXTENSION, profile, [site.origin, "https://runtime.stellarminds.ai", "https://api.anthropic.com"]);
    const { id: extensionId } = await cdp.send("Extensions.loadUnpacked", { path: granted.path });
    const base = `chrome-extension://${extensionId}`;
    await cdp.waitForTarget((target) => target.type === "service_worker" && target.url === `${base}/service-worker.js`, "the service worker");
    const { targetId } = await cdp.send("Target.createTarget", { url: `${base}/browser.html` });
    page = await cdp.attach(targetId);
    await cdp.waitFor(page, `document.querySelector('input[name="package-url"]') !== null`, "the full page");
    await js(HELPERS);
    await shot("0-start");

    // 1. Passphrase, from the lock chip.
    await press("Set one");
    await type('input[name="passphrase-new"]', "a throwaway passphrase for the human walk", "new passphrase");
    await type('input[name="passphrase-again"]', "a throwaway passphrase for the human walk", "repeat passphrase");
    await shot("1-passphrase");
    await press("Set passphrase");
    await cdp.waitFor(page, `document.querySelector('[data-lock="unlocked"]') !== null`, "the store to unlock", 20_000);
    check("passphrase", "set through Settings → Security and unlocked", true);

    // 2. Model: Settings → Models → Anthropic.
    await press("Models");
    await cdp.waitFor(page, `document.querySelector('input[name="key-anthropic"]') !== null`, "the Anthropic key field", 20_000);
    const ANTHROPIC = `document.querySelector('input[name="key-anthropic"]').closest("section.ab-card")`;
    await js(`__ab.tick('input[name="enabled-anthropic"]', true)`);
    report.clicks.push("tick Enabled (Anthropic card)");
    await sleep(800);
    await type('input[name="key-anthropic"]', process.env.ANTHROPIC_API_KEY, "Anthropic API key");
    await press("Save key", ANTHROPIC);
    await cdp.waitFor(page, `${ANTHROPIC}.textContent.includes("key stored")`, "the Anthropic key to be stored", 20_000);
    await sleep(800);
    await press("Test connection", ANTHROPIC);
    const made = await cdp.waitFor(page, `(() => {
      const row = [...document.querySelectorAll(".ab-model-row")].find((r) => r.dataset.model.startsWith("anthropic/") && r.dataset.model.includes("haiku"));
      if (!row) return null;
      const button = [...row.querySelectorAll("button")].find((b) => b.textContent.trim() === "Make default" && !b.disabled);
      if (!button) return row.textContent.includes("default") ? row.dataset.model : null;
      button.click();
      return row.dataset.model;
    })()`, "a haiku model's Make default", 60_000, 1000);
    report.clicks.push(`Make default (${made})`);
    await sleep(1000);
    const defaultModel = await js(`(__ab.body().match(/Default model\\s+(\\S+)/) || [])[1] || null`);
    report.steps.model = { defaultModel, row: made };
    check("model", "a haiku model is the default", /haiku/iu.test(defaultModel ?? ""), defaultModel);
    await shot("2-model");

    // 3. Tool login: Settings → Services.
    const saveLogin = async () => {
      if (!(await js(`__ab.labels().includes("Services")`))) {
        await cdp.waitFor(page, `(() => { const a = [...document.querySelectorAll("nav a, aside a, a")].find((x) => x.textContent.trim() === "Settings"); if (!a) return false; a.click(); return true; })()`, "the sidebar's Settings link", 20_000);
        report.clicks.push("sidebar: Settings");
        await sleep(800);
      }
      await press("Services");
      await type('input[name="tool-login-origin"]', "https://runtime.stellarminds.ai", "service origin");
      await type('input[name="tool-login-token"]', process.env.CHAPTER_TOKEN, "login token");
      await press("Save login");
      await cdp.waitFor(page, `__ab.body().includes("login saved")`, "the login to be listed", 20_000);
      check("login", "listed by origin with 'login saved'", await js(`__ab.body().includes("https://runtime.stellarminds.ai")`));
      await shot("3-tool-login");
        };
    if (!args.noLogin && !args.loginLate) await saveLogin();

    const openAndRun = async (withLogin, tag) => {
      // 4. Back to the start page (the sidebar's Open), then the chapter's page.
      await cdp.waitFor(page, `(() => { const a = [...document.querySelectorAll("nav a, aside a, a")].find((x) => x.textContent.trim() === "Open"); if (!a) return false; a.click(); return true; })()`, "the sidebar's Open link", 20_000);
      report.clicks.push("sidebar: Open");
      await sleep(800);
      await type('input[name="package-url"]', args.site, "address bar");
      await press("Open", `document.querySelector("form.ab-address")`);
      const candidate = await cdp.waitFor(page, `__ab.text(".ab-candidate code")`, "the website card", 60_000);
      check("discovery", "the chapter page advertises its package", candidate === `${site.origin}/agent.pkg`, candidate);
      await shot(tag + "4-discovered");
      await press("Inspect agent package");
      const sessionId = await cdp.waitFor(page, `__ab.session()`, "the agent page", 60_000);
      const pageHtml = await (await fetch(args.site)).text();
      const named = /sha256:[0-9a-f]{64}/u.exec(pageHtml)?.[0] ?? null;
      // The extension shows the signer key shortened next to Trust (sha256:<12 hex>…<4 hex>); the full
      // value is under Technical details. A person compares the two ends with the page's full value.
      const shownKey = await js(`(__ab.body().match(/Signer key\\s+(sha256:[0-9a-f]+…[0-9a-f]+)/) || [])[1] || null`);
      report.steps.inspect = { pageFingerprint: named, shownNextToTrust: shownKey };
      const [head, tail] = (shownKey ?? "").split("…");
      check("inspect", "the shortened key shown next to Trust matches both ends of the fingerprint the chapter page names", named !== null && Boolean(head) && Boolean(tail) && named.startsWith(head) && named.endsWith(tail), report.steps.inspect);
      report.findings.push("The extension shows the signer key shortened (sha256:3e3f7dc4be4d2…688a) beside 'Trust this publisher key'; the /agent page prints all 64 hex digits. A person can only compare the two ends unless they open Technical details.");
      await shot(tag + "5-inspected");
      if ((await js(`__ab.trust()`)) !== "trusted") {
        await press("Trust this publisher key", `document.querySelector(".ab-pin")`);
        await press("Press again to trust this key", `document.querySelector(".ab-pin")`);
        await cdp.waitFor(page, `__ab.trust() === "trusted"`, "the trusted agent page");
      }
      check("trust", "two presses trust the key", true);

      // 5. Use this agent; approve the tool the way a person would if the plan asks.
      await press("Use this agent", "document", 30_000);
      await sleep(2500);
      let authorization = await js(`__ab.read({ type: "authorization.get", sessionId: ${JSON.stringify(sessionId)} }).then((r) => r.ok ? r.result : null)`);
      const planReady = (a) => a?.run_plan?.preflight?.ready === true && (a.run_plan.run_plan.tool_bindings ?? []).some((b) => b.tool_id === "ask-chapter");
      if (!planReady(authorization)) {
        report.findings.push("After 'Use this agent' the plan did not bind ask-chapter by itself; the person has to open 'Customize your settings' and approve the tool.");
        await shot(tag + "6a-before-customize");
        if (await js(`__ab.click("Customize your settings")`)) report.clicks.push("Customize your settings");
        await sleep(800);
        const ticked = await js(`(() => {
          const boxes = [...document.querySelectorAll('input[type="checkbox"]')].filter((b) => (b.closest("label, li, div")?.textContent || "").includes("ask-chapter"));
          boxes.forEach((b) => { if (!b.checked) b.click(); });
          return boxes.length;
        })()`);
        report.clicks.push(`tick ask-chapter (${ticked})`);
        await shot(tag + "6b-customize");
        await press("Authorize with these settings");
        authorization = await cdp.waitFor(page, `__ab.read({ type: "authorization.get", sessionId: ${JSON.stringify(sessionId)} }).then((r) => r.ok && r.result.run_plan ? r.result : null)`, "the run plan", 120_000, 500);
      }
      const binding = authorization?.run_plan?.run_plan?.tool_bindings?.find((item) => item.tool_id === "ask-chapter") ?? null;
      report.steps[`authorize${tag}`] = { ready: authorization?.run_plan?.preflight?.ready ?? null, binding: binding ? { credentials_required: binding.credentials_required, credentials_configured: binding.credentials_configured } : null };
      if (!withLogin) check(`authorize${tag}`, "the plan binds ask-chapter (with no login configured)", Boolean(binding), report.steps[`authorize${tag}`]);
      else check(`authorize${tag}`, "the plan is ready and binds ask-chapter with the saved login", authorization?.run_plan?.preflight?.ready === true && binding?.credentials_configured === true, report.steps[`authorize${tag}`]);
      await shot(tag + "6-authorized");

      // 6. The question → Run.
      const field = await cdp.waitFor(page, `document.querySelector("textarea#ab-field-question") ? "textarea#ab-field-question" : document.querySelector("input#ab-field-question") ? "input#ab-field-question" : null`, "the question field", 30_000);
      await type(field, args.question, "question");
      const runButton = await cdp.waitFor(page, `(() => { const b = __ab.runButton(); return b && !b.disabled ? b : null; })()`, "Run enabled", 60_000).catch(async (error) => {
        report.findings.push(`Run stayed disabled: ${JSON.stringify(await js("__ab.runButton()"))}`);
        throw error;
      });
      report.steps.runButton = runButton;
      await js(`document.querySelector(".ab-run-button").click(); true`);
      report.clicks.push("Run");
      const summary = await cdp.waitFor(page, `__ab.read({ type: "run.list", sessionId: ${JSON.stringify(sessionId)} }).then((r) => r.ok && r.result.runs[0] ? r.result.runs[0] : null)`, "the run record", 60_000);
      const status = await cdp.waitFor(page, `__ab.read({ type: "run.get", runId: ${JSON.stringify(summary.runId)} }).then((r) => r.ok && r.result && ["completed", "failed", "cancelled", "interrupted"].includes(r.result.status) ? r.result.status : null)`, "the run to settle", RUN_TIMEOUT_MS, 1000);
      await cdp.waitFor(page, `(() => { const s = __ab.runState(); return s && s !== "running" && s !== "idle" ? s : null; })()`, "the page to show the result", 30_000);
      await sleep(2500);
      await shot(tag + "7-result");
      const record = (await js(`__ab.read({ type: "run.get", runId: ${JSON.stringify(summary.runId)} })`)).result;
      const visible = await js(`__ab.body()`);
      report.steps[`run${tag}`] = { runId: summary.runId, status, errorCode: record.errorCode ?? null, failure: record.failure ?? null, visibleOutcome: scrub(visible).split("\n").filter((line) => /Not logged in|A tool failed|Run completed|tool_|HTTP/u.test(line)).slice(0, 8) };
      if (!withLogin) {
        check(`run${tag}`, "the run fails", status === "failed", status);
        check(`run${tag}`, "the run view says plainly that the tool's site wanted a login", visible.includes("Not logged in: the tool's site answered HTTP 401"), report.steps[`run${tag}`].visibleOutcome);
      } else {
        const bundle = (await js(`__ab.read({ type: "run.export", runId: ${JSON.stringify(summary.runId)} })`)).result;
        const runDir = join(outDir, `run${tag}`);
        mkdirSync(runDir, { recursive: true });
        for (const entry of bundle.entries) {
          const body = Buffer.from(entry.base64, "base64");
          if (SECRETS.some((secret) => body.toString("utf8").includes(secret))) throw new Error(`a secret appears in the exported ${entry.name}`);
          const path = join(runDir, entry.name);
          mkdirSync(dirname(path), { recursive: true });
          writeFileSync(path, body);
        }
        const answer = bundle.entries.find((entry) => entry.name.endsWith("answer.md"));
        const source = bundle.entries.find((entry) => entry.name.endsWith("source.json"));
        report.steps[`run${tag}`].answer = answer ? Buffer.from(answer.base64, "base64").toString("utf8") : null;
        report.steps[`run${tag}`].source = source ? JSON.parse(Buffer.from(source.base64, "base64").toString("utf8")) : null;
        const src = report.steps[`run${tag}`].source;
        check(`run${tag}`, "the run completed", status === "completed", { errorCode: record.errorCode, failure: record.failure });
        check(`run${tag}`, "the answer names the Bay Area chapter's did", src?.chapter?.did === "did:key:z6Mkjg3ysZDe5WN8cBuvVxno36gPje6n3NeRHJUPp3thWi6x", src?.chapter);
        check(`run${tag}`, "the facts were read live", src?.facts?.source === "live", src?.facts);
        check(`run${tag}`, "the answer carries a 32-hex trace id", /^[0-9a-f]{32}$/u.test(src?.trace_id ?? ""), src?.trace_id);
      }
    };
    if (args.loginLate) {
      // The order a person meets it in: run, read "Not logged in", save the login, use the agent again, run.
      await openAndRun(false, "a-");
      await saveLogin();
      if (args.samePage) {
        // The way back a person takes: Library → Open (the failed run) → New run. The plan there was
        // prepared without the login, so Run is held and the checklist offers "Use the saved login".
        await cdp.waitFor(page, `(() => { const a = [...document.querySelectorAll("nav a, aside a, a")].find((x) => x.textContent.trim() === "Library"); if (!a) return false; a.click(); return true; })()`, "Library", 20_000);
        report.clicks.push("sidebar: Library");
        await sleep(1500);
        await cdp.waitFor(page, `(() => { const b = [...document.querySelectorAll("button, a")].find((x) => x.textContent.trim() === "Open" && (x.closest("li, tr, section, div")?.textContent || "").includes("Chapter")); if (!b) return false; b.click(); return true; })()`, "the agent's Open in the Library", 20_000);
        report.clicks.push("Library: Open");
        await sleep(2500);
        await press("New run");
        await sleep(2500);
        const held = await js("__ab.runButton()");
        const line = await js(`document.querySelector('[data-check="tools"]')?.textContent ?? null`);
        report.steps.samePage = { held, line };
        check("same-page", "Run is held, and the checklist says a login was saved after the run was set up", held?.disabled === true && /A login for https:\/\/runtime\.stellarminds\.ai was saved after this run was set up/u.test(line ?? ""), report.steps.samePage);
        await shot("c-held");
        await press("Use the saved login");
        const bound = await cdp.waitFor(page, `__ab.read({ type: "authorization.get", sessionId: __ab.session() }).then((r) => { const b = r.ok ? (r.result.run_plan?.run_plan.tool_bindings ?? []).find((x) => x.tool_id === "ask-chapter") : null; return b && b.credentials_configured ? b : null; })`, "the plan prepared again with the login", 60_000, 500);
        check("same-page", "one press prepares the plan again with the saved login", bound?.credentials_required === true, { credentials_required: bound?.credentials_required, credentials_configured: bound?.credentials_configured });
        await shot("c-relogin");
        const field = await cdp.waitFor(page, `document.querySelector("textarea#ab-field-question") ? "textarea#ab-field-question" : document.querySelector("input#ab-field-question") ? "input#ab-field-question" : null`, "the question field", 30_000);
        await type(field, args.question, "question");
        await cdp.waitFor(page, `(() => { const b = __ab.runButton(); return b && !b.disabled ? b : null; })()`, "Run enabled", 60_000);
        await js(`document.querySelector(".ab-run-button").click(); true`);
        report.clicks.push("Run");
        const sessionId = await js("__ab.session()");
        const latest = await cdp.waitFor(page, `__ab.read({ type: "run.list", sessionId: ${JSON.stringify(sessionId)} }).then((r) => r.ok && r.result.runs.length >= 2 ? r.result.runs[0] : null)`, "the second run record", 60_000);
        const status = await cdp.waitFor(page, `__ab.read({ type: "run.get", runId: ${JSON.stringify(latest.runId)} }).then((r) => r.ok && r.result && ["completed", "failed", "cancelled", "interrupted"].includes(r.result.status) ? r.result.status : null)`, "the run to settle", RUN_TIMEOUT_MS, 1000);
        await sleep(2500);
        await shot("c-result");
        const record = (await js(`__ab.read({ type: "run.get", runId: ${JSON.stringify(latest.runId)} })`)).result;
        report.steps.samePageRun = { runId: latest.runId, status, errorCode: record.errorCode ?? null, failure: record.failure ?? null };
        check("same-page", "the run completed with the saved login", status === "completed", report.steps.samePageRun);
      } else {
        await openAndRun(true, "b-");
      }
    } else {
      await openAndRun(!args.noLogin, "");
    }
    report.passed = report.failures.length === 0;
  } catch (error) {
    report.failures.push(`aborted: ${error.message}`);
    if (page) {
      await shot("x-abort").catch(() => undefined);
      report.diagnosis = { buttons: await js("__ab.labels()").catch(() => null), page: scrub((await js("__ab.body()").catch(() => "")) || "").slice(0, 3000) };
    }
  } finally {
    const text = scrub(`${JSON.stringify(report, null, 2)}\n`);
    writeFileSync(join(outDir, "report.json"), text);
    chrome.kill();
    await sleep(300);
    rmSync(profile, { recursive: true, force: true });
  }
  process.stdout.write(`${JSON.stringify({ passed: report.passed, failures: report.failures, findings: report.findings, outDir }, null, 2)}\n`);
  process.exit(report.passed ? 0 : 1);
}

main();
