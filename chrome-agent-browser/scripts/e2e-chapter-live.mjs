#!/usr/bin/env node
/**
 * NANDA chapter live acceptance in Chrome: the built extension in a real headless Chrome against
 * a chapter's **public** agent page, driven over the DevTools pipe the way a person drives it:
 *
 *   the chapter's /agent page → the advertised package → Inspect (the signature, the fingerprint
 *   the page names) → Trust (two presses) → Use this agent → a question → Run → the answer,
 *   which comes back from the chapter agent on its runtime, through the login saved in
 *   Settings → Services → Tool logins and sent to that origin only.
 *
 * Setup that is not a person's gesture goes through the extension's own messages from its page
 * (a throwaway passphrase, the model key, the tool login, test mode), as `e2e-webair-live.mjs`
 * does. The run is exported (run.json, run-plan.json, input.json, the artifacts, the recorded
 * request bodies with the login redacted by the host) under `--out-dir`, with screenshots.
 *
 *   ANTHROPIC_API_KEY=… CHAPTER_TOKEN=… node scripts/e2e-chapter-live.mjs \
 *     [--site https://bayarea-agent-production.up.railway.app/agent] [--model anthropic/<id>] \
 *     [--question "…"] [--out-dir DIR] [--chrome PATH]
 *
 * The keys are read from the environment, typed into this throwaway profile's encrypted store
 * and written nowhere by this script; the profile is removed at the end.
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
};
for (let index = 2; index < process.argv.length; index += 1) {
  const argument = process.argv[index];
  if (argument === "--chrome") args.chrome = process.argv[(index += 1)];
  else if (argument === "--site") args.site = process.argv[(index += 1)];
  else if (argument === "--model") args.model = process.argv[(index += 1)];
  else if (argument === "--question") args.question = process.argv[(index += 1)];
  else if (argument === "--out-dir") args.outDir = resolve(process.argv[(index += 1)]);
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
const outDir = args.outDir ?? join(PROJECT, "..", "examples", `chrome-chapter-live-${startedAt.toISOString().replace(/[:.]/gu, "-")}`);
mkdirSync(join(outDir, "screens"), { recursive: true });
const log = (text) => process.stderr.write(`[${Math.round((Date.now() - startedAt.getTime()) / 1000)}s] ${text}\n`);

const HELPERS = String.raw`
window.__ab = {
  click(label, scope) {
    const button = [...(scope || document).querySelectorAll("button")].find((b) => b.textContent.trim() === label && !b.disabled);
    if (!button) return false;
    button.click();
    return true;
  },
  setInput(selector, value) {
    const node = document.querySelector(selector);
    if (!node) return false;
    const proto = node instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(proto, "value").set.call(node, value);
    node.dispatchEvent(new Event("input", { bubbles: true }));
    return true;
  },
  text(selector, scope) { const node = (scope || document).querySelector(selector); return node ? node.textContent.trim() : null; },
  runState() { const node = document.querySelector(".ab-run"); return node ? node.dataset.state : null; },
  runButton() { const node = document.querySelector(".ab-run-button"); return node ? { disabled: node.disabled, label: node.textContent, reason: document.querySelector(".ab-run-reason")?.textContent ?? null } : null; },
  session() { return document.querySelector("article.ab-agent")?.dataset.session ?? null; },
  trust() { return document.querySelector("article.ab-agent")?.dataset.trust ?? null; },
  async send(request) { return chrome.runtime.sendMessage(request); },
};
true;
`;

const report = { recordedAt: startedAt.toISOString(), site: args.site, chrome: null, steps: {}, failures: [], passed: false };
const check = (step, name, condition, detail) => {
  report.steps[step] ??= {};
  report.steps[step][name] = condition ? "ok" : { failed: detail ?? null };
  if (!condition) report.failures.push(`${step}: ${name}${detail === undefined ? "" : ` (${JSON.stringify(detail).slice(0, 300)})`}`);
};

/** On an abort: what the page and the worker say, and a screenshot, so the failure names its cause. */
let diagnose = async () => undefined;

async function main() {
  const profile = mkdtempSync(join(tmpdir(), "chrome-agent-browser-chapter-"));
  const site = new URL(args.site);
  const chrome = spawn(args.chrome, ["--headless=new", "--remote-debugging-pipe", "--enable-unsafe-extension-debugging", `--user-data-dir=${profile}`, "--no-first-run", "--no-default-browser-check", "--window-size=1280,1800", "about:blank"], { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });
  const cdp = new Cdp(chrome);
  try {
    report.chrome = (await cdp.send("Browser.getVersion")).product;
    // The origins a person allows in this walk: the chapter's (to read its page and package), the
    // tool's (the runtime) and the model provider's.
    const granted = grantedBuild(EXTENSION, profile, [site.origin, "https://runtime.stellarminds.ai", "https://api.anthropic.com"]);
    const { id: extensionId } = await cdp.send("Extensions.loadUnpacked", { path: granted.path });
    const base = `chrome-extension://${extensionId}`;
    await cdp.waitForTarget((target) => target.type === "service_worker" && target.url === `${base}/service-worker.js`, "the service worker");
    const { targetId } = await cdp.send("Target.createTarget", { url: `${base}/browser.html` });
    const page = await cdp.attach(targetId);
    await cdp.waitFor(page, `document.querySelector('input[name="package-url"]') !== null`, "the full page");
    await cdp.evaluate(page, HELPERS);
    const send = async (request) => {
      const reply = await cdp.evaluate(page, `__ab.send(${JSON.stringify(request)})`);
      if (!reply) throw new Error(`no reply to ${request.type}`);
      if (!reply.ok) throw new Error(`${request.type}: ${reply.error.code}: ${reply.error.message}`);
      return reply.result;
    };
    const shot = async (name) => {
      const { data } = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true }, page);
      writeFileSync(join(outDir, "screens", `${name}.png`), Buffer.from(data, "base64"));
    };

    diagnose = async () => {
      await shot("x-abort").catch(() => undefined);
      const sessionId = await cdp.evaluate(page, `__ab.session()`).catch(() => null);
      report.diagnosis = { page: await cdp.evaluate(page, `(document.querySelector("main") || document.body).innerText.slice(0, 4000)`).catch(() => null) };
      if (sessionId) {
        const authorization = await cdp.evaluate(page, `__ab.send({ type: "authorization.get", sessionId: ${JSON.stringify(sessionId)} })`).catch((error) => ({ error: error.message }));
        report.diagnosis.authorization = JSON.stringify(authorization).slice(0, 6000);
        report.diagnosis.readiness = await cdp.evaluate(page, `__ab.send({ type: "run.readiness", sessionId: ${JSON.stringify(sessionId)} })`).catch((error) => ({ error: error.message }));
      }
    };

    // 0. Setup: a passphrase, the model key, the tool login, test mode.
    await send({ type: "secrets.setup", passphrase: "a throwaway passphrase for the chapter harness" });
    await send({ type: "settings.setKey", provider: "anthropic", key: process.env.ANTHROPIC_API_KEY });
    const probe = await send({ type: "models.probe", provider: "anthropic" });
    check("setup", "the anthropic connection answers", probe.ok === true, probe.error);
    const model = args.model ?? probe.models.map((item) => item.id).find((id) => id.includes("haiku")) ?? probe.models[0]?.id;
    report.model = model;
    const view = await send({ type: "settings.get" });
    const settings = view.settings;
    settings.developer = { record_requests: true };
    settings.models.default_model = model;
    settings.models.connections = settings.models.connections.map((connection) => (connection.provider === "anthropic" ? { ...connection, enabled: true } : connection));
    await send({ type: "settings.set", settings });
    const saved = await send({ type: "settings.setToolLogin", origin: "https://runtime.stellarminds.ai", token: process.env.CHAPTER_TOKEN });
    check("setup", "the tool login is listed by origin only", JSON.stringify(saved.tool_logins) === JSON.stringify(["https://runtime.stellarminds.ai"]) && !JSON.stringify(saved).includes(process.env.CHAPTER_TOKEN), saved.tool_logins);
    log(`setup done, model ${model}`);

    // 1. The chapter's page → the advertised package → Inspect.
    await cdp.evaluate(page, `__ab.setInput('input[name="package-url"]', ${JSON.stringify(args.site)}) && __ab.click("Open", document.querySelector("form.ab-address"))`);
    const candidate = await cdp.waitFor(page, `__ab.text(".ab-candidate code")`, "the website card", 60_000);
    report.steps.discovery = { candidate };
    check("discovery", "the chapter page advertises its package", candidate === `${site.origin}/agent.pkg`, candidate);
    await shot("1-discovered");
    await cdp.evaluate(page, `__ab.click("Inspect agent package")`);
    const sessionId = await cdp.waitFor(page, `__ab.session()`, "the agent page", 60_000);
    const inspected = await send({ type: "package.get", sessionId });
    report.steps.inspect = { name: inspected.page.identity.name, version: inspected.page.identity.version, archiveSha256: inspected.page.technical.archive_sha256, signer: inspected.page.trust.signer_fingerprint ?? inspected.page.technical.signer_fingerprint ?? null, signature: inspected.page.trust.signature_status, trust: inspected.page.trust.trust_status };
    check("inspect", "signed, publisher unknown before trust", inspected.page.trust.signature_status === "valid" && inspected.page.trust.trust_status === "unknown", report.steps.inspect);
    // The fingerprint the chapter's page tells the person to expect, read from the page itself.
    const pageHtml = await (await fetch(args.site)).text();
    const named = /sha256:[0-9a-f]{64}/u.exec(pageHtml)?.[0] ?? null;
    report.steps.inspect.pageFingerprint = named;
    check("inspect", "the signer is the key the chapter page names", named !== null && JSON.stringify(inspected).includes(named), named);
    await shot("2-inspected");
    await cdp.waitFor(page, `__ab.click("Trust this publisher key", document.querySelector(".ab-pin"))`, "the trust control");
    await cdp.evaluate(page, `__ab.click("Press again to trust this key", document.querySelector(".ab-pin"))`);
    await cdp.waitFor(page, `__ab.trust() === "trusted"`, "the trusted agent page");
    check("trust", "two presses trust the key", (await cdp.evaluate(page, `__ab.trust()`)) === "trusted");

    // 2. Use this agent → a plan whose ask-chapter binding carries the login.
    await cdp.waitFor(page, `__ab.click("Use this agent")`, "Use this agent", 30_000);
    const authorization = await cdp.waitFor(page, `__ab.send({ type: "authorization.get", sessionId: ${JSON.stringify(sessionId)} }).then((r) => r.ok && r.result.run_plan ? r.result : null)`, "the run plan", 120_000, 500);
    const binding = authorization.run_plan.run_plan.tool_bindings.find((item) => item.tool_id === "ask-chapter");
    report.steps.authorize = { ready: authorization.run_plan.preflight.ready, binding: binding ? { binding_id: binding.binding_id, credentials_required: binding.credentials_required, credentials_configured: binding.credentials_configured } : null };
    check("authorize", "the plan is ready and binds ask-chapter with the saved login", authorization.run_plan.preflight.ready === true && binding?.credentials_required === true && binding?.credentials_configured === true, report.steps.authorize);
    await shot("3-authorized");

    // 3. The question → Run → the answer.
    const field = await cdp.waitFor(page, `document.querySelector("textarea#ab-field-question") ? "textarea#ab-field-question" : document.querySelector("input#ab-field-question") ? "input#ab-field-question" : null`, "the question field", 30_000);
    await cdp.evaluate(page, `__ab.setInput(${JSON.stringify(field)}, ${JSON.stringify(args.question)})`);
    await cdp.waitFor(page, `(() => { const b = __ab.runButton(); return b && !b.disabled ? b : null; })()`, "Run enabled", 60_000);
    await cdp.evaluate(page, `document.querySelector(".ab-run-button").click(); true`);
    const summary = await cdp.waitFor(page, `__ab.send({ type: "run.list", sessionId: ${JSON.stringify(sessionId)} }).then((r) => r.ok && r.result.runs[0] ? r.result.runs[0] : null)`, "the run record", 60_000);
    const status = await cdp.waitFor(page, `__ab.send({ type: "run.get", runId: ${JSON.stringify(summary.runId)} }).then((r) => r.ok && r.result && ["completed", "failed", "cancelled", "interrupted"].includes(r.result.status) ? r.result.status : null)`, "the run to settle", RUN_TIMEOUT_MS, 1000);
    await cdp.waitFor(page, `(() => { const s = __ab.runState(); return s && s !== "running" && s !== "idle" ? s : null; })()`, "the page to show the result", 30_000);
    await sleep(500);
    await shot("4-answer");
    const record = await send({ type: "run.get", runId: summary.runId });
    const bundle = await send({ type: "run.export", runId: summary.runId });
    const runDir = join(outDir, "run");
    mkdirSync(runDir, { recursive: true });
    for (const entry of bundle.entries) {
      const path = join(runDir, entry.name);
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, Buffer.from(entry.base64, "base64"));
    }
    const observations = await send({ type: "run.observations", runId: summary.runId });
    const toolRequests = observations.observations.filter((item) => item.kind === "tool");
    writeFileSync(join(runDir, "observations.json"), `${JSON.stringify(observations, null, 2)}\n`);
    const answer = bundle.entries.find((entry) => entry.name.endsWith("answer.md"));
    const source = bundle.entries.find((entry) => entry.name.endsWith("source.json"));
    report.steps.run = {
      runId: summary.runId,
      status,
      errorCode: record.errorCode ?? null,
      failure: record.failure ?? null,
      toolRequests: toolRequests.map((item) => ({ url: item.url, body: item.body })),
      answer: answer ? Buffer.from(answer.base64, "base64").toString("utf8") : null,
      source: source ? JSON.parse(Buffer.from(source.base64, "base64").toString("utf8")) : null,
      audit: record.audit ? { events: record.audit.events, chainValid: record.audit.chainValid } : null,
    };
    check("run", "the run completed", status === "completed", { errorCode: record.errorCode, failure: record.failure });
    check("run", "one tool request, to the chapter agent's ask endpoint", toolRequests.length === 1 && toolRequests[0].url.startsWith("https://runtime.stellarminds.ai/api/agents/"), toolRequests.map((item) => item.url));
    check("run", "the answer names the chapter and its facts hash", report.steps.run.source?.chapter?.did?.startsWith("did:key:") && /^[0-9a-f]{64}$/u.test(report.steps.run.source?.facts_sha256 ?? ""), report.steps.run.source);
    check("run", "the login never appears in the exported run", !bundle.entries.some((entry) => Buffer.from(entry.base64, "base64").toString("utf8").includes(process.env.CHAPTER_TOKEN)) && !JSON.stringify(observations).includes(process.env.CHAPTER_TOKEN));
    report.passed = report.failures.length === 0;
  } catch (error) {
    report.failures.push(`aborted: ${error.message}`);
    await diagnose(cdp).catch((failure) => report.failures.push(`diagnosis failed: ${failure.message}`));
  } finally {
    writeFileSync(join(outDir, "report.json"), `${JSON.stringify(report, null, 2)}\n`);
    chrome.kill();
    await sleep(300);
    rmSync(profile, { recursive: true, force: true });
  }
  process.stdout.write(`${JSON.stringify({ passed: report.passed, failures: report.failures, outDir }, null, 2)}\n`);
  process.exit(report.passed ? 0 : 1);
}

main();
