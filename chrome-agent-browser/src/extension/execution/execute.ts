/**
 * One run on the execution host (D-070, D-071): the portable half of the host, with no Worker,
 * Chrome or DOM dependency, so the same function runs inside the offscreen document's Worker and
 * inside the unit tests. It composes T4's `ExecutionSession` over the stores and transports the
 * host supplies, re-verifying the bytes against the plan (`begin`) before any instruction is
 * rendered, and writes a checkpoint after every wave (`state.committed`): the record, the
 * progress snapshot, the audit so far and the usage so far. At the end it writes the artifacts
 * and the settled record. Nothing here decides authority: the plan, the authorization and the
 * input were frozen by the service worker; the host refuses what does not re-verify.
 *
 * Every write is one atomic step that leaves a settled record alone (T5 review 1, finding 1):
 * when the service worker has already ended this run (it declared the host gone, D-071, or
 * cleared the run), the host's execution stops at its next checkpoint and writes nothing more,
 * so a record the worker settled is never overwritten by a host that was still alive. A cancel
 * the service worker stored is never lost either (T5 review 2, finding 1): the host reads the
 * flag when it starts and merges it on every write, so a Cancel accepted while the run was
 * still preparing, when no Worker existed to receive `host.cancel`, still ends the run.
 */
import type { ComputeEngine } from "../../core/compute/engine.js";
import { ExecutionError } from "../../core/execution/errors.js";
import type { ProgressSnapshot } from "../../core/execution/progress.js";
import { completeRunRecord, failRunRecord, HOST_RUNTIME, initialRunRecord, isTerminalStatus, type RunRecord } from "../../core/execution/record.js";
import { ExecutionSession, type BeginReport, type ExecutionOutcome, type SessionDeps } from "../../core/execution/runner.js";
import { sha256HexSync } from "../../core/hash.js";
import { buildHostToolRegistry } from "../../core/hosttools.js";
import type { JsonObject, JsonValue } from "../../core/json.js";
import type { BuiltinModelPort } from "../../core/models/adapters/chrome-builtin.js";
import type { InBrowserEnginePort } from "../../core/models/adapters/in-browser.js";
import { adapterFor } from "../../core/models/providers.js";
import { BoundModelRouter } from "../../core/models/router.js";
import type { ModelRequestObserver } from "../../core/models/transport.js";
import { loadPackageBytes } from "../../core/package.js";
import type { PdfTextReader, SelectedFileAttachment, SelectedFiles } from "../../core/tools/adapters/selected-file.js";
import { CROSSREF_CONTACT_SOURCE, toolLoginOrigin } from "../../core/hosttools.js";
import { definitionsFromRegistry, type CredentialSource } from "../../core/tools/definitions.js";
import { Pacer } from "../../core/tools/pacer.js";
import type { AuditEvent } from "../../core/types.js";
import { generateVaultKey } from "../../core/vault.js";
import { emptyMemorySnapshot, MemoryStore } from "../../core/memory/store.js";
import { MemoryRun } from "../../core/memory/run.js";
import { agentToolDigests, requestedResourceTypes } from "../../core/memory/declarations.js";
import type { MemoryRecord } from "../../core/memory/model.js";
import { AdapterError, CancelledError } from "../../core/workflow/errors.js";
import { isLoopbackBase } from "../../core/models/catalog.js";
import { httpsOrigin } from "../../core/origins.js";
import { TransportError, type HttpTransport } from "../../core/models/transport.js";
import type { FileStore } from "../storage/files.js";
import type { SnapshotStore } from "../storage/snapshots.js";
import { artifactKey, type ConsentAnswer, type RunStore, type StoredRun } from "../storage/runs.js";
import type { HostStartMessage } from "./protocol.js";
import { NO_DECISION, type ConsentHost, type ConsentRequest } from "../../core/conversation/host.js";
import { pyIsoTimestamp } from "../../core/pyjson.js";

export const HOST_UNLOADED = "host_unloaded";
/** The host was asked to run a record that is not a freshly leased one (T5 review 1, finding 3). */
export const RUN_NOT_PREPARING = "execution_refused";

export interface ExecuteDeps {
  runs: RunStore;
  snapshots: Pick<SnapshotStore, "getSnapshot">;
  message: HostStartMessage;
  transports: { model: HttpTransport; tool: HttpTransport };
  /** The Prompt API port of this context, when it has one. */
  builtin?: BuiltinModelPort | null;
  /** The in-browser engine's port the page transferred for this run (T41, D-450); absent for every other route. */
  inBrowser?: InBrowserEnginePort | null;
  /** The picked files' stored copies (T6, D-083); a run reads only its attachments from it. */
  files?: Pick<FileStore, "get"> | null;
  /** The PDF parser: a killable Worker per read in the extension, in-process in tests (D-082). */
  pdfReader?: PdfTextReader | null;
  /** compute.v0: the engine over nested Workers (D-251); absent, a package with compute nodes is refused before it starts. */
  compute?: ComputeEngine | null;
  now?: () => Date;
  /** Called after every checkpoint or record change was written, so the host can notify the worker. */
  onCheckpoint?: ((runId: string, status: RunRecord["status"]) => void) | null;
}

export interface ExecutionHandle {
  readonly runId: string;
  /** Settles with the final status once the record and the artifacts are written; never rejects. */
  readonly done: Promise<RunRecord["status"]>;
  cancel(): void;
  /** conversation.v0 (D-270): the person's answer to the card the turn waits on (`host.decide`). */
  decide(step: string, accepted: boolean): void;
}

/** How often the consent host re-reads the stored run while it waits for an answer (D-270). */
export const CONSENT_POLL_MS = 1000;

function decodeBase64(text: string): Uint8Array {
  const binary = atob(text);
  const out = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) out[index] = binary.charCodeAt(index);
  return out;
}

/**
 * The plan's origin allowlist on a transport (T16, D-193): a destination outside the origins the
 * plan recorded is refused before any connection, whatever the package or a binding names. The
 * model transport may also reach Ollama on this machine, over plain HTTP or HTTPS on a loopback
 * name (D-055; `settings.ts::isLoopbackBase` admits both, review 1 finding 3): loopback is never
 * in a plan's origin set. The core URL gate still runs inside the adapters. Chrome's grant is not
 * an egress check for an origin that answers with permissive CORS headers (threat model § Chrome).
 */
export function originGuard(transport: HttpTransport, allowedOrigins: readonly string[], options: { allowLoopback: boolean }): HttpTransport {
  const allowed = new Set(allowedOrigins);
  return async (request) => {
    let url: URL;
    try {
      url = new URL(request.url);
    } catch {
      throw new TransportError("the destination is not a URL", { stage: "address_policy" });
    }
    // One test for "loopback" with Settings' validation (T16 review 2, nit 7).
    const loopback = options.allowLoopback && isLoopbackBase(url.href);
    const origin = httpsOrigin(request.url);
    if (!loopback && (origin === null || !allowed.has(origin))) {
      throw new TransportError(`the destination ${url.origin} is outside the origins this run's plan recorded`, { stage: "address_policy", reason: "origin_not_in_plan" });
    }
    return transport(request);
  };
}

/** One writer at a time per run: checkpoints and the final record never interleave on the store. */
class StoreQueue {
  private tail: Promise<unknown> = Promise.resolve();

  run<T>(work: () => Promise<T>): Promise<T> {
    const next = this.tail.then(work, work);
    this.tail = next.catch(() => undefined);
    return next;
  }
}

export function executeRun(deps: ExecuteDeps): ExecutionHandle {
  const { message } = deps;
  const runId = message.runId;
  const now = deps.now ?? (() => new Date());
  const session = new ExecutionSession();
  const queue = new StoreQueue();
  let cancelRequested = false;
  /** The service worker settled or cleared this run while it ran: the record is the worker's; nothing more is written. */
  let abandoned = false;
  let stored: StoredRun | null = null;

  const notify = (status: RunRecord["status"]): void => {
    try {
      deps.onCheckpoint?.(runId, status);
    } catch {
      // A notification that fails never steers the run.
    }
  };

  /** A cancel reached this execution: from the service worker's stored flag or from `host.cancel`. */
  const requestCancel = (): void => {
    cancelRequested = true;
    session.cancel();
  };
  /** conversation.v0: the answers `host.decide` delivered, by step, for the card that waits on them. */
  const delivered = new Map<string, boolean>();
  const waiting = new Map<string, (accepted: boolean) => void>();
  const decide = (step: string, accepted: boolean): void => {
    delivered.set(step, accepted);
    waiting.get(step)?.(accepted);
  };

  /**
   * Write `run` unless the stored record is already settled. Returns true when written; false
   * when the worker owns the record now (settled or cleared), in which case this execution is
   * abandoned: cancelled, and silent from here on.
   *
   * The service worker's cancel flag is merged, never overwritten (T5 review 2, finding 1): a
   * flag the worker stored between this host's read and this write stays in the record, and it
   * is honoured here as if `host.cancel` had reached this Worker, which it may never do while
   * the run is still preparing.
   */
  const write = async (run: StoredRun): Promise<boolean> => {
    let applied = false;
    let flagged = false;
    const written = await deps.runs.updateRun(runId, (current) => {
      if (isTerminalStatus(current.record.status)) return null;
      applied = true;
      flagged = current.record.cancelRequested;
      if (flagged && !run.record.cancelRequested) run.record = { ...run.record, cancelRequested: true };
      // conversation.v0 (D-270): the person's answers are the service worker's writes, merged the
      // same way, so a host checkpoint never drops an answer the record already carries.
      if (current.consent_decisions) run.consent_decisions = { ...(current.consent_decisions ?? {}), ...(run.consent_decisions ?? {}) };
      return run;
    });
    if (flagged && !cancelRequested) requestCancel();
    if (applied && written !== null) return true;
    abandoned = true;
    session.cancel();
    return false;
  };

  /** Write the current record with the session's progress, audit and usage so far. */
  const checkpoint = (mutate?: (run: StoredRun) => void): Promise<void> =>
    queue.run(async () => {
      if (stored === null || abandoned) return;
      const run = stored;
      mutate?.(run);
      const snapshot: ProgressSnapshot | null = session.snapshot;
      run.progress = snapshot;
      run.record = { ...run.record, progress: snapshot, cancelRequested: run.record.cancelRequested || cancelRequested };
      run.audit = session.auditSoFar();
      run.usage = session.usageSoFar();
      run.checkpoints += 1;
      run.updated_at = now().toISOString();
      if (await write(run)) notify(run.record.status);
    });

  /**
   * conversation.v0 (D-270): the consent host over the stored run. A card is written into the
   * record and the service worker told (the chat surface shows it, also after the panel was
   * closed); the answer arrives as `host.decide` or, should that message be lost, is read from
   * the record every second (the service worker writes it there first); the node's timeout ends
   * the wait through the signal (V-29). A pre-decided step never reaches this host: the session
   * answers it from the plan.
   */
  const consentHost: ConsentHost = {
    used: new Set<string>(),
    decide: (request: ConsentRequest, signal: AbortSignal): Promise<unknown> =>
      new Promise((resolve, reject) => {
        let timer: ReturnType<typeof setInterval> | null = null;
        const finish = (answer: { accepted: boolean; decided_by: "person" | "host"; reason: string | null }) => {
          if (timer !== null) clearInterval(timer);
          waiting.delete(request.step);
          signal.removeEventListener("abort", onAbort);
          void checkpoint((run) => {
            run.consent_pending = null;
          }).finally(() => resolve(answer));
        };
        const onAbort = () => {
          if (timer !== null) clearInterval(timer);
          waiting.delete(request.step);
          void checkpoint((run) => {
            run.consent_pending = null;
          }).finally(() => reject(signal.reason));
        };
        if (signal.aborted) {
          onAbort();
          return;
        }
        signal.addEventListener("abort", onAbort, { once: true });
        if (delivered.has(request.step)) {
          finish({ accepted: delivered.get(request.step)!, decided_by: "person", reason: null });
          return;
        }
        waiting.set(request.step, (accepted) => finish({ accepted, decided_by: "person", reason: null }));
        const pending = { step: request.step, permissions: [...request.permissions], text: request.text, facts: request.facts, timeout_seconds: request.timeout_seconds, requested_at: pyIsoTimestamp(now()) };
        void checkpoint((run) => {
          run.consent_pending = pending;
        });
        timer = setInterval(() => {
          void deps.runs.getRun(runId).then(
            (current) => {
              // The step was settled meanwhile (an answer by message, an abort): nothing to do.
              if (!waiting.has(request.step)) return;
              if (current === null) {
                // The record is gone: the service worker cleared the run; nobody can answer.
                finish({ accepted: false, decided_by: "host", reason: NO_DECISION });
                return;
              }
              const answer: ConsentAnswer | undefined = current.consent_decisions?.[request.step];
              if (answer !== undefined) finish({ accepted: answer.accepted, decided_by: "person", reason: null });
            },
            // A failed read is retried at the next tick; the node's timeout still bounds the wait (V-29).
            () => undefined,
          );
        }, CONSENT_POLL_MS);
      }),
  };

  const settle = async (final: (run: StoredRun) => void, outcome: ExecutionOutcome | null): Promise<RunRecord["status"]> => {
    await queue.run(async () => {
      if (stored === null || abandoned) return;
      const run = stored;
      final(run);
      // A cancel that reached this host is part of the record even when the service worker's
      // own flag write lost the race with this final write (finding 1).
      run.record = { ...run.record, cancelRequested: run.record.cancelRequested || cancelRequested };
      if (outcome !== null) {
        for (const [name, data] of outcome.files) {
          await deps.runs.putArtifact({ key: artifactKey(runId, name), run_id: runId, name, bytes: data, sha256: sha256HexSync(data) });
        }
        run.result = outcome.result as unknown as JsonObject;
        run.audit = (outcome.report.audit ?? []) as unknown as AuditEvent[];
        run.usage = (outcome.report.usage as JsonObject | undefined) ?? null;
        run.progress = run.record.progress;
      }
      run.checkpoints += 1;
      run.updated_at = now().toISOString();
      if (await write(run)) {
        notify(run.record.status);
      } else if (outcome !== null) {
        // The worker settled this run first: its record stands, and the files of an outcome it never recorded go.
        await deps.runs.deleteArtifacts(runId).catch(() => undefined);
      }
    });
    if (abandoned) return "interrupted";
    return stored?.record.status ?? "failed";
  };

  const work = async (): Promise<RunRecord["status"]> => {
    const found = await deps.runs.getRun(runId);
    if (found === null) throw new ExecutionError("run_unknown", `No stored run ${JSON.stringify(runId)}`);
    if (found.record.status !== "preparing") {
      // The host executes a run exactly once, and only one the service worker has just leased
      // and written as `preparing`. A completed, cancelled, failed, interrupted or running record
      // is never executed again, whoever asks: the lease and the `once` accounting live in the
      // service worker, not here (finding 3). Nothing is written.
      throw new ExecutionError(RUN_NOT_PREPARING, `Run ${JSON.stringify(runId)} is ${found.record.status}, not preparing: a host executes a run exactly once`);
    }
    stored = found;
    // A Cancel the service worker accepted while this run was still preparing (the offscreen
    // document being created, this Worker loading) reached no Worker: the stored flag is the
    // cancel (T5 review 2, finding 1). The bytes are still re-verified and the record written
    // the usual way; the session cancels before its first wave, so nothing is dispatched.
    if (found.record.cancelRequested) requestCancel();
    const run = stored;
    const created = new Date(run.created_at);
    try {
      const snapshot = await deps.snapshots.getSnapshot(run.invocation.archive_sha256);
      if (snapshot === null) throw new ExecutionError("execution_artifact_mismatch", "The session snapshot this run was planned on is no longer stored");
      const archive = snapshot.bytes;
      // The package, for the host tool registry (the same derivation the plan was frozen from, D-054).
      const pkg = await loadPackageBytes(archive);
      // The memory as the plan needs it (D-195, memory.v0 M-36): the whole store under its digest key
      // when the plan grants a record or binds a memory tool (the scan set is every sealed value; the
      // resolver answers only the plan's grants); an empty one under a throwaway key otherwise.
      const memoryMessage = message.memory ?? null;
      const withStore = memoryMessage !== null && memoryMessage.snapshot !== null && memoryMessage.key !== null;
      const memoryStore = withStore ? await MemoryStore.open({ key: decodeBase64(memoryMessage.key!), snapshot: memoryMessage.snapshot!, now }) : await MemoryStore.open({ key: generateVaultKey(), snapshot: emptyMemorySnapshot(), now });
      const grantedIds = new Set(run.invocation.plan.resource_grants.map((grant) => grant.resource_id));
      memoryStore.grantedIds = grantedIds;
      const transports = {
        model: originGuard(deps.transports.model, message.allowedOrigins ?? [], { allowLoopback: true }),
        tool: originGuard(deps.transports.tool, message.allowedOrigins ?? [], { allowLoopback: false }),
      };
      const contact = message.settings.crossrefContact ?? null;
      // The same derivations the plan was frozen from (review 1, nit 10): one helper for both registries.
      const requestedTypes = requestedResourceTypes(pkg.policy);
      const registry = await buildHostToolRegistry(pkg, {
        resourceTypes: withStore ? memoryStore.resourceTypeFacts(requestedTypes) : [],
        agentTools: withStore ? agentToolDigests() : null,
        runtimeVersion: message.settings.runtimeVersion,
        now: now(),
        contactConfigured: contact !== null,
        // The logins the service worker handed this run: only those of its bound tools' origins.
        toolLogins: Object.keys(message.credentials.tools ?? {}),
      });
      const definitions = definitionsFromRegistry(registry);
      const plan = run.invocation.plan;
      if (plan.model_binding === null) throw new ExecutionError("execution_plan_invalid", "A browser run needs a model-bound plan");
      const recording = message.settings.recordRequests;
      const record = (kind: "model" | "tool", subject: string, url: string, body: string | null): void => {
        if (!recording) return;
        const text = body ?? "";
        const bytes = new TextEncoder().encode(text);
        void deps.runs.putObservation({ run_id: runId, at: now().toISOString(), kind, subject, url, body_sha256: sha256HexSync(bytes), body_bytes: bytes.length, body: text }).catch(() => undefined);
      };
      const observer: ModelRequestObserver = (request) => record("model", request.provider_id, request.url, request.body);
      const adapter = adapterFor(plan.model_binding, {
        transport: transports.model,
        observer,
        ollama: { baseUrl: message.settings.ollamaBaseUrl ?? undefined, think: message.settings.think },
        // The endpoint the plan's origin set was computed from (review 1, finding 3): the connection's base URL, when the person set one.
        openai: { apiKey: message.credentials.openai, ...(message.settings.openaiBaseUrl ? { baseUrl: message.settings.openaiBaseUrl } : {}), ...(message.settings.openaiReasoningEffort !== undefined ? { reasoningEffort: message.settings.openaiReasoningEffort } : {}) },
        anthropic: { apiKey: message.credentials.anthropic, ...(message.settings.anthropicBaseUrl ? { baseUrl: message.settings.anthropicBaseUrl } : {}) },
        ...(deps.builtin ? { builtin: deps.builtin } : {}),
        ...(deps.inBrowser ? { inBrowser: deps.inBrowser, inBrowserThink: message.inBrowser?.think === true } : {}),
      });
      const router = new BoundModelRouter(adapter, { requestTimeoutSeconds: run.invocation.limits.model_call_timeout_seconds });
      // The picked files this run was given (its invocation's attachments) and nothing else; their
      // stored copies are read and re-verified at call time (D-082, D-083).
      const attachments: SelectedFileAttachment[] = run.invocation.attachments ?? [];
      const store = deps.files ?? null;
      const files: SelectedFiles = {
        attached: new Map(attachments.map((file) => [file.file_id, file])),
        source: store === null ? null : { read: async (file) => {
          const held = await store.get(file.file_id);
          if (held === null) throw new Error("not held");
          return held.data;
        } },
        reader: deps.pdfReader ?? null,
      };
      // The one optional setting a binding may send: the person's Crossref contact (D-081).
      const optional = (credential: CredentialSource): string | null => (`${credential.kind}:${credential.name}` === CROSSREF_CONTACT_SOURCE ? contact : null);
      // A tool's saved login (Settings → Services), by the origin its binding names, or the optional contact.
      const toolLogins = message.credentials.tools ?? {};
      const credentialOf = (credential: CredentialSource): string | null => {
        const origin = toolLoginOrigin(credential);
        return origin !== null ? (Object.hasOwn(toolLogins, origin) ? toolLogins[origin]! : null) : optional(credential);
      };
      // The run's memory context (memory.v0 §7): the scan set, the granted targets, the agent document.
      const targets = new Map<string, Pick<MemoryRecord, "sealed" | "type">>();
      for (const id of grantedIds) {
        const record = memoryStore.get(id);
        if (record) targets.set(id, { sealed: record.sealed, type: record.type });
      }
      const agentDocument = withStore ? memoryStore.agentDocument(String(pkg.manifest.package_id)) : undefined;
      const memoryRun = new MemoryRun(pkg, plan.resource_grants, Object.fromEntries(Object.entries(run.invocation.authorization.decisions)) as Record<string, string>, {
        scan: withStore ? memoryStore.scanSet() : [],
        targets,
        agentDocument: agentDocument ? { body: agentDocument.body, updated: agentDocument.updated } : null,
        agentDiscard: memoryMessage?.agent_discard ?? null,
        policyRefusesProposals: memoryMessage?.policy_refuses_proposals ?? false,
        memoryFull: memoryMessage?.memory_full ?? false,
      });
      const sessionDeps: SessionDeps = {
        archive,
        consent: run.invocation.turn ? consentHost : null,
        router,
        tools: {
          definitions,
          transport: transports.tool,
          credentials: credentialOf,
          describe: { credentialConfigured: (credential) => credentialOf(credential) !== null },
          files,
          pacer: new Pacer(),
          observe: (request) => record("tool", request.tool_id, request.url, request.body),
        },
        resolver: memoryStore,
        memory: memoryRun,
        compute: deps.compute ?? null,
        onProgress: () => void checkpoint(),
        // D-071: a checkpoint after every wave, the moment its patches are committed.
        onAudit: (event) => {
          if (event.action === "state.committed") void checkpoint();
        },
        now,
      };
      const begin: BeginReport = await session.begin(
        { run_id: runId, run_plan: plan, authorization: run.invocation.authorization, input: run.invocation.input, attachments, limits: run.invocation.limits, host: { runtime: HOST_RUNTIME, runtime_version: message.settings.runtimeVersion, verified_version: message.settings.verifiedVersion }, turn: run.invocation.turn ?? null },
        sessionDeps,
      );
      const started = now();
      await checkpoint((current) => {
        current.record = initialRunRecord({
          begin,
          plan: { session_id: plan.session_id, package: { name: plan.package.name }, model_binding: plan.model_binding, tool_bindings: plan.tool_bindings, resource_grants: plan.resource_grants },
          createdAt: created,
          startedAt: started,
          host: { runtimeVersion: message.settings.runtimeVersion, verifiedVersion: message.settings.verifiedVersion },
          revalidated: current.record.revalidated,
          origin: "live",
          conversation: run.invocation.turn ? { conversationId: run.invocation.turn.conversation_id, turn: run.invocation.turn.turn } : null,
        });
      });
      if (cancelRequested) session.cancel();
      const outcome = await session.run();
      const ended = now();
      return await settle((current) => {
        current.record = completeRunRecord(current.record, outcome.result, ended);
        // memory.v0: what the service worker applies to the memory after the run (M-29, M-50): the
        // usage entries from the audit, the staged agent body a completed run commits, the instant
        // of `memory.proposed`. Never a value of a record.
        const audit = (outcome.report.audit ?? []) as unknown as JsonObject[];
        const packageVersion = String(pkg.manifest.version);
        const packageId = String(pkg.manifest.package_id);
        const usage: NonNullable<StoredRun["memory_usage"]> = [];
        for (const event of audit) {
          const at = String(event.timestamp ?? ended.toISOString());
          if (event.action === "memory.read" && typeof event.record_id === "string") usage.push({ record_id: event.record_id, use: "read", package_id: packageId, package_version: packageVersion, run_id: runId, at });
          if (event.action === "memory.agent.read" && event.present === true) usage.push({ record_id: agentDocument?.id ?? "", use: "agent_read", package_id: packageId, package_version: packageVersion, run_id: runId, at });
        }
        current.memory_usage = usage.filter((entry) => entry.record_id !== "");
        const committed = outcome.report.memory?.agent?.committed ?? null;
        const body = memoryRun.stagedBody();
        current.memory_commit = committed !== null && body !== null ? { package_id: committed.package_id, package_version: packageVersion, name: String(pkg.manifest.name ?? packageId), body, bytes: committed.bytes, body_sha256: committed.body_sha256, at: ended.toISOString() } : null;
        const proposed = audit.find((event) => event.action === "memory.proposed");
        current.memory_proposed_at = proposed ? String(proposed.timestamp) : null;
        // conversation.v0 (D-270): what the conversation charges from this turn, read once by the service worker.
        if (run.invocation.turn) {
          current.turn_outcome = { spent_permissions: outcome.spentPermissions, conversation_state: outcome.report.conversation_state ?? null, consents: outcome.report.consents ?? [], output: outcome.report.output ?? null };
          current.consent_pending = null;
        }
      }, outcome);
    } catch (error) {
      const ended = now();
      const code = error instanceof AdapterError ? error.code : error instanceof CancelledError ? "cancelled" : "execution_failed";
      const detail = error instanceof Error ? error.message : "The execution host failed";
      return await settle((current) => {
        current.record = failRunRecord(current.record, { code, message: detail }, ended, cancelRequested && code === "cancelled" ? "cancelled" : "failed");
      }, null);
    }
  };

  const done = work().catch(() => {
    // No stored run to write to: nothing more can be recorded here; the worker learns from `host.finished`.
    notify("failed");
    return "failed" as const;
  });
  return {
    runId,
    done,
    cancel: requestCancel,
    decide,
  };
}
