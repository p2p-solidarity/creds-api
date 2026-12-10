import { createRoute, z } from "@hono/zod-openapi";
import type { Context } from "hono";
import type { CloudflareBindings } from "../../types/bindings";
import { readLimitedBody } from "../../lib/readLimitedBody";
import { admitNip05Write } from "../../lib/writeLimiter";
import { verifyNip98Authorization } from "../../lib/nip05/auth";
import { MAX_OLD_RECORD_JWS_BYTES } from "../../lib/nip05/constants";
import { createWorkerResolverIO } from "../../lib/nip05/dnsBinding";
import { parseEnrollment, serializeEnrollment, verifyEnrollmentEvidence } from "../../lib/nip05/recovery";
import { getActiveRecoveryState, setRecoveryEnrollment } from "../../lib/nip05/repository";
import { validateNip05Name } from "../../lib/nip05/name";
import { parseRecoveryEnrollBody } from "../../lib/nip05/request";
import { ErrorSchema } from "./schemas";

const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });
const MAX_BODY_BYTES = MAX_OLD_RECORD_JWS_BYTES + 4_096;
/** Past the NIP-98 window (60 s) with margin: a spent event id can't come back. */
const NONCE_TTL_SECONDS = 600;

const RecoveryResponseSchema = z.object({
  name: z.string(),
  enrolled: z.boolean(),
  domain: z.string().nullable(),
});

export const recoveryRoute = createRoute({
  method: "post",
  path: "/id/recovery",
  summary: "Enroll (or revoke) the dns: binding that may later recover this name",
  description:
    'NIP-98 by the name\'s CURRENT holder. Enroll: {"name", "binding": "dns:<domain>", "recordJws": <your public Page record>, "consent": true} — the record must be signed by its own did, name your npub and the binding, and `_did.<domain>` TXT must point at that did. Revoke: {"name", "revoke": true, "consent": true}. Whoever can later point that TXT at a new did can take the name; revoke before you give up the domain.',
  responses: {
    200: { description: "Enrollment stored or cleared", content: { "application/json": { schema: RecoveryResponseSchema } } },
    400: { description: "Invalid request body", content: { "application/json": { schema: ErrorSchema } } },
    401: { description: "NIP-98 authorization failed", content: { "application/json": { schema: ErrorSchema } } },
    403: { description: "Evidence rejected, or the signer does not hold the name", content: { "application/json": { schema: ErrorSchema } } },
    413: { description: "Request body over the size limit", content: { "application/json": { schema: ErrorSchema } } },
    429: { description: "Rate limit exceeded", content: { "application/json": { schema: ErrorSchema } } },
    500: { description: "Unexpected failure", content: { "application/json": { schema: ErrorSchema } } },
  },
});

export const recoveryHandler = async (c: Context<{ Bindings: CloudflareBindings }>) => {
  const clientIp = c.req.header("cf-connecting-ip") || c.req.header("x-forwarded-for") || "unknown";
  if (!(await admitNip05Write(c.env, clientIp))) return c.json({ error: "rate_limit_exceeded" }, 429);

  const read = await readLimitedBody(c.req.raw, MAX_BODY_BYTES);
  if (!read.ok) return read.tooLarge ? c.json({ error: "request_too_large" }, 413) : c.json({ error: "invalid_request" }, 400);
  let rawBody: string;
  try {
    rawBody = textDecoder.decode(read.bytes);
  } catch {
    return c.json({ error: "invalid_request" }, 400);
  }
  const body = parseRecoveryEnrollBody(rawBody);
  if (!body.ok) return c.json({ error: body.error }, 400);

  const nowSeconds = Math.floor(Date.now() / 1000);
  const auth = verifyNip98Authorization({
    authorization: c.req.header("authorization"),
    method: c.req.method,
    requestUrl: c.req.url,
    rawBody: read.bytes,
    nowSeconds,
  });
  if (!auth.ok) return c.json({ error: "invalid_auth", detail: auth.detail }, 401);
  const signer = auth.event.pubkey;

  let value: string | null = null;
  let domain: string | null = null;
  if (!body.revoke) {
    const evidence = await verifyEnrollmentEvidence(
      { signer, recordJws: body.recordJws, binding: body.binding },
      createWorkerResolverIO(),
    );
    if (!evidence.ok) return c.json({ error: "enrollment_denied", detail: evidence.detail }, 403);
    domain = evidence.domain;
    value = serializeEnrollment({ id: crypto.randomUUID(), pubkey: signer, did: evidence.did, domain });
  }

  try {
    const stored = await setRecoveryEnrollment(c.env.INBOX_DB, {
      name: body.name,
      pubkey: signer,
      value,
      eventId: auth.event.id,
      nonceExpiresAt: nowSeconds + NONCE_TTL_SECONDS,
    });
    if (stored === "replay") return c.json({ error: "invalid_auth", detail: "replay" }, 401);
    if (stored === "not_holder") return c.json({ error: "not_holder" }, 403);
    return c.json({ name: body.name, enrolled: value !== null, domain }, 200);
  } catch (error) {
    console.error("NIP-05 recovery enrollment failed", error);
    return c.json({ error: "storage_failed" }, 500);
  }
};

export const recoveryStatusRoute = createRoute({
  method: "get",
  path: "/id/recovery",
  summary: "Whether an active name has a live recovery enrollment, and on which domain",
  description:
    "Public read. The domain is the same `dns:` claim the holder's public Page already makes. An enrollment made by an earlier holder of the row is void and reads as not enrolled.",
  request: { query: z.object({ name: z.string().optional() }) },
  responses: {
    200: { description: "Enrollment state", content: { "application/json": { schema: RecoveryResponseSchema } } },
    404: { description: "No active registration for that name", content: { "application/json": { schema: ErrorSchema } } },
    500: { description: "Unexpected failure", content: { "application/json": { schema: ErrorSchema } } },
  },
});

export const recoveryStatusHandler = async (c: Context<{ Bindings: CloudflareBindings }>) => {
  const headers = { "Cache-Control": "no-store", "Access-Control-Allow-Origin": "*" };
  const validation = validateNip05Name(c.req.query("name") ?? "");
  if (!validation.valid) return c.json({ error: "name_not_found" }, 404, headers);
  try {
    const state = await getActiveRecoveryState(c.env.INBOX_DB, validation.name);
    if (state === null) return c.json({ error: "name_not_found" }, 404, headers);
    const enrollment = parseEnrollment(state.enrollment);
    const live = enrollment !== null && enrollment.pubkey === state.pubkey.toLowerCase();
    return c.json(
      { name: validation.name, enrolled: live, domain: live ? enrollment.domain : null },
      200,
      headers,
    );
  } catch (error) {
    console.error("NIP-05 recovery status failed", error);
    return c.json({ error: "storage_failed" }, 500, headers);
  }
};
