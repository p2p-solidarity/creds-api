import { isReservedNip05Name, validateNip05Name } from "./name";

export type RegisterBodyResult =
  | { ok: true; name: string; relays: string[] }
  | {
      ok: false;
      error:
        | "invalid_request"
        | "invalid_name"
        | "invalid_relays"
        | "consent_required";
    };

export type RecoverBodyResult =
  | {
      ok: true;
      name: string;
      newRecordJws: string;
      /** The applicant's own active name to release in the same step (null: they hold none). */
      releaseName: string | null;
    }
  | { ok: false; error: "invalid_request" | "invalid_name" | "invalid_record" | "consent_required" };

export type RecoveryEnrollBodyResult =
  | { ok: true; name: string; revoke: false; binding: string; recordJws: string }
  | { ok: true; name: string; revoke: true }
  | { ok: false; error: "invalid_request" | "invalid_name" | "invalid_binding" | "invalid_record" | "consent_required" };

function consentedObject(rawBody: string): Record<string, unknown> | null {
  const value: unknown = JSON.parse(rawBody);
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  return (value as Record<string, unknown>).consent === true ? (value as Record<string, unknown>) : null;
}

/**
 * `/id/recover` body. Reserved names are NOT rejected here (unlike register):
 * a name can only be recovered if it is already registered and enrolled.
 */
export function parseRecoverBody(rawBody: string): RecoverBodyResult {
  try {
    const record = consentedObject(rawBody);
    if (record === null) return { ok: false, error: "consent_required" };
    const nameValidation = validateNip05Name(record.name);
    if (!nameValidation.valid) return { ok: false, error: "invalid_name" };
    const newRecordJws = record.newRecordJws;
    if (typeof newRecordJws !== "string" || newRecordJws.length === 0) {
      return { ok: false, error: "invalid_record" };
    }
    const releaseRaw = record.releaseName ?? null;
    if (releaseRaw !== null) {
      const release = validateNip05Name(releaseRaw);
      if (!release.valid) return { ok: false, error: "invalid_name" };
      return { ok: true, name: nameValidation.name, newRecordJws, releaseName: release.name };
    }
    return { ok: true, name: nameValidation.name, newRecordJws, releaseName: null };
  } catch {
    return { ok: false, error: "invalid_request" };
  }
}

/** `/id/recovery` body: enroll `{name, binding, recordJws}` or revoke `{name, revoke: true}`. */
export function parseRecoveryEnrollBody(rawBody: string): RecoveryEnrollBodyResult {
  try {
    const record = consentedObject(rawBody);
    if (record === null) return { ok: false, error: "consent_required" };
    const nameValidation = validateNip05Name(record.name);
    if (!nameValidation.valid) return { ok: false, error: "invalid_name" };
    if (record.revoke === true) return { ok: true, name: nameValidation.name, revoke: true };
    const binding = record.binding;
    if (typeof binding !== "string" || !binding.startsWith("dns:")) {
      return { ok: false, error: "invalid_binding" };
    }
    const recordJws = record.recordJws;
    if (typeof recordJws !== "string" || recordJws.length === 0) {
      return { ok: false, error: "invalid_record" };
    }
    return { ok: true, name: nameValidation.name, revoke: false, binding, recordJws };
  } catch {
    return { ok: false, error: "invalid_request" };
  }
}

export function parseRegisterBody(rawBody: string): RegisterBodyResult {
  try {
    const value: unknown = JSON.parse(rawBody);
    if (
      typeof value !== "object" ||
      value === null ||
      Array.isArray(value) ||
      (value as Record<string, unknown>).consent !== true
    ) {
      return { ok: false, error: "consent_required" };
    }

    const record = value as Record<string, unknown>;
    const nameValidation = validateNip05Name(record.name);
    if (!nameValidation.valid || isReservedNip05Name(nameValidation.name)) {
      return { ok: false, error: "invalid_name" };
    }

    const relays = record.relays ?? [];
    if (
      !Array.isArray(relays) ||
      relays.length > 10 ||
      !relays.every(
        (relay): relay is string =>
          typeof relay === "string" &&
          relay.startsWith("wss://") &&
          relay.length <= 200,
      )
    ) {
      return { ok: false, error: "invalid_relays" };
    }

    return { ok: true, name: nameValidation.name, relays };
  } catch {
    return { ok: false, error: "invalid_request" };
  }
}
