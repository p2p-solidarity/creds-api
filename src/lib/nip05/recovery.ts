/**
 * Handle recovery (design §3.5 / G4) — purely cryptographic, no admin path.
 *
 * ── What changed on 2026-12-10 ─────────────────────────────────────────────
 * The first design accepted an "old record" the APPLICANT supplied and only
 * checked that it verified under the did it named itself and listed the
 * stored npub. Anyone can sign such a record with a fresh did, so anyone
 * with a domain could take over any name. Recovery now trusts only an
 * ENROLLMENT the holder made with their live Nostr key (`/id/recovery`):
 * their Page record (root-signed, naming that same npub and `dns:<domain>`)
 * plus a `_did.<domain>` TXT pointing at that record's did. The enrollment is
 * bound to the pubkey that made it, so it dies with any change of holder.
 * Users who never enrolled cannot recover — by design: there is no evidence
 * the server could check that a stranger couldn't also produce.
 *
 * ── Why there is no manual override ────────────────────────────────────────
 * Any human-approved recovery is a backdoor around the key, and the viewer's
 * bidirectional check cannot catch it: once a name is repointed at an
 * attacker's pubkey, both directions agree. When the evidence below is
 * unavailable, the answer is refusal.
 *
 * ── Why a new record is required, not just a new npub ──────────────────────
 * The root DID is P-256 and the Nostr key is secp256k1; neither derives from
 * the other. "The domain now points at me" is a DID-level fact and "I signed
 * this request" an npub-level one, so the new record (signed by the new did,
 * naming the new npub) ties the two together.
 */
import { verifyCompact } from "./jws";
import { npubToHex } from "./npub";
import { isValidBindingDomain, resolveDomainDidTxtOnly, type ResolverIO } from "./dnsBinding";
import { MAX_OLD_RECORD_JWS_BYTES } from "./constants";

const DNS_BINDING_PREFIX = "dns:";
const NOSTR_CLAIM_PREFIX = "nostr:";

export type RecoveryDenialDetail =
  | "not_enrolled"
  | "jws_invalid"
  | "pubkey_mismatch"
  | "binding_not_claimed"
  | "binding_not_transferred"
  | "binding_unreachable";

export type RecoveryVerification =
  | { ok: true; newDid: string }
  | { ok: false; detail: RecoveryDenialDetail };

/** What `/id/recovery` stores on the name's row (`recovery_enrollment`). */
export interface RecoveryEnrollment {
  /** Fresh per enrollment, so a recover request only commits against the one it read. */
  readonly id: string;
  /** The holder that enrolled; any other holder of the row makes it void. */
  readonly pubkey: string;
  readonly did: string;
  readonly domain: string;
}

export function serializeEnrollment(enrollment: RecoveryEnrollment): string {
  return JSON.stringify({
    id: enrollment.id,
    pubkey: enrollment.pubkey,
    did: enrollment.did,
    domain: enrollment.domain,
  });
}

export function parseEnrollment(raw: string | null): RecoveryEnrollment | null {
  if (raw === null || raw.length === 0) return null;
  try {
    const v = JSON.parse(raw) as Record<string, unknown>;
    const { id, pubkey, did, domain } = v;
    if (
      typeof id !== "string" || id.length === 0 ||
      typeof pubkey !== "string" || !/^[0-9a-f]{64}$/.test(pubkey) ||
      typeof did !== "string" || !did.startsWith("did:") ||
      typeof domain !== "string" || !isValidBindingDomain(domain)
    ) {
      return null;
    }
    return { id, pubkey, did, domain };
  } catch {
    return null;
  }
}

interface ParsedRecord {
  readonly did: string;
  readonly alsoKnownAs: readonly string[];
}

function parseRecord(jws: string): ParsedRecord | null {
  if (jws.length === 0 || jws.length > MAX_OLD_RECORD_JWS_BYTES) return null;

  // The DID is read from the payload BEFORE verification only to know which
  // key to verify against; `verifyCompact` then proves the record was signed
  // by exactly that DID, so a lie here cannot survive.
  const parts = jws.split(".");
  if (parts.length !== 3) return null;
  let unverified: unknown;
  try {
    const payloadB64 = parts[1] ?? "";
    if (!/^[A-Za-z0-9_-]*$/.test(payloadB64)) return null;
    const standard = payloadB64.replace(/-/g, "+").replace(/_/g, "/");
    const padded = standard.padEnd(
      standard.length + ((4 - (standard.length % 4)) % 4),
      "=",
    );
    unverified = JSON.parse(
      new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(
        Uint8Array.from(atob(padded), (character) => character.charCodeAt(0)),
      ),
    );
  } catch {
    return null;
  }
  if (typeof unverified !== "object" || unverified === null) return null;
  const claimedDid = (unverified as Record<string, unknown>)["did"];
  if (typeof claimedDid !== "string" || claimedDid.length === 0) return null;

  const verified = verifyCompact(jws, claimedDid);
  if (!verified.ok) return null;

  const did = verified.payload["did"];
  const alsoKnownAs = verified.payload["alsoKnownAs"];
  if (typeof did !== "string" || did !== claimedDid) return null;
  if (
    !Array.isArray(alsoKnownAs) ||
    !alsoKnownAs.every((claim): claim is string => typeof claim === "string")
  ) {
    return null;
  }
  return { did, alsoKnownAs };
}

/** The single `nostr:npub…` claim a record makes about itself, as hex. */
function claimedNostrPubkey(record: ParsedRecord): string | null {
  const claims = record.alsoKnownAs.filter((claim) =>
    claim.startsWith(NOSTR_CLAIM_PREFIX),
  );
  // Exactly one: a record declaring two npubs is ambiguous about which key
  // speaks for it, and picking either would be a guess.
  if (claims.length !== 1) return null;
  const decoded = npubToHex(claims[0]!.slice(NOSTR_CLAIM_PREFIX.length));
  return decoded.ok ? decoded.hex : null;
}

export function parseBindingDomain(binding: string): string | null {
  if (!binding.startsWith(DNS_BINDING_PREFIX)) return null;
  const domain = binding.slice(DNS_BINDING_PREFIX.length).trim().toLowerCase();
  return domain.length === 0 ? null : domain;
}

function resolutionDenial(error: string): RecoveryDenialDetail {
  return error === "unreachable" ? "binding_unreachable" : "binding_not_transferred";
}

/**
 * Enrollment (`/id/recovery`, NIP-98 by the CURRENT holder `signer`): the
 * holder's own Page record names `signer` and `dns:<domain>`, and the
 * domain's TXT points at that record's did right now.
 */
export async function verifyEnrollmentEvidence(
  input: { readonly signer: string; readonly recordJws: string; readonly binding: string },
  io: ResolverIO,
): Promise<{ ok: true; did: string; domain: string } | { ok: false; detail: RecoveryDenialDetail }> {
  const domain = parseBindingDomain(input.binding);
  if (domain === null) return { ok: false, detail: "binding_not_claimed" };
  const record = parseRecord(input.recordJws);
  if (record === null) return { ok: false, detail: "jws_invalid" };
  if (claimedNostrPubkey(record) !== input.signer.toLowerCase()) {
    return { ok: false, detail: "pubkey_mismatch" };
  }
  if (!record.alsoKnownAs.includes(`${DNS_BINDING_PREFIX}${domain}`)) {
    return { ok: false, detail: "binding_not_claimed" };
  }
  const resolved = await resolveDomainDidTxtOnly(domain, io);
  if (!resolved.ok) return { ok: false, detail: resolutionDenial(resolved.error) };
  if (resolved.did !== record.did) return { ok: false, detail: "binding_not_transferred" };
  return { ok: true, did: record.did, domain };
}

/**
 * Recovery (`/id/recover`, NIP-98 by the NEW key `newPubkey`): the name's
 * current holder enrolled `enrollment`; the new record (new did ≠ enrolled
 * did) names `newPubkey` and the enrolled domain; and that domain's TXT now
 * points at the new did — only someone with the domain's DNS can do that.
 */
export async function verifyRecoveryEvidence(
  input: {
    readonly storedPubkey: string;
    readonly enrollment: RecoveryEnrollment | null;
    readonly newPubkey: string;
    readonly newRecordJws: string;
  },
  io: ResolverIO,
): Promise<RecoveryVerification> {
  const enrollment = input.enrollment;
  if (enrollment === null || enrollment.pubkey !== input.storedPubkey.toLowerCase()) {
    return { ok: false, detail: "not_enrolled" };
  }
  const newRecord = parseRecord(input.newRecordJws);
  if (newRecord === null) return { ok: false, detail: "jws_invalid" };
  const newNostr = claimedNostrPubkey(newRecord);
  if (
    newNostr === null ||
    newNostr !== input.newPubkey.toLowerCase() ||
    newNostr === enrollment.pubkey ||
    newRecord.did === enrollment.did
  ) {
    return { ok: false, detail: "pubkey_mismatch" };
  }
  if (!newRecord.alsoKnownAs.includes(`${DNS_BINDING_PREFIX}${enrollment.domain}`)) {
    return { ok: false, detail: "binding_not_claimed" };
  }
  const resolved = await resolveDomainDidTxtOnly(enrollment.domain, io);
  if (!resolved.ok) return { ok: false, detail: resolutionDenial(resolved.error) };
  if (resolved.did !== newRecord.did) return { ok: false, detail: "binding_not_transferred" };
  return { ok: true, newDid: newRecord.did };
}
