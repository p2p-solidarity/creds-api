/**
 * Recovery is the one endpoint where a false positive hands someone's name
 * to an attacker, so every step gets an explicit denial test. Vectors are
 * signed by the app repo's own `@solidarity/shared` (see the JSON's
 * `description`), not hand-rolled here.
 *
 * Since 2026-12-10 recovery trusts only what the holder ENROLLED with their
 * live key (`verifyEnrollmentEvidence`), never a record the applicant brings:
 * the old design accepted any self-signed "old record" that named the
 * victim's npub, which let anyone with a domain take over any name.
 */
import { describe, expect, test } from "bun:test";

import {
  parseBindingDomain,
  parseEnrollment,
  serializeEnrollment,
  verifyEnrollmentEvidence,
  verifyRecoveryEvidence,
  type RecoveryEnrollment,
} from "./recovery";
import { resolveDomainDidTxtOnly, type ResolverIO } from "./dnsBinding";
import vectors from "./vectors/recovery.json";

/** Resolver that answers `_did.<domain>` with `did`; `.well-known` would say `wellKnownDid`. */
function resolverFor(did: string | null, wellKnownDid: string | null = null): ResolverIO {
  return {
    async dnsTxt() {
      return did === null
        ? { ok: false as const, error: "notFound" as const }
        : { ok: true as const, records: [`"did=${did}"`] };
    },
    async fetchText() {
      return { ok: true as const, value: wellKnownDid === null ? null : `did=${wellKnownDid}` };
    },
  };
}

const unreachableResolver: ResolverIO = {
  async dnsTxt() {
    return { ok: false, error: "unreachable" };
  },
  async fetchText() {
    return { ok: false, error: "unreachable" };
  },
};

/** What the old holder enrolled while they still had their keys. */
const enrolled: RecoveryEnrollment = {
  id: "e1",
  pubkey: vectors.old.nostrPubkeyHex,
  did: vectors.old.did,
  domain: vectors.domain,
};

function recoveryInput() {
  return {
    storedPubkey: vectors.old.nostrPubkeyHex,
    enrollment: enrolled as RecoveryEnrollment | null,
    newPubkey: vectors.new.nostrPubkeyHex,
    newRecordJws: vectors.new.jws,
  };
}

describe("parseBindingDomain", () => {
  test("accepts a dns binding and lowercases it", () => {
    expect(parseBindingDomain("dns:Example.COM")).toBe("example.com");
  });

  test.each(["example.com", "ens:alice.eth", "at://alice.bsky.social", "dns:", ""])(
    "rejects %s",
    (input) => {
      expect(parseBindingDomain(input)).toBeNull();
    },
  );
});

describe("verifyEnrollmentEvidence", () => {
  const enroll = (over: Partial<{ signer: string; recordJws: string; binding: string }> = {}) => ({
    signer: vectors.old.nostrPubkeyHex,
    recordJws: vectors.old.jws,
    binding: `dns:${vectors.domain}`,
    ...over,
  });

  test("accepts the holder's own Page whose domain points at its did", async () => {
    const result = await verifyEnrollmentEvidence(enroll(), resolverFor(vectors.old.did));
    expect(result).toEqual({ ok: true, did: vectors.old.did, domain: vectors.domain });
  });

  test("a record naming another npub than the signer is refused", async () => {
    const result = await verifyEnrollmentEvidence(
      enroll({ recordJws: vectors.unrelated.jws }),
      resolverFor(vectors.unrelated.did),
    );
    expect(result).toEqual({ ok: false, detail: "pubkey_mismatch" });
  });

  test("a binding the record does not claim is refused", async () => {
    const result = await verifyEnrollmentEvidence(
      enroll({ binding: "dns:attacker.example" }),
      resolverFor(vectors.old.did),
    );
    expect(result).toEqual({ ok: false, detail: "binding_not_claimed" });
  });

  test("a domain that does not point at the record's did is refused", async () => {
    const result = await verifyEnrollmentEvidence(enroll(), resolverFor(vectors.unrelated.did));
    expect(result).toEqual({ ok: false, detail: "binding_not_transferred" });
  });

  test("a tampered record is refused", async () => {
    const result = await verifyEnrollmentEvidence(
      enroll({ recordJws: `${vectors.old.jws.slice(0, -4)}AAAA` }),
      resolverFor(vectors.old.did),
    );
    expect(result).toEqual({ ok: false, detail: "jws_invalid" });
  });
});

describe("verifyRecoveryEvidence — the happy path", () => {
  test("accepts when the enrolled domain now points at the new did", async () => {
    const result = await verifyRecoveryEvidence(recoveryInput(), resolverFor(vectors.new.did));
    expect(result).toEqual({ ok: true, newDid: vectors.new.did });
  });
});

describe("verifyRecoveryEvidence — every denial path", () => {
  test("regression 2026-12-10: no enrollment, no recovery — whatever the applicant's domain says", async () => {
    const result = await verifyRecoveryEvidence(
      { ...recoveryInput(), enrollment: null },
      resolverFor(vectors.new.did),
    );
    expect(result).toEqual({ ok: false, detail: "not_enrolled" });
  });

  test("an enrollment made by an earlier holder of the name does not count", async () => {
    const result = await verifyRecoveryEvidence(
      { ...recoveryInput(), storedPubkey: vectors.unrelated.nostrPubkeyHex },
      resolverFor(vectors.new.did),
    );
    expect(result).toEqual({ ok: false, detail: "not_enrolled" });
  });

  test("a new record on a domain other than the enrolled one is refused", async () => {
    const result = await verifyRecoveryEvidence(
      { ...recoveryInput(), enrollment: { ...enrolled, domain: "victim.example" } },
      resolverFor(vectors.new.did),
    );
    expect(result).toEqual({ ok: false, detail: "binding_not_claimed" });
  });

  test("the NIP-98 signer must be the npub the new record claims", async () => {
    const result = await verifyRecoveryEvidence(
      { ...recoveryInput(), newPubkey: vectors.unrelated.nostrPubkeyHex },
      resolverFor(vectors.new.did),
    );
    expect(result).toEqual({ ok: false, detail: "pubkey_mismatch" });
  });

  test("the current key recovering to itself is refused", async () => {
    const result = await verifyRecoveryEvidence(
      { ...recoveryInput(), newPubkey: vectors.old.nostrPubkeyHex, newRecordJws: vectors.old.jws },
      resolverFor(vectors.old.did),
    );
    expect(result).toEqual({ ok: false, detail: "pubkey_mismatch" });
  });

  test("a new record that does not claim the enrolled binding is refused", async () => {
    const result = await verifyRecoveryEvidence(
      { ...recoveryInput(), newRecordJws: vectors.new.jwsWithoutBinding },
      resolverFor(vectors.new.did),
    );
    expect(result).toEqual({ ok: false, detail: "binding_not_claimed" });
  });

  test("a domain still pointing at the enrolled did has not been transferred", async () => {
    const result = await verifyRecoveryEvidence(recoveryInput(), resolverFor(vectors.old.did));
    expect(result).toEqual({ ok: false, detail: "binding_not_transferred" });
  });

  test("a .well-known pointer alone is not enough: TXT only", async () => {
    const result = await verifyRecoveryEvidence(recoveryInput(), resolverFor(null, vectors.new.did));
    expect(result).toEqual({ ok: false, detail: "binding_not_transferred" });
  });

  test("an unreachable resolver denies rather than proceeding", async () => {
    const result = await verifyRecoveryEvidence(recoveryInput(), unreachableResolver);
    expect(result).toEqual({ ok: false, detail: "binding_unreachable" });
  });

  test("conflicting TXT pointers fail closed instead of picking one", async () => {
    const conflicting: ResolverIO = {
      async dnsTxt() {
        return { ok: true, records: [`"did=${vectors.new.did}"`, `"did=${vectors.unrelated.did}"`] };
      },
      async fetchText() {
        return { ok: true, value: null };
      },
    };
    const result = await verifyRecoveryEvidence(recoveryInput(), conflicting);
    expect(result).toEqual({ ok: false, detail: "binding_not_transferred" });
  });

  test.each([
    ["", "empty"],
    ["not-a-jws", "not three parts"],
    ["a.b.c", "garbage segments"],
    ["x".repeat(20_000), "over the size cap"],
  ])("rejects %s new record (%s)", async (jws) => {
    const result = await verifyRecoveryEvidence(
      { ...recoveryInput(), newRecordJws: jws },
      resolverFor(vectors.new.did),
    );
    expect(result).toEqual({ ok: false, detail: "jws_invalid" });
  });
});

describe("enrollment storage format", () => {
  test("round-trips", () => {
    expect(parseEnrollment(serializeEnrollment(enrolled))).toEqual(enrolled);
  });

  test.each([null, "", "{", '{"id":"x"}', '{"id":"x","pubkey":"p","did":"d","domain":"Bad Domain"}'])(
    "unreadable %p is no enrollment",
    (raw) => {
      expect(parseEnrollment(raw)).toBeNull();
    },
  );
});

describe("resolveDomainDidTxtOnly", () => {
  test("never consults .well-known", async () => {
    let fetched = false;
    const io: ResolverIO = {
      async dnsTxt() {
        return { ok: false, error: "notFound" };
      },
      async fetchText() {
        fetched = true;
        return { ok: true, value: `did=${vectors.new.did}` };
      },
    };
    expect(await resolveDomainDidTxtOnly(vectors.domain, io)).toEqual({ ok: false, error: "notFound" });
    expect(fetched).toBe(false);
  });
});
