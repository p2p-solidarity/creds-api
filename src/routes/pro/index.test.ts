import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { p256 } from "@noble/curves/nist.js";
import { schnorr } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { Database } from "bun:sqlite";
import type { CloudflareBindings } from "../../types/bindings";
import { didKeyFromScalar } from "../../lib/pro/license";
import { NONCE_TABLE_SQL, signRequest } from "../../testing/signRequest";
import { proRouter, renewMessage } from "./index";

const SCALAR = "33".repeat(32);
const OTHER = "44".repeat(32);

let sqlite: Database;
let env: CloudflareBindings;

beforeEach(async () => {
  sqlite = new Database(":memory:");
  sqlite.exec(await Bun.file(new URL("../../../drizzle/0004_pro_bindings.sql", import.meta.url)).text());
  sqlite.exec(await Bun.file(new URL("../../../drizzle/0007_pro_bindings_purchase.sql", import.meta.url)).text());
  sqlite.exec(NONCE_TABLE_SQL);
  const db = {
    prepare: (sql: string) => ({
      bind: (...bindings: unknown[]) => ({
        run: async () => ({ meta: { changes: sqlite.query(sql).run(...(bindings as never[])).changes } }),
        first: async () => sqlite.query(sql).get(...(bindings as never[])) ?? null,
        all: async () => ({ results: sqlite.query(sql).all(...(bindings as never[])) }),
      }),
    }),
  };
  env = { INBOX_DB: db } as unknown as CloudflareBindings;
  const insert = sqlite.query("INSERT INTO pro_bindings (purchase_key, did, product, expires_at, bound_at) VALUES (?, ?, 'p', 0, 0)");
  insert.run("ios:1", didKeyFromScalar(SCALAR));
  insert.run("ios:2", didKeyFromScalar(OTHER));
});

const remove = (signature?: string) =>
  proRouter.fetch(
    new Request("https://creds.id/pro/binding", {
      method: "DELETE",
      headers: signature === undefined ? {} : { "x-creds-signature": signature },
    }),
    env,
  );

describe("DELETE /pro/binding", () => {
  test("drops only the signing did's rows, once per signed request", async () => {
    const header = signRequest(SCALAR, { m: "DELETE", p: "/pro/binding" });
    const response = await remove(header);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ deleted: 1 });
    expect(sqlite.query("SELECT purchase_key FROM pro_bindings").all()).toEqual([{ purchase_key: "ios:2" }]);
    expect((await remove(header)).status).toBe(401);
  });

  test("refuses unsigned, forged, mis-targeted or stale requests", async () => {
    expect((await remove()).status).toBe(400);
    expect((await remove(signRequest(OTHER, { m: "DELETE", p: "/pro/binding" }, SCALAR))).status).toBe(401);
    expect((await remove(signRequest(SCALAR, { m: "DELETE", p: "/vault/root/x" }))).status).toBe(401);
    expect((await remove(signRequest(SCALAR, { m: "DELETE", p: "/pro/binding", aud: "creds.id/pro/license" }))).status).toBe(401);
    expect((await remove(signRequest(SCALAR, { m: "DELETE", p: "/pro/binding", iat: Math.floor(Date.now() / 1000) - 301 }))).status).toBe(401);
    expect(sqlite.query("SELECT COUNT(*) AS n FROM pro_bindings").get()).toEqual({ n: 2 });
  });
});

// #28 (airmeishi): the notary's 30-day recheck outlives the 7-day license.
describe("POST /pro/license/renew", () => {
  const NOTARY = "55".repeat(32);
  const NOTARY_PUB = bytesToHex(schnorr.getPublicKey(hexToBytes(NOTARY)));
  const DID = didKeyFromScalar(SCALAR);
  const realFetch = globalThis.fetch;
  let storeStatus = 1;
  let storeCalls = 0;

  const jwsPayload = (v: unknown) => `e30.${Buffer.from(JSON.stringify(v)).toString("base64url")}.sig`;

  beforeEach(async () => {
    const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"])) as CryptoKeyPair;
    const pkcs8 = Buffer.from(await crypto.subtle.exportKey("pkcs8", pair.privateKey)).toString("base64");
    Object.assign(env, {
      LICENSE_SIGNING_KEY: "66".repeat(32),
      NOTARY_PUBKEYS: NOTARY_PUB,
      ASC_P8_KEY: `-----BEGIN PRIVATE KEY-----\n${pkcs8}\n-----END PRIVATE KEY-----`,
      ASC_KEY_ID: "k",
      ASC_ISSUER_ID: "i",
      IOS_BUNDLE_ID: "kidneyweakx.airmeishi",
    });
    storeStatus = 1;
    storeCalls = 0;
    globalThis.fetch = (async () => {
      storeCalls += 1;
      if (storeStatus === 0) return new Response("down", { status: 500 });
      const info = { originalTransactionId: "1", productId: "gg.solidarity.pro.yearly", bundleId: "kidneyweakx.airmeishi", expiresDate: (Date.now() / 1000 + 300 * 86_400) * 1000 };
      return Response.json({ data: [{ lastTransactions: [{ status: storeStatus, signedTransactionInfo: jwsPayload(info) }] }] });
    }) as unknown as typeof fetch;
  });

  afterEach(() => {
    globalThis.fetch = realFetch;
  });

  const renew = (body: unknown) =>
    proRouter.fetch(new Request("https://creds.id/pro/license/renew", { method: "POST", body: JSON.stringify(body) }), env);

  const signed = (did: string, key = NOTARY, iat = Math.floor(Date.now() / 1000)) => ({
    did,
    iat,
    sig: bytesToHex(schnorr.sign(renewMessage(did, iat), hexToBytes(key))),
  });

  test("an active subscription gets a fresh license for the bound did", async () => {
    const res = await renew(signed(DID));
    expect(res.status).toBe(200);
    const { license } = (await res.json()) as { license: string };
    const payload = JSON.parse(Buffer.from(license.split(".")[1]!, "base64url").toString()) as { sub: string; exp: number; iat: number };
    expect(payload.sub).toBe(DID);
    expect(payload.exp - payload.iat).toBe(7 * 86_400);
  });

  test("an ended subscription, or a did with no binding, says so (402)", async () => {
    storeStatus = 2; // expired
    expect((await renew(signed(DID))).status).toBe(402);
    expect((await renew(signed(didKeyFromScalar("77".repeat(32))))).status).toBe(402);
  });

  test("a store outage is retryable (503), not an ending", async () => {
    storeStatus = 0;
    expect((await renew(signed(DID))).status).toBe(503);
  });

  test("a purchase rebound to another did stops renewing the old one", async () => {
    sqlite.query("UPDATE pro_bindings SET did = ? WHERE purchase_key = 'ios:1'").run(didKeyFromScalar(OTHER));
    sqlite.query("INSERT INTO pro_bindings (purchase_key, did, product, expires_at, bound_at) VALUES ('ios:9', ?, 'p', 0, 0)").run(DID);
    // DID's own row points at a purchase whose store key ('ios:1') is now bound elsewhere.
    sqlite.query("UPDATE pro_bindings SET purchase = '1' WHERE purchase_key = 'ios:9'").run();
    expect((await renew(signed(DID))).status).toBe(402);
  });

  // Codex review on #4: only the binding with the latest cached expiry was
  // tried, so a refunded yearly plus an active monthly answered "ended".
  test("any active binding of the did renews, not only the latest-expiring one", async () => {
    sqlite.query("DELETE FROM pro_bindings WHERE did = ?").run(DID);
    sqlite.query("INSERT INTO pro_bindings (purchase_key, did, product, expires_at, bound_at, purchase) VALUES ('ios:100', ?, 'pro.yearly', 9999999999, 0, '100')").run(DID);
    sqlite.query("INSERT INTO pro_bindings (purchase_key, did, product, expires_at, bound_at, purchase) VALUES ('ios:200', ?, 'pro.monthly', 1, 0, '200')").run(DID);
    globalThis.fetch = (async (input: string | URL | Request) => {
      storeCalls += 1;
      const id = String(input).split("/").pop()!;
      const info = { originalTransactionId: id, productId: "gg.solidarity.pro.yearly", bundleId: "kidneyweakx.airmeishi", expiresDate: (Date.now() / 1000 + 20 * 86_400) * 1000 };
      // 100 was refunded (status 5), 200 is active.
      return Response.json({ data: [{ lastTransactions: [{ status: id === "100" ? 5 : 1, signedTransactionInfo: jwsPayload(info) }] }] });
    }) as unknown as typeof fetch;
    const res = await renew(signed(DID));
    expect(res.status).toBe(200);
    expect(storeCalls).toBe(2);
  });

  test("an outage on any binding makes the answer retryable (503), not ended", async () => {
    // The ended binding sorts first (later cached expiry); the one behind it is unreachable.
    sqlite.query("UPDATE pro_bindings SET expires_at = 5, purchase = '1' WHERE purchase_key = 'ios:1'").run();
    sqlite.query("INSERT INTO pro_bindings (purchase_key, did, product, expires_at, bound_at, purchase) VALUES ('ios:300', ?, 'pro.monthly', 1, 0, '300')").run(DID);
    globalThis.fetch = (async (input: string | URL | Request) => {
      const id = String(input).split("/").pop()!;
      if (id === "300") return new Response("down", { status: 500 });
      const info = { originalTransactionId: id, productId: "gg.solidarity.pro.yearly", bundleId: "kidneyweakx.airmeishi", expiresDate: (Date.now() / 1000 + 20 * 86_400) * 1000 };
      return Response.json({ data: [{ lastTransactions: [{ status: 2, signedTransactionInfo: jwsPayload(info) }] }] });
    }) as unknown as typeof fetch;
    expect((await renew(signed(DID))).status).toBe(503);
  });

  test("only the pinned notary key, fresh, may ask", async () => {
    expect((await renew(signed(DID, "88".repeat(32)))).status).toBe(401);
    expect((await renew(signed(DID, NOTARY, Math.floor(Date.now() / 1000) - 301))).status).toBe(401);
    const forged = signed(DID);
    expect((await renew({ ...forged, did: didKeyFromScalar(OTHER) })).status).toBe(401);
    expect((await renew({ did: DID })).status).toBe(400);
    expect(storeCalls).toBe(0);
  });
});

describe("POST /pro/license", () => {
  const realFetch = globalThis.fetch;
  let productId = "gg.solidarity.pro.yearly";

  beforeEach(async () => {
    const key = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
    const pkcs8 = Buffer.from(await crypto.subtle.exportKey("pkcs8", key.privateKey)).toString("base64");
    env = Object.assign(env, {
      LICENSE_SIGNING_KEY: "66".repeat(32),
      ASC_P8_KEY: `-----BEGIN PRIVATE KEY-----\n${pkcs8}\n-----END PRIVATE KEY-----`,
      ASC_KEY_ID: "k",
      ASC_ISSUER_ID: "i",
      IOS_BUNDLE_ID: "kidneyweakx.airmeishi",
    });
    productId = "gg.solidarity.pro.yearly";
    globalThis.fetch = (async () => {
      const info = { originalTransactionId: "77", productId, bundleId: "kidneyweakx.airmeishi", expiresDate: (Date.now() / 1000 + 300 * 86_400) * 1000 };
      const payload = Buffer.from(JSON.stringify(info)).toString("base64url");
      return Response.json({ data: [{ lastTransactions: [{ status: 1, signedTransactionInfo: `e30.${payload}.sig` }] }] });
    }) as unknown as typeof fetch;
  });

  afterEach(() => {
    globalThis.fetch = realFetch;
  });

  const ask = (scalar: string) => {
    const did = didKeyFromScalar(scalar);
    const utf8 = new TextEncoder();
    const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url");
    const header = b64(utf8.encode(JSON.stringify({ alg: "ES256", kid: `${did}#0` })));
    const payload = b64(utf8.encode(JSON.stringify({ did, platform: "ios", purchase: "77", aud: "creds.id/pro/license", iat: Math.floor(Date.now() / 1000) })));
    const sig = p256.sign(sha256(utf8.encode(`${header}.${payload}`)), hexToBytes(scalar), { prehash: false });
    const request = `${header}.${payload}.${b64(sig)}`;
    return proRouter.fetch(new Request("https://creds.id/pro/license", { method: "POST", body: JSON.stringify({ request }) }), env);
  };

  // Audit 2026-12-10 C3: the cooldown read and the upsert were two statements.
  test("a second did can't take a freshly bound purchase; the first did keeps renewing", async () => {
    expect((await ask(SCALAR)).status).toBe(200);
    const second = await ask(OTHER);
    expect(second.status).toBe(409);
    expect(((await second.json()) as { error: string }).error).toBe("rebind_cooldown");
    expect(sqlite.query("SELECT did FROM pro_bindings WHERE purchase_key = 'ios:77'").get()).toEqual({ did: didKeyFromScalar(SCALAR) });
    expect((await ask(SCALAR)).status).toBe(200);
    sqlite.query("UPDATE pro_bindings SET bound_at = 0 WHERE purchase_key = 'ios:77'").run();
    expect((await ask(OTHER)).status).toBe(200);
    expect(sqlite.query("SELECT did FROM pro_bindings WHERE purchase_key = 'ios:77'").get()).toEqual({ did: didKeyFromScalar(OTHER) });
  });

  test("a subscription that isn't the Pro SKU mints nothing", async () => {
    productId = "gg.solidarity.something.else";
    expect((await ask(SCALAR)).status).toBe(402);
  });
});
