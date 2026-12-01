import { describe, expect, it } from "vitest";
import {
  buildAuthenticationOptions,
  buildRegistrationOptions,
  derToP1363Es256,
  generateEs256KeyPair,
  generateWebAuthnChallenge,
  p1363ToDerEs256,
  parseAuthenticatorData,
  toBase64Url,
  verifyClientDataJson,
  verifyRpIdHash,
  verifyWebAuthnAssertion,
} from "./index.ts";

const enc = new TextEncoder();

async function buildMockAuthData(rpId: string, flagsByte: number, signCount: number) {
  const rpIdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(rpId)));
  const buf = new ArrayBuffer(37);
  const out = new Uint8Array(buf);
  out.set(rpIdHash, 0);
  out[32] = flagsByte;
  new DataView(buf).setUint32(33, signCount, false);
  return out;
}

describe("@tower/core WebAuthn / Passkeys helpers", () => {
  it("builds registration & authentication options with random challenges", () => {
    const ch = generateWebAuthnChallenge(32);
    expect(ch.length).toBeGreaterThanOrEqual(40);

    const reg = buildRegistrationOptions({
      rpId: "tower.example",
      rpName: "Cockpit Tower",
      userId: "usr_123",
      userName: "alice@tower.example",
      userDisplayName: "Alice",
      residentKey: "required",
    });
    expect(reg.rp.id).toBe("tower.example");
    expect(reg.authenticatorSelection.requireResidentKey).toBe(true);
    // Advertise ES256 (-7) exclusively to match the P-256 server verifier (never RS256 -257)
    expect(reg.pubKeyCredParams).toEqual([{ type: "public-key", alg: -7 }]);

    const auth = buildAuthenticationOptions({ rpId: "tower.example" });
    expect(auth.rpId).toBe("tower.example");
    expect(auth.allowCredentials).toEqual([]);
  });

  it("verifies clientDataJSON type, challenge, origin, and crossOrigin", () => {
    const challenge = generateWebAuthnChallenge();
    const raw = JSON.stringify({
      type: "webauthn.create",
      challenge,
      origin: "https://tower.example",
      crossOrigin: false,
    });
    const encoded = toBase64Url(enc.encode(raw));

    expect(
      verifyClientDataJson(encoded, {
        type: "webauthn.create",
        challenge,
        origin: "https://tower.example",
      }).valid,
    ).toBe(true);

    expect(
      verifyClientDataJson(encoded, {
        type: "webauthn.get",
        challenge,
        origin: "https://tower.example",
      }).valid,
    ).toBe(false);

    expect(
      verifyClientDataJson(encoded, {
        type: "webauthn.create",
        challenge,
        origin: "https://evil.example",
      }).valid,
    ).toBe(false);

    const crossOriginRaw = JSON.stringify({
      type: "webauthn.get",
      challenge,
      origin: "https://tower.example",
      crossOrigin: true,
    });
    expect(
      verifyClientDataJson(crossOriginRaw, {
        type: "webauthn.get",
        challenge,
        origin: "https://tower.example",
      }).valid,
    ).toBe(false);
  });

  it("parses authenticatorData flags, signCount, attested credential data, and verifies RP-ID hash", async () => {
    const base = await buildMockAuthData("tower.example", 0x45, 7); // UP | UV | AT
    const aaguid = new Uint8Array(16).fill(0xab);
    const credId = enc.encode("cred-id-1");
    const pubKey = new Uint8Array([0xa5, 0x01, 0x02]);
    const full = new Uint8Array(base.length + 16 + 2 + credId.length + pubKey.length);
    full.set(base, 0);
    full.set(aaguid, 37);
    new DataView(full.buffer).setUint16(53, credId.length, false);
    full.set(credId, 55);
    full.set(pubKey, 55 + credId.length);

    const parsed = parseAuthenticatorData(full);
    expect(parsed.flags.up).toBe(true);
    expect(parsed.flags.uv).toBe(true);
    expect(parsed.flags.at).toBe(true);
    expect(parsed.signCount).toBe(7);
    expect(parsed.attestedCredentialData?.credentialId).toEqual(credId);
    expect(await verifyRpIdHash(parsed, "tower.example")).toBe(true);
    expect(await verifyRpIdHash(parsed, "phish.example")).toBe(false);
  });

  it("verifies ES256 WebAuthn assertions (both DER and P1363 signatures) and enforces origin, RP-ID, UV & signCount", async () => {
    const kp = await generateEs256KeyPair();
    const challenge = generateWebAuthnChallenge();
    const origin = "https://tower.example";
    const rpId = "tower.example";

    const clientDataBytes = enc.encode(
      JSON.stringify({ type: "webauthn.get", challenge, origin, crossOrigin: false }),
    );
    const authDataBytes = await buildMockAuthData(rpId, 0x05, 12); // UP | UV, signCount=12

    const clientHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataBytes));
    const signedData = new Uint8Array(authDataBytes.length + clientHash.length);
    signedData.set(authDataBytes, 0);
    signedData.set(clientHash, authDataBytes.length);

    const privateKey = await crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: kp.privateJwk.x, y: kp.privateJwk.y, d: kp.privateJwk.d },
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"],
    );
    const p1363Sig = new Uint8Array(
      await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, signedData),
    );
    const derSig = p1363ToDerEs256(p1363Sig);
    expect(derToP1363Es256(derSig)).toEqual(p1363Sig);

    // Valid DER signature (real browser format)
    const okDer = await verifyWebAuthnAssertion({
      clientDataJSON: toBase64Url(clientDataBytes),
      authenticatorData: toBase64Url(authDataBytes),
      signature: toBase64Url(derSig),
      publicKey: kp.publicJwk,
      expectedChallenge: challenge,
      expectedOrigin: origin,
      expectedRpId: rpId,
      expectedSignCount: 11,
      requireUserVerification: true,
    });
    expect(okDer.valid).toBe(true);
    if (okDer.valid) {
      expect(okDer.newSignCount).toBe(12);
    }

    // Valid P1363 signature
    const okP1363 = await verifyWebAuthnAssertion({
      clientDataJSON: clientDataBytes,
      authenticatorData: authDataBytes,
      signature: p1363Sig,
      publicKey: kp.publicJwk,
      expectedChallenge: challenge,
      expectedOrigin: origin,
      expectedRpId: rpId,
      expectedSignCount: 11,
    });
    expect(okP1363.valid).toBe(true);

    // SignCount rollback / replay rejected
    const replay = await verifyWebAuthnAssertion({
      clientDataJSON: clientDataBytes,
      authenticatorData: authDataBytes,
      signature: derSig,
      publicKey: kp.publicJwk,
      expectedChallenge: challenge,
      expectedOrigin: origin,
      expectedRpId: rpId,
      expectedSignCount: 12,
    });
    expect(replay.valid).toBe(false);

    // Wrong RP ID rejected
    const wrongRp = await verifyWebAuthnAssertion({
      clientDataJSON: clientDataBytes,
      authenticatorData: authDataBytes,
      signature: derSig,
      publicKey: kp.publicJwk,
      expectedChallenge: challenge,
      expectedOrigin: origin,
      expectedRpId: "attacker.example",
    });
    expect(wrongRp.valid).toBe(false);

    // Wrong origin rejected
    const wrongOrigin = await verifyWebAuthnAssertion({
      clientDataJSON: clientDataBytes,
      authenticatorData: authDataBytes,
      signature: derSig,
      publicKey: kp.publicJwk,
      expectedChallenge: challenge,
      expectedOrigin: "https://other.example",
      expectedRpId: rpId,
    });
    expect(wrongOrigin.valid).toBe(false);

    // 64-byte raw P1363 signature whose first byte happens to be 0x30 must not
    // fail DER parsing (must proceed to ECDSA verification)
    const rawStartingWith0x30 = new Uint8Array(64);
    rawStartingWith0x30[0] = 0x30;
    rawStartingWith0x30[1] = 0xff;
    const raw0x30Res = await verifyWebAuthnAssertion({
      clientDataJSON: clientDataBytes,
      authenticatorData: authDataBytes,
      signature: rawStartingWith0x30,
      publicKey: kp.publicJwk,
      expectedChallenge: challenge,
      expectedOrigin: origin,
      expectedRpId: rpId,
      expectedSignCount: 11,
    });
    expect(raw0x30Res.valid).toBe(false);
    if (!raw0x30Res.valid) {
      expect(raw0x30Res.error).toBe("Invalid WebAuthn ES256 assertion signature");
    }
  });
});
