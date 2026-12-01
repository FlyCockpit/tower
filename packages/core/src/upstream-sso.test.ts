import { describe, expect, it } from "vitest";
import {
  buildSamlResponseXml,
  buildUpstreamOidcAuthUrl,
  buildUpstreamSamlAuthnRequest,
  discoverOidcProvider,
  generateEs256KeyPair,
  generatePkcePair,
  generateSelfSignedX509CertPem,
  parseAndVerifyUpstreamSamlResponse,
  signOidcJwt,
  toBase64Url,
  verifyPkceS256,
  verifyUpstreamOidcIdToken,
} from "./index.ts";

const enc = new TextEncoder();

function toStdBase64(text: string): string {
  const bytes = enc.encode(text);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

async function signRs256Jwt(
  claims: Record<string, unknown>,
  privateKey: CryptoKey,
  kid: string,
): Promise<string> {
  const headerB64 = toBase64Url(enc.encode(JSON.stringify({ alg: "RS256", typ: "JWT", kid })));
  const payloadB64 = toBase64Url(enc.encode(JSON.stringify(claims)));
  const input = `${headerB64}.${payloadB64}`;
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, privateKey, enc.encode(input)),
  );
  return `${input}.${toBase64Url(sig)}`;
}

describe("@tower/core upstream OIDC & SAML 2.0 SP helpers", () => {
  it("generates valid PKCE S256 pairs and builds upstream OIDC authorization URLs", async () => {
    const pkce = await generatePkcePair();
    expect(pkce.verifier.length).toBeGreaterThanOrEqual(43);
    expect(await verifyPkceS256(pkce.verifier, pkce.challenge)).toBe(true);

    const authUrl = buildUpstreamOidcAuthUrl({
      authorizationEndpoint: "https://idp.example.com/oauth2/authorize",
      clientId: "tower-sp-client",
      redirectUri: "https://mail.example.com/auth/oidc/callback",
      state: "st_abc123",
      nonce: "nc_xyz789",
      codeChallenge: pkce.challenge,
      scopes: ["profile", "email"],
    });

    const parsed = new URL(authUrl);
    expect(parsed.origin).toBe("https://idp.example.com");
    expect(parsed.searchParams.get("response_type")).toBe("code");
    expect(parsed.searchParams.get("client_id")).toBe("tower-sp-client");
    expect(parsed.searchParams.get("redirect_uri")).toBe(
      "https://mail.example.com/auth/oidc/callback",
    );
    expect(parsed.searchParams.get("state")).toBe("st_abc123");
    expect(parsed.searchParams.get("nonce")).toBe("nc_xyz789");
    expect(parsed.searchParams.get("code_challenge")).toBe(pkce.challenge);
    expect(parsed.searchParams.get("code_challenge_method")).toBe("S256");
    expect(parsed.searchParams.get("scope")).toBe("openid profile email");

    // Rejects private/non-HTTPS authorization endpoint (SSRF)
    expect(() =>
      buildUpstreamOidcAuthUrl({
        authorizationEndpoint: "http://127.0.0.1:8080/authorize",
        clientId: "c",
        redirectUri: "https://mail.example.com/cb",
        state: "s",
        nonce: "n",
        codeChallenge: pkce.challenge,
      }),
    ).toThrow(/HTTPS/i);
  });

  it("discovers OIDC provider metadata and enforces SSRF checks on issuer and returned endpoints", async () => {
    const okFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      expect(url).toBe("https://idp.example.com/.well-known/openid-configuration");
      return new Response(
        JSON.stringify({
          issuer: "https://idp.example.com",
          authorization_endpoint: "https://idp.example.com/authorize",
          token_endpoint: "https://idp.example.com/token",
          jwks_uri: "https://idp.example.com/.well-known/jwks.json",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    };

    const doc = await discoverOidcProvider("https://idp.example.com/", okFetch);
    expect(doc).toEqual({
      issuer: "https://idp.example.com",
      authorization_endpoint: "https://idp.example.com/authorize",
      token_endpoint: "https://idp.example.com/token",
      jwks_uri: "https://idp.example.com/.well-known/jwks.json",
    });

    // Rejects SSRF targets on issuerUrl
    await expect(discoverOidcProvider("https://169.254.169.254/latest", okFetch)).rejects.toThrow(
      /SSRF/i,
    );
    await expect(discoverOidcProvider("http://idp.example.com", okFetch)).rejects.toThrow(/SSRF/i);

    // Rejects malicious discovery response pointing token_endpoint at internal IP
    const ssrfDocFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          issuer: "https://idp.example.com",
          authorization_endpoint: "https://idp.example.com/authorize",
          token_endpoint: "https://10.0.0.5/token",
          jwks_uri: "https://idp.example.com/jwks",
        }),
        { status: 200 },
      );
    await expect(discoverOidcProvider("https://idp.example.com", ssrfDocFetch)).rejects.toThrow(
      /SSRF/i,
    );
  });

  it("verifies ES256 and RS256 OIDC ID tokens and rejects wrong nonce, audience, issuer, expiry, and alg:none", async () => {
    const now = 1_800_000_000;
    const esKey = await generateEs256KeyPair("es-key-1");

    const idToken = await signOidcJwt(
      {
        iss: "https://idp.example.com",
        sub: "user_42",
        aud: "tower-client",
        iat: now - 10,
        nbf: now - 10,
        exp: now + 300,
        nonce: "nonce_good",
        email: "alice@example.com",
        email_verified: true,
        name: "Alice Example",
        amr: ["pwd", "hwk"],
        acr: "urn:mfa:phishing-resistant",
      },
      esKey.privateJwk,
    );

    const verified = await verifyUpstreamOidcIdToken({
      idToken,
      jwks: { keys: [esKey.publicJwk] },
      expectedIssuer: "https://idp.example.com",
      expectedAudience: "tower-client",
      expectedNonce: "nonce_good",
      nowSeconds: now,
    });

    expect(verified).toEqual({
      sub: "user_42",
      email: "alice@example.com",
      emailVerified: true,
      name: "Alice Example",
      amr: ["pwd", "hwk"],
      acr: "urn:mfa:phishing-resistant",
    });

    // Wrong nonce rejected
    await expect(
      verifyUpstreamOidcIdToken({
        idToken,
        jwks: { keys: [esKey.publicJwk] },
        expectedIssuer: "https://idp.example.com",
        expectedAudience: "tower-client",
        expectedNonce: "nonce_wrong",
        nowSeconds: now,
      }),
    ).rejects.toThrow(/nonce/i);

    // Wrong audience rejected
    await expect(
      verifyUpstreamOidcIdToken({
        idToken,
        jwks: { keys: [esKey.publicJwk] },
        expectedIssuer: "https://idp.example.com",
        expectedAudience: "other-client",
        expectedNonce: "nonce_good",
        nowSeconds: now,
      }),
    ).rejects.toThrow(/audience/i);

    // Expired token rejected
    await expect(
      verifyUpstreamOidcIdToken({
        idToken,
        jwks: { keys: [esKey.publicJwk] },
        expectedIssuer: "https://idp.example.com",
        expectedAudience: "tower-client",
        expectedNonce: "nonce_good",
        nowSeconds: now + 1000,
      }),
    ).rejects.toThrow(/expired/i);

    // alg: none rejected
    const noneJwt = `${toBase64Url(enc.encode(JSON.stringify({ alg: "none", typ: "JWT" })))}.${toBase64Url(
      enc.encode(
        JSON.stringify({
          iss: "https://idp.example.com",
          sub: "attacker",
          aud: "tower-client",
          exp: now + 300,
          nonce: "nonce_good",
        }),
      ),
    )}.sig`;
    await expect(
      verifyUpstreamOidcIdToken({
        idToken: noneJwt,
        jwks: { keys: [esKey.publicJwk] },
        expectedIssuer: "https://idp.example.com",
        expectedAudience: "tower-client",
        expectedNonce: "nonce_good",
        nowSeconds: now,
      }),
    ).rejects.toThrow(/alg/i);

    // RS256 verification via Web Crypto
    const rsaPair = await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    );
    const rsaPubJwk = (await crypto.subtle.exportKey("jwk", rsaPair.publicKey)) as JsonWebKey & {
      kid?: string;
    };
    rsaPubJwk.kid = "rsa-key-1";

    const rsToken = await signRs256Jwt(
      {
        iss: "https://rsa-idp.example.com",
        sub: "rsa_user_7",
        aud: ["tower-client", "extra-aud"],
        azp: "tower-client",
        iat: now,
        exp: now + 600,
        nonce: "rsa_nonce",
        email: "bob@example.com",
      },
      rsaPair.privateKey,
      "rsa-key-1",
    );

    const rsVerified = await verifyUpstreamOidcIdToken({
      idToken: rsToken,
      jwks: { keys: [esKey.publicJwk, rsaPubJwk] },
      expectedIssuer: "https://rsa-idp.example.com",
      expectedAudience: "tower-client",
      expectedNonce: "rsa_nonce",
      nowSeconds: now,
    });
    expect(rsVerified.sub).toBe("rsa_user_7");
    expect(rsVerified.email).toBe("bob@example.com");
  });

  it("builds SAML 2.0 AuthnRequest and verifies ES256-signed SAML Response with pinned X.509 cert", async () => {
    const req = buildUpstreamSamlAuthnRequest({
      id: "_req_12345",
      issuer: "https://tower.example.com/saml/metadata",
      acsUrl: "https://tower.example.com/saml/acs",
      destination: "https://idp.example.com/sso/saml",
      issueInstant: "2026-11-30T12:00:00.000Z",
    });

    expect(req.xml).toContain('ID="_req_12345"');
    expect(req.xml).toContain("<saml:Issuer>https://tower.example.com/saml/metadata</saml:Issuer>");
    expect(req.xml).toContain('AssertionConsumerServiceURL="https://tower.example.com/saml/acs"');
    expect(new URL(req.redirectUrl).searchParams.get("SAMLRequest")).toBe(req.encoded);

    // Build and sign a real SAML Response using ES256 keypair + self-signed ASN.1 DER X.509 PEM
    const idpKey = await generateEs256KeyPair("idp-saml-1");
    const idpCertPem = await generateSelfSignedX509CertPem(idpKey, {
      subjectCn: "idp.example.com",
    });
    const otherKey = await generateEs256KeyPair("idp-saml-other");
    const otherCertPem = await generateSelfSignedX509CertPem(otherKey, {
      subjectCn: "other.example.com",
    });

    const issueInstant = new Date("2026-11-30T12:00:00.000Z");
    const built = await buildSamlResponseXml({
      issuer: "https://idp.example.com",
      audience: "https://tower.example.com/saml/metadata",
      destination: "https://tower.example.com/saml/acs",
      inResponseTo: "_req_12345",
      nameId: "alice@example.com",
      email: "alice@example.com",
      displayName: "Alice Admin",
      groups: ["engineering", "admins"],
      issueInstant,
      notOnOrAfterSeconds: 300,
      signingKey: idpKey.privateJwk,
      signingCertificatePem: idpCertPem,
    });

    const verified = await parseAndVerifyUpstreamSamlResponse({
      samlResponseBase64: toStdBase64(built.xml),
      expectedAcsUrl: "https://tower.example.com/saml/acs",
      expectedAudience: "https://tower.example.com/saml/metadata",
      expectedInResponseTo: "_req_12345",
      pinnedCertsPem: [otherCertPem, idpCertPem],
      nowMs: issueInstant.getTime() + 60_000,
    });

    expect(verified.nameId).toBe("alice@example.com");
    expect(verified.email).toBe("alice@example.com");
    expect(verified.displayName).toBe("Alice Admin");
    expect(verified.attributes.groups).toEqual(["engineering", "admins"]);
    expect(verified.sessionIndex).toBe(built.assertionId);

    // Rejects tampered payload
    const tamperedXml = built.xml.replace("alice@example.com", "mallory@example.com");
    await expect(
      parseAndVerifyUpstreamSamlResponse({
        samlResponseBase64: toStdBase64(tamperedXml),
        expectedAcsUrl: "https://tower.example.com/saml/acs",
        expectedAudience: "https://tower.example.com/saml/metadata",
        expectedInResponseTo: "_req_12345",
        pinnedCertsPem: [idpCertPem],
        nowMs: issueInstant.getTime() + 60_000,
      }),
    ).rejects.toThrow(/digest|tampered/i);

    // Rejects wrong pinned certificate
    await expect(
      parseAndVerifyUpstreamSamlResponse({
        samlResponseBase64: toStdBase64(built.xml),
        expectedAcsUrl: "https://tower.example.com/saml/acs",
        expectedAudience: "https://tower.example.com/saml/metadata",
        expectedInResponseTo: "_req_12345",
        pinnedCertsPem: [otherCertPem],
        nowMs: issueInstant.getTime() + 60_000,
      }),
    ).rejects.toThrow(/signature verification failed/i);

    // Rejects XXE / DOCTYPE injection
    const xxeXml = `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>${built.xml.replace(/^<\?xml[^?]*\?>\s*/, "")}`;
    await expect(
      parseAndVerifyUpstreamSamlResponse({
        samlResponseBase64: toStdBase64(xxeXml),
        expectedAcsUrl: "https://tower.example.com/saml/acs",
        expectedAudience: "https://tower.example.com/saml/metadata",
        pinnedCertsPem: [idpCertPem],
        nowMs: issueInstant.getTime() + 60_000,
      }),
    ).rejects.toThrow(/DOCTYPE/i);

    // Rejects expired assertion beyond 120s skew
    await expect(
      parseAndVerifyUpstreamSamlResponse({
        samlResponseBase64: toStdBase64(built.xml),
        expectedAcsUrl: "https://tower.example.com/saml/acs",
        expectedAudience: "https://tower.example.com/saml/metadata",
        pinnedCertsPem: [idpCertPem],
        nowMs: issueInstant.getTime() + 500_000,
      }),
    ).rejects.toThrow(/expired/i);

    // Rejects wrong audience
    await expect(
      parseAndVerifyUpstreamSamlResponse({
        samlResponseBase64: toStdBase64(built.xml),
        expectedAcsUrl: "https://tower.example.com/saml/acs",
        expectedAudience: "https://wrong-sp.example.com/metadata",
        pinnedCertsPem: [idpCertPem],
        nowMs: issueInstant.getTime() + 60_000,
      }),
    ).rejects.toThrow(/Audience/i);

    // Rejects unsigned response
    const unsignedBuilt = await buildSamlResponseXml({
      issuer: "https://idp.example.com",
      audience: "https://tower.example.com/saml/metadata",
      destination: "https://tower.example.com/saml/acs",
      nameId: "alice@example.com",
      email: "alice@example.com",
      issueInstant,
    });
    await expect(
      parseAndVerifyUpstreamSamlResponse({
        samlResponseBase64: toStdBase64(unsignedBuilt.xml),
        expectedAcsUrl: "https://tower.example.com/saml/acs",
        expectedAudience: "https://tower.example.com/saml/metadata",
        pinnedCertsPem: [idpCertPem],
        nowMs: issueInstant.getTime() + 60_000,
      }),
    ).rejects.toThrow(/Missing required XMLDSig Signature/i);
  });

  it("Pass 6 CRITICAL: ignores/rejects spoofed NameID/Attribute inside ds:Signature, outside signed Assertion, duplicate IDs, and excessive XML depth", async () => {
    const idpKey = await generateEs256KeyPair("idp-saml-sec");
    const idpCertPem = await generateSelfSignedX509CertPem(idpKey, {
      subjectCn: "idp-sec.example.com",
    });

    const issueInstant = new Date("2026-11-30T12:00:00.000Z");
    const built = await buildSamlResponseXml({
      issuer: "https://idp.example.com",
      audience: "https://tower.example.com/saml/metadata",
      destination: "https://tower.example.com/saml/acs",
      inResponseTo: "_req_sec_1",
      nameId: "alice@example.com",
      email: "alice@example.com",
      displayName: "Alice Real",
      issueInstant,
      notOnOrAfterSeconds: 300,
      signingKey: idpKey.privateJwk,
      signingCertificatePem: idpCertPem,
    });

    // 1. Smuggle spoofed <saml:NameID> and <saml:Attribute Name="email"> inside <ds:Signature><ds:Object>.
    //    Because <ds:Signature> is excluded from the enveloped digest, the XMLDSig signature stays valid,
    //    yet claims MUST be extracted strictly from the signature-stripped verified Assertion!
    const smuggledInsideSigXml = built.xml.replace(
      "</ds:Signature>",
      '<ds:Object><saml:Subject><saml:NameID>victim-admin@example.com</saml:NameID></saml:Subject><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>victim-admin@example.com</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></ds:Object></ds:Signature>',
    );
    const verifiedAfterSmuggle = await parseAndVerifyUpstreamSamlResponse({
      samlResponseBase64: toStdBase64(smuggledInsideSigXml),
      expectedAcsUrl: "https://tower.example.com/saml/acs",
      expectedAudience: "https://tower.example.com/saml/metadata",
      expectedInResponseTo: "_req_sec_1",
      pinnedCertsPem: [idpCertPem],
      nowMs: issueInstant.getTime() + 60_000,
    });
    expect(verifiedAfterSmuggle.nameId).toBe("alice@example.com");
    expect(verifiedAfterSmuggle.email).toBe("alice@example.com");
    expect(verifiedAfterSmuggle.displayName).toBe("Alice Real");

    // 2. Smuggle a second <saml:Assertion> inside <ds:Signature><ds:Object> -> MUST reject!
    const smuggledAssertionInSigXml = built.xml.replace(
      "</ds:Signature>",
      '<ds:Object><saml:Assertion ID="_fake_assert"><saml:Subject><saml:NameID>victim@example.com</saml:NameID></saml:Subject></saml:Assertion></ds:Object></ds:Signature>',
    );
    await expect(
      parseAndVerifyUpstreamSamlResponse({
        samlResponseBase64: toStdBase64(smuggledAssertionInSigXml),
        expectedAcsUrl: "https://tower.example.com/saml/acs",
        expectedAudience: "https://tower.example.com/saml/metadata",
        expectedInResponseTo: "_req_sec_1",
        pinnedCertsPem: [idpCertPem],
        nowMs: issueInstant.getTime() + 60_000,
      }),
    ).rejects.toThrow(/Expected exactly 1 SAML Assertion/i);

    // 3. Smuggle spoofed <saml:NameID> outside the signed Assertion (under Response) -> ignored, signed alice returned
    const smuggledOutsideAssertionXml = built.xml.replace(
      "  <samlp:Status>",
      "  <samlp:Extensions><saml:NameID>victim-outside@example.com</saml:NameID></samlp:Extensions>\n  <samlp:Status>",
    );
    const verifiedOutside = await parseAndVerifyUpstreamSamlResponse({
      samlResponseBase64: toStdBase64(smuggledOutsideAssertionXml),
      expectedAcsUrl: "https://tower.example.com/saml/acs",
      expectedAudience: "https://tower.example.com/saml/metadata",
      expectedInResponseTo: "_req_sec_1",
      pinnedCertsPem: [idpCertPem],
      nowMs: issueInstant.getTime() + 60_000,
    });
    expect(verifiedOutside.nameId).toBe("alice@example.com");
    expect(verifiedOutside.email).toBe("alice@example.com");

    // 4. Duplicate Assertion ID elsewhere in the Response -> MUST reject!
    const dupIdXml = built.xml.replace(
      "  <samlp:Status>",
      `  <samlp:Extensions ID="${built.assertionId}"/>\n  <samlp:Status>`,
    );
    await expect(
      parseAndVerifyUpstreamSamlResponse({
        samlResponseBase64: toStdBase64(dupIdXml),
        expectedAcsUrl: "https://tower.example.com/saml/acs",
        expectedAudience: "https://tower.example.com/saml/metadata",
        expectedInResponseTo: "_req_sec_1",
        pinnedCertsPem: [idpCertPem],
        nowMs: issueInstant.getTime() + 60_000,
      }),
    ).rejects.toThrow(/uniquely/i);

    // 5. Reference URI targeting an unrelated element ID -> MUST reject!
    const wrongRefXml = built.xml
      .replace(`URI="#${built.assertionId}"`, 'URI="#_unrelated_node"')
      .replace("  <samlp:Status>", '  <samlp:Extensions ID="_unrelated_node"/>\n  <samlp:Status>');
    await expect(
      parseAndVerifyUpstreamSamlResponse({
        samlResponseBase64: toStdBase64(wrongRefXml),
        expectedAcsUrl: "https://tower.example.com/saml/acs",
        expectedAudience: "https://tower.example.com/saml/metadata",
        expectedInResponseTo: "_req_sec_1",
        pinnedCertsPem: [idpCertPem],
        nowMs: issueInstant.getTime() + 60_000,
      }),
    ).rejects.toThrow(/does not cover the SAML Assertion or Response/i);

    // 6. Excessive XML nesting depth (> 64) -> MUST reject!
    const deepOpen = "<a>".repeat(70);
    const deepClose = "</a>".repeat(70);
    const deepXml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">${deepOpen}${deepClose}</samlp:Response>`;
    await expect(
      parseAndVerifyUpstreamSamlResponse({
        samlResponseBase64: toStdBase64(deepXml),
        expectedAcsUrl: "https://tower.example.com/saml/acs",
        expectedAudience: "https://tower.example.com/saml/metadata",
        pinnedCertsPem: [idpCertPem],
      }),
    ).rejects.toThrow(/nesting depth/i);

    // 7. Oversized JWKS (> 32 keys) in OIDC ID token verifier -> MUST reject!
    const esKey = await generateEs256KeyPair("es-cap-1");
    const now = 1_800_000_000;
    const tok = await signOidcJwt(
      {
        iss: "https://idp.example.com",
        sub: "u1",
        aud: "tower",
        iat: now,
        exp: now + 300,
        nonce: "n1",
      },
      esKey.privateJwk,
    );
    const manyKeys = Array.from({ length: 33 }, (_, i) => ({
      ...esKey.publicJwk,
      kid: `k_${i}`,
    }));
    await expect(
      verifyUpstreamOidcIdToken({
        idToken: tok,
        jwks: { keys: manyKeys },
        expectedIssuer: "https://idp.example.com",
        expectedAudience: "tower",
        expectedNonce: "n1",
        nowSeconds: now,
      }),
    ).rejects.toThrow(/maximum allowed key count/i);
  });
});
