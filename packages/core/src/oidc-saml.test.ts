import { describe, expect, it } from "vitest";
import {
  assertSafeSamlXml,
  buildJwks,
  buildSamlIdpMetadataXml,
  buildSamlResponseXml,
  canonicalizeXmlExclusive,
  computePkceS256Challenge,
  exportPublicJwk,
  extractSpkiFromX509Pem,
  extractX509CertificateBase64,
  generateEs256KeyPair,
  generateSelfSignedX509CertPem,
  parseSamlAuthnRequest,
  SamlXmlError,
  signOidcJwt,
  verifyOidcJwt,
  verifyPkceS256,
  verifySamlResponseSignature,
} from "./index.ts";

function containsSubsequence(haystack: Uint8Array, needle: readonly number[]): boolean {
  outer: for (let i = 0; i <= haystack.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

describe("@tower/core OIDC & SAML 2.0 IdP helpers", () => {
  it("generates ES256 keypairs, exports public JWKS without private scalar, and signs/verifies OIDC JWTs", async () => {
    const kp = await generateEs256KeyPair("key-2026-11");
    const pub = exportPublicJwk(kp.privateJwk);
    expect(pub.kid).toBe("key-2026-11");
    expect(pub.alg).toBe("ES256");
    expect(pub.use).toBe("sig");
    expect("d" in pub).toBe(false);

    const jwks = buildJwks([kp.privateJwk]);
    expect(jwks.keys).toHaveLength(1);
    expect(jwks.keys[0]?.kid).toBe("key-2026-11");

    const now = 1_795_900_000;
    const idToken = await signOidcJwt(
      {
        iss: "https://id.tower.example",
        sub: "usr_42",
        aud: "client_web",
        iat: now,
        exp: now + 3600,
        nonce: "n-12345",
        amr: ["pwd", "hwk"],
        acr: "urn:tower:acr:phishing-resistant",
        groups: ["engineering", "admins"],
      },
      kp.privateJwk,
    );

    const ok = await verifyOidcJwt(idToken, jwks, {
      issuer: "https://id.tower.example",
      audience: "client_web",
      nonce: "n-12345",
      nowSeconds: now + 10,
    });
    expect(ok.valid).toBe(true);
    if (ok.valid) {
      expect(ok.payload.sub).toBe("usr_42");
      expect(ok.payload.amr).toEqual(["pwd", "hwk"]);
      expect(ok.payload.groups).toEqual(["engineering", "admins"]);
    }

    // Expired token fails
    const expired = await verifyOidcJwt(idToken, jwks, {
      issuer: "https://id.tower.example",
      audience: "client_web",
      nowSeconds: now + 4000,
    });
    expect(expired.valid).toBe(false);

    // Nonce mismatch fails
    const badNonce = await verifyOidcJwt(idToken, jwks, {
      issuer: "https://id.tower.example",
      audience: "client_web",
      nonce: "wrong-nonce",
      nowSeconds: now + 10,
    });
    expect(badNonce.valid).toBe(false);

    // Tampered payload fails
    const parts = idToken.split(".");
    const tamperedPayload = btoa(JSON.stringify({ iss: "https://id.tower.example", sub: "admin" }))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
    const tampered = await verifyOidcJwt(`${parts[0]}.${tamperedPayload}.${parts[2]}`, jwks, {
      nowSeconds: now + 10,
    });
    expect(tampered.valid).toBe(false);

    // alg: none attack rejected
    const noneHeader = btoa(JSON.stringify({ alg: "none", typ: "JWT" }))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
    const noneToken = `${noneHeader}.${parts[1]}.sig`;
    const algNone = await verifyOidcJwt(noneToken, jwks, { nowSeconds: now + 10 });
    expect(algNone.valid).toBe(false);
  });

  it("verifies PKCE S256 challenges and rejects mismatches or invalid verifiers", async () => {
    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk_valid_verifier_01";
    const challenge = await computePkceS256Challenge(verifier);
    expect(await verifyPkceS256(verifier, challenge)).toBe(true);
    expect(await verifyPkceS256(`${verifier}x`, challenge)).toBe(false);
    expect(await verifyPkceS256("too-short", challenge)).toBe(false);
  });

  it("rejects XXE, DOCTYPE, ENTITY, CDATA, and XML comments in SAML payloads", () => {
    expect(() =>
      assertSafeSamlXml(
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><AuthnRequest/>',
      ),
    ).toThrowError(SamlXmlError);
    expect(() => assertSafeSamlXml("<!ENTITY x 'y'><AuthnRequest/>")).toThrowError(SamlXmlError);
    expect(() => assertSafeSamlXml("<AuthnRequest><![CDATA[hi]]></AuthnRequest>")).toThrowError(
      SamlXmlError,
    );
    expect(() => assertSafeSamlXml("<AuthnRequest><!-- comment --></AuthnRequest>")).toThrowError(
      SamlXmlError,
    );
    expect(() => assertSafeSamlXml("<AuthnRequest>&customEntity;</AuthnRequest>")).toThrowError(
      SamlXmlError,
    );
  });

  it("parses valid SAML 2.0 AuthnRequest and builds Metadata XML + ES256-signed SAML Response", async () => {
    const authnReqXml = `<?xml version="1.0" encoding="UTF-8"?>
<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
  xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
  ID="_req_9911"
  Version="2.0"
  IssueInstant="2026-11-28T20:00:00Z"
  Destination="https://id.tower.example/saml/sso"
  AssertionConsumerServiceURL="https://sp.example.com/saml/acs"
  ForceAuthn="true">
  <saml:Issuer>https://sp.example.com/metadata</saml:Issuer>
</samlp:AuthnRequest>`;

    const parsed = parseSamlAuthnRequest(authnReqXml);
    expect(parsed.id).toBe("_req_9911");
    expect(parsed.issuer).toBe("https://sp.example.com/metadata");
    expect(parsed.assertionConsumerServiceUrl).toBe("https://sp.example.com/saml/acs");
    expect(parsed.forceAuthn).toBe(true);

    // Non-HTTPS ACS URL rejected
    expect(() =>
      parseSamlAuthnRequest(
        '<samlp:AuthnRequest ID="_1" AssertionConsumerServiceURL="http://evil.example/acs"><saml:Issuer>sp</saml:Issuer></samlp:AuthnRequest>',
      ),
    ).toThrowError(SamlXmlError);

    const kp1 = await generateEs256KeyPair("saml-k1");
    const kp2 = await generateEs256KeyPair("saml-k2");
    const cert1Pem = await generateSelfSignedX509CertPem(kp1, {
      subjectCn: "id.tower.example",
      validDays: 365,
      serialHex: "01a2b3c4d5e6f708",
    });
    const cert2Pem = await generateSelfSignedX509CertPem(kp2, {
      subjectCn: "id.tower.example",
      validDays: 365,
    });
    const cert1B64 = extractX509CertificateBase64(cert1Pem);
    const cert2B64 = extractX509CertificateBase64(cert2Pem);

    const metadata = buildSamlIdpMetadataXml({
      entityId: "https://id.tower.example/saml/metadata",
      ssoRedirectUrl: "https://id.tower.example/saml/sso",
      ssoPostUrl: "https://id.tower.example/saml/sso",
      sloUrl: "https://id.tower.example/saml/slo",
      signingCertificatesBase64: [cert1Pem, cert2B64],
    });
    expect(metadata).toContain('entityID="https://id.tower.example/saml/metadata"');
    expect(metadata).toContain(`<ds:X509Certificate>${cert1B64}</ds:X509Certificate>`);
    expect(metadata).toContain(`<ds:X509Certificate>${cert2B64}</ds:X509Certificate>`);
    expect(metadata).not.toContain("BEGIN CERTIFICATE");

    // Base64-encoded JWK JSON MUST be rejected in SAML metadata <ds:X509Certificate>
    const bogusJwkB64 = btoa(JSON.stringify(kp1.publicJwk));
    expect(() =>
      buildSamlIdpMetadataXml({
        entityId: "https://id.tower.example/saml/metadata",
        ssoRedirectUrl: "https://id.tower.example/saml/sso",
        ssoPostUrl: "https://id.tower.example/saml/sso",
        signingCertificatesBase64: [bogusJwkB64],
      }),
    ).toThrowError(SamlXmlError);

    const built = await buildSamlResponseXml({
      issuer: "https://id.tower.example/saml/metadata",
      audience: "https://sp.example.com/metadata",
      destination: "https://sp.example.com/saml/acs",
      inResponseTo: parsed.id,
      nameId: "alice@tower.example",
      authnContextClassRef: "urn:oasis:names:tc:SAML:2.0:ac:classes:FIDO2",
      email: "alice@tower.example",
      displayName: "Alice & Bob <Team>",
      groups: ["engineering", "security"],
      signingKey: kp1.privateJwk,
      signingCertificatePem: cert1Pem,
    });

    expect(built.xml).toContain("<saml:NameID");
    expect(built.xml).toContain("Alice &amp; Bob &lt;Team&gt;");
    expect(built.xml).toContain("<saml:AttributeValue>engineering</saml:AttributeValue>");
    expect(built.xml).toContain(`<ds:X509Certificate>${cert1B64}</ds:X509Certificate>`);
    expect(built.signatureBase64).not.toBeNull();
    expect(await verifySamlResponseSignature(built.xml, kp1.publicJwk)).toBe(true);

    // Equivalent XML with reordered attributes & expanded self-closing tags still verifies via exc-c14n!
    const reorderedXml = built.xml
      .replace(
        /<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2\.0:assertion" ID="([^"]+)" Version="2\.0" IssueInstant="([^"]+)">/,
        '<saml:Assertion IssueInstant="$2" Version=\'2.0\' ID="$1" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">',
      )
      .replace(
        /<saml:SubjectConfirmationData ([^>]+)\/>/,
        "<saml:SubjectConfirmationData $1></saml:SubjectConfirmationData>",
      );
    expect(reorderedXml).not.toBe(built.xml);
    expect(await verifySamlResponseSignature(reorderedXml, kp1.publicJwk)).toBe(true);

    // Tampering with assertion invalidates signature
    const tampered = built.xml.replace("engineering", "superadmins");
    expect(await verifySamlResponseSignature(tampered, kp1.publicJwk)).toBe(false);
  });

  it("generates valid ASN.1 DER X.509 v3 P-256 certificates (not JWK) with importable SPKI (SEC-15)", async () => {
    const kp = await generateEs256KeyPair("x509-test");
    const pem = await generateSelfSignedX509CertPem(kp, {
      subjectCn: "idp.tower.test",
      validDays: 90,
      serialHex: "deadbeef1234",
    });

    expect(pem.startsWith("-----BEGIN CERTIFICATE-----\n")).toBe(true);
    expect(pem.endsWith("\n-----END CERTIFICATE-----")).toBe(true);

    const b64 = extractX509CertificateBase64(pem);
    const bin = atob(b64);
    const der = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) der[i] = bin.charCodeAt(i);

    // Outer ASN.1 DER SEQUENCE tag (0x30), NOT JSON '{' (0x7b)
    expect(der[0]).toBe(0x30);
    expect(() => JSON.parse(bin)).toThrow();

    // Contains OIDs: id-ecPublicKey (1.2.840.10045.2.1), prime256v1 (1.2.840.10045.3.1.7), ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
    expect(containsSubsequence(der, [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01])).toBe(
      true,
    );
    expect(
      containsSubsequence(der, [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
    ).toBe(true);
    expect(
      containsSubsequence(der, [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
    ).toBe(true);

    // Contains UTF-8 encoded subject CN
    const cnBytes = Array.from(new TextEncoder().encode("idp.tower.test"));
    expect(containsSubsequence(der, cnBytes)).toBe(true);

    // Extracted SPKI imports cleanly into Web Crypto ECDSA P-256!
    const spki = extractSpkiFromX509Pem(pem);
    const importedPub = await crypto.subtle.importKey(
      "spki",
      spki,
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["verify"],
    );
    const exportedJwk = await crypto.subtle.exportKey("jwk", importedPub);
    expect(exportedJwk.x).toBe(kp.publicJwk.x);
    expect(exportedJwk.y).toBe(kp.publicJwk.y);
  });

  it("canonicalizes XML deterministically with Exclusive C14N (SEC-15)", () => {
    const variantA = [
      '<?xml version="1.0" encoding="UTF-8"?>\r\n',
      "<!-- leading comment -->\r\n",
      '<ds:SignedInfo xmlns:unused="urn:unused" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" b="2" a=\'1\'>',
      '<ds:Reference URI="#_1" Type="urn:t"/>',
      "<ds:DigestValue>a &amp; b &lt; c &gt; d</ds:DigestValue>",
      "</ds:SignedInfo>",
    ].join("");

    const variantB = [
      '<ds:SignedInfo a="1" xmlns:ds=\'http://www.w3.org/2000/09/xmldsig#\' b="2">',
      '<!-- inner comment --><ds:Reference Type="urn:t" URI="#_1"></ds:Reference>',
      "<ds:DigestValue>a &amp; b &lt; c &gt; d</ds:DigestValue>",
      "</ds:SignedInfo>",
    ].join("");

    const c14nA = canonicalizeXmlExclusive(variantA);
    const c14nB = canonicalizeXmlExclusive(variantB);
    expect(c14nA).toBe(c14nB);
    // Unused namespace excluded, namespaces sorted before attributes, attributes sorted, self-closing expanded
    expect(c14nA).toBe(
      '<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#" a="1" b="2">' +
        '<ds:Reference Type="urn:t" URI="#_1"></ds:Reference>' +
        "<ds:DigestValue>a &amp; b &lt; c &gt; d</ds:DigestValue>" +
        "</ds:SignedInfo>",
    );

    // Namespace-qualified attributes sorted by (namespaceUri, localName) and control chars escaped
    const nsSorted = canonicalizeXmlExclusive(
      '<root xmlns:b="urn:z" xmlns:a="urn:a" b:k="1" a:k="2" plain="line1&#xA;tab&#x9;cr&#xD;&quot;"/>',
    );
    expect(nsSorted).toBe(
      '<root xmlns:a="urn:a" xmlns:b="urn:z" plain="line1&#xA;tab&#x9;cr&#xD;&quot;" a:k="2" b:k="1"></root>',
    );
  });

  it("inserts <ds:Signature> adjacent to </saml:Issuer> so pure W3C Enveloped Signature excision matches SHA-256 DigestValue byte-for-byte (SEC-15)", async () => {
    const kp = await generateEs256KeyPair("saml-enveloped-ws");
    const fixedInstant = new Date("2026-11-28T20:00:00.000Z");

    const signed = await buildSamlResponseXml({
      issuer: "https://id.tower.example/saml/metadata",
      audience: "https://sp.example.com/metadata",
      destination: "https://sp.example.com/saml/acs",
      inResponseTo: "_req_ws_test",
      nameId: "bob@tower.example",
      email: "bob@tower.example",
      displayName: "Bob",
      groups: ["ops"],
      issueInstant: fixedInstant,
      signingKey: kp.privateJwk,
    });

    // Directly adjacent to </saml:Issuer> with zero injected whitespace/newlines
    expect(signed.xml).toContain(
      '</saml:Issuer><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">',
    );

    // Independent W3C Enveloped Signature Transform: excise ONLY <ds:Signature>...</ds:Signature>
    const assertionMatch = /<saml:Assertion\b[\s\S]*?<\/saml:Assertion>/.exec(signed.xml);
    expect(assertionMatch).not.toBeNull();
    const assertionWithSig = assertionMatch?.[0] ?? "";
    const exactSigMatch = /<ds:Signature\b[\s\S]*?<\/ds:Signature>/.exec(assertionWithSig);
    expect(exactSigMatch).not.toBeNull();

    const purelyExcisedAssertion = assertionWithSig.replace(exactSigMatch?.[0] ?? "", "");
    const canonicalExcised = canonicalizeXmlExclusive(purelyExcisedAssertion);

    // Compare SHA-256 digest of purely excised canonical XML against <ds:DigestValue>
    const digestBytes = new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonicalExcised)),
    );
    let bin = "";
    for (let i = 0; i < digestBytes.length; i++) bin += String.fromCharCode(digestBytes[i] ?? 0);
    const computedDigestB64 = btoa(bin);
    expect(computedDigestB64).toBe(signed.digestBase64);

    // Compare byte-for-byte against an unsigned Assertion built with identical attributes (normalizing ID)
    const unsigned = await buildSamlResponseXml({
      issuer: "https://id.tower.example/saml/metadata",
      audience: "https://sp.example.com/metadata",
      destination: "https://sp.example.com/saml/acs",
      inResponseTo: "_req_ws_test",
      nameId: "bob@tower.example",
      email: "bob@tower.example",
      displayName: "Bob",
      groups: ["ops"],
      issueInstant: fixedInstant,
    });
    const unsignedAssertion =
      /<saml:Assertion\b[\s\S]*?<\/saml:Assertion>/.exec(unsigned.xml)?.[0] ?? "";
    const normalizedUnsigned = unsignedAssertion.replaceAll(
      unsigned.assertionId,
      signed.assertionId,
    );
    expect(canonicalExcised).toBe(canonicalizeXmlExclusive(normalizedUnsigned));

    // Verifier must NOT silently strip surrounding whitespace around <ds:Signature>
    const whitespaceInjected = signed.xml.replace(
      "</saml:Issuer><ds:Signature",
      "</saml:Issuer>\n    <ds:Signature",
    );
    expect(await verifySamlResponseSignature(whitespaceInjected, kp.publicJwk)).toBe(false);
  });
});
