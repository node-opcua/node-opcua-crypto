// ---------------------------------------------------------------------------------------------------------------------
// node-opcua-crypto
// ---------------------------------------------------------------------------------------------------------------------
// Copyright (c) 2014-2022 - Etienne Rossignon - etienne.rossignon (at) gadz.org
// Copyright (c) 2022-2026 - Sterfive.com
// ---------------------------------------------------------------------------------------------------------------------
//
// This  project is licensed under the terms of the MIT license.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
// documentation files (the "Software"), to deal in the Software without restriction, including without limitation the
// rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to
// permit persons to whom the Software is furnished to do so,  subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all copies or substantial portions of the
// Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
// WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
// COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
// OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
// ---------------------------------------------------------------------------------------------------------------------
import * as nodeCrypto from "node:crypto";
import { createVerify } from "node:crypto";
import type { PublicKeyType } from "@peculiar/x509";
import { CertificatePurpose } from "../common.js";
import { toPem } from "../crypto_utils.js";
import { ensurePemTrailingNewline, getCrypto, hasOpenSSL, x509 } from "./_crypto.js";
import { getAttributes } from "./_get_attributes.js";
import { type CertificateKeyType, isEcdsaCurveName, keyTypeOfAlgorithm } from "./_key_algorithm.js";
import {
    buildAuthorityKeyIdentifierFromIssuer,
    buildRevocationExtensions,
    type RevocationExtensionsParams,
} from "./build_ca_extensions.js";
import type { CaSignAlgorithm } from "./ca_signer.js";
import { type CaSigner, resolveCaSigningKey, toX509SigningAlgorithm } from "./ca_signer.js";

export interface CreateCertificateFromCsrOptions {
    /** The CSR to sign, PEM or DER encoded. */
    csr: string | BufferSource;
    /**
     * The issuing CA's subject. Prefer passing the issuer's parsed
     * `subjectName` (`X509Certificate.subjectName`, or the CSR's own for a
     * self-signed root) over a string: re-parsing a string form can change
     * the DER encoding, and an issuer that is not byte-identical to the
     * issuer certificate's subject breaks chain building.
     */
    issuerName: x509.X509CertificateCreateParamsName;
    /** The issuing CA's public key, used to derive the Authority Key Identifier extension. */
    issuerPublicKey: PublicKeyType;
    /** The issuing CA's signing key — a raw key, or an HSM/KMS-backed {@link CaSigner}. */
    signingKey: CryptoKey | CaSigner;
    signingAlgorithm: CaSignAlgorithm;
    /** Hexadecimal serial number. If omitted, a random one is generated. */
    serialNumber?: string;
    notBefore?: Date;
    notAfter?: Date;
    /** Validity in days from `notBefore`, used when `notAfter` is not given. Default 365. */
    validity?: number;
    purpose: CertificatePurpose;
    dns?: string[];
    ip?: string[];
    applicationUri?: string;
    revocation?: RevocationExtensionsParams;
}

/**
 * The key usages `openssl ca` puts on a certificate it issues, via its
 * `[usr_cert]` profile.
 *
 * This is deliberately not the profile {@link getAttributes} returns. That
 * one describes a *self-signed* certificate, and so includes `keyCertSign`
 * (historically, because such a certificate signs itself) and omits
 * `keyAgreement`. On a CA-issued end-entity certificate `keyCertSign` says
 * the subject may sign certificates of its own, which is not something a CA
 * means to grant to a device, and its absence from openssl-issued
 * certificates is what makes the two backends interchangeable.
 */
const keyUsageIssuedApplication =
    x509.KeyUsageFlags.digitalSignature |
    x509.KeyUsageFlags.nonRepudiation |
    x509.KeyUsageFlags.keyEncipherment |
    x509.KeyUsageFlags.dataEncipherment |
    x509.KeyUsageFlags.keyAgreement;

/**
 * The same profile for a certificate with an elliptic curve key: the key
 * signs and agrees on a secret, and cannot encipher.
 */
const keyUsageIssuedApplicationEc =
    x509.KeyUsageFlags.digitalSignature | x509.KeyUsageFlags.nonRepudiation | x509.KeyUsageFlags.keyAgreement;

// RFC 8410, 5: an EdDSA key signs, and does not agree on a key
const keyUsageIssuedApplicationEd = x509.KeyUsageFlags.digitalSignature | x509.KeyUsageFlags.nonRepudiation;

/** The extensions profile for a certificate an issuing CA signs. */
function getIssuedAttributes(purpose: CertificatePurpose, keyType: CertificateKeyType): ReturnType<typeof getAttributes> {
    if (purpose === CertificatePurpose.ForCertificateAuthority) {
        // a subordinate CA wants exactly the CA profile, which is the same
        // whether it signed its own certificate or a parent did
        return getAttributes(purpose);
    }
    return {
        nsComment: "Certificate generated by Node-OPCUA Certificate utility V2",
        basicConstraints: new x509.BasicConstraintsExtension(false, undefined, true),
        keyUsageExtension: [x509.ExtendedKeyUsage.serverAuth, x509.ExtendedKeyUsage.clientAuth],
        usages:
            keyType === "ec"
                ? keyUsageIssuedApplicationEc
                : keyType === "ed"
                  ? keyUsageIssuedApplicationEd
                  : keyUsageIssuedApplication,
    };
}

const OPENSSL_DIGESTS: Record<string, string> = {
    "SHA-1": "sha1",
    "SHA-256": "sha256",
    "SHA-384": "sha384",
    "SHA-512": "sha512",
};

/**
 * Verifies the signature a request carries over itself, with OpenSSL.
 *
 * WebCrypto, which `Pkcs10CertificateRequest.verify` uses, knows the NIST
 * curves only: it cannot tell whether a request with a key on a brainpool
 * curve is genuine. OpenSSL can, for every curve it has.
 *
 * The three things verified are the ones the x509 library read from the
 * request: its to-be-signed bytes, its signature, and its public key - the
 * very key that the certificate will carry. So the key that is proven is
 * the key that is certified.
 *
 * It judges three kinds of request and no other: an RSA key with an
 * RSASSA-PKCS1-v1_5 signature, a key on one of the six named curves
 * with an ECDSA signature, and an Ed25519 or Ed448 key with its EdDSA
 * signature. OpenSSL would verify more than that - a key with
 * explicit curve parameters, a DSA key - and a certificate authority must
 * not start to issue for a kind of key because its verifier can read it.
 *
 * Returns undefined when this function does not judge: in a browser, or for
 * any other key or signature. The caller then asks WebCrypto, as before.
 * Each request has one judge, never two.
 */
/** The EdDSA key of a request and of its signature, `Ed25519` or `Ed448`, when the two are the same one. */
function edDsaKeyOfRequest(csr: x509.Pkcs10CertificateRequest): "Ed25519" | "Ed448" | undefined {
    // @peculiar/x509 names an Ed448 key { name: "EdDSA", namedCurve: "Ed448" }
    const nameOf = (algorithm: { name: string; namedCurve?: string }) =>
        algorithm.name === "EdDSA" ? algorithm.namedCurve : algorithm.name;
    const keyName = nameOf(csr.publicKey.algorithm as { name: string; namedCurve?: string });
    const signatureName = nameOf(csr.signatureAlgorithm as { name: string; namedCurve?: string });
    if ((keyName === "Ed25519" || keyName === "Ed448") && keyName === signatureName) {
        return keyName;
    }
    return undefined;
}

/** The judge of a request with an EdDSA key: undefined for any other request. */
function verifyEdDsaRequest(csr: x509.Pkcs10CertificateRequest): boolean | undefined {
    if (!edDsaKeyOfRequest(csr)) {
        return undefined;
    }
    const toBeSigned = (csr as unknown as { tbs?: ArrayBuffer }).tbs;
    if (!toBeSigned || typeof toBeSigned.byteLength !== "number") {
        return undefined;
    }
    try {
        const publicKeyPem = toPem(Buffer.from(csr.publicKey.rawData), "PUBLIC KEY");
        // EdDSA hashes inside its own algorithm: no digest is given
        return nodeCrypto.verify(null, new Uint8Array(toBeSigned), publicKeyPem, new Uint8Array(csr.signature));
    } catch {
        return false;
    }
}

function verifyRequestSignatureWithOpenSSL(csr: x509.Pkcs10CertificateRequest): boolean | undefined {
    if (!hasOpenSSL()) {
        return undefined;
    }
    const algorithm = csr.signatureAlgorithm as { name: string; hash?: { name: string } };
    const edDsaRequest = verifyEdDsaRequest(csr);
    if (edDsaRequest !== undefined) {
        return edDsaRequest;
    }
    const digest = algorithm.hash && OPENSSL_DIGESTS[algorithm.hash.name];
    if (!digest) {
        return undefined;
    }
    // the key as the x509 library read it, and the signature of the same family
    const keyAlgorithm = csr.publicKey.algorithm as { name: string; namedCurve?: string };
    const isRsaRequest = algorithm.name === "RSASSA-PKCS1-v1_5" && keyAlgorithm.name === "RSASSA-PKCS1-v1_5";
    const isEcdsaRequest = algorithm.name === "ECDSA" && keyAlgorithm.name === "ECDSA" && isEcdsaCurveName(keyAlgorithm.namedCurve);
    if (!isRsaRequest && !isEcdsaRequest) {
        return undefined;
    }
    // `tbs` holds the raw bytes of the request as they were received. The
    // type declarations of the x509 library do not show it: when it is
    // absent, this function does not judge, and a test counts the WebCrypto
    // calls so that such a silent change of judge cannot go unseen.
    const toBeSigned = (csr as unknown as { tbs?: ArrayBuffer }).tbs;
    if (!toBeSigned || typeof toBeSigned.byteLength !== "number") {
        return undefined;
    }
    try {
        const verify = createVerify(digest);
        verify.update(new Uint8Array(toBeSigned));
        verify.end();
        const publicKeyPem = toPem(Buffer.from(csr.publicKey.rawData), "PUBLIC KEY");
        // an ECDSA signature is in its DER form in a request, which is what verify() expects
        return verify.verify(publicKeyPem, new Uint8Array(csr.signature));
    } catch {
        // a key or a signature that OpenSSL cannot read proves nothing
        return false;
    }
}

/**
 * Signs a certificate signing request with a CA key, producing an
 * end-entity or subordinate-CA certificate — the primitive a native
 * (non-openssl) `CaBackend` needs for `signCertificateRequest` and
 * `signSubordinateCsr`.
 *
 * The CSR's own signature is always verified first: a CA must never sign a
 * public key without proof the requester holds the matching private key.
 */
export async function createCertificateFromCsr(
    options: CreateCertificateFromCsrOptions,
): Promise<{ cert: string; der: ArrayBuffer }> {
    const crypto = getCrypto() as unknown as Crypto;

    const csr = new x509.Pkcs10CertificateRequest(options.csr);
    const csrIsValid = verifyRequestSignatureWithOpenSSL(csr) ?? (await csr.verify(crypto));
    if (!csrIsValid) {
        throw new Error("createCertificateFromCsr: the CSR signature does not verify — refusing to sign an unproven key");
    }

    // the key usage follows the key the certificate is for, which is the
    // key of the request, not the key of the CA that signs it
    const { basicConstraints, keyUsageExtension, usages } = getIssuedAttributes(
        options.purpose,
        keyTypeOfAlgorithm(csr.publicKey.algorithm),
    );

    const alternativeNameExtensions: x509.JsonGeneralName[] = [];
    for (const d of options.dns ?? []) {
        alternativeNameExtensions.push({ type: "dns", value: d });
    }
    for (const d of options.ip ?? []) {
        alternativeNameExtensions.push({ type: "ip", value: d });
    }
    if (options.applicationUri) {
        alternativeNameExtensions.push({ type: "url", value: options.applicationUri });
    }

    const extensions: x509.Extension[] = [
        basicConstraints,
        // RFC 5280 4.2.1.12: extendedKeyUsage SHALL contain at least one
        // KeyPurposeId. getAttributes yields an empty list for a CA
        // certificate, so emitting it unconditionally would produce an
        // empty critical extension that a strict validator must reject.
        ...(keyUsageExtension.length > 0 ? [new x509.ExtendedKeyUsageExtension(keyUsageExtension, true)] : []),
        new x509.KeyUsagesExtension(usages, true),
        await x509.SubjectKeyIdentifierExtension.create(csr.publicKey),
        await buildAuthorityKeyIdentifierFromIssuer(options.issuerPublicKey, crypto),
        // an empty SubjectAlternativeName is an empty GeneralNames sequence,
        // which RFC 5280 4.2.1.6 does not permit - omit the extension instead
        ...(alternativeNameExtensions.length > 0 ? [new x509.SubjectAlternativeNameExtension(alternativeNameExtensions)] : []),
        ...(options.revocation ? buildRevocationExtensions(options.revocation) : []),
    ];

    const notBefore = options.notBefore ?? new Date();
    const validity = options.validity ?? 365;
    const notAfter = options.notAfter ?? new Date(notBefore.getTime() + validity * 24 * 60 * 60 * 1000);

    const { crypto: signingCrypto, signingKey } = await resolveCaSigningKey(options.signingKey, crypto);

    const cert = await x509.X509CertificateGenerator.create(
        {
            serialNumber: options.serialNumber,
            subject: csr.subjectName,
            issuer: options.issuerName,
            notBefore,
            notAfter,
            signingAlgorithm: toX509SigningAlgorithm(options.signingAlgorithm),
            publicKey: csr.publicKey,
            signingKey,
            extensions,
        },
        signingCrypto,
    );

    return { cert: ensurePemTrailingNewline(cert.toString("pem")), der: cert.rawData };
}
