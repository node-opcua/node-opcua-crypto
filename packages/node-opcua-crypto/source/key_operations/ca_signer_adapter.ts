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
import { toPem } from "../crypto_utils.js";
import { hasOpenSSL } from "../x509/_crypto.js";
import { ecdsaAlgorithmOfCurve, edDsaSignatureLength, isEdDsaKeyName } from "../x509/_key_algorithm.js";
import { type CaSigner, ecdsaSignatureLength } from "../x509/ca_signer.js";
import type { EcKeyMetadata, IEcKeyOperations } from "./ec_key_operations.js";
import type { EdKeyMetadata, IEdKeyOperations } from "./ed_key_operations.js";
import type { IKeyOperations } from "./key_operations.js";

/** An RSA key, an elliptic curve key or an EdDSA key, behind its opaque operations. */
export type AnyKeyOperations = IKeyOperations | IEcKeyOperations | IEdKeyOperations;

const OPENSSL_DIGESTS = { "SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512" } as const;

/**
 * Makes the check that a provider cannot make for itself: that the
 * signature it returned verifies with the public key it shows.
 *
 * A provider is hand-written code over an HSM, a KMS or a TPM. A wrong
 * hash, a wrong key handle or a wrong signature scheme there gives a
 * request or a certificate that looks valid and that nobody can verify.
 * This turns it into an error at the moment and the place of the mistake.
 *
 * The public key is asked for once. In a browser there is no OpenSSL to
 * verify with: the signature is taken as it is.
 */
function signatureVerifier(
    getPublicKey: () => Promise<ArrayBuffer>,
    scheme: "RSASSA-PKCS1-v1_5" | "ECDSA" | "EdDSA",
    hash: keyof typeof OPENSSL_DIGESTS | null,
): (tbs: Uint8Array, signature: Uint8Array) => Promise<void> {
    let publicKeyPem: Promise<string> | undefined;
    return async (tbs, signature) => {
        if (!hasOpenSSL()) {
            return;
        }
        publicKeyPem ??= getPublicKey().then((spki) => toPem(Buffer.from(spki), "PUBLIC KEY"));
        let verifies = false;
        try {
            const key = await publicKeyPem;
            // EdDSA has no digest to name; r || s for ECDSA, which is the form a provider returns
            const digest = hash === null ? null : OPENSSL_DIGESTS[hash];
            verifies = nodeCrypto.verify(digest, tbs, scheme === "ECDSA" ? { key, dsaEncoding: "ieee-p1363" } : key, signature);
        } catch {
            verifies = false;
        }
        if (!verifies) {
            throw new Error(
                `the signature that the key-operations provider returned does not verify with its own public key (${hash === null ? scheme : `${scheme}, ${hash}`}):` +
                    " the provider signs with another key, another hash or another scheme than the one it was asked for",
            );
        }
    };
}

/**
 * Expose an {@link IKeyOperations} as a {@link CaSigner}, so ONE HSM/KMS
 * integration serves both worlds: the secure-channel/session operations
 * (native shape) and X509 issuance — CSR, self-signed certificate, CRL —
 * through the existing `CaSigner`-accepting primitives. The concrete use
 * case is an OPC UA application whose instance key is opaque and that must
 * still renew its certificate: a CSR over the existing key, signed through
 * this adapter.
 *
 * RSASSA-PKCS1-v1_5 only — the signature scheme X509 issuance uses here —
 * and SHA-256 only, {@link AsymmetricSignParams} not going higher today;
 * the `hash` parameter exists so a future widening is additive.
 *
 * Requires {@link IKeyOperations.getPublicKey}: a `CaSigner` must produce
 * its public half (a CSR embeds it, an issued certificate's AKI derives
 * from it), and with an opaque key there is nowhere else it can come from.
 */
export function caSignerFromKeyOperations(ops: IKeyOperations, hash: "SHA-256" = "SHA-256"): CaSigner {
    const getPublicKey = ops.getPublicKey;
    if (typeof getPublicKey !== "function") {
        throw new Error(
            "caSignerFromKeyOperations requires a key-operations provider that implements getPublicKey():" +
                " a CaSigner must be able to produce its public key (SPKI DER), and an opaque key has no other source for it",
        );
    }
    const assertVerifies = signatureVerifier(() => getPublicKey.call(ops), "RSASSA-PKCS1-v1_5", hash);
    return {
        algorithm: { name: "RSASSA-PKCS1-v1_5", hash: { name: hash } },
        getPublicKey: () => getPublicKey.call(ops),
        async sign(tbs: Uint8Array): Promise<ArrayBuffer> {
            const signature = await ops.sign(tbs, { padding: "RSA-PKCS1-v1_5", hash });
            await assertVerifies(tbs, signature);
            // copied so the result is a plain ArrayBuffer, not a view into Buffer pool memory
            const copy = new Uint8Array(signature.byteLength);
            copy.set(signature);
            return copy.buffer;
        },
    };
}

/**
 * Expose an {@link IEcKeyOperations} as a {@link CaSigner}: the elliptic
 * curve form of {@link caSignerFromKeyOperations}. An application whose
 * key is on a curve and lives in an HSM makes its certificate signing
 * request through it.
 *
 * `metadata` is what the provider declares with `getKeyMetadata()`; it is
 * a parameter because a signer states its algorithm at once, and a remote
 * provider can only tell its metadata asynchronously.
 * {@link caSignerFromAnyKeyOperations} reads it for you.
 *
 * The signature algorithm is ECDSA with the hash of the curve: SHA-256,
 * SHA-384 or SHA-512.
 */
export function caSignerFromEcKeyOperations(ops: IEcKeyOperations, metadata: EcKeyMetadata): CaSigner {
    const getPublicKey = ops.getPublicKey;
    if (typeof getPublicKey !== "function") {
        throw new Error(
            "caSignerFromEcKeyOperations requires a key-operations provider that implements getPublicKey():" +
                " a CaSigner must be able to produce its public key (SPKI DER), and an opaque key has no other source for it",
        );
    }
    if (metadata?.keyType !== "EC") {
        throw new Error("caSignerFromEcKeyOperations: the metadata must describe an elliptic curve key");
    }
    // throws for a curve outside the NIST and brainpool ones
    const algorithm = ecdsaAlgorithmOfCurve(metadata.namedCurve);
    const signatureLength = ecdsaSignatureLength(algorithm.namedCurve);
    if (metadata.signatureLength !== signatureLength) {
        throw new Error(
            `caSignerFromEcKeyOperations: the metadata declares a signature of ${metadata.signatureLength} bytes for a key on ` +
                `${metadata.namedCurve}, where ${signatureLength} bytes are expected`,
        );
    }
    const assertVerifies = signatureVerifier(() => getPublicKey.call(ops), "ECDSA", algorithm.hash.name);
    return {
        algorithm,
        getPublicKey: () => getPublicKey.call(ops),
        async sign(tbs: Uint8Array): Promise<ArrayBuffer> {
            const signature = await ops.sign(tbs, { hash: algorithm.hash.name });
            // a signature in the DER form would be cut at the wrong place
            // further on, and give a certificate that does not verify
            if (signature.byteLength !== signatureLength) {
                throw new Error(
                    `the key-operations provider returned an ECDSA signature of ${signature.byteLength} bytes for a key on ` +
                        `${metadata.namedCurve}: ${signatureLength} bytes are expected, r || s in the form of IEEE P1363.` +
                        " A provider that gets the DER form converts it with ecdsaSignatureDerToP1363",
                );
            }
            await assertVerifies(tbs, signature);
            // copied so the result is a plain ArrayBuffer, not a view into Buffer pool memory
            const copy = new Uint8Array(signature.byteLength);
            copy.set(signature);
            return copy.buffer;
        },
    };
}

/**
 * Expose an {@link IEdKeyOperations} as a {@link CaSigner}: the EdDSA form
 * of {@link caSignerFromEcKeyOperations}, for an Ed25519 or Ed448 key that
 * lives in an HSM. `metadata` is what the provider declares with
 * `getKeyMetadata()`; {@link caSignerFromAnyKeyOperations} reads it for you.
 */
export function caSignerFromEdKeyOperations(ops: IEdKeyOperations, metadata: EdKeyMetadata): CaSigner {
    const getPublicKey = ops.getPublicKey;
    if (typeof getPublicKey !== "function") {
        throw new Error(
            "caSignerFromEdKeyOperations requires a key-operations provider that implements getPublicKey():" +
                " a CaSigner must be able to produce its public key (SPKI DER), and an opaque key has no other source for it",
        );
    }
    if (metadata?.keyType !== "Ed" || !isEdDsaKeyName(metadata.keyName)) {
        throw new Error('caSignerFromEdKeyOperations: the metadata must describe an "Ed25519" or an "Ed448" key');
    }
    const signatureLength = edDsaSignatureLength(metadata.keyName);
    if (metadata.signatureLength !== signatureLength) {
        throw new Error(
            `caSignerFromEdKeyOperations: the metadata declares a signature of ${metadata.signatureLength} bytes for an ` +
                `${metadata.keyName} key, where ${signatureLength} bytes are expected`,
        );
    }
    const assertVerifies = signatureVerifier(() => getPublicKey.call(ops), "EdDSA", null);
    return {
        algorithm: { name: metadata.keyName },
        getPublicKey: () => getPublicKey.call(ops),
        async sign(tbs: Uint8Array): Promise<ArrayBuffer> {
            const signature = await ops.sign(tbs);
            if (signature.byteLength !== signatureLength) {
                throw new Error(
                    `the key-operations provider returned an EdDSA signature of ${signature.byteLength} bytes for an ` +
                        `${metadata.keyName} key: ${signatureLength} bytes are expected`,
                );
            }
            await assertVerifies(tbs, signature);
            // copied so the result is a plain ArrayBuffer, not a view into Buffer pool memory
            const copy = new Uint8Array(signature.byteLength);
            copy.set(signature);
            return copy.buffer;
        },
    };
}

/**
 * Expose a key behind its opaque operations as a {@link CaSigner}, for an
 * RSA key, an elliptic curve key and an EdDSA key: it asks the provider
 * for its metadata and builds the signer of that key type.
 */
export async function caSignerFromAnyKeyOperations(ops: AnyKeyOperations): Promise<CaSigner> {
    const metadata = await ops.getKeyMetadata();
    const keyType: string | undefined = metadata?.keyType;
    if (metadata.keyType === "EC") {
        return caSignerFromEcKeyOperations(ops as IEcKeyOperations, metadata);
    }
    if (metadata.keyType === "Ed") {
        return caSignerFromEdKeyOperations(ops as IEdKeyOperations, metadata);
    }
    if (metadata.keyType === "RSA") {
        return caSignerFromKeyOperations(ops as IKeyOperations);
    }
    throw new Error(
        `caSignerFromAnyKeyOperations: the key-operations provider declares a key of type "${keyType}": "RSA", "EC" and "Ed" are supported`,
    );
}
