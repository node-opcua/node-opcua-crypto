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
import { type CaSignAlgorithm, type CaSigner, ecdsaSignatureLength } from "../x509/ca_signer.js";
import type { EcKeyMetadata, IEcKeyOperations } from "./ec_key_operations.js";
import type { EdKeyMetadata, IEdKeyOperations } from "./ed_key_operations.js";
import type { IKeyOperations, KeyMetadata } from "./key_operations.js";

/** An RSA key, an elliptic curve key or an EdDSA key, behind its opaque operations. */
export type AnyKeyOperations = IKeyOperations | IEcKeyOperations | IEdKeyOperations;

/** What {@link AnyKeyOperations.getKeyMetadata} declares, told apart by `keyType`. */
export type AnyKeyMetadata = KeyMetadata | EcKeyMetadata | EdKeyMetadata;

const OPENSSL_DIGESTS = { "SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512" } as const;

/** A signature scheme, with the hash it signs under; EdDSA takes none. */
type SignatureScheme = { name: "RSASSA-PKCS1-v1_5" | "ECDSA"; hash: keyof typeof OPENSSL_DIGESTS } | { name: "EdDSA" };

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
    scheme: SignatureScheme,
): (tbs: Uint8Array, signature: Uint8Array) => Promise<void> {
    let publicKeyPem: Promise<string> | undefined;
    const digest = "hash" in scheme ? OPENSSL_DIGESTS[scheme.hash] : null;
    const label = "hash" in scheme ? `${scheme.name}, ${scheme.hash}` : scheme.name;
    return async (tbs, signature) => {
        if (!hasOpenSSL()) {
            return;
        }
        publicKeyPem ??= getPublicKey().then((spki) => toPem(Buffer.from(spki), "PUBLIC KEY"));
        let verifies = false;
        try {
            const key = await publicKeyPem;
            // r || s for ECDSA, which is the form a provider returns
            verifies = nodeCrypto.verify(
                digest,
                tbs,
                scheme.name === "ECDSA" ? { key, dsaEncoding: "ieee-p1363" } : key,
                signature,
            );
        } catch {
            verifies = false;
        }
        if (!verifies) {
            throw new Error(
                `the signature that the key-operations provider returned does not verify with its own public key (${label}):` +
                    " the provider signs with another key, another hash or another scheme than the one it was asked for",
            );
        }
    };
}

/** What differs between the signers over opaque key operations; {@link opaqueCaSigner} does the rest. */
interface OpaqueSignerSpec {
    /** The public function, for the messages. */
    who: string;
    getPublicKey: (() => Promise<ArrayBuffer>) | undefined;
    algorithm: CaSignAlgorithm;
    scheme: SignatureScheme;
    sign: (tbs: Uint8Array) => Promise<Buffer>;
    /** The fixed length of a signature, and what to say when the provider returns another one. */
    signatureLength?: { bytes: number; of: string; hint?: string };
}

/**
 * A {@link CaSigner} over a provider's `sign`: the provider must show its
 * public key, a signature of a fixed-length scheme must have that length,
 * and every signature must verify with the public key before it is used.
 */
function opaqueCaSigner(spec: OpaqueSignerSpec): CaSigner {
    const { who, getPublicKey, signatureLength } = spec;
    if (typeof getPublicKey !== "function") {
        throw new Error(
            `${who} requires a key-operations provider that implements getPublicKey():` +
                " a CaSigner must be able to produce its public key (SPKI DER), and an opaque key has no other source for it",
        );
    }
    const assertVerifies = signatureVerifier(getPublicKey, spec.scheme);
    return {
        algorithm: spec.algorithm,
        getPublicKey,
        async sign(tbs: Uint8Array): Promise<ArrayBuffer> {
            const signature = await spec.sign(tbs);
            if (signatureLength && signature.byteLength !== signatureLength.bytes) {
                throw new Error(
                    `the key-operations provider returned an ${spec.scheme.name} signature of ${signature.byteLength} bytes for ` +
                        `${signatureLength.of}: ${signatureLength.bytes} bytes are expected${signatureLength.hint ?? ""}`,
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

/** Refuses metadata whose signature length is not the one of the key. */
function assertDeclaredSignatureLength(who: string, declared: number, expected: number, of: string): void {
    if (declared !== expected) {
        throw new Error(
            `${who}: the metadata declares a signature of ${declared} bytes for ${of}, where ${expected} bytes are expected`,
        );
    }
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
    return opaqueCaSigner({
        who: "caSignerFromKeyOperations",
        getPublicKey: ops.getPublicKey?.bind(ops),
        algorithm: { name: "RSASSA-PKCS1-v1_5", hash: { name: hash } },
        scheme: { name: "RSASSA-PKCS1-v1_5", hash },
        sign: (tbs) => ops.sign(tbs, { padding: "RSA-PKCS1-v1_5", hash }),
    });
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
    if (metadata?.keyType !== "EC") {
        throw new Error("caSignerFromEcKeyOperations: the metadata must describe an elliptic curve key");
    }
    // throws for a curve outside the NIST and brainpool ones
    const algorithm = ecdsaAlgorithmOfCurve(metadata.namedCurve);
    const of = `a key on ${metadata.namedCurve}`;
    const bytes = ecdsaSignatureLength(algorithm.namedCurve);
    assertDeclaredSignatureLength("caSignerFromEcKeyOperations", metadata.signatureLength, bytes, of);
    const hash = algorithm.hash.name;
    return opaqueCaSigner({
        who: "caSignerFromEcKeyOperations",
        getPublicKey: ops.getPublicKey?.bind(ops),
        algorithm,
        scheme: { name: "ECDSA", hash },
        sign: (tbs) => ops.sign(tbs, { hash }),
        // a signature in the DER form would be cut at the wrong place
        // further on, and give a certificate that does not verify
        signatureLength: {
            bytes,
            of,
            hint: ", r || s in the form of IEEE P1363. A provider that gets the DER form converts it with ecdsaSignatureDerToP1363",
        },
    });
}

/**
 * Expose an {@link IEdKeyOperations} as a {@link CaSigner}: the EdDSA form
 * of {@link caSignerFromEcKeyOperations}, for an Ed25519 or Ed448 key that
 * lives in an HSM. `metadata` is what the provider declares with
 * `getKeyMetadata()`; {@link caSignerFromAnyKeyOperations} reads it for you.
 */
export function caSignerFromEdKeyOperations(ops: IEdKeyOperations, metadata: EdKeyMetadata): CaSigner {
    if (metadata?.keyType !== "Ed" || !isEdDsaKeyName(metadata.keyName)) {
        throw new Error('caSignerFromEdKeyOperations: the metadata must describe an "Ed25519" or an "Ed448" key');
    }
    const of = `an ${metadata.keyName} key`;
    const bytes = edDsaSignatureLength(metadata.keyName);
    assertDeclaredSignatureLength("caSignerFromEdKeyOperations", metadata.signatureLength, bytes, of);
    return opaqueCaSigner({
        who: "caSignerFromEdKeyOperations",
        getPublicKey: ops.getPublicKey?.bind(ops),
        algorithm: { name: metadata.keyName },
        scheme: { name: "EdDSA" },
        sign: (tbs) => ops.sign(tbs),
        signatureLength: { bytes, of },
    });
}

/**
 * Expose a key behind its opaque operations as a {@link CaSigner}, for an
 * RSA key, an elliptic curve key and an EdDSA key: it asks the provider
 * for its metadata and builds the signer of that key type.
 */
export async function caSignerFromAnyKeyOperations(ops: AnyKeyOperations): Promise<CaSigner> {
    const metadata: AnyKeyMetadata | undefined = await ops.getKeyMetadata();
    // the provider declares the key type; its methods cannot show it
    switch (metadata?.keyType) {
        case "RSA":
            return caSignerFromKeyOperations(ops as IKeyOperations);
        case "EC":
            return caSignerFromEcKeyOperations(ops as IEcKeyOperations, metadata);
        case "Ed":
            return caSignerFromEdKeyOperations(ops as IEdKeyOperations, metadata);
        default: {
            // a key type added to AnyKeyMetadata and not handled above fails to compile here
            const unhandled: undefined = metadata;
            const keyType = (unhandled as { keyType?: string } | undefined)?.keyType;
            throw new Error(
                `caSignerFromAnyKeyOperations: the key-operations provider declares a key of type "${keyType}": "RSA", "EC" and "Ed" are supported`,
            );
        }
    }
}
