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

import type { BrainpoolNamedCurve, EcNamedCurve } from "../x509/_key_algorithm.js";

/** The hash an {@link IEcKeyOperations.sign} call signs under. */
export interface EcdsaSignParams {
    hash: "SHA-256" | "SHA-384" | "SHA-512";
}

/**
 * The facts about an elliptic curve key that callers need before they use
 * it - declared by the implementation, never inferred, because a key held
 * by an HSM or a KMS exposes no material to inspect.
 */
export interface EcKeyMetadata {
    keyType: "EC";
    /** The curve of the key, under its OpenSSL name: `prime256v1`, `brainpoolP384r1`. */
    namedCurve: EcNamedCurve | BrainpoolNamedCurve;
    /** The length in bytes of a signature: the two coordinates `r` and `s`, each of the size of the curve. */
    signatureLength: number;
}

/**
 * Opaque operations with an elliptic curve private key: the sibling of
 * {@link IKeyOperations}, which is for an RSA key.
 *
 * It is a separate interface, and not a wider `IKeyOperations`, because an
 * elliptic curve key differs where that interface is specific: it has no
 * modulus, its signature takes a hash and no padding, and it cannot
 * decrypt. A function that takes `IKeyOperations` keeps its guarantee that
 * the key is an RSA one; a function that works with both says so with
 * {@link AnyKeyOperations}.
 *
 * The private key is never obtainable through this object.
 */
export interface IEcKeyOperations {
    /**
     * Sign `data` with ECDSA and return the signature as `r || s`, the
     * fixed-width form of IEEE P1363: {@link EcKeyMetadata.signatureLength}
     * bytes. It is not the `SEQUENCE { r, s }` of DER. Most HSM and KMS
     * interfaces return DER: their adapters convert it with
     * `ecdsaSignatureDerToP1363` before they return.
     */
    sign(data: Uint8Array, params: EcdsaSignParams): Promise<Buffer>;

    /** The declared key facts. Stable for the lifetime of the object. */
    getKeyMetadata(): Promise<EcKeyMetadata>;

    /**
     * The public half of the key, SPKI-encoded DER.
     *
     * Optional, but needed to make a certificate signing request or a
     * certificate with the key.
     */
    getPublicKey?(): Promise<ArrayBuffer>;

    /** Synchronous {@link sign}. Local keys only; remote providers omit it. */
    signSync?(data: Uint8Array, params: EcdsaSignParams): Buffer;
    /** Synchronous {@link getKeyMetadata}. Local keys only. */
    getKeyMetadataSync?(): EcKeyMetadata;
}

/**
 * True when `value` implements {@link IEcKeyOperations}: it can sign and
 * tell its metadata, and it cannot decrypt. An {@link IKeyOperations}
 * object, which has `decryptBlock`, is not one, nor an
 * {@link IEdKeyOperations} object, which says `keyType: "Ed"`.
 */
export function isEcKeyOperations(value: unknown): value is IEcKeyOperations {
    if (value === null || typeof value !== "object") {
        return false;
    }
    const candidate = value as IEcKeyOperations & { decryptBlock?: unknown; keyType?: unknown };
    return (
        typeof candidate.sign === "function" &&
        typeof candidate.getKeyMetadata === "function" &&
        typeof candidate.decryptBlock !== "function" &&
        candidate.keyType !== "Ed"
    );
}

/**
 * True when `ops` provides the complete synchronous fast path, so a caller
 * on a synchronous code path can use it without ever awaiting. The two
 * methods are required together.
 */
export function hasSyncEcKeyOperations(ops: IEcKeyOperations): boolean {
    return hasSyncSigning(ops);
}

/**
 * True when key operations that sign, of any key type, provide the
 * complete synchronous fast path: `signSync` and `getKeyMetadataSync`.
 */
export function hasSyncSigning(ops: { signSync?: unknown; getKeyMetadataSync?: unknown }): boolean {
    return typeof ops.signSync === "function" && typeof ops.getKeyMetadataSync === "function";
}
