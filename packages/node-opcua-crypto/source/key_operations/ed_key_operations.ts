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

import type { EdDsaKeyName } from "../x509/_key_algorithm.js";
import { hasSyncSigning } from "./ec_key_operations.js";

/**
 * The facts about an EdDSA key (RFC 8032) that callers need before they
 * use it, declared by the implementation, as for {@link EcKeyMetadata}.
 */
export interface EdKeyMetadata {
    keyType: "Ed";
    /** The curve and signature scheme of the key: `Ed25519` or `Ed448`. */
    keyName: EdDsaKeyName;
    /** The length in bytes of a signature: 64 for Ed25519, 114 for Ed448. */
    signatureLength: number;
}

/**
 * Opaque operations with an EdDSA private key (Ed25519 or Ed448): the
 * sibling of {@link IEcKeyOperations} for a key that signs with EdDSA.
 *
 * EdDSA signs the message itself, with no hash to choose and no padding,
 * so `sign` takes the data only. The signature has a fixed length, with
 * no DER form to convert.
 *
 * An object of this interface has the same methods as an
 * {@link IEcKeyOperations} one: its `keyType` property tells them apart at
 * once, with no call to make, so that code which takes either never signs
 * with EdDSA where ECDSA is expected.
 *
 * The private key is never obtainable through this object.
 */
export interface IEdKeyOperations {
    /** Always `"Ed"`: what {@link isEdKeyOperations} and `isEcKeyOperations` look at. */
    readonly keyType: "Ed";

    /** Sign `data` with EdDSA: {@link EdKeyMetadata.signatureLength} bytes. */
    sign(data: Uint8Array): Promise<Buffer>;

    /** The declared key facts. Stable for the lifetime of the object. */
    getKeyMetadata(): Promise<EdKeyMetadata>;

    /**
     * The public half of the key, SPKI-encoded DER.
     *
     * Optional, but needed to make a certificate signing request or a
     * certificate with the key.
     */
    getPublicKey?(): Promise<ArrayBuffer>;

    /** Synchronous {@link sign}. Local keys only; remote providers omit it. */
    signSync?(data: Uint8Array): Buffer;
    /** Synchronous {@link getKeyMetadata}. Local keys only. */
    getKeyMetadataSync?(): EdKeyMetadata;
}

/**
 * True when `ops` provides the complete synchronous fast path, so a caller
 * on a synchronous code path can use it without ever awaiting. The two
 * methods are required together.
 */
export function hasSyncEdKeyOperations(ops: IEdKeyOperations): boolean {
    return hasSyncSigning(ops);
}

/** True when `value` implements {@link IEdKeyOperations}: it signs, tells its metadata, and says `keyType: "Ed"`. */
export function isEdKeyOperations(value: unknown): value is IEdKeyOperations {
    if (value === null || typeof value !== "object") {
        return false;
    }
    const candidate = value as IEdKeyOperations;
    return candidate.keyType === "Ed" && typeof candidate.sign === "function" && typeof candidate.getKeyMetadata === "function";
}
