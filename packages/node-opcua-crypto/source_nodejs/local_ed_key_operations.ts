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

import { createPrivateKey, createPublicKey, type KeyObject, sign as signWithNodeCrypto } from "node:crypto";
import { type EdKeyMetadata, type IEdKeyOperations, isKeyObject, type PrivateKey } from "../source/index.js";
import { edDsaKeyNameOf, edDsaSignatureLength, isEdKeyType } from "../source/x509/_key_algorithm.js";

/**
 * {@link IEdKeyOperations} over an Ed25519 or Ed448 private key that
 * `node:crypto` holds: the key that `readPrivateKey` returns, or a
 * `KeyObject`. It is the EdDSA sibling of `LocalEcKeyOperations`, with the
 * synchronous fast path.
 */
export class LocalEdKeyOperations implements IEdKeyOperations {
    readonly #key: KeyObject;
    readonly #metadata: EdKeyMetadata;

    constructor(privateKey: PrivateKey | KeyObject) {
        const given = isKeyObject(privateKey) ? privateKey : (privateKey as PrivateKey | undefined)?.hidden;
        const key = (typeof given === "string" ? createPrivateKey(given) : given) as KeyObject;
        if (!isKeyObject(key) || key.type !== "private") {
            throw new Error("LocalEdKeyOperations: a private key is required");
        }
        const keyType = key.asymmetricKeyType;
        if (!isEdKeyType(keyType)) {
            throw new Error(`LocalEdKeyOperations supports Ed25519 and Ed448 keys only, got a "${keyType}" key`);
        }
        this.#key = key;
        this.#metadata = { keyType: "Ed", keyName: edDsaKeyNameOf(keyType), signatureLength: edDsaSignatureLength(keyType) };
    }

    getKeyMetadataSync(): EdKeyMetadata {
        return this.#metadata;
    }

    async getKeyMetadata(): Promise<EdKeyMetadata> {
        return this.#metadata;
    }

    async getPublicKey(): Promise<ArrayBuffer> {
        const spki = createPublicKey(this.#key).export({ type: "spki", format: "der" });
        return new Uint8Array(spki).slice().buffer;
    }

    signSync(data: Uint8Array): Buffer {
        // EdDSA takes no digest name: it hashes inside the scheme
        return signWithNodeCrypto(null, data, this.#key);
    }

    async sign(data: Uint8Array): Promise<Buffer> {
        return this.signSync(data);
    }
}

/** Wraps an Ed25519 or Ed448 private key as {@link IEdKeyOperations}. */
export function edKeyOperationsFromPrivateKey(privateKey: PrivateKey | KeyObject): LocalEdKeyOperations {
    return new LocalEdKeyOperations(privateKey);
}
