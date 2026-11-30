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
import {
    type EcdsaSignParams,
    type EcKeyMetadata,
    ecdsaSignatureLength,
    type IEcKeyOperations,
    isKeyObject,
    type PrivateKey,
} from "../source/index.js";
import { ecdsaAlgorithmOfCurve } from "../source/x509/_key_algorithm.js";

const nodeHashNames: Record<string, string> = { "SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512" };

/**
 * {@link IEcKeyOperations} over an elliptic curve private key that
 * `node:crypto` holds: the key that `readPrivateKey` returns, or a
 * `KeyObject`. It is the elliptic curve sibling of `LocalKeyOperations`,
 * with the synchronous fast path, so that callers deal with one key shape
 * whether the key is in the process or in an HSM.
 */
export class LocalEcKeyOperations implements IEcKeyOperations {
    readonly #key: KeyObject;
    readonly #metadata: EcKeyMetadata;

    constructor(privateKey: PrivateKey | KeyObject) {
        const given = isKeyObject(privateKey) ? privateKey : (privateKey as PrivateKey | undefined)?.hidden;
        const key = (typeof given === "string" ? createPrivateKey(given) : given) as KeyObject;
        if (!isKeyObject(key) || key.type !== "private") {
            throw new Error("LocalEcKeyOperations: a private key is required");
        }
        if (key.asymmetricKeyType !== "ec") {
            throw new Error(`LocalEcKeyOperations supports elliptic curve keys only, got a "${key.asymmetricKeyType}" key`);
        }
        const namedCurve = key.asymmetricKeyDetails?.namedCurve ?? "an unnamed curve";
        // throws for a curve outside the NIST and brainpool ones
        const algorithm = ecdsaAlgorithmOfCurve(namedCurve);
        this.#key = key;
        this.#metadata = {
            keyType: "EC",
            namedCurve: namedCurve as EcKeyMetadata["namedCurve"],
            signatureLength: ecdsaSignatureLength(algorithm.namedCurve),
        };
    }

    getKeyMetadataSync(): EcKeyMetadata {
        return this.#metadata;
    }

    async getKeyMetadata(): Promise<EcKeyMetadata> {
        return this.#metadata;
    }

    async getPublicKey(): Promise<ArrayBuffer> {
        const spki = createPublicKey(this.#key).export({ type: "spki", format: "der" });
        return new Uint8Array(spki).slice().buffer;
    }

    signSync(data: Uint8Array, params: EcdsaSignParams): Buffer {
        const hash = nodeHashNames[params?.hash];
        if (!hash) {
            throw new Error(`LocalEcKeyOperations: unsupported hash ${params?.hash}`);
        }
        // r || s, as IEcKeyOperations.sign must return it
        return signWithNodeCrypto(hash, data, { key: this.#key, dsaEncoding: "ieee-p1363" });
    }

    async sign(data: Uint8Array, params: EcdsaSignParams): Promise<Buffer> {
        return this.signSync(data, params);
    }
}

/** Wraps an elliptic curve private key as {@link IEcKeyOperations}. */
export function ecKeyOperationsFromPrivateKey(privateKey: PrivateKey | KeyObject): LocalEcKeyOperations {
    return new LocalEcKeyOperations(privateKey);
}
