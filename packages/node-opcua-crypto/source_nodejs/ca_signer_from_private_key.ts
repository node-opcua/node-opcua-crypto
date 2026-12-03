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
import { type CaSignAlgorithm, type CaSigner, isKeyObject, type PrivateKey } from "../source/index.js";
import { ecdsaAlgorithmOfCurve } from "../source/x509/_key_algorithm.js";

const nodeHashNames = { "SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512" } as const;

/**
 * Gives a {@link CaSigner} for a private key held by `node:crypto`: the key
 * that `readPrivateKey` returns, or a `KeyObject`. A `PrivateKey` that holds
 * an unencrypted PEM string is read first.
 *
 * The signer reads everything from the key: an RSA key signs with
 * RSASSA-PKCS1-v1_5 and SHA-256, an elliptic curve key with ECDSA and the
 * hash of its curve (SHA-256, SHA-384 or SHA-512), an Ed25519 or Ed448 key
 * with EdDSA (RFC 8032). It is the way to make a
 * certificate signing request, a self-signed certificate, a certificate or
 * a CRL with a key on a brainpool curve, which WebCrypto cannot hold, and
 * with any key read from disk without converting it first.
 *
 * The private key stays inside `node:crypto`: it is never exported.
 */
export function caSignerFromPrivateKey(privateKey: PrivateKey | KeyObject): CaSigner {
    const given = isKeyObject(privateKey) ? privateKey : (privateKey as PrivateKey | undefined)?.hidden;
    const key = (typeof given === "string" ? createPrivateKey(given) : given) as KeyObject;
    if (!isKeyObject(key) || key.type !== "private") {
        throw new Error("caSignerFromPrivateKey: a private key is required");
    }

    let algorithm: CaSignAlgorithm;
    switch (key.asymmetricKeyType) {
        case "rsa":
            algorithm = { name: "RSASSA-PKCS1-v1_5", hash: { name: "SHA-256" } };
            break;
        case "ec":
            // throws for a curve outside the NIST and brainpool ones
            algorithm = ecdsaAlgorithmOfCurve(key.asymmetricKeyDetails?.namedCurve ?? "an unnamed curve");
            break;
        case "ed25519":
            algorithm = { name: "Ed25519" };
            break;
        case "ed448":
            algorithm = { name: "Ed448" };
            break;
        default:
            throw new Error(`caSignerFromPrivateKey: "${key.asymmetricKeyType}" keys are not supported`);
    }
    // EdDSA hashes inside its own algorithm: node:crypto takes no hash for it
    const hash = "hash" in algorithm ? nodeHashNames[algorithm.hash.name] : null;

    return {
        algorithm,
        async getPublicKey(): Promise<ArrayBuffer> {
            const spki = createPublicKey(key).export({ type: "spki", format: "der" });
            return new Uint8Array(spki).slice().buffer;
        },
        async sign(tbs: Uint8Array): Promise<ArrayBuffer> {
            // r || s for ECDSA, as a CaSigner must return it; ignored for RSA and EdDSA
            const signature = signWithNodeCrypto(hash, tbs, { key, dsaEncoding: "ieee-p1363" });
            // copied so the result is a plain ArrayBuffer, not a view into Buffer pool memory
            return new Uint8Array(signature).slice().buffer;
        },
    };
}
