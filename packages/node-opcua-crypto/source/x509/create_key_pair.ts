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
import { getCrypto, x509 } from "./_crypto.js";
import {
    type EcPrivateKeyAlgorithm,
    type EdPrivateKeyAlgorithm,
    edDsaKeyNameOf,
    isEdDsaKeyName,
    isEdPrivateKeyAlgorithm,
    type RsaModulusLength,
    readPkcs8KeyAlgorithm,
    toWebCryptoCurveName,
} from "./_key_algorithm.js";

export type {
    AnyCurvePrivateKeyAlgorithm,
    BrainpoolNamedCurve,
    EcNamedCurve,
    EcPrivateKeyAlgorithm,
    EdDsaKeyName,
    EdKeyType,
    EdPrivateKeyAlgorithm,
    RsaModulusLength,
} from "./_key_algorithm.js";

const ENCRYPTED_PEM_HEADER = "-----BEGIN ENCRYPTED PRIVATE KEY-----";
const SEC1_PEM_HEADER = "-----BEGIN EC PRIVATE KEY-----";

/**
 * generate a pair of private/public keys.
 *
 * A number asks for an RSA key of that length in bits;
 * `{ type: "ec", namedCurve: "prime256v1" }` asks for an elliptic curve key;
 * `{ type: "ed25519" }` or `{ type: "ed448" }` asks for an EdDSA key (RFC 8032).
 */
export async function generateKeyPair(
    keyAlgorithm: RsaModulusLength | EcPrivateKeyAlgorithm | EdPrivateKeyAlgorithm = 2048,
): Promise<CryptoKeyPair> {
    const crypto = getCrypto();

    if (typeof keyAlgorithm !== "number") {
        if (isEdPrivateKeyAlgorithm(keyAlgorithm)) {
            const edAlg = { name: edDsaKeyNameOf(keyAlgorithm) };
            return (await crypto.subtle.generateKey(edAlg, true, ["sign", "verify"])) as CryptoKeyPair;
        }
        if (keyAlgorithm?.type !== "ec") {
            throw new Error(`generateKeyPair: unsupported key algorithm ${JSON.stringify(keyAlgorithm)}`);
        }
        const ecAlg: EcKeyGenParams = { name: "ECDSA", namedCurve: toWebCryptoCurveName(keyAlgorithm.namedCurve) };
        return (await crypto.subtle.generateKey(ecAlg, true, ["sign", "verify"])) as CryptoKeyPair;
    }
    const modulusLength = keyAlgorithm;

    const alg: RsaHashedKeyGenParams = {
        name: "RSASSA-PKCS1-v1_5",
        hash: { name: "SHA-256" },
        publicExponent: new Uint8Array([1, 0, 1]),
        modulusLength,
    };
    const keys = await crypto.subtle.generateKey(alg, true, ["sign", "verify"]);

    return keys as CryptoKeyPair;
}

/**
 *  generate a private key: RSA of length 1024, 2048, 3072 or 4096 bits,
 *  on an elliptic curve, or for EdDSA (see {@link generateKeyPair})
 */
export async function generatePrivateKey(
    keyAlgorithm: RsaModulusLength | EcPrivateKeyAlgorithm | EdPrivateKeyAlgorithm = 2048,
): Promise<CryptoKey> {
    return (await generateKeyPair(keyAlgorithm)).privateKey;
}

/**
 *  convert  a CryptoKey to a PEM string
 */
export async function privateKeyToPEM(privateKey: CryptoKey) {
    const crypto = getCrypto();
    const privDer = await crypto.subtle.exportKey("pkcs8", privateKey);
    const privPem = x509.PemConverter.encode(privDer, "PRIVATE KEY");
    return { privPem, privDer };
}

/**
 * import a PKCS#8 private key. The key says itself whether it is an RSA key,
 * an elliptic curve one, and on which curve, or an EdDSA one.
 */
export async function derToPrivateKey(privDer: ArrayBuffer): Promise<CryptoKey> {
    const crypto = getCrypto();

    const keyAlgorithm = readPkcs8KeyAlgorithm(privDer);
    if (isEdDsaKeyName(keyAlgorithm?.algorithm)) {
        return (await crypto.subtle.importKey("pkcs8", privDer, { name: keyAlgorithm.algorithm }, true, ["sign"])) as CryptoKey;
    }
    if (keyAlgorithm?.algorithm === "X25519" || keyAlgorithm?.algorithm === "X448") {
        // RFC 8410: such a key agrees on a key, and cannot sign; it is not an RSA key either
        throw new Error(`derToPrivateKey: "${keyAlgorithm.algorithm}" keys are for key agreement only, and cannot be used here`);
    }
    if (keyAlgorithm?.algorithm === "ecPublicKey") {
        if (!keyAlgorithm.namedCurve) {
            throw new Error("derToPrivateKey: the elliptic curve key does not name its curve");
        }
        const ecAlg: EcKeyImportParams = { name: "ECDSA", namedCurve: toWebCryptoCurveName(keyAlgorithm.namedCurve) };
        return (await crypto.subtle.importKey("pkcs8", privDer, ecAlg, true, ["sign"])) as CryptoKey;
    }

    const importedKey = await crypto.subtle.importKey(
        "pkcs8",
        privDer,
        {
            name: "RSASSA-PKCS1-v1_5",
            hash: { name: "SHA-256" },
        },
        true,
        [
            "sign",
            // "encrypt",
            // "decrypt",
            // "verify",
            //    "wrapKey",
            //    "unwrapKey",
            //    "deriveKey",
            //    "deriveBits"
        ],
    );
    return importedKey as CryptoKey;
}

export async function pemToPrivateKey(pem: string): Promise<CryptoKey> {
    // WebCrypto's SubtleCrypto.importKey("pkcs8", ...) has no notion of an
    // encrypted PKCS#8 key, so this path can never decrypt one — fail with a
    // clear message instead of the confusing DER-parsing error that would
    // otherwise come from feeding EncryptedPrivateKeyInfo DER to importKey.
    if (pem.includes(ENCRYPTED_PEM_HEADER)) {
        throw new Error(
            "This private key is encrypted (PKCS#8 ENCRYPTED PRIVATE KEY). " +
                "Encrypted private keys are not supported by the WebCrypto-based browser build; " +
                "use the Node.js build's readPrivateKey()/readPrivateKeyAsync() with a passphrase instead.",
        );
    }
    // same reasoning for the SEC1 form that `openssl ecparam -genkey` writes:
    // importKey reads PKCS#8 only.
    if (pem.includes(SEC1_PEM_HEADER)) {
        throw new Error(
            "This elliptic curve private key is in the SEC1 form (EC PRIVATE KEY), which WebCrypto cannot import; " +
                "convert it to PKCS#8 first (openssl pkcs8 -topk8 -nocrypt), " +
                "or use the Node.js build's readPrivateKey()/readPrivateKeyAsync().",
        );
    }
    // https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/importKey
    const privDer = x509.PemConverter.decode(pem);
    return derToPrivateKey(privDer[0]);
}
