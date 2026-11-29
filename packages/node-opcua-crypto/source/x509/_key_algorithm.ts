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

import { readObjectIdentifier, readStruct, readTag, TagType } from "../asn1.js";
import type { CaSignAlgorithm } from "./ca_signer.js";

/**
 * The elliptic curves a key can be generated on, under the names that
 * OpenSSL uses and that `exploreCertificate` reports in `namedCurve`.
 */
export type EcNamedCurve = "prime256v1" | "secp384r1" | "secp521r1";

/** Asks for an elliptic curve key where a number asks for an RSA key of that size. */
export interface EcPrivateKeyAlgorithm {
    type: "ec";
    namedCurve: EcNamedCurve;
}

export type RsaModulusLength = 1024 | 2048 | 3072 | 4096;

/** Which family a certificate key belongs to; the key usage of a certificate depends on it. */
export type CertificateKeyType = "rsa" | "ec";

type WebCryptoCurveName = "P-256" | "P-384" | "P-521";

const webCryptoCurveNames = new Map<string, WebCryptoCurveName>([
    ["prime256v1", "P-256"],
    ["secp384r1", "P-384"],
    ["secp521r1", "P-521"],
]);

// the hash follows the size of the curve, as the OPC UA ECC security
// policies require: SHA-256 up to 256 bits, SHA-384 up to 384, SHA-512 above
const hashOfCurve = new Map<string, "SHA-256" | "SHA-384" | "SHA-512">([
    ["P-256", "SHA-256"],
    ["P-384", "SHA-384"],
    ["P-521", "SHA-512"],
]);

/** The WebCrypto name of a curve (`P-256`), from the OpenSSL one (`prime256v1`). */
export function toWebCryptoCurveName(namedCurve: string): WebCryptoCurveName {
    const name = webCryptoCurveNames.get(namedCurve);
    if (!name) {
        throw new Error(`Unsupported elliptic curve: ${namedCurve}`);
    }
    return name;
}

/**
 * The algorithm a raw key signs a certificate, a request or a CRL with.
 * An RSA key keeps the historical RSASSA-PKCS1-v1_5 with SHA-256; an
 * elliptic curve key signs with ECDSA and the hash of its curve.
 */
export function signingAlgorithmOfKey(key: CryptoKey): CaSignAlgorithm {
    if (key.algorithm.name !== "ECDSA") {
        return { name: "RSASSA-PKCS1-v1_5", hash: { name: "SHA-256" } };
    }
    const namedCurve = (key.algorithm as EcKeyAlgorithm).namedCurve;
    const hash = hashOfCurve.get(namedCurve);
    if (!hash) {
        throw new Error(`Unsupported elliptic curve: ${namedCurve}`);
    }
    return { name: "ECDSA", namedCurve: namedCurve as WebCryptoCurveName, hash: { name: hash } };
}

/** The key family behind a WebCrypto algorithm. */
export function keyTypeOfAlgorithm(algorithm: { name: string }): CertificateKeyType {
    return algorithm.name === "ECDSA" || algorithm.name === "ECDH" ? "ec" : "rsa";
}

/**
 * Reads which algorithm, and which curve, a PKCS#8 private key is made for.
 *
 *     PrivateKeyInfo ::= SEQUENCE {
 *         version              INTEGER,
 *         privateKeyAlgorithm  AlgorithmIdentifier,
 *         privateKey           OCTET STRING }
 *
 * Returns undefined when the bytes are not a PKCS#8 structure.
 */
export function readPkcs8KeyAlgorithm(privDer: ArrayBuffer | Uint8Array): { algorithm: string; namedCurve?: string } | undefined {
    try {
        const buffer = Buffer.from(privDer as Uint8Array);
        const blocks = readStruct(buffer, readTag(buffer, 0));
        const parts = readStruct(buffer, blocks[1]);
        const algorithm = readObjectIdentifier(buffer, parts[0]).name;
        if (algorithm !== "ecPublicKey" || parts[1]?.tag !== TagType.OBJECT_IDENTIFIER) {
            return { algorithm };
        }
        return { algorithm, namedCurve: readObjectIdentifier(buffer, parts[1]).name };
    } catch {
        return undefined;
    }
}
