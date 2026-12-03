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
import type { CaSignAlgorithm, EcdsaCurveName } from "./ca_signer.js";

/**
 * The elliptic curves a key can be generated on, under the names that
 * OpenSSL uses and that `exploreCertificate` reports in `namedCurve`.
 */
export type EcNamedCurve = "prime256v1" | "secp384r1" | "secp521r1";

/**
 * The brainpool curves of the OPC UA ECC security policies. WebCrypto does
 * not know them, so a key on one of them is made and used through
 * `node:crypto`: see `generatePrivateKeyFile` and `caSignerFromPrivateKey`
 * of the Node.js build.
 */
export type BrainpoolNamedCurve = "brainpoolP256r1" | "brainpoolP384r1" | "brainpoolP512r1";

/** Asks for an elliptic curve key where a number asks for an RSA key of that size. */
export interface EcPrivateKeyAlgorithm {
    type: "ec";
    namedCurve: EcNamedCurve;
}

/**
 * Asks for an elliptic curve key on any curve a certificate key can be on:
 * a NIST curve or a brainpool one. `generatePrivateKeyFile` of the Node.js
 * build takes it; `generateKeyPair`, which works through WebCrypto, takes
 * the narrower {@link EcPrivateKeyAlgorithm}.
 */
export interface AnyCurvePrivateKeyAlgorithm {
    type: "ec";
    namedCurve: EcNamedCurve | BrainpoolNamedCurve;
}

/**
 * The two Edwards curves of EdDSA (RFC 8032), under the names that Node and
 * WebCrypto give them: the keys of the OPC UA policies ECC_curve25519 and
 * ECC_curve448.
 */
export type EdDsaKeyName = "Ed25519" | "Ed448";

/** The two EdDSA keys under the names Node gives them in `KeyObject.asymmetricKeyType`. */
export type EdKeyType = "ed25519" | "ed448";

/** Asks for an EdDSA key (RFC 8032) where a number asks for an RSA key of that size. */
export interface EdPrivateKeyAlgorithm {
    type: EdKeyType;
}

/** The WebCrypto name of each EdDSA key, from its Node name. */
const edDsaKeyNames: Readonly<Record<EdKeyType, EdDsaKeyName>> = { ed25519: "Ed25519", ed448: "Ed448" };

/** The length in bytes of an EdDSA signature (RFC 8032). */
const edDsaSignatureLengths: Readonly<Record<EdDsaKeyName, number>> = { Ed25519: 64, Ed448: 114 };

export type RsaModulusLength = 1024 | 2048 | 3072 | 4096;

/** Which family a certificate key belongs to; the key usage of a certificate depends on it. */
export type CertificateKeyType = "rsa" | "ec" | "ed";

/** True for the Node name of an EdDSA key: `ed25519` or `ed448`. */
export function isEdKeyType(type: unknown): type is EdKeyType {
    return type === "ed25519" || type === "ed448";
}

/** True for the name of an EdDSA algorithm: `Ed25519` or `Ed448`. */
export function isEdDsaKeyName(name: unknown): name is EdDsaKeyName {
    return name === "Ed25519" || name === "Ed448";
}

/** True when `keyAlgorithm` asks for an EdDSA key: `{ type: "ed25519" }` or `{ type: "ed448" }`. */
export function isEdPrivateKeyAlgorithm(keyAlgorithm: unknown): keyAlgorithm is EdPrivateKeyAlgorithm {
    return isEdKeyType((keyAlgorithm as EdPrivateKeyAlgorithm | undefined)?.type);
}

/**
 * The WebCrypto name of an EdDSA key, from either of its spellings: the
 * Node one (`ed448`, as `KeyObject.asymmetricKeyType` gives it) or the
 * WebCrypto one (`Ed448`).
 */
export function edDsaKeyNameOf(key: EdKeyType | EdDsaKeyName | EdPrivateKeyAlgorithm): EdDsaKeyName {
    const name = typeof key === "object" ? key.type : key;
    return isEdKeyType(name) ? edDsaKeyNames[name] : name;
}

/**
 * The EdDSA key that a WebCrypto or `@peculiar/x509` algorithm names, or
 * undefined for any other algorithm. `@peculiar/x509` names an Ed448 key
 * `{ name: "EdDSA", namedCurve: "Ed448" }`, where WebCrypto in Node names
 * it `{ name: "Ed448" }`: this is the one place that knows both.
 */
export function edDsaKeyNameOfAlgorithm(algorithm: { name: string; namedCurve?: string } | undefined): EdDsaKeyName | undefined {
    const name = algorithm?.name === "EdDSA" ? algorithm.namedCurve : algorithm?.name;
    return isEdDsaKeyName(name) ? name : undefined;
}

/**
 * The length in bytes of the signature of an EdDSA key (RFC 8032): 64 for
 * Ed25519, 114 for Ed448. It is the length of the signature of the OPC UA
 * policies ECC_curve25519 and ECC_curve448. The key is named either way:
 * `Ed448` or `ed448`.
 */
export function edDsaSignatureLength(key: EdDsaKeyName | EdKeyType): number {
    const length = edDsaSignatureLengths[edDsaKeyNameOf(key)];
    if (!length) {
        throw new Error(`edDsaSignatureLength: unsupported EdDSA key ${key}`);
    }
    return length;
}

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
    ["brainpoolP256r1", "SHA-256"],
    ["brainpoolP384r1", "SHA-384"],
    ["brainpoolP512r1", "SHA-512"],
]);

// the name a signer declares for a curve, from the OpenSSL one: the NIST
// curves take their WebCrypto name, the brainpool curves have one name only
const signerCurveNames = new Map<string, EcdsaCurveName>([
    ["prime256v1", "P-256"],
    ["secp384r1", "P-384"],
    ["secp521r1", "P-521"],
    ["brainpoolP256r1", "brainpoolP256r1"],
    ["brainpoolP384r1", "brainpoolP384r1"],
    ["brainpoolP512r1", "brainpoolP512r1"],
]);

/**
 * True when `name` is one of the six curves under the name a signer and the
 * x509 library use for it (`P-256`, `brainpoolP384r1`).
 */
export function isEcdsaCurveName(name: unknown): boolean {
    return typeof name === "string" && hashOfCurve.has(name);
}

/** True for a curve a certificate key can be on: the three NIST and the three brainpool curves. */
export function isSupportedCurve(namedCurve: string): boolean {
    return signerCurveNames.has(namedCurve);
}

/**
 * The ECDSA algorithm of a key on `namedCurve` (an OpenSSL curve name,
 * `prime256v1` or `brainpoolP384r1`), with the hash of the curve.
 */
export function ecdsaAlgorithmOfCurve(namedCurve: string): Extract<CaSignAlgorithm, { name: "ECDSA" }> {
    const curve = signerCurveNames.get(namedCurve);
    const hash = curve && hashOfCurve.get(curve);
    if (!curve || !hash) {
        throw new Error(`Unsupported elliptic curve: ${namedCurve}`);
    }
    return { name: "ECDSA", namedCurve: curve, hash: { name: hash } };
}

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
    // an EdDSA key signs with its own algorithm, with no choice of hash (RFC 8410);
    // Ed448 may name itself { name: "EdDSA", namedCurve: "Ed448" }
    const edDsaKeyName = edDsaKeyNameOfAlgorithm(key.algorithm);
    if (edDsaKeyName) {
        return { name: edDsaKeyName };
    }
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
    if (edDsaKeyNameOfAlgorithm(algorithm)) {
        return "ed";
    }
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
            // an EdDSA key names its curve in its algorithm: "Ed25519" or "Ed448"
            return { algorithm };
        }
        return { algorithm, namedCurve: readObjectIdentifier(buffer, parts[1]).name };
    } catch {
        return undefined;
    }
}
