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

/**
 * The key agreement of the OPC UA SecurityPolicies that use elliptic curve
 * cryptography (OPC 10000-6, 6.8): the ephemeral key that takes the place of
 * a nonce, the shared secret of the two ephemeral keys, the keys derived from
 * it with HKDF, and the check of an ECDSA or an EdDSA signature.
 *
 * It works through `node:crypto`. The browser build does not have it.
 *
 * @module node_opcua_crypto
 */
import {
    createECDH,
    createHmac,
    createPrivateKey,
    createPublicKey,
    diffieHellman,
    type ECDH,
    generateKeyPairSync,
    hkdfSync,
    type KeyObject,
    verify as verifyWithNodeCrypto,
} from "node:crypto";
import type { EcdsaSignParams } from "../source/key_operations/ec_key_operations.js";
import {
    type BrainpoolNamedCurve,
    type EcNamedCurve,
    ecdsaAlgorithmOfCurve,
    edDsaSignatureLength,
    isEdKeyType,
} from "../source/x509/_key_algorithm.js";
import { ecdsaSignatureLength } from "../source/x509/ca_signer.js";

/**
 * The two Montgomery curves of RFC 7748, for the key agreement of the
 * policies ECC_curve25519 and ECC_curve448, under the names Node gives them.
 */
export type MontgomeryCurve = "x25519" | "x448";

/**
 * A curve of an ephemeral key, under its OpenSSL name: `prime256v1`,
 * `brainpoolP384r1`, or `x25519` and `x448` for the curves of RFC 7748.
 */
export type EphemeralKeyCurve = EcNamedCurve | BrainpoolNamedCurve | MontgomeryCurve;

/**
 * The length in bytes of a public key and of a shared secret on a curve of
 * RFC 7748 (5): 32 for X25519, 56 for X448.
 */
const montgomeryKeyLength: Record<MontgomeryCurve, number> = { x25519: 32, x448: 56 };

/** The start of a PKCS#8 private key on a curve of RFC 7748 (RFC 8410, 7), before the bytes of the key. */
const montgomeryPkcs8Prefix: Record<MontgomeryCurve, string> = {
    x25519: "302e020100300506032b656e04220420",
    x448: "3046020100300506032b656f043a0438",
};

function isMontgomeryCurve(namedCurve: string): namedCurve is MontgomeryCurve {
    return namedCurve === "x25519" || namedCurve === "x448";
}

/**
 * A private key on a curve of RFC 7748: a new random one, or the one whose
 * bytes are `privateKey` (32 bytes for X25519, 56 for X448).
 */
function makeMontgomeryPrivateKey(namedCurve: MontgomeryCurve, privateKey?: Uint8Array): KeyObject {
    if (!privateKey) {
        return namedCurve === "x25519" ? generateKeyPairSync("x25519").privateKey : generateKeyPairSync("x448").privateKey;
    }
    const length = montgomeryKeyLength[namedCurve];
    if (privateKey.length !== length) {
        throw new Error(`EphemeralEcKey: a private key on ${namedCurve} has ${length} bytes, got ${privateKey.length}`);
    }
    const der = Buffer.concat([Buffer.from(montgomeryPkcs8Prefix[namedCurve], "hex"), privateKey]);
    return createPrivateKey({ key: der, format: "der", type: "pkcs8" });
}

/** The public key of a curve of RFC 7748 in the form RFC 7748 gives it: its u coordinate, little-endian. */
function rawMontgomeryPublicKey(key: KeyObject): Buffer {
    const x = key.export({ format: "jwk" }).x;
    if (typeof x !== "string") {
        throw new Error("EphemeralEcKey: the key has no public value");
    }
    return Buffer.from(x, "base64url");
}

/**
 * The private key that {@link EphemeralEcKey.fromPrivateKey} hands to the
 * constructor, so that the constructor itself only ever makes a random key.
 */
let givenPrivateKey: Uint8Array | undefined;

/** The length in bytes of one coordinate of a point of the curve. Throws for a curve that is not supported. */
function coordinateLength(namedCurve: string): number {
    return ecdsaSignatureLength(ecdsaAlgorithmOfCurve(namedCurve).namedCurve) / 2;
}

/**
 * The length in bytes of the public key of an ephemeral key on `namedCurve`,
 * as OPC UA sends it: the two coordinates, 64 bytes for `prime256v1`, or the
 * key of RFC 7748, 32 bytes for `x25519` and 56 for `x448`. It is the
 * `SecureChannelNonceLength` of the SecurityPolicy.
 */
export function ephemeralPublicKeyLength(namedCurve: EphemeralKeyCurve): number {
    if (isMontgomeryCurve(namedCurve)) {
        return montgomeryKeyLength[namedCurve];
    }
    return 2 * coordinateLength(namedCurve);
}

const UNCOMPRESSED_POINT = 0x04;

/**
 * A key pair made for one key agreement and then dropped: the EphemeralKey of
 * OPC 10000-6, 6.8.1.
 *
 * `publicKey` is what a peer receives, as the nonce of an OpenSecureChannel
 * message or as the `publicKey` of an `EphemeralKeyType`. The private half
 * stays in this object and cannot be read from it.
 *
 * Make a new one for each handshake and each renewal. Do not keep one after
 * its shared secret is computed.
 */
export class EphemeralEcKey {
    readonly namedCurve: EphemeralKeyCurve;
    /**
     * The public key in the form OPC UA sends: the coordinates `x` then `y`,
     * each a big-endian integer padded with zeros to the size of the curve.
     * There is no leading format byte and no compression.
     *
     * On `x25519` and `x448` it is the public key of RFC 7748 (5): 32 or 56
     * bytes, little-endian.
     */
    readonly publicKey: Buffer;
    /** the private half: an ECDH key pair on a curve of Weierstrass form, or a key on a curve of RFC 7748 */
    readonly #agreement: { ecdh: ECDH } | { montgomeryKey: KeyObject };
    readonly #coordinateLength: number;

    /** Makes a key pair on `namedCurve` with a new random private key. */
    constructor(namedCurve: EphemeralKeyCurve) {
        // set by fromPrivateKey only, for the one construction it makes
        const privateKey = givenPrivateKey;
        givenPrivateKey = undefined;
        this.namedCurve = namedCurve;
        if (isMontgomeryCurve(namedCurve)) {
            this.#coordinateLength = montgomeryKeyLength[namedCurve];
            const montgomeryKey = makeMontgomeryPrivateKey(namedCurve, privateKey);
            this.#agreement = { montgomeryKey };
            this.publicKey = rawMontgomeryPublicKey(createPublicKey(montgomeryKey));
            return;
        }
        this.#coordinateLength = coordinateLength(namedCurve);
        const ecdh = createECDH(namedCurve);
        if (privateKey) {
            ecdh.setPrivateKey(Buffer.from(privateKey));
        } else {
            ecdh.generateKeys();
        }
        this.#agreement = { ecdh };
        this.publicKey = ecdh.getPublicKey().subarray(1);
    }

    /**
     * Makes the key pair of a given private key: the big-endian integer
     * `privateKey`, or on `x25519` and `x448` the private key of RFC 7748
     * (32 or 56 bytes). It is for tests with known answers. A key agreement
     * on the wire takes `new EphemeralEcKey(namedCurve)`.
     */
    static fromPrivateKey(namedCurve: EphemeralKeyCurve, privateKey: Uint8Array): EphemeralEcKey {
        if (!privateKey) {
            throw new Error("EphemeralEcKey.fromPrivateKey: a private key is required");
        }
        givenPrivateKey = privateKey;
        try {
            return new EphemeralEcKey(namedCurve);
        } finally {
            givenPrivateKey = undefined;
        }
    }

    /**
     * The shared secret of this key and the public key of the peer: the `x`
     * coordinate of the shared point, padded with zeros to the size of the
     * curve. On `x25519` and `x448` it is the shared secret of RFC 7748 (6),
     * 32 or 56 bytes. It is the input key material of {@link deriveEccKeyData}.
     *
     * Throws when `peerPublicKey` has not the length of a public key of the
     * curve, or is not a point of the curve. On `x25519` and `x448` it also
     * throws when the shared secret is all zeros (RFC 7748, 6.1): the public
     * key of the peer is then a point of small order.
     */
    computeSharedSecret(peerPublicKey: Uint8Array): Buffer {
        if ("montgomeryKey" in this.#agreement) {
            return this.#computeMontgomerySharedSecret(this.#agreement.montgomeryKey, peerPublicKey);
        }
        const ecdh = this.#agreement.ecdh;
        const expected = 2 * this.#coordinateLength;
        if (!peerPublicKey || peerPublicKey.length !== expected) {
            throw new Error(
                `EphemeralEcKey: a public key on ${this.namedCurve} has ${expected} bytes, got ${peerPublicKey?.length ?? 0}`,
            );
        }
        let secret: Buffer;
        try {
            secret = ecdh.computeSecret(Buffer.concat([Buffer.from([UNCOMPRESSED_POINT]), peerPublicKey]));
        } catch {
            throw new Error(`EphemeralEcKey: the public key of the peer is not a point of ${this.namedCurve}`);
        }
        if (secret.length === this.#coordinateLength) {
            return secret;
        }
        // an x coordinate with leading zeros, if the library drops them
        const padded = Buffer.alloc(this.#coordinateLength);
        secret.copy(padded, this.#coordinateLength - secret.length);
        return padded;
    }

    #computeMontgomerySharedSecret(montgomeryKey: KeyObject, peerPublicKey: Uint8Array): Buffer {
        const length = this.#coordinateLength;
        if (!peerPublicKey || peerPublicKey.length !== length) {
            throw new Error(
                `EphemeralEcKey: a public key on ${this.namedCurve} has ${length} bytes, got ${peerPublicKey?.length ?? 0}`,
            );
        }
        let secret: Buffer;
        try {
            const crv = this.namedCurve === "x25519" ? "X25519" : "X448";
            const publicKey = createPublicKey({
                key: { kty: "OKP", crv, x: Buffer.from(peerPublicKey).toString("base64url") },
                format: "jwk",
            });
            secret = diffieHellman({ privateKey: montgomeryKey, publicKey });
        } catch {
            throw new Error(`EphemeralEcKey: the public key of the peer is not a key of ${this.namedCurve}`);
        }
        // RFC 7748, 6.1: a peer key of small order gives a secret of zeros, which a party must refuse
        if (secret.length !== length || secret.every((byte) => byte === 0)) {
            throw new Error(`EphemeralEcKey: the public key of the peer gives no shared secret on ${this.namedCurve}`);
        }
        return secret;
    }
}

/** The hash of the HKDF of a SecurityPolicy: its `KeyDerivationAlgorithm`. */
export type EccKeyDerivationHash = "SHA-256" | "SHA-384";

const hkdfDigests: Record<string, { name: string; length: number }> = {
    "SHA-256": { name: "sha256", length: 32 },
    "SHA-384": { name: "sha384", length: 48 },
};

/**
 * What the salt is for: the keys of the client or of the server of a
 * SecureChannel (OPC 10000-6, 6.8.1), or the key of an `EccEncryptedSecret`
 * (6.8.3).
 */
export type EccSaltLabel = "opcua-client" | "opcua-server" | "opcua-secret";

/**
 * The salt of an OPC UA key derivation with HKDF:
 *
 * `keyDataLength (UInt16, little-endian) | UTF8(label) | first | second`
 *
 * - `opcua-client`: `first` is the ClientNonce, `second` the ServerNonce;
 * - `opcua-server`: `first` is the ServerNonce, `second` the ClientNonce;
 * - `opcua-secret`: `first` is the SenderPublicKey, `second` the ReceiverPublicKey.
 *
 * `keyDataLength` is the number of bytes that will be derived with this salt.
 */
export function makeEccKeyDerivationSalt(
    label: EccSaltLabel,
    keyDataLength: number,
    first: Uint8Array,
    second: Uint8Array,
): Buffer {
    if (!Number.isInteger(keyDataLength) || keyDataLength < 1 || keyDataLength > 0xffff) {
        throw new Error(`makeEccKeyDerivationSalt: keyDataLength is from 1 to 65535, got ${keyDataLength}`);
    }
    const length = Buffer.alloc(2);
    length.writeUInt16LE(keyDataLength, 0);
    return Buffer.concat([length, Buffer.from(label, "utf-8"), first, second]);
}

/**
 * `length` bytes of key data from a shared secret, with HKDF (RFC 5869) as
 * OPC 10000-6, 6.8.1 uses it: the salt of the extract step is `salt`, and the
 * info of the expand step is the same `salt`.
 */
export function deriveEccKeyData(sharedSecret: Uint8Array, salt: Uint8Array, hash: EccKeyDerivationHash, length: number): Buffer {
    const digest = hkdfDigests[hash];
    if (!digest) {
        throw new Error(`deriveEccKeyData: unsupported hash ${hash}`);
    }
    if (!sharedSecret || sharedSecret.length === 0) {
        throw new Error("deriveEccKeyData: the shared secret is empty");
    }
    if (!Number.isInteger(length) || length < 1 || length > 255 * digest.length) {
        throw new Error(`deriveEccKeyData: length is from 1 to ${255 * digest.length} with ${hash}, got ${length}`);
    }
    if (salt.length <= maxNativeHkdfInfoLength) {
        return Buffer.from(hkdfSync(digest.name, sharedSecret, salt, salt, length));
    }
    return hkdfWithHmac(digest, sharedSecret, salt, salt, length);
}

/** Node.js refuses an info of more bytes than this in `hkdfSync`. RFC 5869 has no such limit. */
const maxNativeHkdfInfoLength = 1024;

/**
 * HKDF of RFC 5869 made with HMAC: the extract step, then the expand step. It gives the same bytes
 * as `hkdfSync`, and takes an info of any length.
 */
function hkdfWithHmac(
    digest: { name: string; length: number },
    inputKeyMaterial: Uint8Array,
    salt: Uint8Array,
    info: Uint8Array,
    length: number,
): Buffer {
    // RFC 5869, 2.2: a salt that is not given is a string of zeros of the length of the hash
    const extractKey = salt.length > 0 ? salt : Buffer.alloc(digest.length);
    const pseudoRandomKey = createHmac(digest.name, extractKey).update(inputKeyMaterial).digest();
    const blocks: Buffer[] = [];
    let previous: Buffer = Buffer.alloc(0);
    try {
        for (let counter = 1, done = 0; done < length; counter++) {
            previous = createHmac(digest.name, pseudoRandomKey)
                .update(previous)
                .update(info)
                .update(Buffer.from([counter]))
                .digest();
            blocks.push(previous);
            done += previous.length;
        }
        const all = Buffer.concat(blocks);
        const keyData = Buffer.from(all.subarray(0, length));
        all.fill(0);
        return keyData;
    } finally {
        pseudoRandomKey.fill(0);
        for (const block of blocks) {
            block.fill(0);
        }
    }
}

/**
 * The lengths in bytes of the keys of one direction of a SecureChannel. They
 * come from the SecurityPolicy and from the security mode: with mode Sign and
 * a policy that signs with a key of its own, the encrypting key and the
 * initialization vector have a length of 0; with a policy that encrypts and
 * authenticates in one step, the signing key has a length of 0.
 */
export interface EccDerivedKeyLengths {
    signingKeyLength: number;
    encryptingKeyLength: number;
    initializationVectorLength: number;
}

/** The keys of one direction of a SecureChannel. A key whose length is 0 is an empty buffer. */
export interface EccDerivedKeys {
    signingKey: Buffer;
    encryptingKey: Buffer;
    initializationVector: Buffer;
}

export interface ComputeEccDerivedKeysOptions extends EccDerivedKeyLengths {
    /** What {@link EphemeralEcKey.computeSharedSecret} returns. It is the same on the two sides. */
    sharedSecret: Uint8Array;
    /** The public key of the ephemeral key of the client, as it is in the OpenSecureChannel request. */
    clientNonce: Uint8Array;
    /** The public key of the ephemeral key of the server, as it is in the OpenSecureChannel response. */
    serverNonce: Uint8Array;
    hash: EccKeyDerivationHash;
}

/**
 * The keys of a SecureChannel of an ECC SecurityPolicy (OPC 10000-6, 6.8.1,
 * tables 67 and 68). The client secures what it sends with `clientKeys`, the
 * server with `serverKeys`. The key data of each side is cut in this order:
 * signing key, encrypting key, initialization vector.
 */
export function computeEccDerivedKeys(options: ComputeEccDerivedKeysOptions): {
    clientKeys: EccDerivedKeys;
    serverKeys: EccDerivedKeys;
} {
    const { signingKeyLength, encryptingKeyLength, initializationVectorLength } = options;
    for (const length of [signingKeyLength, encryptingKeyLength, initializationVectorLength]) {
        if (!Number.isInteger(length) || length < 0) {
            throw new Error(`computeEccDerivedKeys: a key length is a whole number, 0 or more, got ${length}`);
        }
    }
    const keyDataLength = signingKeyLength + encryptingKeyLength + initializationVectorLength;
    const derive = (label: EccSaltLabel, first: Uint8Array, second: Uint8Array): EccDerivedKeys => {
        const salt = makeEccKeyDerivationSalt(label, keyDataLength, first, second);
        const keyData = deriveEccKeyData(options.sharedSecret, salt, options.hash, keyDataLength);
        return {
            signingKey: keyData.subarray(0, signingKeyLength),
            encryptingKey: keyData.subarray(signingKeyLength, signingKeyLength + encryptingKeyLength),
            initializationVector: keyData.subarray(signingKeyLength + encryptingKeyLength),
        };
    };
    return {
        clientKeys: derive("opcua-client", options.clientNonce, options.serverNonce),
        serverKeys: derive("opcua-server", options.serverNonce, options.clientNonce),
    };
}

const verifyDigests: Record<string, string> = { "SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512" };

/**
 * True when `signature` is the ECDSA signature of `data` by the private key
 * of `publicKey`.
 *
 * `signature` is `r || s`, the fixed-width form that OPC UA sends and that
 * {@link IEcKeyOperations.sign} returns: 64 bytes for a key on `prime256v1`.
 * A signature of another length is not valid, and so is a signature in the
 * `SEQUENCE { r, s }` form of DER.
 *
 * `publicKey` is a `KeyObject`, or a public key in PEM. The public half of a
 * private `KeyObject` is taken.
 * Throws when the key is not on one of the supported elliptic curves.
 */
export function verifyEcdsaSignature(
    data: Uint8Array,
    signature: Uint8Array,
    publicKey: KeyObject | string,
    params: EcdsaSignParams,
): boolean {
    const digest = verifyDigests[params?.hash];
    if (!digest) {
        throw new Error(`verifyEcdsaSignature: unsupported hash ${params?.hash}`);
    }
    const key = typeof publicKey === "string" || publicKey.type !== "public" ? createPublicKey(publicKey) : publicKey;
    if (key.asymmetricKeyType !== "ec") {
        throw new Error(`verifyEcdsaSignature: an elliptic curve key is required, got a "${key.asymmetricKeyType}" key`);
    }
    // throws for a curve outside the NIST and brainpool ones
    const expected = 2 * coordinateLength(key.asymmetricKeyDetails?.namedCurve ?? "an unnamed curve");
    if (!signature || signature.length !== expected) {
        return false;
    }
    return verifyWithNodeCrypto(digest, data, { key, dsaEncoding: "ieee-p1363" }, signature);
}

/**
 * True when `signature` is the EdDSA signature (RFC 8032, pure EdDSA, with
 * no context) of `data` by the private key of `publicKey`: an Ed25519 or an
 * Ed448 key. A signature of another length than the one of the key is not
 * valid.
 *
 * `publicKey` is a `KeyObject`, or a public key in PEM. The public half of a
 * private `KeyObject` is taken.
 * Throws when the key is not an Ed25519 or an Ed448 key.
 */
export function verifyEdDsaSignature(data: Uint8Array, signature: Uint8Array, publicKey: KeyObject | string): boolean {
    const key = typeof publicKey === "string" || publicKey.type !== "public" ? createPublicKey(publicKey) : publicKey;
    if (!isEdKeyType(key.asymmetricKeyType)) {
        throw new Error(`verifyEdDsaSignature: an Ed25519 or Ed448 key is required, got a "${key.asymmetricKeyType}" key`);
    }
    const expected = edDsaSignatureLength(key.asymmetricKeyType);
    if (!signature || signature.length !== expected) {
        return false;
    }
    return verifyWithNodeCrypto(null, data, key, signature);
}
