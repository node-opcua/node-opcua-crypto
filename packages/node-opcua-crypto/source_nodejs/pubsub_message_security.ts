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
 * The cryptography of the OPC UA PubSub SecurityPolicies that protect a UADP
 * NetworkMessage (OPC 10000-14, 7.2.4.4.3): the key data a Security Key
 * Service hands out, its cut into signing key, encrypting key and KeyNonce,
 * AES in counter mode with the counter block of Table 157, and the
 * HMAC-SHA256 signature.
 *
 * The functions take and return buffers only. They do not parse a
 * NetworkMessage and do not keep keys.
 *
 * It works through `node:crypto`. The browser build does not have it.
 *
 * @module node_opcua_crypto
 */
import { createCipheriv, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

/** The URI of a PubSub SecurityPolicy that this module supports. */
export type PubSubSecurityPolicyUri =
    | "http://opcfoundation.org/UA/SecurityPolicy#PubSub-Aes128-CTR"
    | "http://opcfoundation.org/UA/SecurityPolicy#PubSub-Aes256-CTR";

/** The lengths in bytes that a PubSub SecurityPolicy fixes. */
export interface PubSubSecurityPolicyInfo {
    readonly securityPolicyUri: PubSubSecurityPolicyUri;
    /** the key of the SymmetricSignatureAlgorithm, HMAC-SHA256 */
    readonly signingKeyLength: number;
    /** the key of the SymmetricEncryptionAlgorithm, AES-CTR */
    readonly encryptingKeyLength: number;
    /** the KeyNonce at the end of the key data (Table 155) and at the start of the counter block (Table 157) */
    readonly keyNonceLength: number;
    /** the Nonce of the SecurityHeader of a NetworkMessage (Table 157) */
    readonly messageNonceLength: number;
    /** the length of an HMAC-SHA256 signature */
    readonly signatureLength: number;
    /** signingKeyLength + encryptingKeyLength + keyNonceLength: the length of the key data of GetSecurityKeys */
    readonly keyDataLength: number;
}

// Where the lengths come from:
//  - the order SigningKey, EncryptingKey, KeyNonce, the 4-byte KeyNonce, the
//    8-byte MessageNonce and the counter block: OPC 10000-14 v1.05.06,
//    7.2.4.4.3, Tables 155 to 157.
//  - signingKeyLength and encryptingKeyLength: OPC 10000-14 refers to the
//    PubSub-Aes128-CTR and PubSub-Aes256-CTR SecurityPolicies of OPC 10000-7.
//    The values here (32 and 16 bytes, 32 and 32 bytes) match the algorithms of
//    those policies, HMAC-SHA256 and AES-128 or AES-256 in counter mode, and
//    were checked against the behaviour of two independent implementations.
//  - signatureLength 32: the output of HMAC-SHA256.
function policyInfo(securityPolicyUri: PubSubSecurityPolicyUri, encryptingKeyLength: number): Readonly<PubSubSecurityPolicyInfo> {
    const signingKeyLength = 32;
    const keyNonceLength = 4;
    return Object.freeze({
        securityPolicyUri,
        signingKeyLength,
        encryptingKeyLength,
        keyNonceLength,
        messageNonceLength: 8,
        signatureLength: 32,
        keyDataLength: signingKeyLength + encryptingKeyLength + keyNonceLength,
    });
}

/**
 * The type and size of a refused argument, for an error message. It never
 * gives the value, which may be key material passed at the wrong place.
 */
function describeArgument(value: unknown): string {
    if (Buffer.isBuffer(value)) return `a Buffer of ${value.length} bytes`;
    if (value instanceof Uint8Array) return `a Uint8Array of ${value.length} bytes`;
    if (typeof value === "string") return `a string of ${value.length} characters`;
    if (value === null) return "null";
    return typeof value;
}

/** The PubSub SecurityPolicies, by URI. */
export const pubSubSecurityPolicies: Readonly<Record<PubSubSecurityPolicyUri, Readonly<PubSubSecurityPolicyInfo>>> = Object.freeze({
    "http://opcfoundation.org/UA/SecurityPolicy#PubSub-Aes128-CTR": policyInfo(
        "http://opcfoundation.org/UA/SecurityPolicy#PubSub-Aes128-CTR",
        16,
    ),
    "http://opcfoundation.org/UA/SecurityPolicy#PubSub-Aes256-CTR": policyInfo(
        "http://opcfoundation.org/UA/SecurityPolicy#PubSub-Aes256-CTR",
        32,
    ),
});

/** True when `securityPolicyUri` is one of {@link pubSubSecurityPolicies}. */
export function isPubSubSecurityPolicy(securityPolicyUri: string): securityPolicyUri is PubSubSecurityPolicyUri {
    return Object.hasOwn(pubSubSecurityPolicies, securityPolicyUri);
}

/**
 * The lengths of the PubSub SecurityPolicy `securityPolicyUri`. Throws for any
 * other SecurityPolicy, including the SecureChannel ones and `None`.
 */
export function getPubSubSecurityPolicy(securityPolicyUri: string): Readonly<PubSubSecurityPolicyInfo> {
    if (!isPubSubSecurityPolicy(securityPolicyUri)) {
        throw new Error(
            `expected the URI of a PubSub SecurityPolicy with AES-CTR message security, got ${describeArgument(securityPolicyUri)}`,
        );
    }
    return pubSubSecurityPolicies[securityPolicyUri];
}

/**
 * New key data for `securityPolicyUri`, from the random source of the system:
 * what a Security Key Service returns for one SecurityTokenId. Its length is
 * the `keyDataLength` of the policy. Throws for a policy that is not a PubSub
 * one.
 */
export function makePubSubKeyData(securityPolicyUri: string): Buffer {
    return randomBytes(getPubSubSecurityPolicy(securityPolicyUri).keyDataLength);
}

/** The three parts of the key data of a PubSub SecurityPolicy (Table 155). */
export interface PubSubKeys {
    signingKey: Buffer;
    encryptingKey: Buffer;
    keyNonce: Buffer;
}

/**
 * Cuts `keyData` into `signingKey | encryptingKey | keyNonce`, in that order
 * (OPC 10000-14, Table 155). The parts are views on `keyData`, not copies.
 * Throws when `keyData` has not the `keyDataLength` of the policy.
 */
export function splitPubSubKeyData(securityPolicyUri: string, keyData: Buffer): PubSubKeys {
    const policy = getPubSubSecurityPolicy(securityPolicyUri);
    if (!Buffer.isBuffer(keyData) || keyData.length !== policy.keyDataLength) {
        throw new Error(
            `splitPubSubKeyData: the key data of ${policy.securityPolicyUri} has ${policy.keyDataLength} bytes, got ${describeArgument(keyData)}`,
        );
    }
    const offset1 = policy.signingKeyLength;
    const offset2 = offset1 + policy.encryptingKeyLength;
    return {
        signingKey: keyData.subarray(0, offset1),
        encryptingKey: keyData.subarray(offset1, offset2),
        keyNonce: keyData.subarray(offset2),
    };
}

const KEY_NONCE_LENGTH = 4;
const MESSAGE_NONCE_LENGTH = 8;
const AES_BLOCK_SIZE = 16;
/** the BlockCounter has 32 bits and starts at 1: a message has at most 2^32 - 1 blocks */
const MAX_AES_CTR_DATA_LENGTH = (2 ** 32 - 1) * AES_BLOCK_SIZE;

/**
 * The counter block of the first AES block of a message (OPC 10000-14, Table
 * 157): `KeyNonce[4] | MessageNonce[8] | BlockCounter[4]`, the BlockCounter a
 * big-endian 1. The next blocks take 2, 3 and so on.
 *
 * Throws when `keyNonce` has not 4 bytes or `messageNonce` not 8.
 */
export function makePubSubCounterBlock(keyNonce: Buffer, messageNonce: Buffer): Buffer {
    if (!Buffer.isBuffer(keyNonce) || keyNonce.length !== KEY_NONCE_LENGTH) {
        throw new Error(
            `makePubSubCounterBlock: a KeyNonce is a Buffer of ${KEY_NONCE_LENGTH} bytes, got ${describeArgument(keyNonce)}`,
        );
    }
    if (!Buffer.isBuffer(messageNonce) || messageNonce.length !== MESSAGE_NONCE_LENGTH) {
        throw new Error(
            `makePubSubCounterBlock: a MessageNonce is a Buffer of ${MESSAGE_NONCE_LENGTH} bytes, got ${describeArgument(messageNonce)}`,
        );
    }
    const counterBlock = Buffer.alloc(AES_BLOCK_SIZE);
    keyNonce.copy(counterBlock, 0);
    messageNonce.copy(counterBlock, KEY_NONCE_LENGTH);
    counterBlock.writeUInt32BE(1, KEY_NONCE_LENGTH + MESSAGE_NONCE_LENGTH);
    return counterBlock;
}

/** The keys that AES-CTR takes: the `encryptingKey` and `keyNonce` of {@link PubSubKeys}. */
export interface PubSubEncryptingKeys {
    encryptingKey: Buffer;
    keyNonce: Buffer;
}

function aesCtr(keys: PubSubEncryptingKeys, messageNonce: Buffer, data: Buffer): Buffer {
    const encryptingKey = keys?.encryptingKey;
    if (!Buffer.isBuffer(encryptingKey) || (encryptingKey.length !== 16 && encryptingKey.length !== 32)) {
        throw new Error(`PubSub AES-CTR: an encrypting key is a Buffer of 16 or 32 bytes, got ${describeArgument(encryptingKey)}`);
    }
    if (!Buffer.isBuffer(data)) {
        throw new Error(`PubSub AES-CTR: the data is a Buffer, got ${describeArgument(data)}`);
    }
    // Node increments the whole 128-bit counter: beyond 2^32 - 1 blocks it would carry into the MessageNonce
    if (data.length > MAX_AES_CTR_DATA_LENGTH) {
        throw new Error(`PubSub AES-CTR: at most ${MAX_AES_CTR_DATA_LENGTH} bytes, got ${data.length}`);
    }
    const counterBlock = makePubSubCounterBlock(keys.keyNonce, messageNonce);
    const algorithm = encryptingKey.length === 16 ? "aes-128-ctr" : "aes-256-ctr";
    const cipher = createCipheriv(algorithm, encryptingKey, counterBlock);
    const output = cipher.update(data);
    const tail = cipher.final();
    return tail.length === 0 ? output : Buffer.concat([output, tail]);
}

/**
 * Encrypts `plainText` with AES in counter mode as OPC 10000-14, 7.2.4.4.3.2
 * gives it: the AES key is `encryptingKey` (16 bytes: AES-128, 32 bytes:
 * AES-256), the first counter block is {@link makePubSubCounterBlock}. There
 * is no padding: the result has the length of `plainText`.
 *
 * `messageNonce` is the 8-byte Nonce of the SecurityHeader. A MessageNonce
 * must never be used twice with the same key.
 */
export function encryptPubSubMessage(keys: PubSubEncryptingKeys, messageNonce: Buffer, plainText: Buffer): Buffer {
    return aesCtr(keys, messageNonce, plainText);
}

/**
 * Decrypts what {@link encryptPubSubMessage} made. In counter mode this is the
 * same operation as encryption.
 */
export function decryptPubSubMessage(keys: PubSubEncryptingKeys, messageNonce: Buffer, cipherText: Buffer): Buffer {
    return aesCtr(keys, messageNonce, cipherText);
}

const SIGNING_KEY_LENGTH = 32;

function checkSigningKey(signingKey: Buffer, caller: string): void {
    if (!Buffer.isBuffer(signingKey) || signingKey.length !== SIGNING_KEY_LENGTH) {
        throw new Error(`${caller}: a signing key is a Buffer of ${SIGNING_KEY_LENGTH} bytes, got ${describeArgument(signingKey)}`);
    }
}

/**
 * The HMAC-SHA256 of `message` with `signingKey`: the 32-byte signature of a
 * UADP NetworkMessage, computed over the message as sent (after encryption).
 * Throws when `signingKey` has not 32 bytes.
 */
export function signPubSubMessage(signingKey: Buffer, message: Buffer): Buffer {
    checkSigningKey(signingKey, "signPubSubMessage");
    return createHmac("sha256", signingKey).update(message).digest();
}

/**
 * True when `signature` is the HMAC-SHA256 of `message` with `signingKey`.
 * The comparison takes the same time whatever the first differing byte. A
 * signature of the wrong length gives false, not an exception. Throws only
 * when `signingKey` has not 32 bytes.
 */
export function verifyPubSubMessageSignature(signingKey: Buffer, message: Buffer, signature: Buffer): boolean {
    checkSigningKey(signingKey, "verifyPubSubMessageSignature");
    const expected = createHmac("sha256", signingKey).update(message).digest();
    if (!Buffer.isBuffer(signature) || signature.length !== expected.length) {
        return false;
    }
    return timingSafeEqual(expected, signature);
}
