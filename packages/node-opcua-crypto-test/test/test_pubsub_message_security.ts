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

import { createCipheriv, randomBytes } from "node:crypto";
import {
    decryptPubSubMessage,
    encryptPubSubMessage,
    getPubSubSecurityPolicy,
    isPubSubSecurityPolicy,
    makePubSubCounterBlock,
    makePubSubKeyData,
    type PubSubSecurityPolicyUri,
    pubSubSecurityPolicies,
    signPubSubMessage,
    splitPubSubKeyData,
    verifyPubSubMessageSignature,
} from "node-opcua-crypto";
import { describe, expect, it } from "vitest";
import { uadpKnownAnswers, uadpSecuredNetworkMessage } from "./helpers/pubsub_uadp_vectors.js";

const hex = (text: string) => Buffer.from(text.replace(/\s+/g, ""), "hex");

const aes128Ctr: PubSubSecurityPolicyUri = "http://opcfoundation.org/UA/SecurityPolicy#PubSub-Aes128-CTR";
const aes256Ctr: PubSubSecurityPolicyUri = "http://opcfoundation.org/UA/SecurityPolicy#PubSub-Aes256-CTR";

const policies = [
    { uri: aes128Ctr, signingKeyLength: 32, encryptingKeyLength: 16, keyNonceLength: 4, keyDataLength: 52 },
    { uri: aes256Ctr, signingKeyLength: 32, encryptingKeyLength: 32, keyNonceLength: 4, keyDataLength: 68 },
];

const notPubSubPolicies = [
    "http://opcfoundation.org/UA/SecurityPolicy#None",
    "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256",
    "http://opcfoundation.org/UA/SecurityPolicy#Aes128_Sha256_RsaOaep",
    "http://opcfoundation.org/UA/SecurityPolicy#PubSub-Aes128-CBC",
    "",
];

/** bytes 0, 1, 2 ... so that each offset of a cut can be read in its value */
function sequence(length: number): Buffer {
    const buffer = Buffer.alloc(length);
    for (let i = 0; i < length; i++) {
        buffer[i] = i;
    }
    return buffer;
}

/**
 * AES-CTR written block by block with AES-ECB, without the counter mode of
 * node:crypto and without makePubSubCounterBlock: the counter block of block i
 * (from 0) is KeyNonce | MessageNonce | big-endian (i + 1), as Table 157 gives it.
 */
function aesCtrByHand(key: Buffer, keyNonce: Buffer, messageNonce: Buffer, data: Buffer): Buffer {
    const output = Buffer.alloc(data.length);
    for (let block = 0; block * 16 < data.length; block++) {
        const counterBlock = Buffer.concat([keyNonce, messageNonce, Buffer.from([0, 0, 0, block + 1])]);
        const ecb = createCipheriv(key.length === 16 ? "aes-128-ecb" : "aes-256-ecb", key, null);
        ecb.setAutoPadding(false);
        const keyStream = ecb.update(counterBlock);
        for (let i = block * 16; i < Math.min(data.length, block * 16 + 16); i++) {
            output[i] = data[i] ^ keyStream[i - block * 16];
        }
    }
    return output;
}

describe("PubSub SecurityPolicies", () => {
    for (const { uri, signingKeyLength, encryptingKeyLength, keyNonceLength, keyDataLength } of policies) {
        it(`PUBSUB-1 gives the key lengths of ${uri}`, () => {
            const policy = getPubSubSecurityPolicy(uri);
            expect(isPubSubSecurityPolicy(uri)).toBe(true);
            expect(policy).toBe(pubSubSecurityPolicies[uri]);
            expect(policy).toEqual({
                securityPolicyUri: uri,
                signingKeyLength,
                encryptingKeyLength,
                keyNonceLength,
                messageNonceLength: 8,
                signatureLength: 32,
                keyDataLength,
            });
        });
    }

    for (const uri of notPubSubPolicies) {
        it(`PUBSUB-2 refuses "${uri}", which is not a PubSub SecurityPolicy`, () => {
            expect(isPubSubSecurityPolicy(uri)).toBe(false);
            expect(() => getPubSubSecurityPolicy(uri)).toThrow(/expected the URI of a PubSub SecurityPolicy/);
            expect(() => makePubSubKeyData(uri)).toThrow(/expected the URI of a PubSub SecurityPolicy/);
            expect(() => splitPubSubKeyData(uri, Buffer.alloc(52))).toThrow(/expected the URI of a PubSub SecurityPolicy/);
        });
    }
});

describe("PubSub key data", () => {
    for (const { uri, keyDataLength } of policies) {
        it(`PUBSUB-3 makes new key data of ${keyDataLength} bytes for ${uri}`, () => {
            const keyData1 = makePubSubKeyData(uri);
            const keyData2 = makePubSubKeyData(uri);
            expect(keyData1.length).toBe(keyDataLength);
            expect(keyData2.length).toBe(keyDataLength);
            expect(keyData1.equals(keyData2)).toBe(false);
        });
    }

    for (const { uri, signingKeyLength, encryptingKeyLength, keyDataLength } of policies) {
        it(`PUBSUB-4 cuts the key data of ${uri} into signingKey | encryptingKey | keyNonce`, () => {
            const keyData = sequence(keyDataLength);
            const { signingKey, encryptingKey, keyNonce } = splitPubSubKeyData(uri, keyData);
            expect(signingKey).toEqual(sequence(keyDataLength).subarray(0, signingKeyLength));
            expect(encryptingKey).toEqual(sequence(keyDataLength).subarray(32, 32 + encryptingKeyLength));
            expect(keyNonce).toEqual(sequence(keyDataLength).subarray(keyDataLength - 4));
            expect(signingKey[0]).toBe(0);
            expect(encryptingKey[0]).toBe(32);
            expect(keyNonce[0]).toBe(32 + encryptingKeyLength);
        });

        it(`PUBSUB-5 refuses key data of the wrong length for ${uri}, without the key in the message`, () => {
            for (const length of [0, keyDataLength - 1, keyDataLength + 1]) {
                const keyData = Buffer.alloc(length, 0xa5);
                expect(() => splitPubSubKeyData(uri, keyData)).toThrow(
                    `has ${keyDataLength} bytes, got a Buffer of ${length} bytes`,
                );
            }
            try {
                splitPubSubKeyData(uri, Buffer.alloc(keyDataLength + 1, 0xa5));
            } catch (err) {
                expect((err as Error).message.includes("a5a5")).toBe(false);
            }
        });
    }
});

describe("PubSub AES-CTR", () => {
    const keyNonce = hex("f0f1f2f3");
    const messageNonce = hex("f4f5f6f7f8f9fafb");

    it("PUBSUB-6 builds the counter block KeyNonce | MessageNonce | big-endian 1", () => {
        expect(makePubSubCounterBlock(keyNonce, messageNonce).toString("hex")).toBe("f0f1f2f3f4f5f6f7f8f9fafb00000001");
        expect(() => makePubSubCounterBlock(Buffer.alloc(3), messageNonce)).toThrow(
            /KeyNonce is a Buffer of 4 bytes, got a Buffer of 3 bytes/,
        );
        expect(() => makePubSubCounterBlock(keyNonce, Buffer.alloc(12))).toThrow(
            /MessageNonce is a Buffer of 8 bytes, got a Buffer of 12 bytes/,
        );
    });

    for (const { uri } of policies) {
        for (const length of [0, 1, 15, 16, 17, 100]) {
            it(`PUBSUB-7 ${uri}: ${length} bytes encrypted then decrypted give the same bytes and length`, () => {
                const keys = splitPubSubKeyData(uri, makePubSubKeyData(uri));
                const plainText = sequence(length);
                const cipherText = encryptPubSubMessage(keys, messageNonce, plainText);
                expect(cipherText.length).toBe(length);
                if (length > 0) {
                    expect(cipherText.equals(plainText)).toBe(false);
                }
                const decrypted = decryptPubSubMessage(keys, messageNonce, cipherText);
                expect(decrypted).toEqual(plainText);
            });
        }
    }

    it("PUBSUB-8 AES-ECB gives the known answer of NIST SP 800-38A F.1.1 (the base of the hand-made AES-CTR)", () => {
        const ecb = createCipheriv("aes-128-ecb", hex("2b7e151628aed2a6abf7158809cf4f3c"), null);
        ecb.setAutoPadding(false);
        expect(ecb.update(hex("6bc1bee22e409f96e93d7e117393172a")).toString("hex")).toBe("3ad77bb40d7a3660a89ecaf32466ef97");
    });

    for (const { uri, encryptingKeyLength } of policies) {
        it(`PUBSUB-9 ${uri}: each 16-byte block takes the next BlockCounter, as AES-CTR written by hand`, () => {
            const keys = { encryptingKey: sequence(encryptingKeyLength), keyNonce };
            // 4 whole blocks and a partial one
            const plainText = Buffer.concat([hex(uadpKnownAnswers.plainText), hex("0102030405")]);
            const expected = aesCtrByHand(keys.encryptingKey, keyNonce, messageNonce, plainText);
            expect(encryptPubSubMessage(keys, messageNonce, plainText)).toEqual(expected);

            // the layout is not symmetric: a counter that starts at 0 or a little-endian one gives other bytes
            const algorithm = encryptingKeyLength === 16 ? "aes-128-ctr" : "aes-256-ctr";
            for (const blockCounter of ["00000000", "01000000"]) {
                const counterBlock = Buffer.concat([keyNonce, messageNonce, hex(blockCounter)]);
                const other = createCipheriv(algorithm, keys.encryptingKey, counterBlock).update(plainText);
                expect(other.equals(expected)).toBe(false);
            }
        });
    }

    it("PUBSUB-10 refuses an encrypting key that is not 16 or 32 bytes", () => {
        const keys = { encryptingKey: Buffer.alloc(24, 0xa5), keyNonce };
        expect(() => encryptPubSubMessage(keys, messageNonce, Buffer.alloc(16))).toThrow(
            /16 or 32 bytes, got a Buffer of 24 bytes$/,
        );
    });
});

describe("PubSub HMAC-SHA256 signature", () => {
    const signingKey = sequence(32);
    const message = Buffer.from("a UADP NetworkMessage, headers and encrypted payload");

    it("PUBSUB-11 a signature made by signPubSubMessage is verified", () => {
        const signature = signPubSubMessage(signingKey, message);
        expect(signature.length).toBe(32);
        expect(verifyPubSubMessageSignature(signingKey, message, signature)).toBe(true);
    });

    it("PUBSUB-12 one changed byte in the message or in the signature fails", () => {
        const signature = signPubSubMessage(signingKey, message);
        for (const index of [0, 10, message.length - 1]) {
            const changed = Buffer.from(message);
            changed[index] ^= 0x01;
            expect(verifyPubSubMessageSignature(signingKey, changed, signature)).toBe(false);
        }
        for (const index of [0, 31]) {
            const changed = Buffer.from(signature);
            changed[index] ^= 0x80;
            expect(verifyPubSubMessageSignature(signingKey, message, changed)).toBe(false);
        }
    });

    it("PUBSUB-13 a signature of the wrong length fails without an exception", () => {
        const signature = signPubSubMessage(signingKey, message);
        for (const wrong of [Buffer.alloc(0), signature.subarray(0, 31), Buffer.concat([signature, Buffer.alloc(1)])]) {
            expect(verifyPubSubMessageSignature(signingKey, message, wrong)).toBe(false);
        }
    });

    it("PUBSUB-14 refuses a signing key that is not 32 bytes, without the key in the message", () => {
        const shortKey = Buffer.alloc(16, 0xa5);
        expect(() => signPubSubMessage(shortKey, message)).toThrow(
            "a signing key is a Buffer of 32 bytes, got a Buffer of 16 bytes",
        );
        expect(() => verifyPubSubMessageSignature(shortKey, message, Buffer.alloc(32))).toThrow(
            "a signing key is a Buffer of 32 bytes, got a Buffer of 16 bytes",
        );
    });
});

describe("PubSub message security against another OPC UA stack", () => {
    const kat = uadpKnownAnswers;

    for (const [uri, vector] of [
        [aes128Ctr, kat.aes128],
        [aes256Ctr, kat.aes256],
    ] as const) {
        it(`PUBSUB-15 ${uri}: gives the known answers of another OPC UA stack for AES-CTR and HMAC-SHA256`, () => {
            const keyData = Buffer.concat([hex(kat.signingKey), hex(vector.encryptingKey), hex(kat.keyNonce)]);
            const keys = splitPubSubKeyData(uri, keyData);
            const plainText = hex(kat.plainText);

            expect(encryptPubSubMessage(keys, hex(kat.messageNonce), plainText).toString("hex")).toBe(vector.cipherText);
            expect(decryptPubSubMessage(keys, hex(kat.messageNonce), hex(vector.cipherText))).toEqual(plainText);
            // a message that ends inside a block takes the start of the same key stream
            expect(encryptPubSubMessage(keys, hex(kat.messageNonce), plainText.subarray(0, 37)).toString("hex")).toBe(
                vector.cipherText.slice(0, 74),
            );
            expect(signPubSubMessage(keys.signingKey, plainText).toString("hex")).toBe(kat.signature);
        });
    }

    it("PUBSUB-16 verifies and decrypts a secured UADP NetworkMessage made by another OPC UA stack", () => {
        const vector = uadpSecuredNetworkMessage;
        const headers = hex(vector.headers);
        const encryptedPayload = hex(vector.encryptedPayload);
        const networkMessage = Buffer.concat([headers, encryptedPayload, hex(vector.signature)]);
        expect(networkMessage.length).toBe(85);

        const keys = splitPubSubKeyData(vector.securityPolicyUri, hex(vector.keyData));
        const signed = networkMessage.subarray(0, networkMessage.length - 32);
        const signature = networkMessage.subarray(networkMessage.length - 32);
        expect(verifyPubSubMessageSignature(keys.signingKey, signed, signature)).toBe(true);

        const messageNonce = headers.subarray(vector.messageNonceOffset, vector.messageNonceOffset + 8);
        expect(messageNonce.toString("hex")).toBe("b02d012e01000000");
        const payload = decryptPubSubMessage(keys, messageNonce, encryptedPayload);
        expect(payload.toString("hex")).toBe(vector.decryptedPayload);
    });
});

describe("PubSub error messages never carry the refused value", () => {
    // a value no message could contain by chance, given as bytes, as hex and as base64
    const secret = randomBytes(52);
    const forms: { name: string; value: unknown }[] = [
        { name: "a Buffer", value: secret },
        { name: "a hex string", value: secret.toString("hex") },
        { name: "a base64 string", value: secret.toString("base64") },
    ];
    const asBuffer = (value: unknown) => value as Buffer;

    /** calls `action`, which must throw, and checks that its message shows none of the forms of the secret */
    function expectNoLeak(action: () => unknown): void {
        let message: string | undefined;
        try {
            action();
        } catch (err) {
            message = (err as Error).message;
        }
        expect(message).toBeTypeOf("string");
        const text = message as string;
        for (const leak of [
            secret.toString("hex"),
            secret.subarray(0, 8).toString("hex"),
            secret.toString("base64"),
            secret.subarray(0, 12).toString("base64"),
            secret.toString("utf8"),
            secret.toString("latin1"),
        ]) {
            expect(text.includes(leak)).toBe(false);
        }
    }

    const keyNonce = Buffer.alloc(4);
    const messageNonce = Buffer.alloc(8);
    const signingKey = Buffer.alloc(32);

    for (const { name, value } of forms) {
        it(`PUBSUB-17 a policy URI that is ${name} is refused without its value in the message`, () => {
            expectNoLeak(() => getPubSubSecurityPolicy(value as string));
            expectNoLeak(() => makePubSubKeyData(value as string));
            // key data in place of the URI, the URI in place of the key data
            expectNoLeak(() => splitPubSubKeyData(value as string, asBuffer(aes128Ctr)));
        });

        it(`PUBSUB-18 key data that is ${name} of the wrong length is refused without its value in the message`, () => {
            expectNoLeak(() => splitPubSubKeyData(aes256Ctr, asBuffer(value)));
        });

        it(`PUBSUB-19 a KeyNonce or MessageNonce that is ${name} is refused without its value in the message`, () => {
            expectNoLeak(() => makePubSubCounterBlock(asBuffer(value), messageNonce));
            expectNoLeak(() => makePubSubCounterBlock(keyNonce, asBuffer(value)));
            expectNoLeak(() =>
                encryptPubSubMessage({ encryptingKey: Buffer.alloc(16), keyNonce: asBuffer(value) }, messageNonce, signingKey),
            );
            expectNoLeak(() => decryptPubSubMessage({ encryptingKey: Buffer.alloc(16), keyNonce }, asBuffer(value), signingKey));
        });

        it(`PUBSUB-20 an encrypting key or data that is ${name} is refused without its value in the message`, () => {
            expectNoLeak(() => encryptPubSubMessage({ encryptingKey: asBuffer(value), keyNonce }, messageNonce, signingKey));
            expectNoLeak(() => decryptPubSubMessage({ encryptingKey: asBuffer(value), keyNonce }, messageNonce, signingKey));
            if (typeof value === "string") {
                expectNoLeak(() =>
                    encryptPubSubMessage({ encryptingKey: Buffer.alloc(16), keyNonce }, messageNonce, asBuffer(value)),
                );
            }
        });

        it(`PUBSUB-21 a signing key that is ${name} is refused without its value in the message`, () => {
            expectNoLeak(() => signPubSubMessage(asBuffer(value), signingKey));
            expectNoLeak(() => verifyPubSubMessageSignature(asBuffer(value), signingKey, Buffer.alloc(32)));
        });
    }
});
