// ---------------------------------------------------------------------------------------------------------------------
// node-opcua-crypto
// ---------------------------------------------------------------------------------------------------------------------
// Copyright (c) 2022-2026 - Sterfive.com
// ---------------------------------------------------------------------------------------------------------------------
//
// This  project is licensed under the terms of the MIT license.
// ---------------------------------------------------------------------------------------------------------------------

// The key agreement of the OPC UA ECC SecurityPolicies (OPC 10000-6, 6.8): ephemeral key, shared secret, HKDF, and the
// check of an ECDSA signature. The shared secret is checked against RFC 5903, and the key derivation against an
// HKDF written here with createHmac, step by step as RFC 5869 gives it.
import { createHmac, createPublicKey, generateKeyPairSync, sign as signWithNodeCrypto } from "node:crypto";
import {
    computeEccDerivedKeys,
    deriveEccKeyData,
    type EccKeyDerivationHash,
    EphemeralEcKey,
    type EphemeralKeyCurve,
    ecKeyOperationsFromPrivateKey,
    ephemeralPublicKeyLength,
    makeEccKeyDerivationSalt,
    verifyEcdsaSignature,
} from "node-opcua-crypto";
import { describe, expect, it } from "vitest";

const hex = (text: string) => Buffer.from(text.replace(/\s+/g, ""), "hex");

const curves: { namedCurve: EphemeralKeyCurve; publicKeyLength: number; hash: "SHA-256" | "SHA-384" }[] = [
    { namedCurve: "prime256v1", publicKeyLength: 64, hash: "SHA-256" },
    { namedCurve: "secp384r1", publicKeyLength: 96, hash: "SHA-384" },
    { namedCurve: "brainpoolP256r1", publicKeyLength: 64, hash: "SHA-256" },
    { namedCurve: "brainpoolP384r1", publicKeyLength: 96, hash: "SHA-384" },
];

/** HKDF of RFC 5869 with info = salt, written without hkdfSync. */
function hkdfByHand(sharedSecret: Buffer, salt: Buffer, hash: EccKeyDerivationHash, length: number): Buffer {
    const digest = hash === "SHA-256" ? "sha256" : "sha384";
    const prk = createHmac(digest, salt).update(sharedSecret).digest();
    const blocks: Buffer[] = [];
    let previous = Buffer.alloc(0);
    for (let counter = 1; Buffer.concat(blocks).length < length; counter++) {
        previous = createHmac(digest, prk)
            .update(Buffer.concat([previous, salt, Buffer.from([counter])]))
            .digest();
        blocks.push(previous);
    }
    return Buffer.concat(blocks).subarray(0, length);
}

describe("EphemeralEcKey", () => {
    for (const { namedCurve, publicKeyLength } of curves) {
        it(`ECC-1 two keys on ${namedCurve} compute the same shared secret`, () => {
            // Given the ephemeral key of a client and of a server
            const client = new EphemeralEcKey(namedCurve);
            const server = new EphemeralEcKey(namedCurve);
            expect(ephemeralPublicKeyLength(namedCurve)).toBe(publicKeyLength);
            expect(client.publicKey.length).toBe(publicKeyLength);
            expect(client.publicKey.equals(server.publicKey)).toBe(false);

            // When each side takes the public key of the other
            const clientSecret = client.computeSharedSecret(server.publicKey);
            const serverSecret = server.computeSharedSecret(client.publicKey);

            // Then the two secrets are the same, with the size of one coordinate
            expect(clientSecret.equals(serverSecret)).toBe(true);
            expect(clientSecret.length).toBe(publicKeyLength / 2);
        });
    }

    it("ECC-2 gives the public key and the shared secret of RFC 5903, 8.1 (256-bit random ECP group)", () => {
        const i = hex("C88F01F5 10D9AC3F 70A292DA A2316DE5 44E9AAB8 AFE84049 C62A9C57 862D1433");
        const gi = hex(
            "DAD0B653 94221CF9 B051E1FE CA5787D0 98DFE637 FC90B9EF 945D0C37 72581180" +
                "5271A046 1CDB8252 D61F1C45 6FA3E59A B1F45B33 ACCF5F58 389E0577 B8990BB3",
        );
        const r = hex("C6EF9C5D 78AE012A 011164AC B397CE20 88685D8F 06BF9BE0 B283AB46 476BEE53");
        const gr = hex(
            "D12DFB52 89C8D4F8 1208B702 70398C34 2296970A 0BCCB74C 736FC755 4494BF63" +
                "56FBF3CA 366CC23E 8157854C 13C58D6A AC23F046 ADA30F83 53E74F33 039872AB",
        );
        const girx = hex("D6840F6B 42F6EDAF D13116E0 E1256520 2FEF8E9E CE7DCE03 812464D0 4B9442DE");

        const initiator = EphemeralEcKey.fromPrivateKey("prime256v1", i);
        const responder = EphemeralEcKey.fromPrivateKey("prime256v1", r);

        // the public key is x then y, with no format byte
        expect(initiator.publicKey.toString("hex")).toBe(gi.toString("hex"));
        expect(responder.publicKey.toString("hex")).toBe(gr.toString("hex"));
        expect(initiator.computeSharedSecret(gr).toString("hex")).toBe(girx.toString("hex"));
        expect(responder.computeSharedSecret(gi).toString("hex")).toBe(girx.toString("hex"));
    });

    it("ECC-3 refuses a public key of the wrong length, of another curve, or that is not a point", () => {
        const key = new EphemeralEcKey("prime256v1");
        const other = new EphemeralEcKey("prime256v1");

        expect(() => key.computeSharedSecret(other.publicKey.subarray(0, 63))).toThrow(/64 bytes, got 63/);
        expect(() => key.computeSharedSecret(Buffer.concat([Buffer.from([4]), other.publicKey]))).toThrow(/64 bytes, got 65/);
        expect(() => key.computeSharedSecret(new EphemeralEcKey("secp384r1").publicKey)).toThrow(/64 bytes, got 96/);
        // the same length, on another curve
        expect(() => key.computeSharedSecret(new EphemeralEcKey("brainpoolP256r1").publicKey)).toThrow(/not a point/);
        // x and y are swapped: not on the curve
        const swapped = Buffer.concat([other.publicKey.subarray(32), other.publicKey.subarray(0, 32)]);
        expect(() => key.computeSharedSecret(swapped)).toThrow(/not a point/);
        expect(() => key.computeSharedSecret(Buffer.alloc(64))).toThrow(/not a point/);
    });

    it("ECC-4 refuses a curve that is not supported", () => {
        expect(() => new EphemeralEcKey("secp256k1" as EphemeralKeyCurve)).toThrow(/Unsupported elliptic curve/);
        expect(() => ephemeralPublicKeyLength("curve25519" as EphemeralKeyCurve)).toThrow(/Unsupported elliptic curve/);
    });
});

describe("key derivation of an ECC SecurityPolicy", () => {
    const clientNonce = Buffer.alloc(64, 0xc1);
    const serverNonce = Buffer.alloc(64, 0x5e);
    const sharedSecret = Buffer.alloc(32, 0x42);

    it("ECC-5 makes the salt: length on 16 bits little-endian, label, then the two values", () => {
        const salt = makeEccKeyDerivationSalt("opcua-client", 0x0140, clientNonce, serverNonce);
        expect(salt.subarray(0, 2).toString("hex")).toBe("4001");
        expect(salt.subarray(2, 14).toString("utf-8")).toBe("opcua-client");
        expect(salt.subarray(14, 78).equals(clientNonce)).toBe(true);
        expect(salt.subarray(78).equals(serverNonce)).toBe(true);

        expect(() => makeEccKeyDerivationSalt("opcua-server", 0, serverNonce, clientNonce)).toThrow(/1 to 65535/);
        expect(() => makeEccKeyDerivationSalt("opcua-server", 65536, serverNonce, clientNonce)).toThrow(/1 to 65535/);
    });

    for (const hash of ["SHA-256", "SHA-384"] as const) {
        for (const length of [1, 32, 48, 64, 80, 200]) {
            it(`ECC-6 derives ${length} bytes with HKDF ${hash}, with the salt as info`, () => {
                const salt = makeEccKeyDerivationSalt("opcua-secret", length, clientNonce, serverNonce);
                const keyData = deriveEccKeyData(sharedSecret, salt, hash, length);
                expect(keyData.toString("hex")).toBe(hkdfByHand(sharedSecret, salt, hash, length).toString("hex"));
            });
        }
    }

    // the values come from a second implementation of RFC 5869, in another language
    const longInfoAnswers: { hash: EccKeyDerivationHash; saltLength: number; keyData: string }[] = [
        {
            hash: "SHA-256",
            saltLength: 1025,
            keyData:
                "4c863916b7285329b29a6474e7a7f62c13052a62a43716725b14fd8d736fc6fce8e3516769879e687375eb181ffb0af9" +
                "1a19ff8a3a6e550a84ee935c9335f3abc7730477ef273192d20e72e621bd873e",
        },
        {
            hash: "SHA-256",
            saltLength: 2414,
            keyData:
                "2c86a5f2d7d48637d7815304bce200bcc7f110f0f2ff35109bc79a67c8b8919dd41b13ee7b0b1f958eed7ebbabf45ec0" +
                "ea5dda64670a5f73788feb76a8a554d7b120b275e6660cd41cf30a3f0f940f65",
        },
        {
            hash: "SHA-384",
            saltLength: 1025,
            keyData:
                "68515aa065752affa9e303a20ac5a21e945d8d2bac1d21f2307711b120dd860805a0d4c56d54361164b7fd17ab6fe2ab" +
                "20cb4709f7767cdc5ba4fe9c8d4f1e8e008bf0e598ab31e7b88909f3ffb5b385",
        },
        {
            hash: "SHA-384",
            saltLength: 2414,
            keyData:
                "4da2e50f70cb47e359ca0375b02bfc7ecb4fae9a0177cd6a3d2479b00096f0da2bbecca5d57583ca1cc2cfd39bf3ca47" +
                "4fb42c4d0ef6fad25f9d443c2b60abd1296f2a2a528de1003ff58d2396b11c07",
        },
    ];
    for (const { hash, saltLength, keyData } of longInfoAnswers) {
        it(`ECC-6b derives 80 bytes with HKDF ${hash} and a salt of ${saltLength} bytes, more than 1024`, () => {
            // Given a secret 01 02 .. 20 and a salt whose byte i is (7 i + 3) modulo 256
            const secret = Buffer.from(Array.from({ length: 32 }, (_, i) => i + 1));
            const salt = Buffer.from(Array.from({ length: saltLength }, (_, i) => (i * 7 + 3) & 0xff));
            // When the key data is derived
            const derived = deriveEccKeyData(secret, salt, hash, 80);
            // Then it is the known answer, and the answer of the HKDF written by hand in this file
            expect(derived.toString("hex")).toBe(keyData);
            expect(derived.toString("hex")).toBe(hkdfByHand(secret, salt, hash, 80).toString("hex"));
        });
    }

    for (const hash of ["SHA-256", "SHA-384"] as const) {
        it(`ECC-6c gives with ${hash} the same key data just under and just over 1024 bytes of salt as the HKDF by hand`, () => {
            for (const saltLength of [1023, 1024, 1025, 1026]) {
                const salt = Buffer.from(Array.from({ length: saltLength }, (_, i) => (i * 13 + 5) & 0xff));
                for (const length of [1, 48, 49, 200]) {
                    const derived = deriveEccKeyData(sharedSecret, salt, hash, length);
                    expect(derived.toString("hex")).toBe(hkdfByHand(sharedSecret, salt, hash, length).toString("hex"));
                }
            }
        });
    }

    it("ECC-7 refuses an empty secret, a length out of range and an unknown hash", () => {
        const salt = makeEccKeyDerivationSalt("opcua-client", 64, clientNonce, serverNonce);
        expect(() => deriveEccKeyData(Buffer.alloc(0), salt, "SHA-256", 64)).toThrow(/shared secret is empty/);
        expect(() => deriveEccKeyData(sharedSecret, salt, "SHA-256", 0)).toThrow(/length is from 1/);
        expect(() => deriveEccKeyData(sharedSecret, salt, "SHA-256", 255 * 32 + 1)).toThrow(/length is from 1/);
        expect(() => deriveEccKeyData(sharedSecret, salt, "SHA-1" as EccKeyDerivationHash, 64)).toThrow(/unsupported hash/);
    });

    it("ECC-8 cuts the keys of ECC_nistP256: signing key 32, encrypting key 16, initialization vector 16", () => {
        const lengths = { signingKeyLength: 32, encryptingKeyLength: 16, initializationVectorLength: 16 };
        const { clientKeys, serverKeys } = computeEccDerivedKeys({
            sharedSecret,
            clientNonce,
            serverNonce,
            hash: "SHA-256",
            ...lengths,
        });

        // the key data of the client: its nonce first, then the nonce of the server
        const clientData = hkdfByHand(
            sharedSecret,
            Buffer.concat([hex("4000"), Buffer.from("opcua-client"), clientNonce, serverNonce]),
            "SHA-256",
            64,
        );
        expect(clientKeys.signingKey.equals(clientData.subarray(0, 32))).toBe(true);
        expect(clientKeys.encryptingKey.equals(clientData.subarray(32, 48))).toBe(true);
        expect(clientKeys.initializationVector.equals(clientData.subarray(48, 64))).toBe(true);

        // the key data of the server: its nonce first
        const serverData = hkdfByHand(
            sharedSecret,
            Buffer.concat([hex("4000"), Buffer.from("opcua-server"), serverNonce, clientNonce]),
            "SHA-256",
            64,
        );
        expect(serverKeys.signingKey.equals(serverData.subarray(0, 32))).toBe(true);
        expect(serverKeys.encryptingKey.equals(serverData.subarray(32, 48))).toBe(true);
        expect(serverKeys.initializationVector.equals(serverData.subarray(48, 64))).toBe(true);

        expect(clientKeys.signingKey.equals(serverKeys.signingKey)).toBe(false);
    });

    it("ECC-9 with mode Sign derives the signing key only, and the length in the salt follows", () => {
        const { clientKeys } = computeEccDerivedKeys({
            sharedSecret,
            clientNonce,
            serverNonce,
            hash: "SHA-384",
            signingKeyLength: 48,
            encryptingKeyLength: 0,
            initializationVectorLength: 0,
        });
        const expected = hkdfByHand(
            sharedSecret,
            Buffer.concat([hex("3000"), Buffer.from("opcua-client"), clientNonce, serverNonce]),
            "SHA-384",
            48,
        );
        expect(clientKeys.signingKey.equals(expected)).toBe(true);
        expect(clientKeys.encryptingKey.length).toBe(0);
        expect(clientKeys.initializationVector.length).toBe(0);

        expect(() =>
            computeEccDerivedKeys({
                sharedSecret,
                clientNonce,
                serverNonce,
                hash: "SHA-256",
                signingKeyLength: -1,
                encryptingKeyLength: 16,
                initializationVectorLength: 16,
            }),
        ).toThrow(/0 or more/);
    });

    it("ECC-10 a client and a server get the same keys from a handshake", () => {
        // Given the two ephemeral keys of a handshake
        const client = new EphemeralEcKey("prime256v1");
        const server = new EphemeralEcKey("prime256v1");
        const lengths = { signingKeyLength: 32, encryptingKeyLength: 16, initializationVectorLength: 16 };

        // When each side derives the keys with its own shared secret
        const onClient = computeEccDerivedKeys({
            sharedSecret: client.computeSharedSecret(server.publicKey),
            clientNonce: client.publicKey,
            serverNonce: server.publicKey,
            hash: "SHA-256",
            ...lengths,
        });
        const onServer = computeEccDerivedKeys({
            sharedSecret: server.computeSharedSecret(client.publicKey),
            clientNonce: client.publicKey,
            serverNonce: server.publicKey,
            hash: "SHA-256",
            ...lengths,
        });

        // Then the keys are the same on the two sides
        expect(onClient).toEqual(onServer);
    });
});

describe("verifyEcdsaSignature", () => {
    const data = Buffer.from("the bytes of an OpenSecureChannel chunk");

    for (const { namedCurve, publicKeyLength, hash } of curves) {
        it(`ECC-11 accepts the signature of IEcKeyOperations on ${namedCurve} and refuses a changed one`, async () => {
            // Given a key on the curve and a signature of the data
            const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve });
            const signature = await ecKeyOperationsFromPrivateKey(privateKey).sign(data, { hash });
            expect(signature.length).toBe(publicKeyLength);

            // Then the signature is valid for the data and the key, as a KeyObject or in PEM
            expect(verifyEcdsaSignature(data, signature, publicKey, { hash })).toBe(true);
            const pem = publicKey.export({ type: "spki", format: "pem" }) as string;
            expect(verifyEcdsaSignature(data, signature, pem, { hash })).toBe(true);

            // And it is not valid for other data, a changed byte, another key or another hash
            expect(verifyEcdsaSignature(Buffer.concat([data, Buffer.from([0])]), signature, publicKey, { hash })).toBe(false);
            const changed = Buffer.from(signature);
            changed[changed.length - 1] ^= 1;
            expect(verifyEcdsaSignature(data, changed, publicKey, { hash })).toBe(false);
            const otherKey = generateKeyPairSync("ec", { namedCurve }).publicKey;
            expect(verifyEcdsaSignature(data, signature, otherKey, { hash })).toBe(false);
            const otherHash = hash === "SHA-256" ? "SHA-384" : "SHA-256";
            expect(verifyEcdsaSignature(data, signature, publicKey, { hash: otherHash })).toBe(false);
        });
    }

    it("ECC-12 refuses a signature in DER and a signature of another length", () => {
        const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
        const der = signWithNodeCrypto("sha256", data, privateKey);
        const raw = signWithNodeCrypto("sha256", data, { key: privateKey, dsaEncoding: "ieee-p1363" });

        expect(verifyEcdsaSignature(data, raw, publicKey, { hash: "SHA-256" })).toBe(true);
        expect(verifyEcdsaSignature(data, der, publicKey, { hash: "SHA-256" })).toBe(false);
        expect(verifyEcdsaSignature(data, raw.subarray(0, 63), publicKey, { hash: "SHA-256" })).toBe(false);
        expect(verifyEcdsaSignature(data, Buffer.concat([raw, Buffer.from([0])]), publicKey, { hash: "SHA-256" })).toBe(false);
        expect(verifyEcdsaSignature(data, Buffer.alloc(0), publicKey, { hash: "SHA-256" })).toBe(false);
    });

    it("ECC-13 takes the public half of a private key, and refuses a key that is not on a curve", () => {
        const { privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
        const raw = signWithNodeCrypto("sha256", data, { key: privateKey, dsaEncoding: "ieee-p1363" });
        expect(verifyEcdsaSignature(data, raw, privateKey, { hash: "SHA-256" })).toBe(true);
        expect(verifyEcdsaSignature(data, raw, createPublicKey(privateKey), { hash: "SHA-256" })).toBe(true);

        const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey;
        expect(() => verifyEcdsaSignature(data, raw, rsa, { hash: "SHA-256" })).toThrow(/elliptic curve key is required/);
        expect(() => verifyEcdsaSignature(data, raw, privateKey, { hash: "MD5" as "SHA-256" })).toThrow(/unsupported hash/);
    });
});
