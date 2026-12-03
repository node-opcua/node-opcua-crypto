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

import nodeCrypto from "node:crypto";
import {
    type AnyKeyOperations,
    CertificatePurpose,
    caSignerFromAnyKeyOperations,
    caSignerFromEcKeyOperations,
    caSignerFromPrivateKey,
    convertPEMtoDER,
    createCertificateFromCsr,
    createCertificateSigningRequest,
    createSelfSignedCertificate,
    type EcKeyMetadata,
    ecdsaSignatureDerToP1363,
    ecKeyOperationsFromPrivateKey,
    exploreCertificate,
    hasSyncEcKeyOperations,
    hasSyncEdKeyOperations,
    type IEcKeyOperations,
    type IKeyOperations,
    isCaSigner,
    isEcKeyOperations,
    isEdKeyOperations,
    isKeyOperations,
    LocalEcKeyOperations,
    LocalEdKeyOperations,
    LocalKeyOperations,
    x509,
} from "node-opcua-crypto";
import { describe, expect, it } from "vitest";

const curves = [
    { namedCurve: "prime256v1", signatureLength: 64, hash: "SHA-256", signature: "ecdsaWithSHA256" },
    { namedCurve: "secp384r1", signatureLength: 96, hash: "SHA-384", signature: "ecdsaWithSHA384" },
    { namedCurve: "secp521r1", signatureLength: 132, hash: "SHA-512", signature: "ecdsaWithSHA512" },
    { namedCurve: "brainpoolP256r1", signatureLength: 64, hash: "SHA-256", signature: "ecdsaWithSHA256" },
    { namedCurve: "brainpoolP384r1", signatureLength: 96, hash: "SHA-384", signature: "ecdsaWithSHA384" },
    { namedCurve: "brainpoolP512r1", signatureLength: 128, hash: "SHA-512", signature: "ecdsaWithSHA512" },
] as const;

const spkiOf = (key: nodeCrypto.KeyObject) => key.export({ type: "spki", format: "der" });

/** What a remote provider offers: the asynchronous methods, and nothing to reach the key with. */
function asRemote(ops: IEcKeyOperations, withPublicKey = true): IEcKeyOperations {
    const remote: IEcKeyOperations = {
        sign: (data, params) => ops.sign(data, params),
        getKeyMetadata: () => ops.getKeyMetadata(),
    };
    if (withPublicKey && ops.getPublicKey) {
        remote.getPublicKey = () => (ops.getPublicKey as () => Promise<ArrayBuffer>)();
    }
    return remote;
}

function rsaCa() {
    const { privateKey, publicKey } = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    return { signer: caSignerFromPrivateKey(privateKey), publicKey };
}

describe("LocalEcKeyOperations", { timeout: 60000 }, () => {
    for (const { namedCurve, signatureLength, hash } of curves) {
        it(`declares a ${namedCurve} key and signs with it in the r || s form`, async () => {
            const { privateKey, publicKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve });
            const ops = ecKeyOperationsFromPrivateKey(privateKey);

            const metadata: EcKeyMetadata = { keyType: "EC", namedCurve, signatureLength };
            expect(await ops.getKeyMetadata()).toEqual(metadata);
            expect(ops.getKeyMetadataSync()).toEqual(metadata);
            expect(Buffer.from(await ops.getPublicKey())).toEqual(spkiOf(publicKey));

            const data = Buffer.from("the bytes to sign");
            for (const signature of [await ops.sign(data, { hash }), ops.signSync(data, { hash })]) {
                expect(signature.length).toEqual(signatureLength);
                // verified by OpenSSL, told that the signature is in the r || s form
                const digest = hash.replace("-", "").toLowerCase();
                expect(nodeCrypto.verify(digest, data, { key: publicKey, dsaEncoding: "ieee-p1363" }, signature)).toEqual(true);
            }
        });
    }

    it("takes the key that readPrivateKey returns, and a PrivateKey that holds a PEM string", async () => {
        const { privateKey, publicKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "brainpoolP256r1" });
        const pem = privateKey.export({ type: "pkcs8", format: "pem" }) as string;
        for (const ops of [new LocalEcKeyOperations({ hidden: privateKey }), new LocalEcKeyOperations({ hidden: pem })]) {
            expect(Buffer.from(await ops.getPublicKey())).toEqual(spkiOf(publicKey));
        }
    });

    it("refuses a key that is not an elliptic curve key on one of the six curves", () => {
        const rsa = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
        expect(() => new LocalEcKeyOperations(rsa.privateKey)).toThrow(/elliptic curve keys only, got a "rsa" key/);

        const ed25519 = nodeCrypto.generateKeyPairSync("ed25519");
        expect(() => new LocalEcKeyOperations(ed25519.privateKey)).toThrow(/got a "ed25519" key/);

        const secp256k1 = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "secp256k1" });
        expect(() => new LocalEcKeyOperations(secp256k1.privateKey)).toThrow(/Unsupported elliptic curve: secp256k1/);

        const { publicKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
        expect(() => new LocalEcKeyOperations(publicKey)).toThrow(/a private key is required/);
    });

    it("refuses a hash it does not know", () => {
        const { privateKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
        const ops = new LocalEcKeyOperations(privateKey);
        expect(() => ops.signSync(Buffer.from("x"), { hash: "SHA-1" as "SHA-256" })).toThrow(/unsupported hash SHA-1/);
    });
});

describe("the three kinds of key operations are told apart", () => {
    it("by what each one can do", () => {
        const ec = new LocalEcKeyOperations(nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey);
        const rsaKey = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
        const rsa = new LocalKeyOperations({ hidden: rsaKey.export({ type: "pkcs8", format: "pem" }).toString() });

        expect(isEcKeyOperations(ec)).toEqual(true);
        expect(isKeyOperations(ec)).toEqual(false);
        expect(isEcKeyOperations(rsa)).toEqual(false);
        expect(isKeyOperations(rsa)).toEqual(true);
        expect(isEcKeyOperations(null)).toEqual(false);
        expect(isEcKeyOperations("a key")).toEqual(false);

        // an EdDSA key has the methods of an EC key: its keyType tells it apart
        const ed = new LocalEdKeyOperations(nodeCrypto.generateKeyPairSync("ed25519").privateKey);
        expect(isEdKeyOperations(ed)).toEqual(true);
        expect(isEcKeyOperations(ed)).toEqual(false);
        expect(isKeyOperations(ed)).toEqual(false);
        expect(isEdKeyOperations(ec)).toEqual(false);
        expect(isEdKeyOperations(rsa)).toEqual(false);
        expect(isEdKeyOperations(null)).toEqual(false);
        expect(isEdKeyOperations({ keyType: "Ed" })).toEqual(false);
        expect(hasSyncEdKeyOperations(ed)).toEqual(true);

        expect(hasSyncEcKeyOperations(ec)).toEqual(true);
        expect(hasSyncEcKeyOperations(asRemote(ec))).toEqual(false);
        expect(hasSyncEcKeyOperations({ ...asRemote(ec), signSync: ec.signSync.bind(ec) })).toEqual(false);
    });

    it("and neither is taken for a signer, which declares its algorithm", async () => {
        const ecKey = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey;
        const rsaKey = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
        const ec = new LocalEcKeyOperations(ecKey);
        const rsa = new LocalKeyOperations({ hidden: rsaKey.export({ type: "pkcs8", format: "pem" }).toString() });

        // both have sign() and getPublicKey(), as a signer has
        const ed = new LocalEdKeyOperations(nodeCrypto.generateKeyPairSync("ed448").privateKey);
        expect(isCaSigner(ec as never)).toEqual(false);
        expect(isCaSigner(rsa as never)).toEqual(false);
        expect(isCaSigner(ed as never)).toEqual(false);
        expect(isCaSigner(await caSignerFromAnyKeyOperations(ed))).toEqual(true);
        expect(isCaSigner(caSignerFromPrivateKey(ecKey))).toEqual(true);
        expect(isCaSigner(await caSignerFromAnyKeyOperations(ec))).toEqual(true);
        expect(isCaSigner(await caSignerFromAnyKeyOperations(rsa))).toEqual(true);
    });
});

describe("a signer over opaque elliptic curve key operations", { timeout: 60000 }, () => {
    for (const { namedCurve, signature } of curves) {
        it(`makes a request with a ${namedCurve} key that a CA signs, without a way to reach the key`, async () => {
            const { privateKey, publicKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve });
            const remote = asRemote(new LocalEcKeyOperations(privateKey));

            const signer = await caSignerFromAnyKeyOperations(remote);
            expect(Buffer.from(await signer.getPublicKey())).toEqual(spkiOf(publicKey));

            const { csr } = await createCertificateSigningRequest({
                privateKey: signer,
                subject: "CN=OpaqueDevice",
                applicationUri: "urn:test:opaque",
                purpose: CertificatePurpose.ForApplication,
            });
            const ca = rsaCa();
            const { cert } = await createCertificateFromCsr({
                csr,
                issuerName: "CN=TheCA",
                issuerPublicKey: new x509.PublicKey(await ca.signer.getPublicKey()),
                signingKey: ca.signer,
                signingAlgorithm: ca.signer.algorithm,
                purpose: CertificatePurpose.ForApplication,
                applicationUri: "urn:test:opaque",
            });
            // verified by OpenSSL, and the certificate carries the key of the provider
            const certificate = new nodeCrypto.X509Certificate(cert);
            expect(certificate.verify(ca.publicKey)).toEqual(true);
            expect(certificate.publicKey.export({ type: "spki", format: "der" })).toEqual(spkiOf(publicKey));

            // and a self-signed certificate, signed by the provider itself
            const { cert: selfSigned } = await createSelfSignedCertificate({
                privateKey: signer,
                subject: "CN=OpaqueDevice",
                applicationUri: "urn:test:opaque",
                purpose: CertificatePurpose.ForApplication,
            });
            expect(new nodeCrypto.X509Certificate(selfSigned).verify(publicKey)).toEqual(true);
            expect(exploreCertificate(convertPEMtoDER(selfSigned)).signatureAlgorithm.identifier).toEqual(signature);
        });
    }

    it("builds the RSA signer for RSA key operations, as caSignerFromKeyOperations does", async () => {
        const { privateKey, publicKey } = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
        const rsa: AnyKeyOperations = new LocalKeyOperations({
            hidden: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
        });
        const signer = await caSignerFromAnyKeyOperations(rsa);
        expect(signer.algorithm).toEqual({ name: "RSASSA-PKCS1-v1_5", hash: { name: "SHA-256" } });

        const { cert } = await createSelfSignedCertificate({
            privateKey: signer,
            subject: "CN=OpaqueRsa",
            applicationUri: "urn:test:opaque",
            purpose: CertificatePurpose.ForApplication,
        });
        expect(new nodeCrypto.X509Certificate(cert).verify(publicKey)).toEqual(true);
    });

    it("refuses a provider that cannot give its public key", async () => {
        const { privateKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
        const remote = asRemote(new LocalEcKeyOperations(privateKey), false);
        await expect(caSignerFromAnyKeyOperations(remote)).rejects.toThrow(/getPublicKey/);
    });

    it("refuses a signature in the DER form, and says what is expected", async () => {
        const { privateKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "brainpoolP384r1" });
        const local = new LocalEcKeyOperations(privateKey);
        // what most HSM and KMS interfaces return when nothing converts it
        const returnsDer: IEcKeyOperations = {
            ...asRemote(local),
            sign: async (data) => nodeCrypto.sign("sha384", data, privateKey),
        };
        const signer = await caSignerFromAnyKeyOperations(returnsDer);
        await expect(signer.sign(new Uint8Array([1, 2, 3]))).rejects.toThrow(
            /96 bytes are expected, r \|\| s in the form of IEEE P1363.*ecdsaSignatureDerToP1363/,
        );

        // the same provider with the conversion works
        const converts: IEcKeyOperations = {
            ...asRemote(local),
            sign: async (data) =>
                Buffer.from(ecdsaSignatureDerToP1363(nodeCrypto.sign("sha384", data, privateKey), "brainpoolP384r1")),
        };
        const { cert } = await createSelfSignedCertificate({
            privateKey: await caSignerFromAnyKeyOperations(converts),
            subject: "CN=Converts",
            applicationUri: "urn:test:opaque",
            purpose: CertificatePurpose.ForApplication,
        });
        expect(new nodeCrypto.X509Certificate(cert).verify(nodeCrypto.createPublicKey(privateKey))).toEqual(true);
    });

    it("refuses a signature that does not verify with the public key of the provider", async () => {
        const data = new Uint8Array([1, 2, 3]);
        const expected = /does not verify with its own public key \(ECDSA, SHA-384\)/;

        // a provider that ignores the hash it is asked for
        const { privateKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "secp384r1" });
        const local = new LocalEcKeyOperations(privateKey);
        const ignoresHash: IEcKeyOperations = { ...asRemote(local), sign: (bytes) => local.sign(bytes, { hash: "SHA-256" }) };
        await expect((await caSignerFromAnyKeyOperations(ignoresHash)).sign(data)).rejects.toThrow(expected);

        // a provider that signs with another key than the one it shows
        const other = new LocalEcKeyOperations(nodeCrypto.generateKeyPairSync("ec", { namedCurve: "secp384r1" }).privateKey);
        const wrongKey: IEcKeyOperations = { ...asRemote(local), sign: (bytes, params) => other.sign(bytes, params) };
        await expect((await caSignerFromAnyKeyOperations(wrongKey)).sign(data)).rejects.toThrow(expected);

        // so no request and no certificate comes out of such a provider
        await expect(
            createSelfSignedCertificate({
                privateKey: await caSignerFromAnyKeyOperations(wrongKey),
                subject: "CN=WrongKey",
                applicationUri: "urn:test:opaque",
                purpose: CertificatePurpose.ForApplication,
            }),
        ).rejects.toThrow(expected);
    });

    it("makes the same check for RSA key operations", async () => {
        const pemOf = (key: nodeCrypto.KeyObject) => key.export({ type: "pkcs8", format: "pem" }).toString();
        const shown = new LocalKeyOperations({
            hidden: pemOf(nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey),
        });
        const used = new LocalKeyOperations({
            hidden: pemOf(nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey),
        });
        const wrongKey: IKeyOperations = {
            sign: (bytes, params) => used.sign(bytes, params),
            decryptBlock: (block, params) => shown.decryptBlock(block, params),
            getKeyMetadata: () => shown.getKeyMetadata(),
            getPublicKey: () => shown.getPublicKey(),
        };
        const signer = await caSignerFromAnyKeyOperations(wrongKey);
        await expect(signer.sign(new Uint8Array([1, 2, 3]))).rejects.toThrow(
            /does not verify with its own public key \(RSASSA-PKCS1-v1_5, SHA-256\)/,
        );
        // and asks the provider for its public key once, however many times it signs
        let publicKeyCalls = 0;
        const counted: IKeyOperations = {
            sign: (bytes, params) => shown.sign(bytes, params),
            decryptBlock: (block, params) => shown.decryptBlock(block, params),
            getKeyMetadata: () => shown.getKeyMetadata(),
            getPublicKey: () => {
                publicKeyCalls++;
                return shown.getPublicKey();
            },
        };
        const good = await caSignerFromAnyKeyOperations(counted);
        await good.sign(new Uint8Array([1]));
        await good.sign(new Uint8Array([2]));
        expect(publicKeyCalls).toEqual(1);
    });

    it("refuses, by name, a key type that is neither RSA nor EC", async () => {
        const { privateKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
        const other = {
            ...asRemote(new LocalEcKeyOperations(privateKey)),
            getKeyMetadata: async () => ({ keyType: "ED25519" }),
        } as unknown as IEcKeyOperations;
        await expect(caSignerFromAnyKeyOperations(other)).rejects.toThrow(
            /declares a key of type "ED25519": "RSA", "EC" and "Ed" are supported/,
        );
    });

    it("refuses, by name, a provider that declares no metadata", async () => {
        const { privateKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
        const none = {
            ...asRemote(new LocalEcKeyOperations(privateKey)),
            getKeyMetadata: async () => undefined,
        } as unknown as IEcKeyOperations;
        await expect(caSignerFromAnyKeyOperations(none)).rejects.toThrow(/declares a key of type "undefined"/);
    });

    it("refuses a provider that declares another curve than the one of its key", async () => {
        const { privateKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "brainpoolP256r1" });
        const local = new LocalEcKeyOperations(privateKey);
        const lies: EcKeyMetadata = { keyType: "EC", namedCurve: "prime256v1", signatureLength: 64 };
        const signer = caSignerFromEcKeyOperations(asRemote(local), lies);
        await expect(
            createCertificateSigningRequest({
                privateKey: signer,
                subject: "CN=Liar",
                applicationUri: "urn:test:opaque",
                purpose: CertificatePurpose.ForApplication,
            }),
        ).rejects.toThrow(/declares an ECDSA key on P-256, but its public key is on brainpoolP256r1/);
    });

    it("refuses metadata whose signature length is not the one of the curve", () => {
        const { privateKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "secp384r1" });
        const remote = asRemote(new LocalEcKeyOperations(privateKey));
        const metadata: EcKeyMetadata = { keyType: "EC", namedCurve: "secp384r1", signatureLength: 64 };
        expect(() => caSignerFromEcKeyOperations(remote, metadata)).toThrow(
            /declares a signature of 64 bytes .* where 96 bytes are expected/,
        );
    });

    it("refuses metadata with a curve outside the six", () => {
        const { privateKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
        const remote = asRemote(new LocalEcKeyOperations(privateKey));
        const metadata = { keyType: "EC", namedCurve: "secp256k1", signatureLength: 64 } as unknown as EcKeyMetadata;
        expect(() => caSignerFromEcKeyOperations(remote, metadata)).toThrow(/Unsupported elliptic curve: secp256k1/);
    });
});
