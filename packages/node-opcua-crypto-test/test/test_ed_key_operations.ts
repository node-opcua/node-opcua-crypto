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
    CertificatePurpose,
    caSignerFromAnyKeyOperations,
    caSignerFromEdKeyOperations,
    caSignerFromPrivateKey,
    createCertificateFromCsr,
    createCertificateSigningRequest,
    createSelfSignedCertificate,
    type EdKeyMetadata,
    edKeyOperationsFromPrivateKey,
    hasSyncEdKeyOperations,
    type IEdKeyOperations,
    LocalEdKeyOperations,
    x509,
} from "node-opcua-crypto";
import { describe, expect, it } from "vitest";

const edKeys = [
    { type: "ed25519", keyName: "Ed25519", signatureLength: 64 },
    { type: "ed448", keyName: "Ed448", signatureLength: 114 },
] as const;

const spkiOf = (key: nodeCrypto.KeyObject) => key.export({ type: "spki", format: "der" });

/** What a remote provider offers: the asynchronous methods, and nothing to reach the key with. */
function asRemote(ops: IEdKeyOperations): IEdKeyOperations {
    return {
        keyType: "Ed",
        sign: (data) => ops.sign(data),
        getKeyMetadata: () => ops.getKeyMetadata(),
        getPublicKey: () => (ops.getPublicKey as () => Promise<ArrayBuffer>)(),
    };
}

describe("LocalEdKeyOperations", () => {
    for (const { type, keyName, signatureLength } of edKeys) {
        it(`declares an ${keyName} key and signs with it`, async () => {
            const { privateKey, publicKey } = nodeCrypto.generateKeyPairSync(type as "ed25519");
            const ops = edKeyOperationsFromPrivateKey(privateKey);
            expect(hasSyncEdKeyOperations(ops)).toEqual(true);
            expect(await ops.getKeyMetadata()).toEqual({ keyType: "Ed", keyName, signatureLength });
            expect(Buffer.from(await ops.getPublicKey())).toEqual(spkiOf(publicKey));
            const data = Buffer.from("some data to sign");
            const signature = await ops.sign(data);
            expect(signature.length).toEqual(signatureLength);
            expect(nodeCrypto.verify(null, data, publicKey, signature)).toEqual(true);
        });
    }

    it("refuses a key that is not an EdDSA key", () => {
        const { privateKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
        expect(() => new LocalEdKeyOperations(privateKey)).toThrow(/Ed25519 and Ed448 keys only, got a "ec" key/);
        const { publicKey } = nodeCrypto.generateKeyPairSync("ed25519");
        expect(() => new LocalEdKeyOperations(publicKey)).toThrow(/a private key is required/);
    });
});

describe("a signer over opaque EdDSA key operations", { timeout: 60000 }, () => {
    for (const { type, keyName } of edKeys) {
        it(`makes a request with an ${keyName} key that a CA signs, without a way to reach the key`, async () => {
            const { privateKey, publicKey } = nodeCrypto.generateKeyPairSync(type as "ed25519");
            const signer = await caSignerFromAnyKeyOperations(asRemote(new LocalEdKeyOperations(privateKey)));
            expect(signer.algorithm).toEqual({ name: keyName });

            const { csr } = await createCertificateSigningRequest({
                privateKey: signer,
                subject: "CN=OpaqueDevice",
                applicationUri: "urn:test:opaque",
                purpose: CertificatePurpose.ForApplication,
            });
            const ca = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
            const caSigner = caSignerFromPrivateKey(ca.privateKey);
            const { cert } = await createCertificateFromCsr({
                csr,
                issuerName: "CN=TheCA",
                issuerPublicKey: new x509.PublicKey(await caSigner.getPublicKey()),
                signingKey: caSigner,
                signingAlgorithm: caSigner.algorithm,
                purpose: CertificatePurpose.ForApplication,
                applicationUri: "urn:test:opaque",
            });
            const certificate = new nodeCrypto.X509Certificate(cert);
            expect(certificate.verify(ca.publicKey)).toEqual(true);
            expect(certificate.publicKey.export({ type: "spki", format: "der" })).toEqual(spkiOf(publicKey));

            const { cert: selfSigned } = await createSelfSignedCertificate({
                privateKey: signer,
                subject: "CN=OpaqueDevice",
                applicationUri: "urn:test:opaque",
                purpose: CertificatePurpose.ForApplication,
            });
            expect(new nodeCrypto.X509Certificate(selfSigned).verify(publicKey)).toEqual(true);
        });
    }

    it("refuses a signature of the wrong length", async () => {
        const { privateKey } = nodeCrypto.generateKeyPairSync("ed25519");
        const local = new LocalEdKeyOperations(privateKey);
        const short: IEdKeyOperations = { ...asRemote(local), sign: async (data) => (await local.sign(data)).subarray(0, 63) };
        const signer = await caSignerFromAnyKeyOperations(short);
        await expect(signer.sign(new Uint8Array([1, 2, 3]))).rejects.toThrow(
            /EdDSA signature of 63 bytes for an Ed25519 key: 64 bytes are expected/,
        );
    });

    it("refuses a signature that does not verify with the public key of the provider", async () => {
        const shown = new LocalEdKeyOperations(nodeCrypto.generateKeyPairSync("ed25519").privateKey);
        const used = new LocalEdKeyOperations(nodeCrypto.generateKeyPairSync("ed25519").privateKey);
        const wrongKey: IEdKeyOperations = { ...asRemote(shown), sign: (data) => used.sign(data) };
        const signer = await caSignerFromAnyKeyOperations(wrongKey);
        await expect(signer.sign(new Uint8Array([1, 2, 3]))).rejects.toThrow(/does not verify with its own public key \(EdDSA\)/);
    });

    it("refuses metadata that does not describe an EdDSA key, or with the wrong signature length", async () => {
        const ops = asRemote(new LocalEdKeyOperations(nodeCrypto.generateKeyPairSync("ed448").privateKey));
        const wrongLength: EdKeyMetadata = { keyType: "Ed", keyName: "Ed448", signatureLength: 64 };
        expect(() => caSignerFromEdKeyOperations(ops, wrongLength)).toThrow(/114 bytes are expected/);
        const wrongName = { keyType: "Ed", keyName: "X448", signatureLength: 56 } as unknown as EdKeyMetadata;
        expect(() => caSignerFromEdKeyOperations(ops, wrongName)).toThrow(/must describe an "Ed25519" or an "Ed448" key/);
        const noPublicKey: IEdKeyOperations = { keyType: "Ed", sign: ops.sign, getKeyMetadata: ops.getKeyMetadata };
        const metadata = await ops.getKeyMetadata();
        expect(() => caSignerFromEdKeyOperations(noPublicKey, metadata)).toThrow(/requires .* getPublicKey/);
    });
});
