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
    type CaSigner,
    CertificatePurpose,
    caSignerFromPrivateKey,
    convertPEMtoDER,
    createCertificateFromCsr,
    createCertificateSigningRequest,
    exploreCertificate,
    exploreCertificateSigningRequest,
    x509,
} from "node-opcua-crypto";
import { describe, expect, it, vi } from "vitest";

const keyKinds = [
    { name: "RSA 2048", keyType: "rsa", namedCurve: undefined, signature: "sha256WithRSAEncryption", keyLength: 256 },
    { name: "prime256v1", keyType: "ec", namedCurve: "prime256v1", signature: "ecdsaWithSHA256", keyLength: 64 },
    { name: "secp384r1", keyType: "ec", namedCurve: "secp384r1", signature: "ecdsaWithSHA384", keyLength: 96 },
    { name: "secp521r1", keyType: "ec", namedCurve: "secp521r1", signature: "ecdsaWithSHA512", keyLength: 132 },
    { name: "brainpoolP256r1", keyType: "ec", namedCurve: "brainpoolP256r1", signature: "ecdsaWithSHA256", keyLength: 64 },
    { name: "brainpoolP384r1", keyType: "ec", namedCurve: "brainpoolP384r1", signature: "ecdsaWithSHA384", keyLength: 96 },
    { name: "brainpoolP512r1", keyType: "ec", namedCurve: "brainpoolP512r1", signature: "ecdsaWithSHA512", keyLength: 128 },
] as const;

function makeKeyPair(namedCurve: string | undefined) {
    return namedCurve
        ? nodeCrypto.generateKeyPairSync("ec", { namedCurve })
        : nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
}

async function makeRequest(namedCurve: string | undefined, commonName = "Requester") {
    const { privateKey, publicKey } = makeKeyPair(namedCurve);
    const { csr } = await createCertificateSigningRequest({
        privateKey: caSignerFromPrivateKey(privateKey),
        subject: `CN=${commonName}`,
        dns: ["localhost"],
        applicationUri: "urn:test:requester",
        purpose: CertificatePurpose.ForApplication,
    });
    return { csr, publicKey };
}

function makeCa(namedCurve: string | undefined) {
    const { privateKey, publicKey } = makeKeyPair(namedCurve);
    const signer = caSignerFromPrivateKey(privateKey);
    return { signer, publicKey };
}

async function sign(csr: string | Buffer, ca: { signer: CaSigner }) {
    return createCertificateFromCsr({
        csr: typeof csr === "string" ? csr : new Uint8Array(csr),
        issuerName: "CN=TheCA",
        issuerPublicKey: new x509.PublicKey(await ca.signer.getPublicKey()),
        signingKey: ca.signer,
        signingAlgorithm: ca.signer.algorithm,
        purpose: CertificatePurpose.ForApplication,
        applicationUri: "urn:test:requester",
    });
}

const spkiOf = (key: nodeCrypto.KeyObject) => key.export({ type: "spki", format: "der" });

describe("createCertificateFromCsr: the request must prove its key", { timeout: 60000 }, () => {
    for (const { name, namedCurve } of keyKinds) {
        it(`signs a genuine request with a ${name} key, and certifies that key`, async () => {
            const ca = makeCa(undefined);
            const { csr, publicKey } = await makeRequest(namedCurve);

            const { cert } = await sign(csr, ca);

            const certificate = new nodeCrypto.X509Certificate(cert);
            // verified by OpenSSL, and not by the library that made it
            expect(certificate.verify(ca.publicKey)).toEqual(true);
            expect(certificate.publicKey.export({ type: "spki", format: "der" })).toEqual(spkiOf(publicKey));
            expect(exploreCertificate(convertPEMtoDER(cert)).tbsCertificate.subject.commonName).toEqual("Requester");
        });
    }

    it("judges an RSA or ECDSA request with OpenSSL, and asks WebCrypto nothing", async () => {
        // if the OpenSSL check ever stops judging, WebCrypto takes over in
        // silence and requests on a brainpool curve are refused again
        const webCryptoVerify = vi.spyOn(crypto.subtle, "verify");
        try {
            const ca = makeCa(undefined);
            for (const namedCurve of [undefined, "prime256v1", "secp384r1"]) {
                const { csr } = await makeRequest(namedCurve);
                await sign(csr, ca);
            }
            expect(webCryptoVerify).not.toHaveBeenCalled();
        } finally {
            webCryptoVerify.mockRestore();
        }
    });

    it("lets WebCrypto judge a signature that OpenSSL does not take here, and still refuses a changed request", async () => {
        const keys = (await crypto.subtle.generateKey(
            { name: "RSA-PSS", hash: "SHA-256", publicExponent: new Uint8Array([1, 0, 1]), modulusLength: 2048 },
            true,
            ["sign", "verify"],
        )) as CryptoKeyPair;
        const request = await x509.Pkcs10CertificateRequestGenerator.create({
            name: "CN=Requester",
            keys,
            signingAlgorithm: { name: "RSA-PSS", hash: "SHA-256", saltLength: 32 } as unknown as Algorithm,
        });
        const ca = makeCa(undefined);
        const webCryptoVerify = vi.spyOn(crypto.subtle, "verify");
        try {
            await sign(request.toString("pem"), ca);
            expect(webCryptoVerify).toHaveBeenCalledTimes(1);
        } finally {
            webCryptoVerify.mockRestore();
        }

        const der = Buffer.from(request.rawData);
        der.write("Impostor!", der.indexOf("Requester"));
        await expect(sign(der, ca)).rejects.toThrow(/does not verify/);
    });

    it("lets a brainpool CA sign a brainpool request", async () => {
        const ca = makeCa("brainpoolP384r1");
        const { csr, publicKey } = await makeRequest("brainpoolP512r1");
        const { cert } = await sign(csr, ca);

        const certificate = new nodeCrypto.X509Certificate(cert);
        expect(certificate.verify(ca.publicKey)).toEqual(true);
        expect(certificate.publicKey.export({ type: "spki", format: "der" })).toEqual(spkiOf(publicKey));
        const info = exploreCertificate(convertPEMtoDER(cert));
        expect(info.signatureAlgorithm.identifier).toEqual("ecdsaWithSHA384");
        expect(info.tbsCertificate.subjectPublicKeyInfo.namedCurve).toEqual("brainpoolP512r1");
    });

    for (const { name, namedCurve } of keyKinds) {
        it(`refuses a ${name} request whose subject was changed after it was signed`, async () => {
            const ca = makeCa(undefined);
            const { csr } = await makeRequest(namedCurve, "Requester");
            const der = Buffer.from(convertPEMtoDER(csr));
            const at = der.indexOf("Requester");
            expect(at).toBeGreaterThan(0);
            der.write("Impostor!", at);

            await expect(sign(der, ca)).rejects.toThrow(/does not verify/);
        });

        it(`refuses a ${name} request whose key was replaced after it was signed`, async () => {
            const ca = makeCa(undefined);
            const { csr, publicKey } = await makeRequest(namedCurve);
            const der = Buffer.from(convertPEMtoDER(csr));

            // another key of the same kind has an encoding of the same length
            const mine = spkiOf(publicKey);
            let other = spkiOf(makeKeyPair(namedCurve).publicKey);
            while (other.length !== mine.length) {
                other = spkiOf(makeKeyPair(namedCurve).publicKey);
            }
            const at = der.indexOf(mine);
            expect(at).toBeGreaterThan(0);
            other.copy(der, at);

            await expect(sign(der, ca)).rejects.toThrow(/does not verify/);
        });
    }

    it("refuses a request that carries one key and is signed with another", async () => {
        for (const namedCurve of [undefined, "prime256v1", "brainpoolP384r1"]) {
            const shown = caSignerFromPrivateKey(makeKeyPair(namedCurve).privateKey);
            const used = caSignerFromPrivateKey(makeKeyPair(namedCurve).privateKey);
            const liar: CaSigner = {
                algorithm: shown.algorithm,
                getPublicKey: () => shown.getPublicKey(),
                sign: (tbs) => used.sign(tbs),
            };
            const { csr } = await createCertificateSigningRequest({
                privateKey: liar,
                subject: "CN=Liar",
                applicationUri: "urn:test:liar",
                purpose: CertificatePurpose.ForApplication,
            });
            await expect(sign(csr, makeCa(undefined))).rejects.toThrow(/does not verify/);
        }
    });
});

describe("createCertificateFromCsr: the kinds of key it issues for", { timeout: 60000 }, () => {
    const der = (tag: number, body: Buffer) => {
        const n = body.length;
        const length = n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]);
        return Buffer.concat([Buffer.from([tag]), length, body]);
    };
    const ECDSA_WITH_SHA256 = der(0x30, der(0x06, Buffer.from([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])));
    const SUBJECT_CN_X = Buffer.from("300c310a300806035504030c0178", "hex");

    /**
     * A request built by hand: genuine, signed by the private key of the
     * public key it carries, and declared as signed with ecdsa-with-SHA256.
     */
    function handMadeRequest({ privateKey, publicKey }: { privateKey: nodeCrypto.KeyObject; publicKey: nodeCrypto.KeyObject }) {
        const toBeSigned = der(
            0x30,
            Buffer.concat([Buffer.from([0x02, 0x01, 0x00]), SUBJECT_CN_X, spkiOf(publicKey), Buffer.from([0xa0, 0x00])]),
        );
        const signature = nodeCrypto.sign("sha256", toBeSigned, privateKey);
        const request = der(
            0x30,
            Buffer.concat([toBeSigned, ECDSA_WITH_SHA256, der(0x03, Buffer.concat([Buffer.from([0]), signature]))]),
        );
        return new Uint8Array(request);
    }

    it("signs a hand-made request with a key on a named curve, so the next two refusals are about the key", async () => {
        const keys = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
        const { cert } = await sign(Buffer.from(handMadeRequest(keys)), makeCa(undefined));
        expect(new nodeCrypto.X509Certificate(cert).publicKey.export({ type: "spki", format: "der" })).toEqual(
            spkiOf(keys.publicKey),
        );
    });

    it("does not issue for an elliptic curve key that spells out its curve parameters", async () => {
        const keys = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1", paramEncoding: "explicit" });
        // OpenSSL itself verifies this request: the refusal is a choice of this library
        await expect(sign(Buffer.from(handMadeRequest(keys)), makeCa(undefined))).rejects.toThrow();
    });

    it("does not issue for a DSA key, also when the request calls its signature ECDSA", async () => {
        const keys = nodeCrypto.generateKeyPairSync("dsa", { modulusLength: 2048, divisorLength: 256 });
        await expect(sign(Buffer.from(handMadeRequest(keys)), makeCa(undefined))).rejects.toThrow();
    });

    it("does not issue for an RSA key when the request calls its signature ECDSA", async () => {
        const keys = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
        await expect(sign(Buffer.from(handMadeRequest(keys)), makeCa(undefined))).rejects.toThrow();
    });
});

describe("exploreCertificateSigningRequest", { timeout: 60000 }, () => {
    for (const { name, keyType, namedCurve, signature, keyLength } of keyKinds) {
        it(`describes a request with a ${name} key`, async () => {
            const { csr } = await makeRequest(namedCurve);
            const info = exploreCertificateSigningRequest(convertPEMtoDER(csr));

            expect(info.subject.commonName).toEqual("Requester");
            expect(info.subjectPublicKeyInfo.keyType).toEqual(keyType);
            expect(info.subjectPublicKeyInfo.namedCurve).toEqual(namedCurve);
            expect(info.subjectPublicKeyInfo.keyLength).toEqual(keyLength);
            expect(info.signatureAlgorithm?.identifier).toEqual(signature);
            expect(info.extensionRequest.subjectAltName.uniformResourceIdentifier).toEqual(["urn:test:requester"]);
            expect(info.extensionRequest.subjectAltName.dNSName).toEqual(["localhost"]);
        });
    }

    async function requestWith(options: Partial<Parameters<typeof x509.Pkcs10CertificateRequestGenerator.create>[0]>) {
        const keys = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
            "sign",
            "verify",
        ])) as CryptoKeyPair;
        const csr = await x509.Pkcs10CertificateRequestGenerator.create({
            name: "CN=Plain",
            keys,
            signingAlgorithm: { name: "ECDSA", hash: "SHA-256" },
            ...options,
        });
        return Buffer.from(csr.rawData);
    }

    it("accepts a request that asks for no extension", async () => {
        const info = exploreCertificateSigningRequest(await requestWith({}));
        expect(info.subject.commonName).toEqual("Plain");
        expect(info.subjectPublicKeyInfo.namedCurve).toEqual("prime256v1");
        expect(info.signatureAlgorithm?.identifier).toEqual("ecdsaWithSHA256");
        expect(info.extensionRequest).toEqual({});
    });

    it("finds the extensions when another attribute comes with them", async () => {
        const info = exploreCertificateSigningRequest(
            await requestWith({
                attributes: [new x509.ChallengePasswordAttribute("not a secret")],
                extensions: [new x509.SubjectAlternativeNameExtension([{ type: "url", value: "urn:test:plain" }])],
            }),
        );
        expect(info.extensionRequest.subjectAltName.uniformResourceIdentifier).toEqual(["urn:test:plain"]);
    });

    it("refuses bytes that are not a request", async () => {
        expect(() => exploreCertificateSigningRequest(Buffer.from("not a request"))).toThrow();
        // a well-formed structure of another kind: a public key
        const { publicKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
        expect(() => exploreCertificateSigningRequest(spkiOf(publicKey))).toThrow();
    });
});
