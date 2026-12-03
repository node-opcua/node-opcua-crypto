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
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
    type AnyCurvePrivateKeyAlgorithm,
    asn1,
    type CaSigner,
    CertificatePurpose,
    caSignerFromPrivateKey,
    convertPEMtoDER,
    createCertificateFromCsr,
    createCertificateSigningRequest,
    createCrl,
    createSelfSignedCertificate,
    exploreCertificate,
    generateKeyPair,
    generatePrivateKeyFile,
    readPrivateKey,
    verifyCrlIssuedByCertificate,
    webCryptoFromSigner,
    x509,
} from "node-opcua-crypto";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

const curves = [
    { namedCurve: "prime256v1", declared: "P-256", hash: "SHA-256", signature: "ecdsaWithSHA256" },
    { namedCurve: "secp384r1", declared: "P-384", hash: "SHA-384", signature: "ecdsaWithSHA384" },
    { namedCurve: "secp521r1", declared: "P-521", hash: "SHA-512", signature: "ecdsaWithSHA512" },
    { namedCurve: "brainpoolP256r1", declared: "brainpoolP256r1", hash: "SHA-256", signature: "ecdsaWithSHA256" },
    { namedCurve: "brainpoolP384r1", declared: "brainpoolP384r1", hash: "SHA-384", signature: "ecdsaWithSHA384" },
    { namedCurve: "brainpoolP512r1", declared: "brainpoolP512r1", hash: "SHA-512", signature: "ecdsaWithSHA512" },
] as const;

const fixture = (name: string) => path.join(__dirname, `../test-fixtures/ecc_certificates/${name}`);

function ecSigner(namedCurve: string): { signer: CaSigner; publicKey: nodeCrypto.KeyObject } {
    const { privateKey, publicKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve });
    return { signer: caSignerFromPrivateKey(privateKey), publicKey };
}

/** Verifies a certificate signature with OpenSSL (through node:crypto), and not with the library that produced it. */
function certificateVerifiedByOpenSSL(certificatePem: string, issuerPublicKey: nodeCrypto.KeyObject): boolean {
    return new nodeCrypto.X509Certificate(certificatePem).verify(issuerPublicKey);
}

/**
 * Verifies, with OpenSSL, the signature of a structure of the form
 * SEQUENCE { toBeSigned, signatureAlgorithm, signature BIT STRING }:
 * a certificate signing request.
 */
function outerSignatureVerifiedByOpenSSL(pem: string, publicKey: nodeCrypto.KeyObject, hash: string): boolean {
    const der = convertPEMtoDER(pem);
    const [toBeSigned, , signature] = asn1.readStruct(der, asn1.readTag(der, 0));
    const toBeSignedBytes = der.subarray(toBeSigned.start, toBeSigned.position + toBeSigned.length);
    const signatureBytes = asn1.readSignatureValueBin(der, signature);
    return nodeCrypto.verify(hash.replace("-", "").toLowerCase(), toBeSignedBytes, publicKey, signatureBytes);
}

describe("caSignerFromPrivateKey", { timeout: 60000 }, () => {
    for (const { namedCurve, declared, hash, signature } of curves) {
        describe(`with a key on ${namedCurve}`, () => {
            it("reads the curve and the hash from the key", async () => {
                const { signer, publicKey } = ecSigner(namedCurve);
                expect(signer.algorithm).toEqual({ name: "ECDSA", namedCurve: declared, hash: { name: hash } });
                expect(Buffer.from(await signer.getPublicKey())).toEqual(publicKey.export({ type: "spki", format: "der" }));
            });

            it("creates a self-signed certificate that OpenSSL verifies", async () => {
                const { signer, publicKey } = ecSigner(namedCurve);
                const { cert } = await createSelfSignedCertificate({
                    privateKey: signer,
                    subject: "CN=SelfSigned",
                    dns: ["localhost"],
                    applicationUri: "urn:test:signer",
                    purpose: CertificatePurpose.ForApplication,
                });
                expect(certificateVerifiedByOpenSSL(cert, publicKey)).toEqual(true);

                const info = exploreCertificate(convertPEMtoDER(cert));
                expect(info.signatureAlgorithm.identifier).toEqual(signature);
                expect(info.tbsCertificate.subjectPublicKeyInfo.namedCurve).toEqual(namedCurve);
                expect(info.tbsCertificate.extensions?.subjectKeyIdentifier).toBeTruthy();
                expect(info.tbsCertificate.extensions?.authorityKeyIdentifier?.keyIdentifier).toBeTruthy();
                expect(info.tbsCertificate.extensions?.keyUsage?.keyAgreement).toEqual(true);
                expect(info.tbsCertificate.extensions?.keyUsage?.keyEncipherment).toEqual(false);
            });

            it("creates a certificate signing request that OpenSSL verifies", async () => {
                const { signer, publicKey } = ecSigner(namedCurve);
                const { csr } = await createCertificateSigningRequest({
                    privateKey: signer,
                    subject: "CN=Request",
                    applicationUri: "urn:test:signer",
                    purpose: CertificatePurpose.ForApplication,
                });
                expect(outerSignatureVerifiedByOpenSSL(csr, publicKey, hash)).toEqual(true);
                // and the request carries the key of the signer
                const request = new x509.Pkcs10CertificateRequest(csr);
                expect(Buffer.from(request.publicKey.rawData)).toEqual(publicKey.export({ type: "spki", format: "der" }));
            });

            it("signs, as a CA, a certificate and a CRL that verify against its own certificate", async () => {
                const { signer, publicKey } = ecSigner(namedCurve);
                const { cert: caCert } = await createSelfSignedCertificate({
                    privateKey: signer,
                    subject: "CN=SignerCA",
                    purpose: CertificatePurpose.ForCertificateAuthority,
                });
                expect(certificateVerifiedByOpenSSL(caCert, publicKey)).toEqual(true);

                const issuerPublicKey = new x509.PublicKey(await signer.getPublicKey());

                const { privateKey: leafPrivateKey } = await generateKeyPair(2048);
                const { csr } = await createCertificateSigningRequest({
                    privateKey: leafPrivateKey,
                    subject: "CN=Leaf",
                    applicationUri: "urn:test:leaf",
                    purpose: CertificatePurpose.ForApplication,
                });
                const { cert } = await createCertificateFromCsr({
                    csr,
                    issuerName: "CN=SignerCA",
                    issuerPublicKey,
                    signingKey: signer,
                    signingAlgorithm: signer.algorithm,
                    purpose: CertificatePurpose.ForApplication,
                    applicationUri: "urn:test:leaf",
                });
                expect(certificateVerifiedByOpenSSL(cert, publicKey)).toEqual(true);
                expect(exploreCertificate(convertPEMtoDER(cert)).signatureAlgorithm.identifier).toEqual(signature);

                const { crl } = await createCrl({
                    issuerName: "CN=SignerCA",
                    issuerPublicKey,
                    signingKey: signer,
                    signingAlgorithm: signer.algorithm,
                    crlNumber: 1,
                    entries: [{ serialNumber: "0A" }],
                });
                expect(verifyCrlIssuedByCertificate(convertPEMtoDER(crl), convertPEMtoDER(caCert))).toEqual(true);
            });
        });
    }

    it("signs with RSASSA-PKCS1-v1_5 and SHA-256 for an RSA key", async () => {
        const { privateKey, publicKey } = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
        const signer = caSignerFromPrivateKey(privateKey);
        expect(signer.algorithm).toEqual({ name: "RSASSA-PKCS1-v1_5", hash: { name: "SHA-256" } });

        const { cert } = await createSelfSignedCertificate({
            privateKey: signer,
            subject: "CN=RsaSigner",
            applicationUri: "urn:test:signer",
            purpose: CertificatePurpose.ForApplication,
        });
        expect(certificateVerifiedByOpenSSL(cert, publicKey)).toEqual(true);
        const info = exploreCertificate(convertPEMtoDER(cert));
        expect(info.signatureAlgorithm.identifier).toEqual("sha256WithRSAEncryption");
        expect(info.tbsCertificate.extensions?.keyUsage?.keyEncipherment).toEqual(true);
    });

    it("takes the key that readPrivateKey returns", async () => {
        const signer = caSignerFromPrivateKey(readPrivateKey(fixture("brainpoolP384r1_key.pem")));
        const certificate = new nodeCrypto.X509Certificate(fs.readFileSync(fixture("brainpoolP384r1_cert.pem")));
        expect(Buffer.from(await signer.getPublicKey())).toEqual(certificate.publicKey.export({ type: "spki", format: "der" }));
    });

    it("takes a PrivateKey that holds a PEM string", async () => {
        const { privateKey, publicKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "brainpoolP256r1" });
        const pem = privateKey.export({ type: "pkcs8", format: "pem" }) as string;
        const signer = caSignerFromPrivateKey({ hidden: pem });
        expect(signer.algorithm).toEqual({ name: "ECDSA", namedCurve: "brainpoolP256r1", hash: { name: "SHA-256" } });
        expect(Buffer.from(await signer.getPublicKey())).toEqual(publicKey.export({ type: "spki", format: "der" }));
    });

    it("refuses a key it cannot sign a certificate with", () => {
        // an X25519 key agrees on a key, and does not sign
        const x25519 = nodeCrypto.generateKeyPairSync("x25519");
        expect(() => caSignerFromPrivateKey(x25519.privateKey)).toThrow(/"x25519" keys are not supported/);

        const secp256k1 = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "secp256k1" });
        expect(() => caSignerFromPrivateKey(secp256k1.privateKey)).toThrow(/Unsupported elliptic curve: secp256k1/);

        const { publicKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
        expect(() => caSignerFromPrivateKey(publicKey)).toThrow(/a private key is required/);
    });
});

describe("webCryptoFromSigner with a key WebCrypto cannot import", { timeout: 60000 }, () => {
    it("hands over a public key that only its own crypto object exports, and the key as x509 reads it", async () => {
        const { signer, publicKey: nodePublicKey } = ecSigner("brainpoolP384r1");
        const spki = nodePublicKey.export({ type: "spki", format: "der" });

        const { crypto: adaptedCrypto, publicKey, x509PublicKey } = await webCryptoFromSigner(signer);
        expect(Buffer.from(x509PublicKey.rawData)).toEqual(spki);
        expect(Buffer.from(await adaptedCrypto.subtle.exportKey("spki", publicKey))).toEqual(spki);
        await expect(adaptedCrypto.subtle.exportKey("jwk", publicKey)).rejects.toThrow(/spki only/);
    });

    it("still hands over a real key for a NIST curve", async () => {
        const { signer } = ecSigner("prime256v1");
        const { crypto: adaptedCrypto, privateKeyHandle, publicKey, x509PublicKey } = await webCryptoFromSigner(signer);

        const tbs = new Uint8Array([4, 2]);
        const signature = await adaptedCrypto.subtle.sign(signer.algorithm, privateKeyHandle, tbs);
        // verified with the ambient crypto, not the adapted one
        expect(await crypto.subtle.verify(signer.algorithm, publicKey, signature, tbs)).toEqual(true);
        expect(Buffer.from(x509PublicKey.rawData)).toEqual(Buffer.from(await signer.getPublicKey()));
    });

    it("refuses a public key that is not a point of its curve, as WebCrypto does for a key it imports", async () => {
        for (const namedCurve of ["brainpoolP256r1", "prime256v1"]) {
            const { signer } = ecSigner(namedCurve);
            const spki = Buffer.from(await signer.getPublicKey());
            spki[spki.length - 1] ^= 0xff;
            const offCurve: CaSigner = {
                algorithm: signer.algorithm,
                getPublicKey: async () => new Uint8Array(spki).buffer,
                sign: (tbs) => signer.sign(tbs),
            };
            await expect(webCryptoFromSigner(offCurve)).rejects.toThrow();
            await expect(
                createSelfSignedCertificate({
                    privateKey: offCurve,
                    subject: "CN=OffCurve",
                    applicationUri: "urn:test:signer",
                    purpose: CertificatePurpose.ForApplication,
                }),
            ).rejects.toThrow();
        }
        const { signer } = ecSigner("brainpoolP384r1");
        const garbage: CaSigner = { ...signer, getPublicKey: async () => new Uint8Array([0x30, 0x03, 0x02, 0x01, 0x00]).buffer };
        await expect(webCryptoFromSigner(garbage)).rejects.toThrow();
    });

    it("sets the size of each curve, also when a wrong size is already there", async () => {
        const sizes = x509.AsnEcSignatureFormatter.namedCurveSize;
        // 32 is what the x509 library uses for a curve it has no size for
        sizes.set("brainpoolP384r1", 32);
        sizes.delete("brainpoolP512r1");

        const { signer, publicKey } = ecSigner("brainpoolP384r1");
        const { cert } = await createSelfSignedCertificate({
            privateKey: signer,
            subject: "CN=Sizes",
            applicationUri: "urn:test:signer",
            purpose: CertificatePurpose.ForApplication,
        });
        expect(certificateVerifiedByOpenSSL(cert, publicKey)).toEqual(true);
        expect(sizes.get("brainpoolP256r1")).toEqual(32);
        expect(sizes.get("brainpoolP384r1")).toEqual(48);
        expect(sizes.get("brainpoolP512r1")).toEqual(64);
        expect(sizes.get("P-521")).toEqual(66);
    });

    it("refuses a signer that declares another curve than the one of its key", async () => {
        const { signer } = ecSigner("brainpoolP256r1");
        const misdeclared: CaSigner = {
            algorithm: { name: "ECDSA", namedCurve: "brainpoolP384r1", hash: { name: "SHA-384" } },
            getPublicKey: () => signer.getPublicKey(),
            sign: (tbs) => signer.sign(tbs),
        };
        await expect(webCryptoFromSigner(misdeclared)).rejects.toThrow(
            /declares an ECDSA key on brainpoolP384r1, but its public key is on brainpoolP256r1/,
        );

        const nist = ecSigner("prime256v1").signer;
        const misdeclaredNist: CaSigner = {
            algorithm: { name: "ECDSA", namedCurve: "P-384", hash: { name: "SHA-384" } },
            getPublicKey: () => nist.getPublicKey(),
            sign: (tbs) => nist.sign(tbs),
        };
        await expect(webCryptoFromSigner(misdeclaredNist)).rejects.toThrow(/declares an ECDSA key on P-384/);
    });
});

describe("generating a private key file on a brainpool curve", { timeout: 60000 }, () => {
    let tmpDir: string;
    beforeEach(() => {
        tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "node-opcua-crypto-brainpool-"));
    });
    afterEach(() => {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    for (const namedCurve of ["brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1"] as const) {
        it(`writes a ${namedCurve} key that signs a certificate OpenSSL verifies`, async () => {
            const filename = path.join(tmpDir, "key.pem");
            // the option as a caller stores it before it reaches the function
            const keyAlgorithm: AnyCurvePrivateKeyAlgorithm = { type: "ec", namedCurve };
            await generatePrivateKeyFile(filename, keyAlgorithm);

            const pem = fs.readFileSync(filename, "utf-8");
            expect(pem).toContain("-----BEGIN PRIVATE KEY-----");
            const keyObject = nodeCrypto.createPrivateKey(pem);
            expect(keyObject.asymmetricKeyDetails?.namedCurve).toEqual(namedCurve);

            const { cert } = await createSelfSignedCertificate({
                privateKey: caSignerFromPrivateKey(readPrivateKey(filename)),
                subject: "CN=FromFile",
                applicationUri: "urn:test:file",
                purpose: CertificatePurpose.ForApplication,
            });
            expect(certificateVerifiedByOpenSSL(cert, nodeCrypto.createPublicKey(keyObject))).toEqual(true);
        });
    }

    it("writes an encrypted brainpool key when given a passphrase", async () => {
        const filename = path.join(tmpDir, "key.pem");
        const passphrase = "correct horse battery staple";
        await generatePrivateKeyFile(filename, { type: "ec", namedCurve: "brainpoolP384r1" }, { passphrase });

        const pem = fs.readFileSync(filename, "utf-8");
        expect(pem).toContain("-----BEGIN ENCRYPTED PRIVATE KEY-----");
        const keyObject = nodeCrypto.createPrivateKey({ key: pem, format: "pem", passphrase });
        expect(keyObject.asymmetricKeyDetails?.namedCurve).toEqual("brainpoolP384r1");
    });
});
