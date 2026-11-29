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
    type CaSignAlgorithm,
    CertificatePurpose,
    certificateMatchesPrivateKey,
    convertPEMtoDER,
    createCertificateFromCsr,
    createCertificateSigningRequest,
    createSelfSignedCertificate,
    derToPrivateKey,
    type EcNamedCurve,
    exploreCertificate,
    generateKeyPair,
    generatePrivateKey,
    generatePrivateKeyFile,
    getPrivateKeyType,
    LocalPrivateKeySigner,
    pemToPrivateKey,
    privateKeyToPEM,
    readPrivateKey,
    x509,
} from "node-opcua-crypto";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

const curves: { namedCurve: EcNamedCurve; signature: string; webCryptoName: string }[] = [
    { namedCurve: "prime256v1", signature: "ecdsaWithSHA256", webCryptoName: "P-256" },
    { namedCurve: "secp384r1", signature: "ecdsaWithSHA384", webCryptoName: "P-384" },
    { namedCurve: "secp521r1", signature: "ecdsaWithSHA512", webCryptoName: "P-521" },
];

const fixture = (name: string) => path.join(__dirname, `../test-fixtures/ecc_certificates/${name}`);

/**
 * Verifies a certificate signature with OpenSSL (through node:crypto), and
 * not with the library that produced it.
 */
function verifiedByOpenSSL(certificatePem: string, issuerCertificatePem: string): boolean {
    const certificate = new nodeCrypto.X509Certificate(certificatePem);
    const issuer = new nodeCrypto.X509Certificate(issuerCertificatePem);
    return certificate.verify(issuer.publicKey);
}

describe("generating an elliptic curve key", { timeout: 60000 }, () => {
    for (const { namedCurve, webCryptoName } of curves) {
        it(`generates a key pair on ${namedCurve}, written as PKCS#8`, async () => {
            const { privateKey, publicKey } = await generateKeyPair({ type: "ec", namedCurve });
            expect((privateKey.algorithm as EcKeyAlgorithm).namedCurve).toEqual(webCryptoName);
            expect(publicKey.type).toEqual("public");

            const { privPem } = await privateKeyToPEM(privateKey);
            expect(privPem).toContain("-----BEGIN PRIVATE KEY-----");

            // read back by OpenSSL, which names the type and the curve
            const keyObject = nodeCrypto.createPrivateKey(privPem);
            expect(keyObject.asymmetricKeyType).toEqual("ec");
            expect(keyObject.asymmetricKeyDetails?.namedCurve).toEqual(namedCurve);
        });

        it(`imports a ${namedCurve} key from DER and from PEM without being told the algorithm`, async () => {
            const privateKey = await generatePrivateKey({ type: "ec", namedCurve });
            const { privPem, privDer } = await privateKeyToPEM(privateKey);

            const fromDer = await derToPrivateKey(privDer);
            expect(fromDer.algorithm.name).toEqual("ECDSA");
            expect((fromDer.algorithm as EcKeyAlgorithm).namedCurve).toEqual(webCryptoName);
            expect((await privateKeyToPEM(fromDer)).privPem).toEqual(privPem);

            const fromPem = await pemToPrivateKey(privPem);
            expect((await privateKeyToPEM(fromPem)).privPem).toEqual(privPem);
        });
    }

    it("imports a key that openssl wrote", async () => {
        const pem = fs.readFileSync(fixture("secp384r1_key.pem"), "utf-8");
        const privateKey = await pemToPrivateKey(pem);
        expect((privateKey.algorithm as EcKeyAlgorithm).namedCurve).toEqual("P-384");
    });

    it("still generates and imports an RSA key", async () => {
        const privateKey = await generatePrivateKey(2048);
        expect(privateKey.algorithm.name).toEqual("RSASSA-PKCS1-v1_5");
        const { privDer } = await privateKeyToPEM(privateKey);
        expect((await derToPrivateKey(privDer)).algorithm.name).toEqual("RSASSA-PKCS1-v1_5");
    });

    it("refuses a curve it cannot generate a key on", async () => {
        await expect(generateKeyPair({ type: "ec", namedCurve: "secp256k1" as EcNamedCurve })).rejects.toThrow(
            /Unsupported elliptic curve: secp256k1/,
        );
        await expect(generateKeyPair({ type: "dsa" } as never)).rejects.toThrow(/unsupported key algorithm/);
    });

    it("refuses to import a key on a curve it does not support, and says which", async () => {
        const pem = fs.readFileSync(fixture("brainpoolP256r1_key.pem"), "utf-8");
        await expect(pemToPrivateKey(pem)).rejects.toThrow(/Unsupported elliptic curve: brainpoolP256r1/);
    });

    it("explains why a key in the SEC1 form cannot be imported", async () => {
        const { privateKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
        const sec1 = privateKey.export({ type: "sec1", format: "pem" }) as string;
        expect(sec1).toContain("-----BEGIN EC PRIVATE KEY-----");
        await expect(pemToPrivateKey(sec1)).rejects.toThrow(/SEC1/);
    });
});

describe("generating an elliptic curve private key file", { timeout: 60000 }, () => {
    let tmpDir: string;
    beforeEach(() => {
        tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "node-opcua-crypto-ec-key-"));
    });
    afterEach(() => {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    it("writes a key that readPrivateKey reads as an elliptic curve key", async () => {
        const filename = path.join(tmpDir, "key.pem");
        await generatePrivateKeyFile(filename, { type: "ec", namedCurve: "secp384r1" });

        expect(fs.readFileSync(filename, "utf-8")).toContain("-----BEGIN PRIVATE KEY-----");
        const privateKey = readPrivateKey(filename);
        expect(getPrivateKeyType(privateKey)).toEqual("ec");
        expect(nodeCrypto.createPrivateKey(fs.readFileSync(filename, "utf-8")).asymmetricKeyDetails?.namedCurve).toEqual(
            "secp384r1",
        );
    });

    it("writes an encrypted key when given a passphrase", async () => {
        const filename = path.join(tmpDir, "key.pem");
        const passphrase = "correct horse battery staple";
        await generatePrivateKeyFile(filename, { type: "ec", namedCurve: "prime256v1" }, { passphrase });

        const pem = fs.readFileSync(filename, "utf-8");
        expect(pem).toContain("-----BEGIN ENCRYPTED PRIVATE KEY-----");
        const keyObject = nodeCrypto.createPrivateKey({ key: pem, format: "pem", passphrase });
        expect(keyObject.asymmetricKeyType).toEqual("ec");
        expect(keyObject.asymmetricKeyDetails?.namedCurve).toEqual("prime256v1");
    });

    it("refuses the same curves with a passphrase as without one, and writes no file", async () => {
        const filename = path.join(tmpDir, "key.pem");
        const keyAlgorithm = { type: "ec" as const, namedCurve: "secp256k1" as EcNamedCurve };
        await expect(generatePrivateKeyFile(filename, keyAlgorithm)).rejects.toThrow(/Unsupported elliptic curve/);
        await expect(generatePrivateKeyFile(filename, keyAlgorithm, { passphrase: "secret" })).rejects.toThrow(
            /Unsupported elliptic curve/,
        );
        expect(fs.existsSync(filename)).toEqual(false);
    });
});

describe("certificates made with an elliptic curve key", { timeout: 60000 }, () => {
    for (const { namedCurve, signature } of curves) {
        it(`creates a self-signed certificate on ${namedCurve}, signed with ${signature}`, async () => {
            const privateKey = await generatePrivateKey({ type: "ec", namedCurve });
            const { cert } = await createSelfSignedCertificate({
                privateKey,
                subject: "CN=EcSelfSigned",
                dns: ["localhost"],
                applicationUri: "urn:test:ec",
                purpose: CertificatePurpose.ForApplication,
            });

            expect(verifiedByOpenSSL(cert, cert)).toEqual(true);

            const info = exploreCertificate(convertPEMtoDER(cert));
            expect(info.signatureAlgorithm.identifier).toEqual(signature);
            expect(info.tbsCertificate.subjectPublicKeyInfo.keyType).toEqual("ec");
            expect(info.tbsCertificate.subjectPublicKeyInfo.namedCurve).toEqual(namedCurve);

            const { privPem } = await privateKeyToPEM(privateKey);
            const privateKeyFile = path.join(os.tmpdir(), `_tmp_ec_${namedCurve}_key.pem`);
            fs.writeFileSync(privateKeyFile, privPem);
            try {
                expect(certificateMatchesPrivateKey(convertPEMtoDER(cert), readPrivateKey(privateKeyFile))).toEqual(true);
            } finally {
                fs.rmSync(privateKeyFile, { force: true });
            }
        });
    }

    it("gives a self-signed application certificate the key usage of a key that signs and agrees", async () => {
        const privateKey = await generatePrivateKey({ type: "ec", namedCurve: "prime256v1" });
        const { cert } = await createSelfSignedCertificate({
            privateKey,
            subject: "CN=EcUsages",
            applicationUri: "urn:test:ec",
            purpose: CertificatePurpose.ForApplication,
        });
        const keyUsage = exploreCertificate(convertPEMtoDER(cert)).tbsCertificate.extensions?.keyUsage;
        expect(keyUsage).toBeDefined();
        expect(keyUsage?.digitalSignature).toEqual(true);
        expect(keyUsage?.nonRepudiation).toEqual(true);
        expect(keyUsage?.keyAgreement).toEqual(true);
        expect(keyUsage?.keyCertSign).toEqual(true);
        expect(keyUsage?.keyEncipherment).toEqual(false);
        expect(keyUsage?.dataEncipherment).toEqual(false);
    });

    it("keeps the key usage of an RSA self-signed application certificate", async () => {
        const privateKey = await generatePrivateKey(2048);
        const { cert } = await createSelfSignedCertificate({
            privateKey,
            subject: "CN=RsaUsages",
            applicationUri: "urn:test:rsa",
            purpose: CertificatePurpose.ForApplication,
        });
        const info = exploreCertificate(convertPEMtoDER(cert));
        expect(info.signatureAlgorithm.identifier).toEqual("sha256WithRSAEncryption");
        const keyUsage = info.tbsCertificate.extensions?.keyUsage;
        expect(keyUsage?.keyEncipherment).toEqual(true);
        expect(keyUsage?.dataEncipherment).toEqual(true);
        expect(keyUsage?.keyAgreement).toEqual(false);
    });

    it("keeps the key usage of a certificate authority, whatever its key", async () => {
        const privateKey = await generatePrivateKey({ type: "ec", namedCurve: "secp384r1" });
        const { cert } = await createSelfSignedCertificate({
            privateKey,
            subject: "CN=EcCA",
            purpose: CertificatePurpose.ForCertificateAuthority,
        });
        const usages = new x509.X509Certificate(cert).getExtension(x509.KeyUsagesExtension)?.usages;
        expect(usages).toEqual(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign);
    });

    it("asks for the elliptic curve key usage in a certificate signing request", async () => {
        const privateKey = await generatePrivateKey({ type: "ec", namedCurve: "prime256v1" });
        const { csr } = await createCertificateSigningRequest({
            privateKey,
            subject: "CN=EcRequest",
            applicationUri: "urn:test:ec",
            purpose: CertificatePurpose.ForApplication,
        });
        const request = new x509.Pkcs10CertificateRequest(csr);
        expect(await request.verify()).toEqual(true);
        expect(request.signatureAlgorithm.name).toEqual("ECDSA");
        const keyUsage = request.extensions.find((e): e is x509.KeyUsagesExtension => e instanceof x509.KeyUsagesExtension);
        expect(keyUsage).toBeDefined();
        const usages = keyUsage?.usages ?? 0;
        expect(usages & x509.KeyUsageFlags.keyAgreement).not.toEqual(0);
        expect(usages & x509.KeyUsageFlags.keyEncipherment).toEqual(0);
        expect(usages & x509.KeyUsageFlags.dataEncipherment).toEqual(0);
    });
});

describe("a CA signing a request, when the two keys are of different types", { timeout: 60000 }, () => {
    const rsaAlgorithm: CaSignAlgorithm = { name: "RSASSA-PKCS1-v1_5", hash: { name: "SHA-256" } };
    const ecAlgorithm: CaSignAlgorithm = { name: "ECDSA", namedCurve: "P-384", hash: { name: "SHA-384" } };

    const ecUsages = x509.KeyUsageFlags.digitalSignature | x509.KeyUsageFlags.nonRepudiation | x509.KeyUsageFlags.keyAgreement;
    const rsaUsages =
        x509.KeyUsageFlags.digitalSignature |
        x509.KeyUsageFlags.nonRepudiation |
        x509.KeyUsageFlags.keyEncipherment |
        x509.KeyUsageFlags.dataEncipherment |
        x509.KeyUsageFlags.keyAgreement;

    async function issue(
        caKeyAlgorithm: Parameters<typeof generateKeyPair>[0],
        caAlgorithm: CaSignAlgorithm,
        leafKeyAlgorithm: Parameters<typeof generateKeyPair>[0],
    ) {
        const caKeys = await generateKeyPair(caKeyAlgorithm);
        const { cert: caCert } = await createSelfSignedCertificate({
            privateKey: caKeys.privateKey,
            subject: "CN=MixedCA",
            purpose: CertificatePurpose.ForCertificateAuthority,
        });
        const leafPrivateKey = await generatePrivateKey(leafKeyAlgorithm);
        const { csr } = await createCertificateSigningRequest({
            privateKey: leafPrivateKey,
            subject: "CN=MixedLeaf",
            applicationUri: "urn:test:mixed",
            purpose: CertificatePurpose.ForApplication,
        });
        const { cert } = await createCertificateFromCsr({
            csr,
            issuerName: "CN=MixedCA",
            issuerPublicKey: caKeys.publicKey,
            signingKey: new LocalPrivateKeySigner(caKeys, caAlgorithm),
            signingAlgorithm: caAlgorithm,
            purpose: CertificatePurpose.ForApplication,
            applicationUri: "urn:test:mixed",
        });
        return { cert, caCert };
    }

    it("an RSA CA gives an elliptic curve certificate the elliptic curve key usage", async () => {
        const { cert, caCert } = await issue(2048, rsaAlgorithm, { type: "ec", namedCurve: "prime256v1" });
        expect(verifiedByOpenSSL(cert, caCert)).toEqual(true);

        const info = exploreCertificate(convertPEMtoDER(cert));
        expect(info.signatureAlgorithm.identifier).toEqual("sha256WithRSAEncryption");
        expect(info.tbsCertificate.subjectPublicKeyInfo.namedCurve).toEqual("prime256v1");
        expect(new x509.X509Certificate(cert).getExtension(x509.KeyUsagesExtension)?.usages).toEqual(ecUsages);
    });

    it("an elliptic curve CA gives an RSA certificate the RSA key usage", async () => {
        const { cert, caCert } = await issue({ type: "ec", namedCurve: "secp384r1" }, ecAlgorithm, 2048);
        expect(verifiedByOpenSSL(cert, caCert)).toEqual(true);

        const info = exploreCertificate(convertPEMtoDER(cert));
        expect(info.signatureAlgorithm.identifier).toEqual("ecdsaWithSHA384");
        expect(info.tbsCertificate.subjectPublicKeyInfo.keyType).toEqual("rsa");
        expect(new x509.X509Certificate(cert).getExtension(x509.KeyUsagesExtension)?.usages).toEqual(rsaUsages);
    });

    it("an elliptic curve CA signs an elliptic curve request", async () => {
        const { cert, caCert } = await issue({ type: "ec", namedCurve: "secp384r1" }, ecAlgorithm, {
            type: "ec",
            namedCurve: "secp521r1",
        });
        expect(verifiedByOpenSSL(cert, caCert)).toEqual(true);
        expect(new x509.X509Certificate(cert).getExtension(x509.KeyUsagesExtension)?.usages).toEqual(ecUsages);
    });
});
