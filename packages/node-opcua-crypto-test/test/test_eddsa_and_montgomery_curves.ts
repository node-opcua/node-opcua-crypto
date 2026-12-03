// ---------------------------------------------------------------------------------------------------------------------
// node-opcua-crypto
// ---------------------------------------------------------------------------------------------------------------------
// Copyright (c) 2022-2026 - Sterfive.com
// ---------------------------------------------------------------------------------------------------------------------
//
// This  project is licensed under the terms of the MIT license.
// ---------------------------------------------------------------------------------------------------------------------

import { execFileSync } from "node:child_process";
// What the OPC UA policies ECC_curve25519 and ECC_curve448 need: an ephemeral key on X25519 or X448 (RFC 7748), the
// check of an EdDSA signature (RFC 8032), and Ed25519 and Ed448 keys with their certificates (RFC 8410). The key
// agreement and the signature are checked against the known answers of RFC 7748 and RFC 8032.
import nodeCrypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
    CertificatePurpose,
    caSignerFromPrivateKey,
    certificateMatchesPrivateKey,
    convertPEMtoDER,
    createCertificateFromCsr,
    createCertificateSigningRequest,
    createCrl,
    createSelfSignedCertificate,
    derToPrivateKey,
    EphemeralEcKey,
    edDsaSignatureLength,
    ephemeralPublicKeyLength,
    exploreCertificate,
    generateKeyPair,
    generatePrivateKey,
    generatePrivateKeyFile,
    LocalPrivateKeySigner,
    type PrivateKey,
    privateKeyToPEM,
    publicKeyAndPrivateKeyMatches,
    verifyCertificateChain,
    verifyCertificateRevocationListSignature,
    verifyCertificateSignature,
    verifyEdDsaSignature,
    x509,
} from "node-opcua-crypto";
import { describe, expect, it } from "vitest";

const hex = (text: string) => Buffer.from(text.replace(/\s+/g, ""), "hex");

function verifiedByNode(certificatePem: string): boolean {
    const certificate = new nodeCrypto.X509Certificate(certificatePem);
    return certificate.verify(certificate.publicKey);
}

describe("an ephemeral key on X25519 and X448 (RFC 7748)", () => {
    it("X25519 gives the shared secret of RFC 7748, 6.1", () => {
        const alice = EphemeralEcKey.fromPrivateKey(
            "x25519",
            hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
        );
        const bob = EphemeralEcKey.fromPrivateKey(
            "x25519",
            hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"),
        );
        expect(alice.publicKey.toString("hex")).toBe("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        expect(bob.publicKey.toString("hex")).toBe("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        const expected = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
        expect(alice.computeSharedSecret(bob.publicKey).toString("hex")).toBe(expected);
        expect(bob.computeSharedSecret(alice.publicKey).toString("hex")).toBe(expected);
    });

    for (const [namedCurve, length] of [
        ["x25519", 32],
        ["x448", 56],
    ] as const) {
        it(`${namedCurve}: a public key and a shared secret of ${length} bytes, the same on the two sides`, () => {
            expect(ephemeralPublicKeyLength(namedCurve)).toBe(length);
            const a = new EphemeralEcKey(namedCurve);
            const b = new EphemeralEcKey(namedCurve);
            expect(a.publicKey.length).toBe(length);
            const secret = a.computeSharedSecret(b.publicKey);
            expect(secret.length).toBe(length);
            expect(secret.toString("hex")).toBe(b.computeSharedSecret(a.publicKey).toString("hex"));
        });

        it(`${namedCurve}: fromPrivateKey gives back the public key of the same private key`, () => {
            const privateKey = nodeCrypto.generateKeyPairSync(namedCurve as "x25519").privateKey;
            const d = Buffer.from(privateKey.export({ format: "jwk" }).d as string, "base64url");
            const x = Buffer.from(privateKey.export({ format: "jwk" }).x as string, "base64url");
            expect(EphemeralEcKey.fromPrivateKey(namedCurve, d).publicKey.toString("hex")).toBe(x.toString("hex"));
        });

        it(`${namedCurve}: refuses a public key of the peer of the wrong length, and one of small order`, () => {
            const key = new EphemeralEcKey(namedCurve);
            expect(() => key.computeSharedSecret(Buffer.alloc(length - 1, 9))).toThrow(/has \d+ bytes/);
            // u = 0 is a point of small order: the shared secret is all zeros (RFC 7748, 6.1)
            expect(() => key.computeSharedSecret(Buffer.alloc(length, 0))).toThrow();
        });
    }
});

describe("the check of an EdDSA signature (RFC 8032)", () => {
    it("Ed25519: the signature of TEST 1 of RFC 8032, 7.1", () => {
        const publicKey = nodeCrypto.createPublicKey({
            key: {
                kty: "OKP",
                crv: "Ed25519",
                x: hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").toString("base64url"),
            },
            format: "jwk",
        });
        const signature = hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );
        expect(verifyEdDsaSignature(Buffer.alloc(0), signature, publicKey)).toBe(true);
    });

    for (const [type, keyName, length] of [
        ["ed25519", "Ed25519", 64],
        ["ed448", "Ed448", 114],
    ] as const) {
        it(`${keyName}: a signature of ${length} bytes is accepted, a changed byte or another length is not`, () => {
            expect(edDsaSignatureLength(keyName)).toBe(length);
            const { privateKey, publicKey } = nodeCrypto.generateKeyPairSync(type as "ed25519");
            const data = Buffer.from("the OpenSecureChannel request");
            const signature = nodeCrypto.sign(null, data, privateKey);
            expect(signature.length).toBe(length);
            expect(verifyEdDsaSignature(data, signature, publicKey)).toBe(true);
            // the public half of the private key is taken
            expect(verifyEdDsaSignature(data, signature, privateKey)).toBe(true);
            const changed = Buffer.from(signature);
            changed[0] ^= 0x01;
            expect(verifyEdDsaSignature(data, changed, publicKey)).toBe(false);
            expect(verifyEdDsaSignature(data, signature.subarray(1), publicKey)).toBe(false);
        });
    }

    it("refuses a key that is not an EdDSA key", () => {
        const { publicKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
        expect(() => verifyEdDsaSignature(Buffer.from("x"), Buffer.alloc(64), publicKey)).toThrow(/Ed25519 or Ed448/);
    });
});

describe("Ed25519 and Ed448 keys and their certificates (RFC 8410)", () => {
    for (const [type, keyType] of [
        ["ed25519", "ed25519"],
        ["ed448", "ed448"],
    ] as const) {
        it(`${type}: a self-signed certificate that verifies, with the key usage of a signing key`, async () => {
            const privateKey = await generatePrivateKey({ type });
            const { cert } = await createSelfSignedCertificate({
                privateKey,
                subject: `CN=${type}`,
                dns: ["localhost"],
                applicationUri: `urn:test:${type}`,
                purpose: CertificatePurpose.ForApplication,
            });
            expect(verifiedByNode(cert)).toBe(true);
            const info = exploreCertificate(convertPEMtoDER(cert));
            expect(info.tbsCertificate.subjectPublicKeyInfo.keyType).toBe(keyType);
            const keyUsage = info.tbsCertificate.extensions?.keyUsage;
            expect(keyUsage?.digitalSignature).toBe(true);
            expect(keyUsage?.nonRepudiation).toBe(true);
            expect(keyUsage?.keyCertSign).toBe(true);
            // RFC 8410, 5: an EdDSA key does not agree on a key, nor encipher one
            expect(keyUsage?.keyAgreement).toBe(false);
            expect(keyUsage?.keyEncipherment).toBe(false);
            expect(keyUsage?.dataEncipherment).toBe(false);
        });

        it(`${type}: the PKCS#8 of the key is read back as the same key`, async () => {
            const privateKey = await generatePrivateKey({ type });
            const { privDer } = await privateKeyToPEM(privateKey);
            const again = await derToPrivateKey(privDer);
            expect(again.algorithm.name).toBe(privateKey.algorithm.name);
            const { privDer: privDerAgain } = await privateKeyToPEM(again);
            expect(Buffer.from(privDerAgain).toString("hex")).toBe(Buffer.from(privDer).toString("hex"));
        });

        it(`${type}: a certificate signing request that verifies`, async () => {
            const privateKey = await generatePrivateKey({ type });
            const { csr } = await createCertificateSigningRequest({
                privateKey,
                subject: `CN=${type}`,
                dns: ["localhost"],
                applicationUri: `urn:test:${type}`,
                purpose: CertificatePurpose.ForApplication,
            });
            const request = new x509.Pkcs10CertificateRequest(csr);
            const publicKey = nodeCrypto.createPublicKey({
                key: Buffer.from(request.publicKey.rawData),
                format: "der",
                type: "spki",
            });
            expect(publicKey.asymmetricKeyType).toBe(type);
            const toBeSigned = (request as unknown as { tbs: ArrayBuffer }).tbs;
            expect(nodeCrypto.verify(null, new Uint8Array(toBeSigned), publicKey, new Uint8Array(request.signature))).toBe(true);
        });

        it(`${type}: an Ed25519 CA certifies the key of a signing request, with the key usage of a signing key`, async () => {
            const caKeys = await generateKeyPair({ type: "ed25519" });
            const { cert: caCert } = await createSelfSignedCertificate({
                privateKey: caKeys.privateKey,
                subject: "CN=EdCA",
                purpose: CertificatePurpose.ForCertificateAuthority,
            });
            const privateKey = await generatePrivateKey({ type });
            const { csr } = await createCertificateSigningRequest({
                privateKey,
                subject: `CN=${type}-issued`,
                purpose: CertificatePurpose.ForApplication,
            });
            const caAlgorithm = { name: "Ed25519" } as const;
            const { cert } = await createCertificateFromCsr({
                csr,
                issuerName: "CN=EdCA",
                issuerPublicKey: caKeys.publicKey,
                signingKey: new LocalPrivateKeySigner(caKeys, caAlgorithm),
                signingAlgorithm: caAlgorithm,
                purpose: CertificatePurpose.ForApplication,
                applicationUri: `urn:test:${type}-issued`,
            });
            const issued = new nodeCrypto.X509Certificate(cert);
            expect(issued.verify(new nodeCrypto.X509Certificate(caCert).publicKey)).toBe(true);
            expect(issued.publicKey.asymmetricKeyType).toBe(type);
            const keyUsage = exploreCertificate(convertPEMtoDER(cert)).tbsCertificate.extensions?.keyUsage;
            expect(keyUsage?.digitalSignature).toBe(true);
            expect(keyUsage?.keyAgreement).toBe(false);
            expect(keyUsage?.keyEncipherment).toBe(false);
        });

        it(`${type}: a CA key that cannot be exported signs a certificate`, async () => {
            const caKeys = await generateKeyPair({ type });
            const { privDer } = await privateKeyToPEM(caKeys.privateKey);
            const keyName = type === "ed25519" ? "Ed25519" : "Ed448";
            const caPrivateKey = await crypto.subtle.importKey("pkcs8", privDer, { name: keyName }, false, ["sign"]);
            const { csr } = await createCertificateSigningRequest({
                privateKey: await generatePrivateKey({ type: "ed25519" }),
                subject: `CN=${type}-from-locked-ca`,
                purpose: CertificatePurpose.ForApplication,
            });
            const { cert } = await createCertificateFromCsr({
                csr,
                issuerName: "CN=LockedCA",
                issuerPublicKey: caKeys.publicKey,
                signingKey: caPrivateKey,
                signingAlgorithm: { name: keyName },
                purpose: CertificatePurpose.ForApplication,
            });
            const caPublicKey = nodeCrypto.createPublicKey({
                key: Buffer.from(await crypto.subtle.exportKey("spki", caKeys.publicKey)),
                format: "der",
                type: "spki",
            });
            expect(new nodeCrypto.X509Certificate(cert).verify(caPublicKey)).toBe(true);
        });

        it(`${type}: a CA refuses a signing request whose EdDSA signature is changed`, async () => {
            const caKeys = await generateKeyPair({ type: "ed25519" });
            const privateKey = await generatePrivateKey({ type });
            const { der } = await createCertificateSigningRequest({
                privateKey,
                subject: `CN=${type}-changed`,
                purpose: CertificatePurpose.ForApplication,
            });
            const changed = new Uint8Array(der.rawData).slice();
            changed[changed.length - 1] ^= 0x01;
            const caAlgorithm = { name: "Ed25519" } as const;
            await expect(
                createCertificateFromCsr({
                    csr: changed,
                    issuerName: "CN=EdCA",
                    issuerPublicKey: caKeys.publicKey,
                    signingKey: new LocalPrivateKeySigner(caKeys, caAlgorithm),
                    signingAlgorithm: caAlgorithm,
                    purpose: CertificatePurpose.ForApplication,
                }),
            ).rejects.toThrow();
        });

        it(`${type}: a key file from generatePrivateKeyFile signs a certificate through caSignerFromPrivateKey`, async () => {
            const file = path.join(os.tmpdir(), `_tmp_${type}_${process.pid}_key.pem`);
            try {
                await generatePrivateKeyFile(file, { type });
                const keyObject = nodeCrypto.createPrivateKey(fs.readFileSync(file, "utf-8"));
                expect(keyObject.asymmetricKeyType).toBe(type);
                const signer = caSignerFromPrivateKey(keyObject);
                expect(signer.algorithm.name.toLowerCase()).toBe(type);
                const { cert } = await createSelfSignedCertificate({
                    privateKey: signer,
                    subject: `CN=${type}-file`,
                    purpose: CertificatePurpose.ForApplication,
                });
                expect(verifiedByNode(cert)).toBe(true);
            } finally {
                fs.rmSync(file, { force: true });
            }
        });
    }
});

describe("an EdDSA certificate authority, checked by this package", { timeout: 60000 }, () => {
    for (const type of ["ed25519", "ed448"] as const) {
        it(`${type}: its certificates and CRLs verify, and its certificate matches its key`, async () => {
            const caKey = nodeCrypto.generateKeyPairSync(type as "ed25519").privateKey;
            const ca = caSignerFromPrivateKey(caKey);
            const { cert: caCert } = await createSelfSignedCertificate({
                privateKey: ca,
                subject: "CN=EdCA",
                purpose: CertificatePurpose.ForCertificateAuthority,
            });
            const leaf = caSignerFromPrivateKey(nodeCrypto.generateKeyPairSync(type as "ed25519").privateKey);
            const { csr } = await createCertificateSigningRequest({
                privateKey: leaf,
                subject: "CN=EdLeaf",
                purpose: CertificatePurpose.ForApplication,
            });
            const issuerPublicKey = new x509.PublicKey(await ca.getPublicKey());
            const { cert } = await createCertificateFromCsr({
                csr,
                issuerName: "CN=EdCA",
                issuerPublicKey,
                signingKey: ca,
                signingAlgorithm: ca.algorithm,
                purpose: CertificatePurpose.ForApplication,
                applicationUri: "urn:test:ed-leaf",
            });
            const { crl } = await createCrl({
                issuerName: "CN=EdCA",
                issuerPublicKey,
                signingKey: ca,
                signingAlgorithm: ca.algorithm,
                crlNumber: 1,
                entries: [{ serialNumber: "01" }],
            });
            const caDer = convertPEMtoDER(caCert);
            const leafDer = convertPEMtoDER(cert);
            expect(verifyCertificateSignature(caDer, caDer)).toBe(true);
            expect(verifyCertificateSignature(leafDer, caDer)).toBe(true);
            expect(verifyCertificateSignature(leafDer, leafDer)).toBe(false);
            expect(verifyCertificateRevocationListSignature(convertPEMtoDER(crl), caDer)).toBe(true);
            expect((await verifyCertificateChain([leafDer, caDer])).status).toBe("Good");

            const caPrivateKey = { hidden: caKey } as unknown as PrivateKey;
            expect(publicKeyAndPrivateKeyMatches(caDer, caPrivateKey)).toBe(true);
            expect(certificateMatchesPrivateKey(caDer, caPrivateKey)).toBe(true);
            expect(publicKeyAndPrivateKeyMatches(leafDer, caPrivateKey)).toBe(false);
            expect(certificateMatchesPrivateKey(leafDer, caPrivateKey)).toBe(false);
        });
    }

    it("an Ed448 signer makes a certificate without the experimental warning of WebCrypto", () => {
        const script = `
            import nodeCrypto from "node:crypto";
            import { CertificatePurpose, caSignerFromPrivateKey, createSelfSignedCertificate } from "node-opcua-crypto";
            const signer = caSignerFromPrivateKey(nodeCrypto.generateKeyPairSync("ed448").privateKey);
            await createSelfSignedCertificate({ privateKey: signer, subject: "CN=x", purpose: CertificatePurpose.ForApplication });
            process.stdout.write("made");
        `;
        const stderrFile = path.join(os.tmpdir(), `ed448-warning-${process.pid}.txt`);
        const stderr = fs.openSync(stderrFile, "w");
        try {
            const stdout = execFileSync(process.execPath, ["--input-type=module", "-e", script], {
                cwd: __dirname,
                stdio: ["ignore", "pipe", stderr],
            }).toString();
            expect(stdout).toBe("made");
            expect(fs.readFileSync(stderrFile, "utf-8")).not.toMatch(/Ed448 Web Crypto API algorithm is an experimental feature/);
        } finally {
            fs.closeSync(stderr);
            fs.rmSync(stderrFile, { force: true });
        }
    });

    it("refuses an X25519 or X448 private key by its name", async () => {
        for (const type of ["x25519", "x448"] as const) {
            const der = nodeCrypto.generateKeyPairSync(type as "x25519").privateKey.export({ type: "pkcs8", format: "der" });
            await expect(derToPrivateKey(new Uint8Array(der).slice().buffer)).rejects.toThrow(
                new RegExp(`"${type.toUpperCase()}" keys are for key agreement only`),
            );
        }
    });
});
