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

/** What a new Node process writes to stderr while it runs `script` as a module, with no NODE_OPTIONS that could hide a warning. */
function stderrOfModule(script: string): string {
    const stderrFile = path.join(os.tmpdir(), `node-opcua-crypto-stderr-${process.pid}.txt`);
    const stderr = fs.openSync(stderrFile, "w");
    try {
        execFileSync(process.execPath, ["--input-type=module", "-e", script], {
            cwd: __dirname,
            env: { ...process.env, NODE_OPTIONS: "" },
            stdio: ["ignore", "ignore", stderr],
        });
        return fs.readFileSync(stderrFile, "utf-8");
    } finally {
        fs.closeSync(stderr);
        fs.rmSync(stderrFile, { force: true });
    }
}

/** A DER element: `tag`, its length, and `content`. */
function derElement(tag: number, content: Buffer): Buffer {
    const length = content.length;
    const lengthBytes =
        length < 0x80
            ? Buffer.from([length])
            : length < 0x100
              ? Buffer.from([0x81, length])
              : Buffer.from([0x82, length >> 8, length & 0xff]);
    return Buffer.concat([Buffer.from([tag]), lengthBytes, content]);
}

/** The elements inside the DER SEQUENCE `der`, each with its tag and length. */
function derChildren(der: Buffer): Buffer[] {
    const elementEnd = (at: number) => {
        const first = der[at + 1];
        if (first < 0x80) {
            return at + 2 + first;
        }
        const count = first & 0x7f;
        return at + 2 + count + der.readUIntBE(at + 2, count);
    };
    const contentStart = (at: number) => at + 2 + (der[at + 1] < 0x80 ? 0 : der[at + 1] & 0x7f);
    const children: Buffer[] = [];
    for (let at = contentStart(0); at < elementEnd(0); at = elementEnd(at)) {
        children.push(der.subarray(at, elementEnd(at)));
    }
    return children;
}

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

    it("X448 gives the shared secret of RFC 7748, 6.2", () => {
        const alice = EphemeralEcKey.fromPrivateKey(
            "x448",
            hex("9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b"),
        );
        const bob = EphemeralEcKey.fromPrivateKey(
            "x448",
            hex("1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d"),
        );
        expect(alice.publicKey.toString("hex")).toBe(
            "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0",
        );
        expect(bob.publicKey.toString("hex")).toBe(
            "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609",
        );
        const expected =
            "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a449a5037514a879d";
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

    it("Ed448: the signature of the blank message of RFC 8032, 7.4", () => {
        const publicKey = nodeCrypto.createPublicKey({
            key: {
                kty: "OKP",
                crv: "Ed448",
                x: hex(
                    "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
                ).toString("base64url"),
            },
            format: "jwk",
        });
        const signature = hex(
            "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600",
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

    it("an Ed448 signer makes a certificate without the experimental warning of WebCrypto", (context) => {
        const warning = /Ed448 Web Crypto API algorithm is an experimental feature/;
        // the control: Ed448 through WebCrypto warns, so a missing warning below says something
        const control = stderrOfModule(`await crypto.subtle.generateKey({ name: "Ed448" }, true, ["sign"]);`);
        if (!warning.test(control)) {
            // this Node no longer has Ed448 as an experimental feature: there is no warning to avoid
            context.skip();
        }
        const stderr = stderrOfModule(`
            import nodeCrypto from "node:crypto";
            import { CertificatePurpose, caSignerFromPrivateKey, createSelfSignedCertificate } from "node-opcua-crypto";
            const signer = caSignerFromPrivateKey(nodeCrypto.generateKeyPairSync("ed448").privateKey);
            await createSelfSignedCertificate({ privateKey: signer, subject: "CN=x", purpose: CertificatePurpose.ForApplication });
        `);
        expect(stderr).not.toMatch(warning);
    });

    it("refuses a signature whose algorithm names another type of key than the key of the parent", async () => {
        // a certificate signed by an RSA key with SHA-256, relabelled as signed by Ed25519 or by ECDSA
        const rsaKey = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
        const { cert } = await createSelfSignedCertificate({
            privateKey: caSignerFromPrivateKey(rsaKey),
            subject: "CN=RsaCA",
            purpose: CertificatePurpose.ForCertificateAuthority,
        });
        const der = convertPEMtoDER(cert);
        const [tbs, , signatureBits] = derChildren(der);
        const relabel = (algorithmIdentifier: string) =>
            derElement(0x30, Buffer.concat([tbs, hex(algorithmIdentifier), signatureBits]));
        expect(verifyCertificateSignature(der, der)).toBe(true);
        // AlgorithmIdentifier of Ed25519 (1.3.101.112) and of ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
        expect(verifyCertificateSignature(relabel("300506032b6570"), der)).toBe(false);
        expect(verifyCertificateSignature(relabel("300a06082a8648ce3d040302"), der)).toBe(false);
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
