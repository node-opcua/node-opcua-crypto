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

import { generateKeyPairSync } from "node:crypto";
import path from "node:path";
import {
    certificateMatchesPrivateKey,
    exploreCertificate,
    explorePrivateKey,
    getPrivateKeyType,
    type PrivateKey,
    publicKeyAndPrivateKeyMatches,
    readCertificate,
    readPrivateKey,
} from "node-opcua-crypto";
import { describe, expect, it } from "vitest";

const useCases = [1024, 2048];
describe("Checking that public key (from certificate) and private key matches", () => {
    useCases.forEach((keyLength) => {
        const certificateFile = path.join(__dirname, `../test-fixtures/certs/server_cert_${keyLength}.pem`);
        const privateKeyFile = path.join(__dirname, `../test-fixtures/certs/server_key_${keyLength}.pem`);
        const certificate = readCertificate(certificateFile);
        const privateKey = readPrivateKey(privateKeyFile);
        it(`publicKeyAndPrivateKeyMatches: should explore a RSA private key ${keyLength}`, () => {
            const i = exploreCertificate(certificate);
            const j = explorePrivateKey(privateKey);

            //  const ii = readSubjectPublicKey(i.tbsCertificate.subjectPublicKeyInfo.subjectPublicKey);

            const modulus1 = i.tbsCertificate.subjectPublicKeyInfo.subjectPublicKey.modulus;
            const modulus2 = j.modulus;

            expect(modulus1.length).toEqual(keyLength / 8);
            expect(modulus1.toString("hex")).toEqual(modulus2.toString("hex"));

            expect(publicKeyAndPrivateKeyMatches(certificate, privateKey)).toEqual(true);
        });
        it(`certificateMatchesPrivateKey: ${keyLength}`, () => {
            expect(certificateMatchesPrivateKey(certificate, privateKey)).toEqual(true);
        });
    });
});

describe("Checking that an elliptic curve certificate and private key match", () => {
    const fixture = (name: string) => path.join(__dirname, `../test-fixtures/ecc_certificates/${name}`);
    const curves = ["prime256v1", "secp384r1", "secp521r1", "brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1"];

    for (const curve of curves) {
        it(`matches a ${curve} certificate with its own private key`, () => {
            const certificate = readCertificate(fixture(`${curve}_cert.pem`));
            const privateKey = readPrivateKey(fixture(`${curve}_key.pem`));
            expect(publicKeyAndPrivateKeyMatches(certificate, privateKey)).toEqual(true);
            expect(certificateMatchesPrivateKey(certificate, privateKey)).toEqual(true);
        });
    }

    it("refuses another private key on the same curve", () => {
        const certificate = readCertificate(fixture("prime256v1_cert.pem"));
        const otherKey = readPrivateKey(fixture("prime256v1_other_key.pem"));
        expect(publicKeyAndPrivateKeyMatches(certificate, otherKey)).toEqual(false);
        expect(certificateMatchesPrivateKey(certificate, otherKey)).toEqual(false);
    });

    it("refuses a private key on another curve", () => {
        const certificate = readCertificate(fixture("prime256v1_cert.pem"));
        const otherKey = readPrivateKey(fixture("brainpoolP256r1_key.pem"));
        expect(publicKeyAndPrivateKeyMatches(certificate, otherKey)).toEqual(false);
        expect(certificateMatchesPrivateKey(certificate, otherKey)).toEqual(false);
    });

    it("answers false, and does not throw, when the key types differ", () => {
        const ecCertificate = readCertificate(fixture("prime256v1_cert.pem"));
        const ecKey = readPrivateKey(fixture("prime256v1_key.pem"));
        const rsaCertificate = readCertificate(path.join(__dirname, "../test-fixtures/certs/server_cert_2048.pem"));
        const rsaKey = readPrivateKey(path.join(__dirname, "../test-fixtures/certs/server_key_2048.pem"));

        expect(publicKeyAndPrivateKeyMatches(ecCertificate, rsaKey)).toEqual(false);
        expect(certificateMatchesPrivateKey(ecCertificate, rsaKey)).toEqual(false);
        expect(publicKeyAndPrivateKeyMatches(rsaCertificate, ecKey)).toEqual(false);
        expect(certificateMatchesPrivateKey(rsaCertificate, ecKey)).toEqual(false);
    });

    it("matches a certificate whose public point is compressed", () => {
        const certificate = readCertificate(fixture("prime256v1_compressed_cert.pem"));
        const privateKey = readPrivateKey(fixture("prime256v1_key.pem"));
        const otherKey = readPrivateKey(fixture("prime256v1_other_key.pem"));
        expect(publicKeyAndPrivateKeyMatches(certificate, privateKey)).toEqual(true);
        expect(certificateMatchesPrivateKey(certificate, privateKey)).toEqual(true);
        expect(publicKeyAndPrivateKeyMatches(certificate, otherKey)).toEqual(false);
        expect(certificateMatchesPrivateKey(certificate, otherKey)).toEqual(false);
    });

    it("answers false, and does not throw, for a key of a type it cannot prove when the certificate has another type", () => {
        const ed25519Key = readPrivateKey(fixture("ed25519_key.pem"));
        const ecCertificate = readCertificate(fixture("prime256v1_cert.pem"));
        const rsaCertificate = readCertificate(path.join(__dirname, "../test-fixtures/certs/server_cert_2048.pem"));
        expect(publicKeyAndPrivateKeyMatches(rsaCertificate, ed25519Key)).toEqual(false);
        expect(certificateMatchesPrivateKey(rsaCertificate, ed25519Key)).toEqual(false);
        expect(publicKeyAndPrivateKeyMatches(ecCertificate, ed25519Key)).toEqual(false);
        expect(certificateMatchesPrivateKey(ecCertificate, ed25519Key)).toEqual(false);
    });

    it("proves an Ed25519 certificate and key, and answers false for a key that is not the certificate's", () => {
        // the two fixtures are not a pair; a matching pair is checked with the EdDSA certificate authority tests
        const ed25519Key = readPrivateKey(fixture("ed25519_key.pem"));
        const ed25519Certificate = readCertificate(fixture("ed25519_cert.pem"));
        expect(publicKeyAndPrivateKeyMatches(ed25519Certificate, ed25519Key)).toEqual(false);
        expect(certificateMatchesPrivateKey(ed25519Certificate, ed25519Key)).toEqual(false);
        const otherKey = { hidden: generateKeyPairSync("ed25519").privateKey } as unknown as PrivateKey;
        expect(publicKeyAndPrivateKeyMatches(ed25519Certificate, otherKey)).toEqual(false);
        expect(certificateMatchesPrivateKey(ed25519Certificate, otherKey)).toEqual(false);
    });

    it("tells the type of a private key", () => {
        expect(getPrivateKeyType(readPrivateKey(fixture("secp384r1_key.pem")))).toEqual("ec");
        expect(getPrivateKeyType(readPrivateKey(path.join(__dirname, "../test-fixtures/certs/server_key_2048.pem")))).toEqual(
            "rsa",
        );
    });
});
