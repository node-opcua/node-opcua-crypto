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

// An application can load its own copy of @peculiar/x509 next to the one of node-opcua-crypto.
// All the copies register in the container of tsyringe, and the copy loaded last formats the
// signatures. This file is alone because the second copy stays registered for the whole process.

import nodeCrypto from "node:crypto";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import {
    asn1,
    CertificatePurpose,
    caSignerFromPrivateKey,
    convertPEMtoDER,
    createCertificateFromCsr,
    createCertificateSigningRequest,
    createCrl,
    createSelfSignedCertificate,
    x509,
} from "node-opcua-crypto";
import { beforeAll, describe, expect, it } from "vitest";

const curves = [
    { namedCurve: "prime256v1", digest: "sha256" },
    { namedCurve: "secp384r1", digest: "sha384" },
    { namedCurve: "secp521r1", digest: "sha512" },
    { namedCurve: "brainpoolP256r1", digest: "sha256" },
    { namedCurve: "brainpoolP384r1", digest: "sha384" },
    { namedCurve: "brainpoolP512r1", digest: "sha512" },
];

function verifiedByOpenSSL(pemOrDer: string | ArrayBuffer, publicKey: nodeCrypto.KeyObject, digest: string): boolean {
    const der = typeof pemOrDer === "string" ? convertPEMtoDER(pemOrDer) : Buffer.from(pemOrDer);
    const [toBeSigned, , signature] = asn1.readStruct(der, asn1.readTag(der, 0));
    const toBeSignedBytes = der.subarray(toBeSigned.start, toBeSigned.position + toBeSigned.length);
    return nodeCrypto.verify(digest, toBeSignedBytes, publicKey, asn1.readSignatureValueBin(der, signature));
}

describe("the curve sizes, with a second copy of @peculiar/x509 loaded last", { timeout: 60000 }, () => {
    let secondCopy: typeof x509;
    beforeAll(async () => {
        // the query makes Node evaluate the same file again: a second module instance
        const file = pathToFileURL(createRequire(import.meta.url).resolve("@peculiar/x509")).href;
        secondCopy = await import(/* @vite-ignore */ `${file}?second-copy`);
    });

    it("has two copies", () => {
        expect(secondCopy.AsnEcSignatureFormatter).toBeTypeOf("function");
        expect(secondCopy.AsnEcSignatureFormatter).not.toBe(x509.AsnEcSignatureFormatter);
    });

    for (const { namedCurve, digest } of curves) {
        it(`signs a certificate, a request, an issued certificate and a CRL on ${namedCurve}`, async () => {
            const { privateKey, publicKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve });
            const signer = caSignerFromPrivateKey(privateKey);

            const { cert } = await createSelfSignedCertificate({
                privateKey: signer,
                subject: "CN=SelfSigned",
                applicationUri: "urn:test:copies",
                purpose: CertificatePurpose.ForCertificateAuthority,
            });
            expect(verifiedByOpenSSL(cert, publicKey, digest), "self-signed certificate").toEqual(true);

            const { csr } = await createCertificateSigningRequest({
                privateKey: signer,
                subject: "CN=Request",
                applicationUri: "urn:test:copies",
                purpose: CertificatePurpose.ForApplication,
            });
            expect(verifiedByOpenSSL(csr, publicKey, digest), "certificate signing request").toEqual(true);

            const issuer = new x509.X509Certificate(cert);
            const issued = await createCertificateFromCsr({
                csr,
                issuerName: issuer.subjectName,
                issuerPublicKey: issuer.publicKey,
                signingKey: signer,
                signingAlgorithm: signer.algorithm,
                purpose: CertificatePurpose.ForApplication,
            });
            expect(verifiedByOpenSSL(issued.cert, publicKey, digest), "issued certificate").toEqual(true);

            const { crl } = await createCrl({
                issuerName: issuer.subjectName,
                issuerPublicKey: issuer.publicKey,
                signingKey: signer,
                signingAlgorithm: signer.algorithm,
                crlNumber: 1,
                entries: [],
            });
            expect(verifiedByOpenSSL(crl, publicKey, digest), "CRL").toEqual(true);
        });
    }
});
