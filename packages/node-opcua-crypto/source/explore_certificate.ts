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
/**
 * @module node_opcua_crypto
 */
import assert from "node:assert";

import type { Certificate, CertificatePEM } from "./common.js";
import { exploreCertificate, type PublicKeyType, type SubjectPublicKey } from "./crypto_explore_certificate.js";
import { convertPEMtoDER } from "./crypto_utils.js";
import type { DirectoryName } from "./directory_name.js";

/**
 * The length, in bytes, of a public key that {@link exploreCertificateInfo}
 * accepts: 128, 256, 384 or 512 for RSA (1024 to 4096 bits); 64, 96, 128 or
 * 132 for an elliptic curve (twice the curve size); 32 or 57 for Ed25519 and
 * Ed448.
 *
 * The number alone does not tell the family of the key: 128 is an RSA
 * 1024-bit key and also a brainpoolP512r1 key. Read `keyType`.
 */
export type PublicKeyLength = 32 | 57 | 64 | 96 | 128 | 132 | 256 | 384 | 512;

/**
 * The elliptic curves {@link exploreCertificateInfo} accepts: the NIST and
 * brainpool curves of 256 bits and more. A smaller curve, or one without a
 * known name, is refused like an RSA key that is too short.
 */
const SUPPORTED_CURVES = new Set(["prime256v1", "secp384r1", "secp521r1", "brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1"]);

/**
 * A structure exposing useful information about a certificate
 */
export interface CertificateInfo {
    /** the public key length in bytes, see {@link PublicKeyLength} */
    publicKeyLength: PublicKeyLength;
    /** the family of the public key; publicKeyLength does not tell it (128 is RSA 1024 and brainpoolP512r1) */
    keyType?: PublicKeyType;
    /** the curve of an elliptic curve key, e.g. "prime256v1" */
    namedCurve?: string;
    /** the date at which the certificate starts to be valid */
    notBefore: Date;
    /** the date after which the certificate is not valid any more */
    notAfter: Date;
    /** info about certificate owner */
    subject: DirectoryName;
    /** public key */
    publicKey: SubjectPublicKey;
}

export function coerceCertificate(certificate: Certificate | CertificatePEM): Certificate {
    if (typeof certificate === "string") {
        certificate = convertPEMtoDER(certificate);
    }
    assert(Buffer.isBuffer(certificate));
    return certificate;
}

/**
 * @method exploreCertificateInfo
 * returns useful information about the certificate such as public key length, start date and end of validity date,
 * and CN
 *
 * Throws when the public key is not one an application certificate can
 * carry: an RSA key that is not 1024, 2048, 3072 or 4096 bits, an elliptic
 * curve other than the NIST and brainpool curves of 256 bits and more, or
 * an algorithm other than RSA, elliptic curve, Ed25519 and Ed448.
 * `exploreCertificate` describes such a certificate without throwing.
 * @param certificate the certificate to explore
 */
export function exploreCertificateInfo(certificate: Certificate | CertificatePEM): CertificateInfo {
    certificate = coerceCertificate(certificate);

    const certInfo = exploreCertificate(certificate);
    const { keyType, namedCurve } = certInfo.tbsCertificate.subjectPublicKeyInfo;
    const data: CertificateInfo = {
        publicKeyLength: certInfo.tbsCertificate.subjectPublicKeyInfo.keyLength as PublicKeyLength,
        keyType,
        ...(namedCurve ? { namedCurve } : {}),
        notBefore: certInfo.tbsCertificate.validity.notBefore,
        notAfter: certInfo.tbsCertificate.validity.notAfter,
        publicKey: certInfo.tbsCertificate.subjectPublicKeyInfo.subjectPublicKey,
        subject: certInfo.tbsCertificate.subject,
    };
    if (keyType === "ec") {
        if (!namedCurve || !SUPPORTED_CURVES.has(namedCurve)) {
            throw new Error(`Unsupported elliptic curve: ${namedCurve}`);
        }
        return data;
    }
    if (keyType === "ed25519" || keyType === "ed448") {
        // the length follows from the algorithm, there is nothing more to check
        return data;
    }
    if (keyType !== "rsa") {
        throw new Error(`Unsupported public key algorithm: ${certInfo.tbsCertificate.subjectPublicKeyInfo.algorithm}`);
    }
    // istanbul ignore next
    if (
        !(
            data.publicKeyLength === 512 ||
            data.publicKeyLength === 384 ||
            data.publicKeyLength === 256 ||
            data.publicKeyLength === 128
        )
    ) {
        throw new Error(`Invalid public key length (expecting 128,256,384 or 512): ${data.publicKeyLength}`);
    }
    return data;
}
