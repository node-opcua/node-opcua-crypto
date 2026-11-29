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

import { createPublicKey, createSign, createVerify, type KeyObject } from "node:crypto";
import type { Certificate, CertificatePEM, PrivateKey } from "./common.js";
import { exploreCertificate } from "./crypto_explore_certificate.js";
import { privateDecrypt_long, publicEncrypt_long, toPem } from "./crypto_utils.js";
import { explorePrivateKey, getPrivateKeyType } from "./explore_private_key.js";

/**
 * The type the certificate and the private key share, "rsa" or "ec", or
 * undefined when they are of different types and so cannot match. Throws
 * when they share a type these functions cannot prove, e.g. "ed25519".
 *
 * A platform that cannot name the type of a key only has RSA keys, which is
 * what these functions handled before they knew another type.
 */
function sharedKeyType(certificateKeyType: string | undefined, privateKey: PrivateKey, caller: string): "rsa" | "ec" | undefined {
    const keyType = getPrivateKeyType(privateKey) ?? "rsa";
    if (certificateKeyType !== keyType) {
        return undefined;
    }
    if (keyType !== "rsa" && keyType !== "ec") {
        throw new Error(`${caller}: "${keyType}" keys are not supported`);
    }
    return keyType;
}

/**
 * Compare the two public keys as keys, not as bytes: a certificate may store
 * its point compressed, where the private key gives both coordinates.
 */
function ecPublicKeyAndPrivateKeyMatches(certificate: CertificatePEM, privateKey: PrivateKey): boolean {
    const fromCertificate = createPublicKey(certificate);
    const fromPrivateKey = createPublicKey(privateKey.hidden as KeyObject | string);
    return fromCertificate.equals(fromPrivateKey);
}

/**
 * Tell if the public key of the certificate is the public half of the
 * private key, by comparing the two (RSA modulus, or elliptic curve and
 * public point). A key of another type than the certificate's does not
 * match: the answer is false, not an exception. It throws when both are of
 * one type that is neither RSA nor elliptic curve.
 */
export function publicKeyAndPrivateKeyMatches(certificate: Certificate, privateKey: PrivateKey): boolean {
    const subjectPublicKeyInfo = exploreCertificate(certificate).tbsCertificate.subjectPublicKeyInfo;
    const keyType = sharedKeyType(subjectPublicKeyInfo.keyType, privateKey, "publicKeyAndPrivateKeyMatches");
    if (!keyType) {
        return false;
    }
    if (keyType === "ec") {
        return ecPublicKeyAndPrivateKeyMatches(toPem(certificate, "CERTIFICATE"), privateKey);
    }
    const modulus1 = subjectPublicKeyInfo.subjectPublicKey.modulus;
    const modulus2 = explorePrivateKey(privateKey).modulus;

    if (modulus1.length !== modulus2.length) {
        return false;
    }
    return modulus1.toString("hex") === modulus2.toString("hex");
}

/**
 * check that the given certificate matches the given private key
 * @param certificate
 * @param privateKey
 */
function certificateMatchesPrivateKeyPEM(certificate: CertificatePEM, privateKey: PrivateKey, blockSize: number): boolean {
    const initialBuffer = Buffer.from("Lorem Ipsum");
    const encryptedBuffer = publicEncrypt_long(initialBuffer, certificate, blockSize);
    const decryptedBuffer = privateDecrypt_long(encryptedBuffer, privateKey, blockSize);
    const finalString = decryptedBuffer.toString("utf-8");
    return initialBuffer.toString("utf-8") === finalString;
}

/**
 * An elliptic curve key cannot encrypt, so the proof is a signature: what the
 * private key signs, the certificate must verify.
 */
function ecCertificateMatchesPrivateKey(certificate: CertificatePEM, privateKey: PrivateKey): boolean {
    const data = Buffer.from("Lorem Ipsum");
    const signature = createSign("sha256")
        .update(data)
        .sign(privateKey.hidden as KeyObject | string);
    return createVerify("sha256").update(data).verify(certificate, signature);
}

/**
 * Tell if the certificate belongs to the private key, by using the two
 * together: an RSA key decrypts what the certificate encrypted, an elliptic
 * curve certificate verifies what the key signed. A key of another type than
 * the certificate's does not match: the answer is false, not an exception.
 * It throws when both are of one type that is neither RSA nor elliptic curve.
 */
export function certificateMatchesPrivateKey(certificate: Certificate, privateKey: PrivateKey): boolean {
    const subjectPublicKeyInfo = exploreCertificate(certificate).tbsCertificate.subjectPublicKeyInfo;
    const keyType = sharedKeyType(subjectPublicKeyInfo.keyType, privateKey, "certificateMatchesPrivateKey");
    if (!keyType) {
        return false;
    }
    const certificatePEM = toPem(certificate, "CERTIFICATE");
    if (keyType === "ec") {
        // a key on another curve cannot be the certificate's, and need not be tried
        return (
            ecPublicKeyAndPrivateKeyMatches(certificatePEM, privateKey) &&
            ecCertificateMatchesPrivateKey(certificatePEM, privateKey)
        );
    }
    const e = explorePrivateKey(privateKey);
    const blockSize = e.modulus.length;
    return certificateMatchesPrivateKeyPEM(certificatePEM, privateKey, blockSize);
}
