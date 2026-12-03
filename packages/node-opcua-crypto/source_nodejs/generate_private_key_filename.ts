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
import fs from "node:fs";
import {
    type AnyCurvePrivateKeyAlgorithm,
    type EdPrivateKeyAlgorithm,
    generateKeyPair,
    privateKeyToPEM,
    type RsaModulusLength,
} from "../source/index.js";
import { isSupportedCurve } from "../source/x509/_key_algorithm.js";
import { restrictPrivateKeyFilePermissions } from "./permissions.js";

export interface GeneratePrivateKeyFileOptions {
    /** Encrypt the generated key with this passphrase (PKCS#8, aes-256-cbc). Omit to write it unencrypted. */
    passphrase?: string | Buffer;
}

/**
 * generate a private key and write it, in PKCS#8 PEM, to a file that only
 * its owner can read.
 *
 * A number asks for an RSA key of that length in bits;
 * `{ type: "ec", namedCurve: "prime256v1" }` asks for an elliptic curve key,
 * on a NIST curve or on a brainpool one; `{ type: "ed25519" }` or
 * `{ type: "ed448" }` asks for an EdDSA key (RFC 8032).
 */
export async function generatePrivateKeyFile(
    privateKeyFilename: string,
    keyAlgorithm: RsaModulusLength | AnyCurvePrivateKeyAlgorithm | EdPrivateKeyAlgorithm,
    options: GeneratePrivateKeyFileOptions = {},
) {
    const { passphrase } = options;
    if (typeof keyAlgorithm !== "number" && (keyAlgorithm?.type === "ed25519" || keyAlgorithm?.type === "ed448")) {
        // through node:crypto: WebCrypto has Ed448 as an experimental feature only
        const passphraseOfKey = Buffer.isBuffer(passphrase) ? passphrase.toString("utf-8") : passphrase;
        const { privateKey } = generateKeyPairSync(keyAlgorithm.type as "ed25519", {
            privateKeyEncoding:
                passphraseOfKey !== undefined
                    ? { type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: passphraseOfKey }
                    : { type: "pkcs8", format: "pem" },
            publicKeyEncoding: { type: "spki", format: "pem" },
        });
        await fs.promises.writeFile(privateKeyFilename, privateKey, { encoding: "utf-8", mode: 0o600 });
        await restrictPrivateKeyFilePermissions(privateKeyFilename);
        return;
    }
    if (typeof keyAlgorithm !== "number") {
        // node:crypto and not WebCrypto, which does not know the brainpool
        // curves; one path for every curve, with or without a passphrase
        if (keyAlgorithm?.type !== "ec") {
            throw new Error(`generatePrivateKeyFile: unsupported key algorithm ${JSON.stringify(keyAlgorithm)}`);
        }
        if (!isSupportedCurve(keyAlgorithm.namedCurve)) {
            throw new Error(`Unsupported elliptic curve: ${keyAlgorithm.namedCurve}`);
        }
        const passphraseOfKey = Buffer.isBuffer(passphrase) ? passphrase.toString("utf-8") : passphrase;
        const { privateKey } = generateKeyPairSync("ec", {
            namedCurve: keyAlgorithm.namedCurve,
            privateKeyEncoding:
                passphraseOfKey !== undefined
                    ? { type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: passphraseOfKey }
                    : { type: "pkcs8", format: "pem" },
            publicKeyEncoding: { type: "spki", format: "pem" },
        });
        await fs.promises.writeFile(privateKeyFilename, privateKey, { encoding: "utf-8", mode: 0o600 });
        await restrictPrivateKeyFilePermissions(privateKeyFilename);
        return;
    }
    if (passphrase !== undefined) {
        // The default path below exports via WebCrypto, which cannot produce
        // encrypted PKCS#8; use native node:crypto instead, same as
        // generatePrivateKeyFileAlternate.
        //
        // Note: generateKeyPairSync's privateKeyEncoding.passphrase is typed
        // as `string` only (not `string | Buffer`, unlike createPrivateKey's
        // passphrase option elsewhere in this file/package), so a Buffer
        // passphrase is converted here.
        const passphraseString: string = Buffer.isBuffer(passphrase) ? passphrase.toString("utf-8") : passphrase;
        const { privateKey } = generateKeyPairSync("rsa", {
            modulusLength: keyAlgorithm,
            privateKeyEncoding: { type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: passphraseString },
            publicKeyEncoding: { type: "spki", format: "pem" },
        });
        await fs.promises.writeFile(privateKeyFilename, privateKey, { encoding: "utf-8", mode: 0o600 });
        await restrictPrivateKeyFilePermissions(privateKeyFilename);
        return;
    }
    const keys = await generateKeyPair(keyAlgorithm);
    const privateKeyPem = await privateKeyToPEM(keys.privateKey);
    await fs.promises.writeFile(privateKeyFilename, privateKeyPem.privPem, { encoding: "utf-8", mode: 0o600 });
    await restrictPrivateKeyFilePermissions(privateKeyFilename);
    privateKeyPem.privPem = "";
    privateKeyPem.privDer = new ArrayBuffer(0);
}

/**
 * alternate function to generate PrivateKeyFile, using native
 * node:crypto.
 *
 * This function is slower than generatePrivateKeyFile
 */
export async function generatePrivateKeyFileAlternate(privateKeyFilename: string, modulusLength: 2048 | 3072 | 4096) {
    const { privateKey } = generateKeyPairSync("rsa", {
        modulusLength,
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
        publicKeyEncoding: { type: "spki", format: "pem" },
    });
    await fs.promises.writeFile(privateKeyFilename, privateKey, { encoding: "utf-8", mode: 0o600 });
    await restrictPrivateKeyFilePermissions(privateKeyFilename);
}
