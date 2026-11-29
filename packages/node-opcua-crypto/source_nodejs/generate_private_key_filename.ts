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
import { type EcPrivateKeyAlgorithm, generateKeyPair, privateKeyToPEM, type RsaModulusLength } from "../source/index.js";
import { toWebCryptoCurveName } from "../source/x509/_key_algorithm.js";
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
 * `{ type: "ec", namedCurve: "prime256v1" }` asks for an elliptic curve key.
 */
export async function generatePrivateKeyFile(
    privateKeyFilename: string,
    keyAlgorithm: RsaModulusLength | EcPrivateKeyAlgorithm,
    options: GeneratePrivateKeyFileOptions = {},
) {
    const { passphrase } = options;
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
        const privateKeyEncoding = { type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: passphraseString } as const;
        const publicKeyEncoding = { type: "spki", format: "pem" } as const;
        let privateKey: string;
        if (typeof keyAlgorithm === "number") {
            privateKey = generateKeyPairSync("rsa", {
                modulusLength: keyAlgorithm,
                privateKeyEncoding,
                publicKeyEncoding,
            }).privateKey;
        } else {
            // the same curves with a passphrase as without one
            toWebCryptoCurveName(keyAlgorithm.namedCurve);
            privateKey = generateKeyPairSync("ec", {
                namedCurve: keyAlgorithm.namedCurve,
                privateKeyEncoding,
                publicKeyEncoding,
            }).privateKey;
        }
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
