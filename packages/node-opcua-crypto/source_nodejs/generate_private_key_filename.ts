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
import { isEdPrivateKeyAlgorithm, isSupportedCurve } from "../source/x509/_key_algorithm.js";
import { restrictPrivateKeyFilePermissions } from "./permissions.js";

const publicKeyEncoding = { type: "spki", format: "pem" } as const;

/** The PKCS#8 PEM encoding of a private key, encrypted with `passphrase` when there is one. */
function pkcs8PemEncoding(passphrase: string | Buffer | undefined) {
    if (passphrase === undefined) {
        return { type: "pkcs8", format: "pem" } as const;
    }
    const passphraseString = Buffer.isBuffer(passphrase) ? passphrase.toString("utf-8") : passphrase;
    return { type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: passphraseString } as const;
}

/**
 * Makes a key with `node:crypto` and writes its private half, in PKCS#8 PEM,
 * to a file that only its owner can read.
 */
async function writeKeyMadeByNode(
    privateKeyFilename: string,
    passphrase: string | Buffer | undefined,
    makeKey: (privateKeyEncoding: ReturnType<typeof pkcs8PemEncoding>) => { privateKey: string },
): Promise<void> {
    const { privateKey } = makeKey(pkcs8PemEncoding(passphrase));
    await fs.promises.writeFile(privateKeyFilename, privateKey, { encoding: "utf-8", mode: 0o600 });
    await restrictPrivateKeyFilePermissions(privateKeyFilename);
}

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
    if (isEdPrivateKeyAlgorithm(keyAlgorithm)) {
        // node:crypto, as WebCrypto has Ed448 as an experimental feature only
        await writeKeyMadeByNode(privateKeyFilename, passphrase, (privateKeyEncoding) =>
            keyAlgorithm.type === "ed25519"
                ? generateKeyPairSync("ed25519", { privateKeyEncoding, publicKeyEncoding })
                : generateKeyPairSync("ed448", { privateKeyEncoding, publicKeyEncoding }),
        );
        return;
    }
    if (typeof keyAlgorithm !== "number") {
        if (keyAlgorithm?.type !== "ec") {
            throw new Error(`generatePrivateKeyFile: unsupported key algorithm ${JSON.stringify(keyAlgorithm)}`);
        }
        if (!isSupportedCurve(keyAlgorithm.namedCurve)) {
            throw new Error(`Unsupported elliptic curve: ${keyAlgorithm.namedCurve}`);
        }
        // node:crypto and not WebCrypto, which does not know the brainpool
        // curves; one path for every curve, with or without a passphrase
        await writeKeyMadeByNode(privateKeyFilename, passphrase, (privateKeyEncoding) =>
            generateKeyPairSync("ec", { namedCurve: keyAlgorithm.namedCurve, privateKeyEncoding, publicKeyEncoding }),
        );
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
        await writeKeyMadeByNode(privateKeyFilename, passphrase, (privateKeyEncoding) =>
            generateKeyPairSync("rsa", { modulusLength: keyAlgorithm, privateKeyEncoding, publicKeyEncoding }),
        );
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
