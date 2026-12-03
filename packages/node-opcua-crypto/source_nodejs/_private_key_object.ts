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

import { createPrivateKey, createPublicKey, type KeyObject } from "node:crypto";
import { isKeyObject, type PrivateKey } from "../source/index.js";

/**
 * The `KeyObject` of a private key given as the `PrivateKey` that
 * `readPrivateKey` returns (a `KeyObject` or an unencrypted PEM string in
 * `hidden`) or as a `KeyObject`. `who` names the caller in the error.
 */
export function privateKeyObjectOf(privateKey: PrivateKey | KeyObject, who: string): KeyObject {
    const given = isKeyObject(privateKey) ? privateKey : (privateKey as PrivateKey | undefined)?.hidden;
    const key = (typeof given === "string" ? createPrivateKey(given) : given) as KeyObject;
    if (!isKeyObject(key) || key.type !== "private") {
        throw new Error(`${who}: a private key is required`);
    }
    return key;
}

/** The public half of a private key, SPKI-encoded DER, in a plain `ArrayBuffer`. */
export function spkiOfPrivateKey(key: KeyObject): ArrayBuffer {
    const spki = createPublicKey(key).export({ type: "spki", format: "der" });
    return new Uint8Array(spki).slice().buffer;
}
