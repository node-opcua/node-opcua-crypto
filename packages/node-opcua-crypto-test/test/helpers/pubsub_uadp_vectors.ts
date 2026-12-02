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
 * Known answers of UADP message security for the PubSub-Aes128-CTR and
 * PubSub-Aes256-CTR SecurityPolicies, computed without this library.
 *
 * The AES keys and the plain text are those of NIST SP 800-38A, F.5. The
 * KeyNonce, the MessageNonce and the signing key are arbitrary values chosen
 * for this test. The counter block of the first AES block is KeyNonce |
 * MessageNonce | 00000001 (OPC 10000-14, Table 157). The 37-byte plain text is
 * the start of the 64-byte one: it ends inside a block.
 *
 * The expected values were computed with OpenSSL 3.5.5 (27 Jan 2026), with
 * these commands:
 *
 *   P=6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710
 *   P37=$(printf %s "$P" | cut -c1-74)
 *   K128=2b7e151628aed2a6abf7158809cf4f3c
 *   K256=603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4
 *   IV=a1b2c3d4001122334455667700000001
 *   S=202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
 *   printf %s "$P"   | xxd -r -p | openssl enc -aes-128-ctr -K $K128 -iv $IV -nopad | xxd -p -c 256
 *   printf %s "$P37" | xxd -r -p | openssl enc -aes-128-ctr -K $K128 -iv $IV -nopad | xxd -p -c 256
 *   printf %s "$P"   | xxd -r -p | openssl enc -aes-256-ctr -K $K256 -iv $IV -nopad | xxd -p -c 256
 *   printf %s "$P37" | xxd -r -p | openssl enc -aes-256-ctr -K $K256 -iv $IV -nopad | xxd -p -c 256
 *   printf %s "$P"   | xxd -r -p | openssl dgst -sha256 -mac HMAC -macopt hexkey:$S -r
 *   printf %s "$P37" | xxd -r -p | openssl dgst -sha256 -mac HMAC -macopt hexkey:$S -r
 */
export const opensslKnownAnswers = {
    plainText:
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
    /** the length of the shorter plain text, the start of plainText */
    partialLength: 37,
    keyNonce: "a1b2c3d4",
    messageNonce: "0011223344556677",
    signingKey: "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
    /** HMAC-SHA256 of plainText with signingKey */
    signature: "0778fc2248a85fcb1b01d77e78d162aafee70fb8c7b76563b415147a0907e806",
    /** HMAC-SHA256 of the first 37 bytes of plainText with signingKey */
    partialSignature: "4da9ccebc854defb40fd33353164dbc7caecad4b62b46aaf70827ce958bdd35e",
    aes128: {
        encryptingKey: "2b7e151628aed2a6abf7158809cf4f3c",
        cipherText:
            "d77c0b817f203e561a8b9ed7a129c6df56cdb99a679d820f68d015349d026d1b54ebd8c5c857dae4b1673b5afc8a3a612c249a8b583ff57b83c4c3afe6979452",
        partialCipherText: "d77c0b817f203e561a8b9ed7a129c6df56cdb99a679d820f68d015349d026d1b54ebd8c5c8",
    },
    aes256: {
        encryptingKey: "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        cipherText:
            "85a7d27e71e107e89249b7634e79bffdcb39cc23682e40a5a9a5873a7e61fbc7a47945f33db91469039b5a659353ef4b22e2d18fefe1f4ded6d3b06861c28ce5",
        partialCipherText: "85a7d27e71e107e89249b7634e79bffdcb39cc23682e40a5a9a5873a7e61fbc7a47945f33d",
    },
};
