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

// Test vectors of UADP message security made by another OPC UA stack. They are
// copied byte for byte from the unit tests of that stack; nothing here was computed
// by this library.

/**
 * Known answers of the PubSub-Aes128-CTR and PubSub-Aes256-CTR policies of
 * the other stack. The keys and the plain text are those of NIST SP 800-38A
 * F.5; the counter block is KeyNonce | MessageNonce | 00000001 (OPC 10000-14,
 * Table 157). The other stack states that it produced the expected values
 * with OpenSSL 3.6:
 *
 *   openssl enc -aes-128-ctr -K <key> -iv f0f1f2f3f4f5f6f7f8f9fafb00000001 -nopad
 *   openssl dgst -sha256 -mac HMAC -macopt hexkey:<signing key>
 */
export const uadpKnownAnswers = {
    plainText:
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
    keyNonce: "f0f1f2f3",
    messageNonce: "f4f5f6f7f8f9fafb",
    signingKey: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    /** HMAC-SHA256 of plainText with signingKey */
    signature: "615ea0488ce0a5d8a602f885ce9f54b355caeb118892ef3a645eccda1c391931",
    aes128: {
        encryptingKey: "2b7e151628aed2a6abf7158809cf4f3c",
        cipherText:
            "288028c71599c5a8dd53c2671b86b813ab25397ad21f8b4b94892b65cf891eddd47cfd8d0ecd23a4eb8c0558454a634411420717b4d2cc75b72399a9c5897f66",
    },
    aes256: {
        encryptingKey: "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        cipherText:
            "7b7a7d8385f881f33233d9fb0473d42f70de903ed0a9938a91f3b5294d2a74d0dc4e5c9b9724d802feab38e87351297ef1f94078b1047a78610747e68c0fa876",
    },
};

/**
 * A secured UADP NetworkMessage, SignAndEncrypt with PubSub-Aes128-CTR, made
 * by the other stack: its headers, encrypted payload, signature and the
 * payload it expects once decrypted. Its test decodes it with a ReaderGroup
 * whose signing key, encrypting key and KeyNonce are all zero bytes.
 *
 * The headers end with the SecurityHeader: flags 03 (signed, encrypted),
 * SecurityTokenId 1, a Nonce of 8 bytes at offset 16. The payload after the
 * headers is encrypted, and the last 32 bytes are the signature of all the
 * bytes before them.
 */
export const uadpSecuredNetworkMessage = {
    securityPolicyUri: "http://opcfoundation.org/UA/SecurityPolicy#PubSub-Aes128-CTR",
    keyData: "00".repeat(32 + 16 + 4),
    headers: "f111ba08016400014df4030100000008b02d012e01000000",
    messageNonceOffset: 16,
    encryptedPayload: "1c26767c41d1b02e506daece57546ce9c958279e1b6be3e28c0f775648",
    signature: "31eb5d01b947a70cee7f82d4c77924811b06e7e1c93d1e7f03dd2125fc48fc5a",
    /** the payload once decrypted, as the test expects it */
    decryptedPayload: "e1101054c2949f3ad701b4205f69841e5f6901000d7657c2949f3ad701",
};
