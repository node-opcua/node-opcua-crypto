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
import { buildPublicKey } from "./_build_public_key.js";
import { assertUsablePublicKey, container, getCrypto, x509 } from "./_crypto.js";
import { type EdDsaKeyName, edDsaKeyNameOfAlgorithm, isEdDsaKeyName, signingAlgorithmOfKey } from "./_key_algorithm.js";

/**
 * The signing algorithm a {@link CaSigner} operates under. This travels with
 * the signer rather than being inferred from a key, because an HSM/KMS-backed
 * signer (e.g. Google Cloud KMS) exposes no key material to inspect — only a
 * public key and a `sign` operation whose algorithm the caller must already
 * know.
 */
export type CaSignAlgorithm =
    | { name: "RSASSA-PKCS1-v1_5"; hash: { name: "SHA-256" | "SHA-384" | "SHA-512" } }
    | {
          name: "ECDSA";
          /**
           * The curve the key lives on. Required, unlike in most WebCrypto
           * signing parameters, because {@link webCryptoFromSigner} has to
           * *import* the signer's public key, and `importKey` cannot infer a
           * curve it was not given. Declaring it wrong is safe: the SPKI
           * bytes returned by {@link CaSigner.getPublicKey} state the real
           * curve, and a signer whose key is on another curve is refused
           * rather than producing a key that signs into the void.
           */
          namedCurve: EcdsaCurveName;
          hash: { name: "SHA-256" | "SHA-384" | "SHA-512" };
      }
    /**
     * EdDSA (RFC 8032), with a key on the curve of its name: it has no hash
     * to choose, and its signature is the bytes of RFC 8032 (64 bytes for
     * Ed25519, 114 for Ed448), with no conversion to do.
     */
    | { name: EdDsaKeyName };

/**
 * The curves an ECDSA {@link CaSigner} can declare: the NIST curves under
 * their WebCrypto names, and the brainpool curves of the OPC UA ECC security
 * policies. WebCrypto knows the NIST curves only, so a brainpool signer is
 * always backed by something else (`node:crypto`, an HSM).
 */
export type EcdsaCurveName = "P-256" | "P-384" | "P-521" | "brainpoolP256r1" | "brainpoolP384r1" | "brainpoolP512r1";

/**
 * Abstraction over "something that can produce a certificate/CRL signature",
 * without ever exposing private key material.
 *
 * This is deliberately shaped after Google Cloud KMS (and similar HSM APIs):
 * the caller builds the to-be-signed bytes locally and hands them to
 * {@link sign}; the signer never returns, and this interface never asks for,
 * the private key itself. A local PEM/DER key is adapted to this interface
 * via {@link LocalPrivateKeySigner}; a KMS key is adapted by wrapping its
 * `getPublicKey` / `asymmetricSign` calls the same way.
 */
export interface CaSigner {
    /** The algorithm this signer signs with — declared, not inferred. */
    readonly algorithm: CaSignAlgorithm;

    /** The public key, SPKI-encoded DER. */
    getPublicKey(): Promise<ArrayBuffer>;

    /**
     * Sign `tbs` (the to-be-signed bytes, e.g. a certificate or CRL's TBS
     * DER encoding) and return the signature.
     *
     * The signature must be encoded the way `SubtleCrypto.sign` encodes it,
     * because that is what the certificate generators are given and what
     * they know how to re-encode:
     *
     * - **RSA** - the signature bytes, with nothing to decide.
     * - **ECDSA** - the fixed-width `r || s` pair of IEEE P1363, *not* the
     *   `SEQUENCE { r, s }` of DER. Certificates carry the DER form, but the
     *   conversion is done downstream; a signer that returns DER here
     *   produces a certificate whose signature will not verify.
     *
     * That distinction matters for KMS-backed signers: Google Cloud KMS,
     * AWS KMS and most PKCS#11 tokens return ECDSA signatures already in
     * DER, so their adapters have to convert to `r || s` before returning.
     * {@link ecdsaSignatureDerToP1363} does that conversion.
     */
    sign(tbs: Uint8Array): Promise<ArrayBuffer>;
}

/** Bytes per coordinate for each curve a {@link CaSignAlgorithm} can name. */
const ECDSA_COORDINATE_BYTES: Record<EcdsaCurveName, number> = {
    "P-256": 32,
    "P-384": 48,
    // 521 bits is not a byte multiple, so each coordinate occupies 66 bytes
    "P-521": 66,
    brainpoolP256r1: 32,
    brainpoolP384r1: 48,
    brainpoolP512r1: 64,
};

// in the browser build as well, next to its ECDSA sibling
export { edDsaSignatureLength } from "./_key_algorithm.js";

/**
 * The length in bytes of an ECDSA signature in its `r || s` form (IEEE
 * P1363) for a key on `namedCurve`: twice the size of a coordinate.
 */
export function ecdsaSignatureLength(namedCurve: EcdsaCurveName): number {
    const size = ECDSA_COORDINATE_BYTES[namedCurve];
    if (size === undefined) {
        throw new Error(`unsupported curve ${namedCurve}`);
    }
    return size * 2;
}

/** The curves `SubtleCrypto.importKey` accepts. */
const WEBCRYPTO_CURVES: ReadonlySet<string> = new Set(["P-256", "P-384", "P-521"]);

/**
 * `@peculiar/x509` turns the `r || s` signature of a signer into the DER
 * form a certificate carries, and cuts it in two by the size of the curve.
 * It knows the names of the brainpool curves and not their sizes: without
 * this, it cuts a brainpoolP384r1 or brainpoolP512r1 signature at 32 bytes
 * and produces a certificate whose signature does not verify.
 *
 * An application can load its own copy of `@peculiar/x509`. All the copies
 * register in the one container of `tsyringe`, each with its own table of
 * sizes, and the generators use the formatter that was registered last. So
 * the sizes go in the table of each registered formatter.
 */
function registerCurveSizes(): void {
    const tables = new Set([x509.AsnEcSignatureFormatter.namedCurveSize]);
    if (container.isRegistered(x509.diAsnSignatureFormatter)) {
        for (const formatter of container.resolveAll<x509.IAsnSignatureFormatter>(x509.diAsnSignatureFormatter)) {
            const { namedCurveSize } = formatter.constructor as Partial<typeof x509.AsnEcSignatureFormatter>;
            if (namedCurveSize) {
                tables.add(namedCurveSize);
            }
        }
    }
    // set, and not "set when missing": a size is a fact about the curve,
    // and a wrong one already there would corrupt every signature in silence
    for (const sizes of tables) {
        for (const [namedCurve, size] of Object.entries(ECDSA_COORDINATE_BYTES)) {
            sizes.set(namedCurve, size);
        }
    }
}

/** Views any `BufferSource` as bytes, without copying where possible. */
function asBytes(source: BufferSource): Uint8Array {
    if (source instanceof Uint8Array) {
        return source;
    }
    if (ArrayBuffer.isView(source)) {
        return new Uint8Array(source.buffer, source.byteOffset, source.byteLength);
    }
    return new Uint8Array(source);
}

/** Reads a DER length, short or long form, advancing `cursor`. */
function readDerLength(bytes: Uint8Array, cursor: { offset: number }): number {
    const first = bytes[cursor.offset++];
    if (first === undefined) {
        throw new Error("malformed ECDSA signature: truncated length");
    }
    if (first < 0x80) {
        return first;
    }
    const byteCount = first & 0x7f;
    if (byteCount === 0 || byteCount > 4) {
        throw new Error(`malformed ECDSA signature: unsupported length encoding (0x${first.toString(16)})`);
    }
    let length = 0;
    for (let index = 0; index < byteCount; index++) {
        const byte = bytes[cursor.offset++];
        if (byte === undefined) {
            throw new Error("malformed ECDSA signature: truncated length");
        }
        length = length * 256 + byte;
    }
    return length;
}

/** Reads one DER INTEGER, advancing `cursor`. */
function readDerInteger(bytes: Uint8Array, cursor: { offset: number }): Uint8Array {
    if (bytes[cursor.offset++] !== 0x02) {
        throw new Error("malformed ECDSA signature: expected an INTEGER");
    }
    const length = readDerLength(bytes, cursor);
    const end = cursor.offset + length;
    if (length === 0 || end > bytes.length) {
        throw new Error("malformed ECDSA signature: INTEGER runs past the end");
    }
    const value = bytes.subarray(cursor.offset, end);
    cursor.offset = end;
    return value;
}

/**
 * Left-pads a DER INTEGER's magnitude to exactly `size` bytes. DER integers
 * are signed and minimally encoded, so a coordinate arrives with a leading
 * `0x00` when its top bit is set, and shorter than `size` when its leading
 * bytes are zero.
 */
function toFixedWidth(value: Uint8Array, size: number, label: string): Uint8Array {
    let start = 0;
    while (start < value.length - 1 && value[start] === 0) {
        start++;
    }
    const magnitude = value.subarray(start);
    if (magnitude.length > size) {
        throw new Error(`malformed ECDSA signature: ${label} is ${magnitude.length} bytes, too long for a ${size * 8}-bit curve`);
    }
    const padded = new Uint8Array(size);
    padded.set(magnitude, size - magnitude.length);
    return padded;
}

/**
 * Convert a DER-encoded ECDSA signature, `SEQUENCE { INTEGER r, INTEGER s }`,
 * into the fixed-width `r || s` form that WebCrypto - and therefore
 * {@link CaSigner.sign} - is defined to return.
 *
 * Use it when adapting a signer that hands back DER, which is what Google
 * Cloud KMS, AWS KMS and most PKCS#11 tokens do:
 *
 * ```ts
 * async sign(tbs: Uint8Array): Promise<ArrayBuffer> {
 *     const { signature } = await kms.asymmetricSign({ name: keyName, digest: { sha256: await sha256(tbs) } });
 *     return ecdsaSignatureDerToP1363(signature, "P-256");
 * }
 * ```
 *
 * Passing an already-converted signature is not silently tolerated: `r || s`
 * is not valid DER, so it is rejected rather than corrupted further.
 *
 * @param derSignature the signature as `SEQUENCE { r, s }`
 * @param namedCurve   the curve the signing key lives on, which fixes the
 *                     width each coordinate is padded to
 */
export function ecdsaSignatureDerToP1363(derSignature: BufferSource, namedCurve: EcdsaCurveName): ArrayBuffer {
    const size = ECDSA_COORDINATE_BYTES[namedCurve];
    if (size === undefined) {
        throw new Error(`unsupported curve ${namedCurve}`);
    }
    const bytes = asBytes(derSignature);
    const cursor = { offset: 0 };
    if (bytes[cursor.offset++] !== 0x30) {
        throw new Error("malformed ECDSA signature: expected a SEQUENCE (is it already in r||s form?)");
    }
    const sequenceLength = readDerLength(bytes, cursor);
    if (cursor.offset + sequenceLength !== bytes.length) {
        throw new Error("malformed ECDSA signature: SEQUENCE length does not match the data");
    }

    const r = toFixedWidth(readDerInteger(bytes, cursor), size, "r");
    const s = toFixedWidth(readDerInteger(bytes, cursor), size, "s");
    if (cursor.offset !== bytes.length) {
        throw new Error("malformed ECDSA signature: trailing data after s");
    }

    const p1363 = new Uint8Array(size * 2);
    p1363.set(r, 0);
    p1363.set(s, size);
    return p1363.buffer;
}

/**
 * Adapts an in-process key pair (e.g. one produced by {@link generateKeyPair}
 * or read from disk via {@link pemToPrivateKey}) to the {@link CaSigner}
 * interface, so CA-signing code only ever has to know about one signer
 * shape regardless of whether the key lives on disk or in an HSM.
 */
export class LocalPrivateKeySigner implements CaSigner {
    readonly algorithm: CaSignAlgorithm;
    readonly #privateKey: CryptoKey;
    readonly #publicKey: CryptoKey;
    readonly #crypto: Pick<Crypto, "subtle">;

    constructor(
        keys: { privateKey: CryptoKey; publicKey: CryptoKey },
        algorithm: CaSignAlgorithm,
        crypto: Pick<Crypto, "subtle"> = getCrypto() as unknown as Pick<Crypto, "subtle">,
    ) {
        this.#privateKey = keys.privateKey;
        this.#publicKey = keys.publicKey;
        this.algorithm = algorithm;
        this.#crypto = crypto;
    }

    async getPublicKey(): Promise<ArrayBuffer> {
        return this.#crypto.subtle.exportKey("spki", this.#publicKey);
    }

    async sign(tbs: Uint8Array): Promise<ArrayBuffer> {
        return this.#crypto.subtle.sign(this.algorithm, this.#privateKey, tbs as BufferSource);
    }
}

/**
 * A `Crypto`-shaped object plus the key handles needed to drive
 * `@peculiar/x509`'s certificate/CSR/CRL generators against a {@link CaSigner}
 * instead of a real in-process private key.
 */
export interface WebCryptoFromSigner {
    /**
     * Pass this as the generator's per-call `crypto` argument (every
     * `@peculiar/x509` generator accepts one). Every member other than
     * `subtle.sign` is delegated to the underlying crypto provider
     * unchanged; `subtle.sign`, when called with {@link privateKeyHandle},
     * is routed to `signer.sign(...)` instead of touching any private key
     * material.
     */
    crypto: Crypto;
    /**
     * An opaque placeholder to pass as `keys.privateKey` to a generator.
     * It carries no key material — it exists only so `crypto.subtle.sign`
     * has something to recognize and route to the signer. Never pass it to
     * anything other than the paired {@link crypto} object.
     */
    privateKeyHandle: CryptoKey;
    /**
     * The signer's public key, to pass as `keys.publicKey` to a generator
     * together with the paired {@link crypto} object.
     *
     * For an RSA key or a key on a NIST curve it is a real `CryptoKey`,
     * imported from the signer's SPKI bytes. WebCrypto cannot import a key
     * on a brainpool curve: it is then an opaque handle, which the paired
     * {@link crypto} object knows how to export and nothing else can use.
     * Code that needs the key itself reads {@link x509PublicKey}.
     */
    publicKey: CryptoKey;
    /** The signer's public key as `@peculiar/x509` reads it from the SPKI bytes, for every key type. */
    x509PublicKey: x509.PublicKey;
}

/**
 * A signing algorithm in the form `@peculiar/x509` reads it: a
 * {@link CaSignAlgorithm}, except Ed448, which it names
 * `{ name: "EdDSA", namedCurve: "Ed448" }`.
 */
export type X509SigningAlgorithm = Exclude<CaSignAlgorithm, { name: "Ed448" }> | { name: "EdDSA"; namedCurve: "Ed448" };

/**
 * The signing algorithm in the form `@peculiar/x509` reads it. It names an
 * Ed448 key `{ name: "EdDSA", namedCurve: "Ed448" }`, where WebCrypto in
 * Node names it `{ name: "Ed448" }`; every other algorithm has one form.
 * Give it to a generator of `@peculiar/x509`, and nothing else.
 */
export function toX509SigningAlgorithm(algorithm: CaSignAlgorithm): X509SigningAlgorithm {
    return algorithm.name === "Ed448" ? { name: "EdDSA", namedCurve: "Ed448" } : algorithm;
}

/** The algorithm in the form WebCrypto in Node reads it: the reverse of {@link toX509SigningAlgorithm}. */
function toWebCryptoAlgorithm(algorithm: AlgorithmIdentifier): AlgorithmIdentifier {
    const edDsaKeyName = typeof algorithm === "object" ? edDsaKeyNameOfAlgorithm(algorithm as { name: string }) : undefined;
    return edDsaKeyName ? { name: edDsaKeyName } : algorithm;
}

/**
 * The real Ed448 key behind each handle given to `@peculiar/x509`. The
 * library reads the algorithm of a key over the signing algorithm it is
 * given, and a `CryptoKey` of Node says `Ed448`, a name it does not know:
 * it gets a handle that says `EdDSA`, and {@link withX509AlgorithmNames}
 * signs with the real key. The key is never exported, so a key that is not
 * extractable signs as well.
 */
const ed448KeyOfHandle = new WeakMap<object, CryptoKey>();

/** The key to give to `@peculiar/x509` for `key`: a handle for an Ed448 key, the key itself otherwise. */
function toX509Key(key: CryptoKey): CryptoKey {
    if (key.algorithm?.name !== "Ed448") {
        return key;
    }
    const handle = {
        type: key.type,
        extractable: false,
        algorithm: { name: "EdDSA", namedCurve: "Ed448" },
        usages: key.usages,
    } as unknown as CryptoKey;
    ed448KeyOfHandle.set(handle, key);
    return handle;
}

/**
 * A crypto whose `subtle` takes an Ed448 algorithm and key in the form of
 * `@peculiar/x509` as well, for the generators that pass them on as they got them.
 */
function withX509AlgorithmNames(crypto: Crypto): Crypto {
    const subtle = new Proxy(crypto.subtle, {
        get(target, prop, receiver) {
            const value = Reflect.get(target, prop, receiver);
            if (typeof value !== "function") {
                return value;
            }
            if (prop === "sign" || prop === "verify") {
                // a key of Node (or the handle of one) reads the name Ed448; a key that
                // names itself otherwise is used with the algorithm in its own form
                return (algorithm: AlgorithmIdentifier, key: CryptoKey, ...rest: unknown[]) => {
                    const realKey = ed448KeyOfHandle.get(key) ?? key;
                    const algorithmOfKey = realKey.algorithm?.name === "Ed448" ? toWebCryptoAlgorithm(algorithm) : algorithm;
                    return (value as (...args: unknown[]) => unknown).call(target, algorithmOfKey, realKey, ...rest);
                };
            }
            if (prop === "importKey") {
                // the name of the x509 library first, which a crypto that names Ed448
                // EdDSA itself reads; the name of Node when that one is refused
                return async (format: unknown, keyData: unknown, algorithm: AlgorithmIdentifier, ...rest: unknown[]) => {
                    const importWith = (algorithmOfKey: AlgorithmIdentifier) =>
                        (value as (...args: unknown[]) => Promise<CryptoKey>).call(
                            target,
                            format,
                            keyData,
                            algorithmOfKey,
                            ...rest,
                        );
                    if (typeof algorithm !== "object" || (algorithm as { name?: string }).name !== "EdDSA") {
                        return importWith(algorithm);
                    }
                    try {
                        return await importWith(algorithm);
                    } catch {
                        return importWith(toWebCryptoAlgorithm(algorithm));
                    }
                };
            }
            return value.bind(target);
        },
    });
    return new Proxy(crypto, {
        get(target, prop, receiver) {
            if (prop === "subtle") {
                return subtle;
            }
            const value = Reflect.get(target, prop, receiver);
            return typeof value === "function" ? value.bind(target) : value;
        },
    });
}

/**
 * Refuses a signer that declares one curve while its public key is on
 * another: every signature it produced would be cut at the wrong size.
 */
function assertDeclaredCurveIsTheKeyCurve(algorithm: CaSignAlgorithm, publicKey: x509.PublicKey): void {
    if (isEdDsaKeyName(algorithm.name)) {
        const keyName = edDsaKeyNameOfAlgorithm(publicKey.algorithm) ?? publicKey.algorithm.name;
        if (keyName !== algorithm.name) {
            throw new Error(`the signer declares an ${algorithm.name} key, but its public key is a ${keyName} key`);
        }
        return;
    }
    if (algorithm.name !== "ECDSA") {
        return;
    }
    const keyAlgorithm = publicKey.algorithm as { name: string; namedCurve?: string };
    if (keyAlgorithm.name !== "ECDSA" || keyAlgorithm.namedCurve !== algorithm.namedCurve) {
        const actual = keyAlgorithm.namedCurve ?? keyAlgorithm.name;
        throw new Error(`the signer declares an ECDSA key on ${algorithm.namedCurve}, but its public key is on ${actual}`);
    }
}

/**
 * Build a `Crypto`-shaped adapter that routes signing through `signer`
 * while delegating everything else (hashing, key import/export, random
 * bytes) to `baseCrypto`. This lets `@peculiar/x509`'s certificate, CSR and
 * CRL generators — which all accept crypto as a per-call argument rather
 * than only a process-global one — sign with an HSM/KMS-backed key without
 * that key ever existing as an in-process `CryptoKey`.
 */
export async function webCryptoFromSigner(
    signer: CaSigner,
    baseCrypto: Pick<Crypto, "subtle" | "getRandomValues"> = getCrypto() as unknown as Crypto,
): Promise<WebCryptoFromSigner> {
    registerCurveSizes();

    const publicKeyDer = await signer.getPublicKey();
    const x509PublicKey = new x509.PublicKey(publicKeyDer);
    assertDeclaredCurveIsTheKeyCurve(signer.algorithm, x509PublicKey);

    // WebCrypto imports an RSA key and a key on a NIST curve; for any other
    // curve the generators get a handle, and the SPKI bytes when they ask
    // to export it - which is all they ever do with a public key.
    // WebCrypto of Node has Ed448 as an experimental feature, which warns at
    // its first use: an Ed448 key takes the handle as well, as it needs no WebCrypto
    const importable =
        signer.algorithm.name === "ECDSA" ? WEBCRYPTO_CURVES.has(signer.algorithm.namedCurve) : signer.algorithm.name !== "Ed448";
    if (!importable) {
        // importKey refuses bytes that are not a key of the declared kind;
        // a key that is not imported gets the same check from OpenSSL
        assertUsablePublicKey(publicKeyDer, "the public key of the signer is not a usable key");
    }
    const publicKey = importable
        ? await baseCrypto.subtle.importKey("spki", publicKeyDer, signer.algorithm, true, ["verify"])
        : ({
              type: "public",
              extractable: true,
              algorithm: toX509SigningAlgorithm(signer.algorithm),
              usages: ["verify"],
          } as CryptoKey);

    // Never dereferenced for key material — subtle.sign below recognizes it
    // by identity and routes to signer.sign() instead of using it as a key.
    const privateKeyHandle = {
        type: "private",
        extractable: false,
        // @peculiar/x509 reads the algorithm of the key over the one it is given: in its own form
        algorithm: toX509SigningAlgorithm(signer.algorithm),
        usages: ["sign"],
    } as CryptoKey;

    const subtle = new Proxy(baseCrypto.subtle, {
        get(target, prop, receiver) {
            if (prop === "sign") {
                return async (algorithm: AlgorithmIdentifier, key: CryptoKey, data: BufferSource) => {
                    if (key !== privateKeyHandle) {
                        return target.sign(algorithm, key, data);
                    }
                    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data as ArrayBuffer);
                    return signer.sign(bytes);
                };
            }
            if (prop === "exportKey" && !importable) {
                return async (format: KeyFormat, key: CryptoKey) => {
                    if (key !== publicKey) {
                        return target.exportKey(format as "spki", key);
                    }
                    if (format !== "spki") {
                        throw new Error(`the public key of this signer can be exported as spki only, not as ${format}`);
                    }
                    return new Uint8Array(publicKeyDer).slice().buffer;
                };
            }
            const value = Reflect.get(target, prop, receiver);
            return typeof value === "function" ? value.bind(target) : value;
        },
    });

    const crypto = new Proxy(baseCrypto as unknown as Crypto, {
        get(target, prop, receiver) {
            if (prop === "subtle") {
                return subtle;
            }
            const value = Reflect.get(target, prop, receiver);
            return typeof value === "function" ? value.bind(target) : value;
        },
    });

    return { crypto, privateKeyHandle, publicKey, x509PublicKey };
}

/**
 * True when `value` implements {@link CaSigner} rather than being a raw
 * `CryptoKey`: it can sign, it can give its public key, and it declares
 * the algorithm it signs with.
 *
 * The algorithm is part of the test. A key operations object
 * (`IKeyOperations`, `IEcKeyOperations`) also has `sign` and
 * `getPublicKey`, and it is not a signer: it declares no algorithm, and
 * `caSignerFromKeyOperations` and its siblings make a signer from it.
 */
export function isCaSigner(value: CryptoKey | CaSigner): value is CaSigner {
    // a CryptoKey never carries methods — only `type`/`extractable`/`algorithm`/`usages`.
    const candidate = value as CaSigner;
    return (
        typeof candidate?.sign === "function" &&
        typeof candidate.getPublicKey === "function" &&
        typeof candidate.algorithm?.name === "string"
    );
}

/** The `crypto`/`signingKey` pair a `@peculiar/x509` generator needs, resolved from either a raw key or a {@link CaSigner}. */
export interface ResolvedCaSigningKey {
    crypto: Crypto;
    signingKey: CryptoKey;
}

/**
 * Resolves a `CryptoKey | CaSigner` union into the `{ crypto, signingKey }`
 * pair a `@peculiar/x509` generator's `signingKey`/per-call `crypto`
 * arguments need — a raw `CryptoKey` is passed through unchanged against
 * `baseCrypto`; a {@link CaSigner} is adapted via {@link webCryptoFromSigner}.
 * This is the single place CA-signing primitives (certificate, CSR, CRL
 * generation) need to branch on which kind of signing key they were given.
 */
export async function resolveCaSigningKey(
    signingKey: CryptoKey | CaSigner,
    baseCrypto: Pick<Crypto, "subtle" | "getRandomValues"> = getCrypto() as unknown as Crypto,
): Promise<ResolvedCaSigningKey> {
    if (isCaSigner(signingKey)) {
        const adapted = await webCryptoFromSigner(signingKey, baseCrypto);
        return { crypto: withX509AlgorithmNames(adapted.crypto), signingKey: adapted.privateKeyHandle };
    }
    return { crypto: withX509AlgorithmNames(baseCrypto as Crypto), signingKey: toX509Key(signingKey) };
}

/**
 * What a `@peculiar/x509` generator needs when it must sign with a key AND
 * embed that same key's public half — a CSR, or a self-signed certificate.
 * {@link resolveCaSigningKey} is not enough there: it yields no public key.
 */
export interface ResolvedCaKeyPair {
    crypto: Crypto;
    keys: { privateKey: CryptoKey; publicKey: CryptoKey };
    /** The algorithm of the key. A generator of `@peculiar/x509` takes it through {@link toX509SigningAlgorithm}. */
    signingAlgorithm: CaSignAlgorithm;
}

/**
 * Resolves a `CryptoKey | CaSigner` into the key pair and per-call `crypto`
 * a CSR or self-signed-certificate generator needs.
 *
 * For a raw `CryptoKey` the public half is derived from the private one,
 * and the signing algorithm is read from the key: RSASSA-PKCS1-v1_5 with
 * SHA-256 for an RSA key, ECDSA with the hash of its curve for an elliptic
 * curve key.
 * For a {@link CaSigner} it comes from `getPublicKey()` — the only way to
 * obtain it when the private key lives in an HSM and cannot be exported.
 */
export async function resolveCaKeyPair(
    key: CryptoKey | CaSigner,
    baseCrypto: Pick<Crypto, "subtle" | "getRandomValues"> = getCrypto() as unknown as Crypto,
): Promise<ResolvedCaKeyPair> {
    if (isCaSigner(key)) {
        const adapted = await webCryptoFromSigner(key, baseCrypto);
        return {
            crypto: withX509AlgorithmNames(adapted.crypto),
            keys: { privateKey: adapted.privateKeyHandle, publicKey: adapted.publicKey },
            signingAlgorithm: key.algorithm,
        };
    }
    return {
        crypto: withX509AlgorithmNames(baseCrypto as Crypto),
        keys: { privateKey: toX509Key(key), publicKey: await buildPublicKey(key) },
        signingAlgorithm: signingAlgorithmOfKey(key),
    };
}
