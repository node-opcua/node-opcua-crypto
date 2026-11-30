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

import {
    type AlgorithmIdentifier,
    type BlockInfo,
    findBlockAtIndex,
    getBlock,
    readAlgorithmIdentifier,
    readObjectIdentifier,
    readStruct,
    readTag,
    TagType,
} from "./asn1.js";

import {
    type BasicConstraints,
    readExtension,
    readSubjectPublicKeyInfo,
    type SubjectPublicKeyInfo,
    type X509KeyUsage,
} from "./crypto_explore_certificate.js";
import { type DirectoryName, readDirectoryName } from "./directory_name.js";

export interface SubjectAltName {
    uniformResourceIdentifier: string[];
    dNSName: string[];
    iPAddress: string[];
    [key: string]: unknown;
}
export interface ExtensionRequest {
    basicConstraints: BasicConstraints;
    keyUsage: X509KeyUsage;
    subjectAltName: SubjectAltName;
}
export interface CertificateSigningRequestInfo {
    /**
     * The extensions the requester asks for. A request can carry none: the
     * object is then empty, and so are its three members.
     */
    extensionRequest: ExtensionRequest;
    /** The subject the requester asks for. */
    subject: DirectoryName;
    /** The public key of the requester: its type, its curve, its length. */
    subjectPublicKeyInfo: SubjectPublicKeyInfo;
    /**
     * The algorithm of the signature the request carries over itself, e.g.
     * "ecdsaWithSHA384". {@link exploreCertificateSigningRequest} sets it;
     * {@link readCertificationRequestInfo} reads the inner part only, which
     * does not hold it.
     */
    signatureAlgorithm?: AlgorithmIdentifier;
}

function _readExtensionRequest(buffer: Buffer): ExtensionRequest {
    const block = readTag(buffer, 0);

    const inner_blocks = readStruct(buffer, block);
    const extensions = inner_blocks.map((block1) => readExtension(buffer, block1));

    const result: ExtensionRequest = {} as ExtensionRequest;
    for (const e of extensions) {
        switch (e.identifier.name) {
            case "basicConstraints":
                result.basicConstraints = e.value as BasicConstraints;
                break;
            case "keyUsage":
                result.keyUsage = e.value as X509KeyUsage;
                break;
            case "subjectAltName":
                result.subjectAltName = e.value as SubjectAltName;
                break;
            default:
                // ignore unknown extensions
                break;
        }
    }
    return result;
}

/**
 * Finds the extensionRequest among the attributes of a request. There can
 * be other attributes before it (a challenge password), or no attribute.
 */
function _findExtensionRequest(buffer: Buffer, attributesBlock: BlockInfo): ExtensionRequest {
    for (const attribute of readStruct(buffer, attributesBlock)) {
        // Attribute ::= SEQUENCE { type OBJECT IDENTIFIER, values SET OF ANY }
        const parts = readStruct(buffer, attribute);
        if (parts.length < 2 || parts[0].tag !== TagType.OBJECT_IDENTIFIER) {
            continue;
        }
        if (readObjectIdentifier(buffer, parts[0]).name === "extensionRequest") {
            return _readExtensionRequest(getBlock(buffer, parts[1]));
        }
    }
    return {} as ExtensionRequest;
}

/**
 *     CertificationRequestInfo ::= SEQUENCE {
 *         version       INTEGER,
 *         subject       Name,
 *         subjectPKInfo SubjectPublicKeyInfo,
 *         attributes    [0] Attributes }
 */
export function readCertificationRequestInfo(buffer: Buffer, block: BlockInfo): CertificateSigningRequestInfo {
    const blocks = readStruct(buffer, block);
    if (blocks.length < 3 || blocks.length > 4) {
        throw new Error("Invalid certificate signing request: CertificationRequestInfo must have 3 or 4 elements");
    }
    const subject = readDirectoryName(buffer, blocks[1]);
    const subjectPublicKeyInfo = readSubjectPublicKeyInfo(buffer, blocks[2]);

    // a request with no extension to ask for has an empty attribute set, or none
    const attributesBlock = findBlockAtIndex(blocks, 0);
    const extensionRequest = attributesBlock ? _findExtensionRequest(buffer, attributesBlock) : ({} as ExtensionRequest);

    return { extensionRequest, subject, subjectPublicKeyInfo };
}

// see https://tools.ietf.org/html/rfc2986 : Certification Request Syntax Specification Version 1.7

export function exploreCertificateSigningRequest(crl: Buffer): CertificateSigningRequestInfo {
    const blockInfo = readTag(crl, 0);
    const blocks = readStruct(crl, blockInfo);
    const csrInfo = readCertificationRequestInfo(crl, blocks[0]);
    csrInfo.signatureAlgorithm = readAlgorithmIdentifier(crl, blocks[1]);
    return csrInfo;
}
