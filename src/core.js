import { connect } from 'cloudflare:sockets';
import {
    str2arr,
    arr2str,
    concat,
    sha256,
    md5,
    kdf,
    toBuffer,
    bytesToUuid,
    aesGcmDecrypt,
    aesGcmEncrypt,
    arrayBufferToHex
} from './crypto.js';
import {
    getAccountById,
    getAccountByUuid,
    getAccountByTrojanHash,
    getActiveAccountsForAuth,
    isAccountAllowed,
    checkAndTouchClientIp,
    addTrafficUsage
} from './db.js';

const KDFSALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY = str2arr('VMess Header AEAD Key_Length');
const KDFSALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV = str2arr('VMess Header AEAD Nonce_Length');
const KDFSALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY = str2arr('VMess Header AEAD Key');
const KDFSALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV = str2arr('VMess Header AEAD Nonce');
const KDFSALT_CONST_AEAD_RESP_HEADER_LEN_KEY = str2arr('AEAD Resp Header Len Key');
const KDFSALT_CONST_AEAD_RESP_HEADER_LEN_IV = str2arr('AEAD Resp Header Len IV');
const KDFSALT_CONST_AEAD_RESP_HEADER_KEY = str2arr('AEAD Resp Header Key');
const KDFSALT_CONST_AEAD_RESP_HEADER_IV = str2arr('AEAD Resp Header IV');

const WS_READY_STATE_OPEN = 1;
const WS_READY_STATE_CLOSING = 2;
const DNS_PORT = 53;

const PROTOCOLS = {
    TROJAN: 'trojan',
    VLESS: 'vless',
    VMESS: 'vmess',
    UNKNOWN: 'unknown'
};

const DETECTION_PATTERNS = {
    DELIMITER_P1: [0x0d, 0x0a],
    DELIMITER_P1_CHECK: [0x01, 0x03, 0x7f],
    UUID_V4_REGEX: /^[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}$/i,
    BUFFER_MIN_SIZE: 62,
    DELIMITER_OFFSET: 56
};

const ADDRESS_TYPES = { IPV4: 1, DOMAIN: 2, IPV6: 3, DOMAIN_ALT: 3 };
const COMMAND_TYPES = { TCP: 1, UDP: 2, UDP_ALT: 3 };

const FLUSH_THRESHOLD_BYTES = 10 * 1024 * 1024; // 10 MB

function parseRequestPath(pathname) {
    const vmMatch = pathname.match(/^\/vm\/(\d+)\/(.+[:=-]\d+)$/);
    const vmessAccountId = vmMatch ? Number(vmMatch[1]) : null;
    const proxyPart = vmMatch ? vmMatch[2] : (pathname.match(/^\/(.+[:=-]\d+)$/)?.[1] || null);

    let proxyOverride = null;
    if (proxyPart) {
        const parts = proxyPart.split(/[:=-]/);
        if (parts.length >= 2) {
            const port = Number(parts[parts.length - 1]);
            const host = parts.slice(0, -1).join(':');
            if (host && Number.isFinite(port)) {
                proxyOverride = { host, port };
            }
        }
    }
    return { vmessAccountId, proxyOverride };
}

export async function websocketHandler(request, env, ctx) {
    const url = new URL(request.url);
    const { vmessAccountId, proxyOverride } = parseRequestPath(url.pathname);
    const clientIp = request.headers.get('CF-Connecting-IP') || '';

    const webSocketPair = new WebSocketPair();
    const [client, webSocket] = Object.values(webSocketPair);
    webSocket.accept();

    let addressLog = '';
    let portLog = '';
    const log = (info, event) => console.log(`[${addressLog}:${portLog}] ${info}`, event || '');

    const earlyDataHeader = request.headers.get('sec-websocket-protocol') || '';
    const readableWebSocketStream = createReadableWebSocketStream(webSocket, earlyDataHeader, log);

    const remoteSocketWrapper = { value: null };
    const traffic = { accountId: null, pendingBytes: 0 };
    let udpStreamWrite = null;
    let isDNS = false;

    const flushTraffic = (force = true) => {
        if (!traffic.accountId || traffic.pendingBytes <= 0 || !env.DB) return;
        if (!force && traffic.pendingBytes < FLUSH_THRESHOLD_BYTES) return;
        const delta = traffic.pendingBytes;
        traffic.pendingBytes = 0;
        const promise = addTrafficUsage(env.DB, traffic.accountId, delta).catch((err) =>
            log('D1 traffic flush error', err?.message || err)
        );
        if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(promise);
    };

    readableWebSocketStream
        .pipeTo(
            new WritableStream({
                async write(chunk) {
                    const chunkLen = chunk?.byteLength || chunk?.length || 0;
                    traffic.pendingBytes += chunkLen;
                    flushTraffic(false);

                    if (isDNS && udpStreamWrite) return udpStreamWrite(chunk);
                    if (remoteSocketWrapper.value) {
                        const writer = remoteSocketWrapper.value.writable.getWriter();
                        await writer.write(new Uint8Array(chunk));
                        writer.releaseLock();
                        return;
                    }

                    const bufferChunk = new Uint8Array(chunk);
                    const authResult = await authenticateAndParse(bufferChunk, env.DB, vmessAccountId, clientIp);
                    if (authResult.hasError) {
                        log(`Rejected: ${authResult.message}`);
                        safeCloseWebSocket(webSocket);
                        throw new Error(authResult.message);
                    }

                    traffic.accountId = authResult.accountId;
                    addressLog = authResult.addressRemote;
                    portLog = `${authResult.portRemote} -> ${authResult.isUDP ? 'UDP' : 'TCP'}`;

                    if (authResult.isUDP) {
                        if (authResult.portRemote === DNS_PORT) isDNS = true;
                        else throw new Error('UDP only supported for DNS port 53');
                    }

                    if (isDNS) {
                        const { write } = await handleUDPOutbound(
                            webSocket,
                            authResult.version,
                            traffic,
                            log
                        );
                        udpStreamWrite = write;
                        udpStreamWrite(authResult.rawClientData);
                        return;
                    }

                    await handleTCPOutbound(
                        remoteSocketWrapper,
                        authResult.addressRemote,
                        authResult.portRemote,
                        authResult.rawClientData,
                        webSocket,
                        authResult.version,
                        proxyOverride,
                        traffic,
                        flushTraffic,
                        log
                    );
                },
                close() {
                    log('readableWebSocketStream closed');
                    flushTraffic();
                },
                abort(reason) {
                    log('readableWebSocketStream aborted', JSON.stringify(reason));
                    flushTraffic();
                }
            })
        )
        .catch((err) => {
            log('pipeTo error', err?.message || err);
            flushTraffic();
            safeCloseWebSocket(webSocket);
        });

    return new Response(null, {
        status: 101,
        webSocket: client,
        headers: earlyDataHeader ? { 'Sec-WebSocket-Protocol': earlyDataHeader } : undefined
    });
}

async function authenticateAndParse(buffer, db, vmessAccountId = null, clientIp = '') {
    if (!db) return { hasError: true, message: 'D1 database binding missing' };

    // 1. Trojan (56-byte hex SHA-224 + CRLF + cmd + atyp)
    if (buffer.byteLength >= DETECTION_PATTERNS.BUFFER_MIN_SIZE) {
        const delimiter = buffer.slice(
            DETECTION_PATTERNS.DELIMITER_OFFSET,
            DETECTION_PATTERNS.DELIMITER_OFFSET + 4
        );
        if (
            delimiter[0] === DETECTION_PATTERNS.DELIMITER_P1[0] &&
            delimiter[1] === DETECTION_PATTERNS.DELIMITER_P1[1] &&
            DETECTION_PATTERNS.DELIMITER_P1_CHECK.includes(delimiter[2]) &&
            DETECTION_PATTERNS.DELIMITER_P1_CHECK.concat([0x04]).includes(delimiter[3])
        ) {
            const passHash = arr2str(buffer.slice(0, 56)).toLowerCase();
            const account = await getAccountByTrojanHash(db, passHash);
            const check = isAccountAllowed(account);
            if (!check.ok) return { hasError: true, message: `Trojan auth failed: ${check.reason}` };
            const ipCheck = await checkAndTouchClientIp(db, account, clientIp);
            if (!ipCheck.ok) return { hasError: true, message: `Trojan auth failed: ${ipCheck.reason}` };
            const parsed = parseTrojanHeader(buffer);
            return parsed.hasError ? parsed : { ...parsed, accountId: account.id };
        }
    }

    // 2. VLESS (version + 16-byte UUID v4)
    if (buffer.byteLength >= 24) {
        const uuidBytes = buffer.slice(1, 17);
        const hexString = arrayBufferToHex(uuidBytes);
        if (DETECTION_PATTERNS.UUID_V4_REGEX.test(hexString)) {
            const uuidStr = bytesToUuid(uuidBytes);
            const account = await getAccountByUuid(db, uuidStr);
            const check = isAccountAllowed(account);
            if (!check.ok) return { hasError: true, message: `VLESS auth failed: ${check.reason}` };
            const ipCheck = await checkAndTouchClientIp(db, account, clientIp);
            if (!ipCheck.ok) return { hasError: true, message: `VLESS auth failed: ${ipCheck.reason}` };
            const parsed = parseVlessHeader(buffer);
            return parsed.hasError ? parsed : { ...parsed, accountId: account.id };
        }
    }

    // 3. VMess AEAD: O(1) lookup via /vm/<id>/<ip>-<port> path
    if (buffer.byteLength >= 42 && vmessAccountId) {
        const account = await getAccountById(db, vmessAccountId);
        if (!account || account.protocol !== PROTOCOLS.VMESS) {
            return { hasError: true, message: 'VMess auth failed: Account not found' };
        }
        const check = isAccountAllowed(account);
        if (!check.ok) return { hasError: true, message: `VMess auth failed: ${check.reason}` };
        const matched = await tryParseVmessHeader(buffer, account.uuid);
        if (!matched) return { hasError: true, message: 'VMess auth failed: Invalid header' };
        const ipCheck = await checkAndTouchClientIp(db, account, clientIp);
        if (!ipCheck.ok) return { hasError: true, message: `VMess auth failed: ${ipCheck.reason}` };
        return { ...matched, accountId: account.id };
        /* old */
        if (!matched) return { hasError: true, message: 'VMess auth failed: Invalid header' };
        return { ...matched, accountId: account.id };
    }

    // Fallback VMess loop (jika klien tidak memakai prefix /vm/<id>/)
    if (buffer.byteLength >= 42) {
        const candidates = await getActiveAccountsForAuth(db, PROTOCOLS.VMESS);
        for (const acc of candidates) {
            const matched = await tryParseVmessHeader(buffer, acc.uuid);
            if (matched) {
                const ipCheck = await checkAndTouchClientIp(db, acc, clientIp);
                if (!ipCheck.ok) return { hasError: true, message: `VMess auth failed: ${ipCheck.reason}` };
                return { ...matched, accountId: acc.id };
            }
        }
    }

    return { hasError: true, message: 'Unauthorized or unsupported protocol' };
}

async function tryParseVmessHeader(buffer, uuidStr) {
    try {
        const uuidBytes = toBuffer(uuidStr);
        const authId = buffer.subarray(0, 16);
        const lenEncrypted = buffer.subarray(16, 34);
        const nonce = buffer.subarray(34, 42);
        const remaining = buffer.subarray(42);

        const mainKey = md5(uuidBytes, str2arr('c48619fe-8f02-49e0-b9e9-edf763e17e21'));
        const headerLengthKey = kdf(mainKey, [
            KDFSALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY, authId, nonce
        ]).subarray(0, 16);
        const headerLengthNonce = kdf(mainKey, [
            KDFSALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV, authId, nonce
        ]).subarray(0, 12);

        const decryptedLen = await aesGcmDecrypt(headerLengthKey, headerLengthNonce, lenEncrypted, authId);
        const headerLength = (decryptedLen[0] << 8) | decryptedLen[1];
        if (headerLength <= 0 || headerLength >= 4096) return null;
        if (remaining.length < headerLength + 16) return null;

        const cmdEncrypted = remaining.subarray(0, headerLength + 16);
        const rawClientData = remaining.subarray(headerLength + 16);

        const payloadKey = kdf(mainKey, [
            KDFSALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY, authId, nonce
        ]).subarray(0, 16);
        const payloadNonce = kdf(mainKey, [
            KDFSALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV, authId, nonce
        ]).subarray(0, 12);
        const cmdBuf = await aesGcmDecrypt(payloadKey, payloadNonce, cmdEncrypted, authId);

        if (cmdBuf[0] !== 1) return null;
        const iv = cmdBuf.subarray(1, 17);
        const keyResp = cmdBuf.subarray(17, 33);
        const responseAuth = cmdBuf[33];
        const portRemote = (cmdBuf[38] << 8) | cmdBuf[39];
        const addrType = cmdBuf[40];
        let addressRemote = '';

        if (addrType === 1) {
            addressRemote = `${cmdBuf[41]}.${cmdBuf[42]}.${cmdBuf[43]}.${cmdBuf[44]}`;
        } else if (addrType === 2) {
            const len = cmdBuf[41];
            addressRemote = arr2str(cmdBuf.subarray(42, 42 + len));
        } else if (addrType === 3) {
            const parts = [];
            for (let i = 0; i < 8; i++) {
                parts.push(((cmdBuf[41 + i * 2] << 8) | cmdBuf[41 + i * 2 + 1]).toString(16));
            }
            addressRemote = parts.join(':');
        } else {
            return null;
        }

        const respKeyBase = sha256(keyResp).subarray(0, 16);
        const respIvBase = sha256(iv).subarray(0, 16);

        const lengthKey = kdf(respKeyBase, [KDFSALT_CONST_AEAD_RESP_HEADER_LEN_KEY]).subarray(0, 16);
        const lengthIv = kdf(respIvBase, [KDFSALT_CONST_AEAD_RESP_HEADER_LEN_IV]).subarray(0, 12);
        const encryptedLength = await aesGcmEncrypt(lengthKey, lengthIv, new Uint8Array([0, 4]));

        const payloadKeyResp = kdf(respKeyBase, [KDFSALT_CONST_AEAD_RESP_HEADER_KEY]).subarray(0, 16);
        const payloadIvResp = kdf(respIvBase, [KDFSALT_CONST_AEAD_RESP_HEADER_IV]).subarray(0, 12);
        const encryptedHeaderPayload = await aesGcmEncrypt(
            payloadKeyResp,
            payloadIvResp,
            new Uint8Array([responseAuth, 0, 0, 0])
        );

        return {
            hasError: false,
            addressRemote,
            portRemote,
            rawClientData,
            version: concat(encryptedLength, encryptedHeaderPayload),
            isUDP: portRemote === DNS_PORT
        };
    } catch {
        return null;
    }
}

function parseVlessHeader(buffer) {
    const version = buffer[0];
    let isUDP = false;
    const optLength = buffer[17];
    const cmd = buffer[18 + optLength];

    if (cmd === COMMAND_TYPES.UDP) isUDP = true;
    else if (cmd !== COMMAND_TYPES.TCP) {
        return { hasError: true, message: `Command ${cmd} not supported for VLESS` };
    }

    const portIndex = 18 + optLength + 1;
    const portRemote = new DataView(buffer.buffer, buffer.byteOffset + portIndex, 2).getUint16(0);

    const addressIndex = portIndex + 2;
    const addressType = buffer[addressIndex];
    let addressLength = 0;
    let addressValueIndex = addressIndex + 1;
    let addressValue = '';

    switch (addressType) {
        case ADDRESS_TYPES.IPV4:
            addressLength = 4;
            addressValue = new Uint8Array(buffer.slice(addressValueIndex, addressValueIndex + addressLength)).join('.');
            break;
        case ADDRESS_TYPES.DOMAIN:
            addressLength = buffer[addressValueIndex];
            addressValueIndex += 1;
            addressValue = arr2str(buffer.slice(addressValueIndex, addressValueIndex + addressLength));
            break;
        case ADDRESS_TYPES.IPV6: {
            addressLength = 16;
            const ipv6Slice = buffer.slice(addressValueIndex, addressValueIndex + addressLength);
            const dv = new DataView(ipv6Slice.buffer, ipv6Slice.byteOffset, 16);
            const ipv6 = [];
            for (let i = 0; i < 8; i++) ipv6.push(dv.getUint16(i * 2).toString(16));
            addressValue = ipv6.join(':');
            break;
        }
        default:
            return { hasError: true, message: `Invalid addressType: ${addressType}` };
    }

    if (!addressValue) return { hasError: true, message: 'addressValue is empty' };

    return {
        hasError: false,
        addressRemote: addressValue,
        addressType,
        portRemote,
        rawClientData: buffer.slice(addressValueIndex + addressLength),
        version: new Uint8Array([version, 0]),
        isUDP
    };
}

function parseTrojanHeader(buffer) {
    const dataBuffer = buffer.slice(58);
    if (dataBuffer.byteLength < 6) {
        return { hasError: true, message: 'Invalid request data for Trojan' };
    }

    let isUDP = false;
    const view = new DataView(dataBuffer.buffer, dataBuffer.byteOffset, dataBuffer.byteLength);
    const cmd = view.getUint8(0);
    if (cmd === COMMAND_TYPES.UDP_ALT) isUDP = true;
    else if (cmd !== COMMAND_TYPES.TCP) {
        return { hasError: true, message: 'Unsupported command type for Trojan' };
    }

    const addressType = view.getUint8(1);
    let addressLength = 0;
    let addressValueIndex = 2;
    let addressValue = '';

    switch (addressType) {
        case ADDRESS_TYPES.IPV4:
            addressLength = 4;
            addressValue = new Uint8Array(dataBuffer.slice(addressValueIndex, addressValueIndex + addressLength)).join('.');
            break;
        case ADDRESS_TYPES.DOMAIN_ALT:
            addressLength = dataBuffer[addressValueIndex];
            addressValueIndex += 1;
            addressValue = arr2str(dataBuffer.slice(addressValueIndex, addressValueIndex + addressLength));
            break;
        case ADDRESS_TYPES.IPV6:
        case 0x04: {
            addressLength = 16;
            const ipv6Slice = dataBuffer.slice(addressValueIndex, addressValueIndex + addressLength);
            const dv = new DataView(ipv6Slice.buffer, ipv6Slice.byteOffset, 16);
            const ipv6 = [];
            for (let i = 0; i < 8; i++) ipv6.push(dv.getUint16(i * 2).toString(16));
            addressValue = ipv6.join(':');
            break;
        }
        default:
            return { hasError: true, message: `Invalid addressType: ${addressType}` };
    }

    if (!addressValue) return { hasError: true, message: 'Address is empty' };

    const portIndex = addressValueIndex + addressLength;
    const portRemote = new DataView(dataBuffer.buffer, dataBuffer.byteOffset + portIndex, 2).getUint16(0);

    return {
        hasError: false,
        addressRemote: addressValue,
        addressType,
        portRemote,
        rawClientData: dataBuffer.slice(portIndex + 4),
        version: null,
        isUDP
    };
}

async function remoteSocketToWS(remoteSocket, webSocket, responseHeader, retry, traffic, flushTraffic, log) {
    let header = responseHeader;
    let hasIncomingData = false;

    await remoteSocket.readable
        .pipeTo(
            new WritableStream({
                async write(chunk, controller) {
                    hasIncomingData = true;
                    traffic.pendingBytes += chunk?.byteLength || chunk?.length || 0;
                    flushTraffic(false);
                    if (webSocket.readyState !== WS_READY_STATE_OPEN) controller.error('webSocket closed');
                    if (header) {
                        webSocket.send(await new Blob([header, chunk]).arrayBuffer());
                        header = null;
                    } else {
                        webSocket.send(chunk);
                    }
                },
                close() {
                    log(`remoteConnection readable closed, hasData: ${hasIncomingData}`);
                    if (hasIncomingData || !retry) flushTraffic();
                },
                abort(reason) {
                    console.error('remoteConnection abort', reason);
                    flushTraffic();
                }
            })
        )
        .catch((error) => {
            console.error('remoteSocketToWS error', error?.stack || error);
            flushTraffic();
            safeCloseWebSocket(webSocket);
        });

    if (!hasIncomingData && retry) {
        log('retrying via proxy override');
        retry();
    }
}

async function handleTCPOutbound(
    remoteSocket,
    addressRemote,
    portRemote,
    rawClientData,
    webSocket,
    responseHeader,
    proxyOverride,
    traffic,
    flushTraffic,
    log
) {
    async function connectAndWrite(address, port) {
        const tcpSocket = connect({ hostname: address, port });
        remoteSocket.value = tcpSocket;
        log(`connected to ${address}:${port}`);
        const writer = tcpSocket.writable.getWriter();
        await writer.write(rawClientData);
        writer.releaseLock();
        return tcpSocket;
    }

    async function retry() {
        const targetHost = proxyOverride?.host || addressRemote;
        const targetPort = proxyOverride?.port || portRemote;
        const tcpSocket = await connectAndWrite(targetHost, targetPort);
        tcpSocket.closed
            .catch((e) => log('retry closed error', e?.message || e))
            .finally(() => {
                flushTraffic();
                safeCloseWebSocket(webSocket);
            });
        remoteSocketToWS(tcpSocket, webSocket, responseHeader, null, traffic, flushTraffic, log);
    }

    const tcpSocket = await connectAndWrite(addressRemote, portRemote);
    remoteSocketToWS(tcpSocket, webSocket, responseHeader, retry, traffic, flushTraffic, log);
}

function createReadableWebSocketStream(webSocketServer, earlyDataHeader, log) {
    let readableStreamCancel = false;
    return new ReadableStream({
        start(controller) {
            webSocketServer.addEventListener('message', (e) => {
                if (!readableStreamCancel) controller.enqueue(e.data);
            });
            webSocketServer.addEventListener('close', () => {
                safeCloseWebSocket(webSocketServer);
                if (!readableStreamCancel) controller.close();
            });
            webSocketServer.addEventListener('error', (err) => {
                log('ws error', err?.message || '');
                controller.error(err);
            });
            const { earlyData, error } = base64ToArrayBuffer(earlyDataHeader);
            if (error) controller.error(error);
            else if (earlyData) controller.enqueue(earlyData);
        },
        cancel(reason) {
            if (!readableStreamCancel) {
                log(`Stream canceled: ${reason}`);
                readableStreamCancel = true;
                safeCloseWebSocket(webSocketServer);
            }
        }
    });
}

function base64ToArrayBuffer(base64Str) {
    if (!base64Str) return { error: null };
    try {
        const decode = atob(base64Str.replace(/-/g, '+').replace(/_/g, '/'));
        return {
            earlyData: Uint8Array.from(decode, (c) => c.charCodeAt(0)).buffer,
            error: null
        };
    } catch (error) {
        return { error };
    }
}

async function handleUDPOutbound(webSocket, responseHeader, traffic, log) {
    let isHeaderSent = false;
    const transformStream = new TransformStream({
        transform(chunk, controller) {
            for (let index = 0; index < chunk.byteLength; ) {
                const lengthBuffer = chunk.slice(index, index + 2);
                const udpPacketLength = new DataView(lengthBuffer.buffer, lengthBuffer.byteOffset, 2).getUint16(0);
                controller.enqueue(new Uint8Array(chunk.slice(index + 2, index + 2 + udpPacketLength)));
                index += 2 + udpPacketLength;
            }
        }
    });

    transformStream.readable
        .pipeTo(
            new WritableStream({
                async write(chunk) {
                    const resp = await fetch('https://1.1.1.1/dns-query', {
                        method: 'POST',
                        headers: { 'content-type': 'application/dns-message' },
                        body: chunk
                    });
                    const dnsQueryResult = await resp.arrayBuffer();
                    const udpSize = dnsQueryResult.byteLength;
                    traffic.pendingBytes += udpSize;
                    const udpSizeBuffer = new Uint8Array([(udpSize >> 8) & 0xff, udpSize & 0xff]);
                    if (webSocket.readyState === WS_READY_STATE_OPEN) {
                        log(`DoH success, DNS length: ${udpSize}`);
                        if (isHeaderSent || !responseHeader) {
                            webSocket.send(await new Blob([udpSizeBuffer, dnsQueryResult]).arrayBuffer());
                            isHeaderSent = true;
                        } else {
                            webSocket.send(await new Blob([responseHeader, udpSizeBuffer, dnsQueryResult]).arrayBuffer());
                            isHeaderSent = true;
                        }
                    }
                }
            })
        )
        .catch((e) => log('DNS UDP error: ' + e));

    const writer = transformStream.writable.getWriter();
    return {
        write(chunk) {
            writer.write(chunk);
        }
    };
}

function safeCloseWebSocket(socket) {
    try {
        if (socket.readyState === WS_READY_STATE_OPEN || socket.readyState === WS_READY_STATE_CLOSING) {
            socket.close();
        }
    } catch (e) {
        console.error('safeCloseWebSocket error', e);
    }
}
