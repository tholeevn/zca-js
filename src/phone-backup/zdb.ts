/**
 * Giải mã bản sao lưu tin nhắn Zalo (ZDB4.0, `.db.crypt`) dạng stream.
 *
 * Định dạng, magic và cách suy khóa AES port từ softtyos/zca-js
 * (`src/crypto/zdb-cipher.ts`, giấy phép MIT — xem THIRD_PARTY_NOTICES.md),
 * viết lại theo Transform/Readable thay vì đọc cả file vào bộ nhớ.
 *
 * Không ghi log khóa hay nội dung.
 */
import crypto from "node:crypto";
import { Transform, type Readable, type TransformCallback } from "node:stream";

const ZDB_MAGIC = Buffer.from("ZDB4.0", "ascii");
const CHUNK_SIZE = 0x10000;
const COUNT_OFFSET = 14;
const MAX_ENTRIES = 100000;
const MAX_NAME_LEN = 4096;
const AES_HEX_LEN = 32;

export type ZdbTocEntry = { name: string; size: number };

export type ZdbErrorCode = "ZDB_DECRYPT" | "ZDB_FORMAT" | "ZDB_KEY";

export class ZdbError extends Error {
    constructor(
        public readonly code: ZdbErrorCode,
        message: string,
    ) {
        super(message);
        this.name = "ZdbError";
    }
}

/** RSA-2048: public SPKI DER base64 (gửi cho Zalo), private PKCS#8 PEM (giữ trong bộ nhớ). */
export function generatePhoneBackupKeys(): { publicKeyBase64: string; privateKeyPem: string } {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
        modulusLength: 2048,
        publicKeyEncoding: { type: "spki", format: "der" },
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    return { publicKeyBase64: publicKey.toString("base64"), privateKeyPem: privateKey };
}

function b64urlToBigInt(value: string): bigint {
    return BigInt("0x" + Buffer.from(value, "base64url").toString("hex"));
}

function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
    const zero = BigInt(0);
    const one = BigInt(1);
    let result = one;
    base %= mod;
    while (exp > zero) {
        if (exp & one) result = (result * base) % mod;
        base = (base * base) % mod;
        exp >>= one;
    }
    return result;
}

/**
 * Giải RSA PKCS#1 v1.5 bằng phần CRT của khóa (BigInt) — dự phòng khi OpenSSL chặn
 * `RSA_PKCS1_PADDING` trong `privateDecrypt` (CVE-2023-46809). Port từ softtyos `rsaDecryptPkcs1Manual`.
 */
export function _pkcs1DecryptCrt(privateKeyPem: string, cipher: Buffer): Buffer {
    const jwk = crypto.createPrivateKey(privateKeyPem).export({ format: "jwk" }) as Record<string, string>;
    const n = b64urlToBigInt(jwk.n!);
    const p = b64urlToBigInt(jwk.p!);
    const q = b64urlToBigInt(jwk.q!);
    const dp = b64urlToBigInt(jwk.dp!);
    const dq = b64urlToBigInt(jwk.dq!);
    const qi = b64urlToBigInt(jwk.qi!);
    const c = BigInt("0x" + cipher.toString("hex"));
    const m1 = modPow(c, dp, p);
    const m2 = modPow(c, dq, q);
    const h = (qi * (((m1 - m2) % p) + p)) % p;
    const m = m2 + h * q;

    const k = Math.ceil(n.toString(16).length / 2);
    const em = Buffer.from(m.toString(16).padStart(k * 2, "0"), "hex");
    if (em[0] !== 0x00 || em[1] !== 0x02) throw new ZdbError("ZDB_KEY", "Invalid RSA PKCS#1 v1.5 padding");
    const sep = em.indexOf(0x00, 2);
    if (sep < 10) throw new ZdbError("ZDB_KEY", "Invalid RSA PKCS#1 v1.5 padding separator");
    return em.subarray(sep + 1);
}

/**
 * Giải `encrypted_key` (RSA PKCS#1 v1.5) rồi suy khóa AES-256: hex in hoa của bản rõ,
 * 32 ký tự đầu làm byte ASCII (như softtyos `deriveZdbAesKey`).
 */
export function decryptBackupKey(privateKeyPem: string, encryptedKeyB64: string): Buffer {
    const encrypted = Buffer.from(encryptedKeyB64, "base64");
    let rsaPlain: Buffer;
    try {
        rsaPlain = crypto.privateDecrypt({ key: privateKeyPem, padding: crypto.constants.RSA_PKCS1_PADDING }, encrypted);
    } catch {
        try {
            rsaPlain = _pkcs1DecryptCrt(privateKeyPem, encrypted);
        } catch (e) {
            if (e instanceof ZdbError) throw e;
            throw new ZdbError("ZDB_KEY", "Cannot decrypt backup key");
        }
    }
    const upperHex = rsaPlain.toString("hex").toUpperCase();
    if (upperHex.length < AES_HEX_LEN) {
        throw new ZdbError("ZDB_KEY", `Decrypted RSA key hex is too short (${upperHex.length} chars, expected >= ${AES_HEX_LEN})`);
    }
    return Buffer.from(upperHex.slice(0, AES_HEX_LEN), "ascii");
}

/** Giải khối 64 KB độc lập AES-256-CBC, IV = 0, không tự bỏ padding. */
function decryptChunk(aesKey: Buffer, data: Buffer): Buffer {
    const d = crypto.createDecipheriv("aes-256-cbc", aesKey, Buffer.alloc(16));
    d.setAutoPadding(false);
    return Buffer.concat([d.update(data), d.final()]);
}

function stripPkcs7(buf: Buffer): Buffer {
    const pad = buf[buf.length - 1];
    if (pad === undefined || pad < 1 || pad > 16 || pad > buf.length) return buf;
    for (let i = buf.length - pad; i < buf.length; i++) if (buf[i] !== pad) return buf;
    return buf.subarray(0, buf.length - pad);
}

/**
 * Transform giải mã ZDB4.0: bản mã chia khối 64 KB độc lập (AES-256-CBC, IV 0), khối cuối có PKCS#7.
 * Một số file có 4 byte đứng trước (softtyos thử offset 0 rồi 4). Khóa sai → lỗi `code === 'ZDB_DECRYPT'`.
 */
export function createZdbDecipher(aesKey: Buffer): Transform {
    let pending: Buffer = Buffer.alloc(0);
    let offset: number | null = null; // chưa xác định
    const fail = () => new ZdbError("ZDB_DECRYPT", "Invalid AES key or data is not in ZDB4.0 format");

    const detect = (buf: Buffer): boolean => {
        for (const start of [0, 4]) {
            if (buf.length < start + 16) continue;
            const first = decryptChunk(aesKey, buf.subarray(start, start + 16));
            if (first.subarray(0, ZDB_MAGIC.length).equals(ZDB_MAGIC)) {
                offset = start;
                pending = buf.subarray(start);
                return true;
            }
        }
        return false;
    };

    return new Transform({
        transform(chunk: Buffer, _enc: BufferEncoding, cb: TransformCallback) {
            try {
                pending = pending.length ? Buffer.concat([pending, chunk]) : chunk;
                if (offset === null) {
                    if (pending.length < 20) return cb();
                    if (!detect(pending)) return cb(fail());
                }
                // giữ lại khối cuối để flush còn bỏ PKCS#7
                while (pending.length > CHUNK_SIZE) {
                    this.push(decryptChunk(aesKey, pending.subarray(0, CHUNK_SIZE)));
                    pending = pending.subarray(CHUNK_SIZE);
                }
                cb();
            } catch (e) {
                cb(e instanceof ZdbError ? e : fail());
            }
        },
        flush(cb: TransformCallback) {
            try {
                if (offset === null && !detect(pending)) return cb(fail());
                const len = Math.floor(pending.length / 16) * 16;
                if (len > 0) this.push(stripPkcs7(decryptChunk(aesKey, pending.subarray(0, len))));
                cb();
            } catch (e) {
                cb(e instanceof ZdbError ? e : fail());
            }
        },
    });
}

/** Phân tích TOC từ buffer; trả null nếu chưa đủ dữ liệu. */
function parseToc(buf: Buffer): { entries: ZdbTocEntry[]; end: number } | null {
    if (buf.length >= ZDB_MAGIC.length && !buf.subarray(0, ZDB_MAGIC.length).equals(ZDB_MAGIC)) {
        throw new ZdbError("ZDB_FORMAT", "Not a valid decrypted ZDB4.0 container");
    }
    if (buf.length < COUNT_OFFSET + 4) return null;
    const count = buf.readUInt32BE(COUNT_OFFSET);
    if (count > MAX_ENTRIES) throw new ZdbError("ZDB_FORMAT", `ZDB4.0 entry count exceeds safety limit (${count})`);
    let pos = COUNT_OFFSET + 4;
    const entries: ZdbTocEntry[] = [];
    for (let i = 0; i < count; i++) {
        if (pos + 4 > buf.length) return null;
        const nameLen = buf.readUInt32BE(pos);
        if (nameLen > MAX_NAME_LEN) throw new ZdbError("ZDB_FORMAT", "Invalid ZDB4.0 entry name length");
        if (pos + 4 + nameLen + 4 > buf.length) return null;
        const rawName = buf.toString("utf8", pos + 4, pos + 4 + nameLen).replace(/\0+$/, "");
        const name = rawName.split(/[\\/]/).pop() || rawName;
        if (name.includes("..")) throw new ZdbError("ZDB_FORMAT", "Unsafe entry name in ZDB4.0 header");
        entries.push({ name, size: buf.readUInt32BE(pos + 4 + nameLen) });
        pos += 4 + nameLen + 4;
    }
    return { entries, end: pos };
}

/**
 * Đọc TOC ZDB4.0 từ stream đã giải mã, trả danh sách file và `rest` — phần còn lại bắt đầu từ stream XZ.
 * `rest` chính là `plain` (đã trả lại phần dư vào đầu stream).
 */
export function readZdbHeader(plain: Readable): Promise<{ entries: ZdbTocEntry[]; rest: Readable }> {
    return new Promise((resolve, reject) => {
        let buf: Buffer = Buffer.alloc(0);
        const cleanup = () => {
            plain.off("readable", onReadable);
            plain.off("end", onEnd);
            plain.off("error", onError);
        };
        const onError = (err: Error) => {
            cleanup();
            reject(err);
        };
        const onEnd = () => {
            cleanup();
            reject(new ZdbError("ZDB_FORMAT", "Truncated ZDB4.0 header"));
        };
        const onReadable = () => {
            let chunk: Buffer | null;
            while ((chunk = plain.read() as Buffer | null) !== null) {
                buf = Buffer.concat([buf, chunk]);
                let toc: ReturnType<typeof parseToc>;
                try {
                    toc = parseToc(buf);
                } catch (e) {
                    cleanup();
                    return reject(e);
                }
                if (toc) {
                    cleanup();
                    const leftover = buf.subarray(toc.end);
                    if (leftover.length) plain.unshift(leftover);
                    return resolve({ entries: toc.entries, rest: plain });
                }
            }
        };
        plain.on("error", onError);
        plain.on("end", onEnd);
        plain.on("readable", onReadable);
    });
}
