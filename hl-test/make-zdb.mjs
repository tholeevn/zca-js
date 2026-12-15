// Bộ dựng file ZDB4.0 giả (dữ liệu giả lập) cho test. Dùng lại ở app.
import crypto from 'node:crypto';

const CHUNK = 0x10000;

/**
 * @param {Array<{ name: string; bytes: Buffer }>} files
 * @param {{ publicKeyBase64: string; xz: (b: Buffer) => Buffer }} opts
 * @returns {{ encrypted: Buffer; encryptedKeyB64: string; aesKey: Buffer }}
 */
export function makeZdb(files, opts) {
    // TOC: "ZDB4.0" + 8 byte đệm + count(u32 BE) + [nameLen(u32 BE) name size(u32 BE)]...
    const parts = [Buffer.concat([Buffer.from('ZDB4.0', 'ascii'), Buffer.alloc(8)])];
    const u32 = (n) => {
        const b = Buffer.alloc(4);
        b.writeUInt32BE(n);
        return b;
    };
    parts.push(u32(files.length));
    for (const f of files) {
        const name = Buffer.from(f.name, 'utf8');
        parts.push(u32(name.length), name, u32(f.bytes.length));
    }
    parts.push(opts.xz(Buffer.concat(files.map((f) => f.bytes))));
    let plain = Buffer.concat(parts);
    const pad = 16 - (plain.length % 16);
    plain = Buffer.concat([plain, Buffer.alloc(pad, pad)]); // PKCS#7 ở khối cuối

    const rsaPlain = crypto.randomBytes(16);
    const aesKey = Buffer.from(rsaPlain.toString('hex').toUpperCase().slice(0, 32), 'ascii');
    const encryptedKeyB64 = crypto
        .publicEncrypt(
            {
                key: crypto.createPublicKey({ key: Buffer.from(opts.publicKeyBase64, 'base64'), format: 'der', type: 'spki' }),
                padding: crypto.constants.RSA_PKCS1_PADDING,
            },
            rsaPlain,
        )
        .toString('base64');

    const out = [];
    for (let o = 0; o < plain.length; o += CHUNK) {
        const c = crypto.createCipheriv('aes-256-cbc', aesKey, Buffer.alloc(16));
        c.setAutoPadding(false);
        out.push(Buffer.concat([c.update(plain.subarray(o, o + CHUNK)), c.final()]));
    }
    return { encrypted: Buffer.concat(out), encryptedKeyB64, aesKey };
}
