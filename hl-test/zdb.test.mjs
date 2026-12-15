import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { generatePhoneBackupKeys, decryptBackupKey, createZdbDecipher, readZdbHeader, _pkcs1DecryptCrt } from '../dist/index.js';
import { makeZdb } from './make-zdb.mjs';

const XZ_MAGIC = Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]);
const fakeXz = (b) => Buffer.concat([XZ_MAGIC, b]);
const files = () => [
    { name: '123.db', bytes: crypto.randomBytes(150 * 1024) },
    { name: 'group_456.db', bytes: crypto.randomBytes(10) },
];

test('round trip', async () => {
    const keys = generatePhoneBackupKeys();
    const fs = files();
    const { encrypted, encryptedKeyB64, aesKey } = makeZdb(fs, { publicKeyBase64: keys.publicKeyBase64, xz: fakeXz });
    assert.deepEqual(decryptBackupKey(keys.privateKeyPem, encryptedKeyB64), aesKey);

    const dec = createZdbDecipher(aesKey);
    // đẩy từng mảnh nhỏ để kiểm tra việc gom khối
    Readable.from(chunked(encrypted, 7777)).pipe(dec);
    const { entries, rest } = await readZdbHeader(dec);
    assert.deepEqual(entries, [
        { name: '123.db', size: 150 * 1024 },
        { name: 'group_456.db', size: 10 },
    ]);
    const chunks = [];
    for await (const c of rest) chunks.push(c);
    const body = Buffer.concat(chunks);
    assert.deepEqual(body.subarray(0, 6), XZ_MAGIC);
    assert.deepEqual(body.subarray(6), Buffer.concat(fs.map((f) => f.bytes)));
});

test('wrong key', async () => {
    const keys = generatePhoneBackupKeys();
    const { encrypted } = makeZdb(files(), { publicKeyBase64: keys.publicKeyBase64, xz: fakeXz });
    const bad = createZdbDecipher(Buffer.from('A'.repeat(32), 'ascii'));
    await assert.rejects(
        pipeline(Readable.from(chunked(encrypted, 50000)), bad, async (src) => {
            for await (const _ of src);
        }),
        (e) => e instanceof Error && e.code === 'ZDB_DECRYPT',
    );
});

test('crt fallback', () => {
    const keys = generatePhoneBackupKeys();
    const plain = crypto.randomBytes(16);
    const enc = crypto.publicEncrypt(
        {
            key: crypto.createPublicKey({ key: Buffer.from(keys.publicKeyBase64, 'base64'), format: 'der', type: 'spki' }),
            padding: crypto.constants.RSA_PKCS1_PADDING,
        },
        plain,
    );
    assert.deepEqual(_pkcs1DecryptCrt(keys.privateKeyPem, enc), plain);
    try {
        const viaOpenssl = crypto.privateDecrypt({ key: keys.privateKeyPem, padding: crypto.constants.RSA_PKCS1_PADDING }, enc);
        assert.deepEqual(_pkcs1DecryptCrt(keys.privateKeyPem, enc), viaOpenssl);
    } catch (e) {
        if (e.name === 'AssertionError') throw e; // OpenSSL chặn PKCS#1 v1.5: chỉ so với bản rõ đã biết ở trên
    }
});

function* chunked(buf, n) {
    for (let o = 0; o < buf.length; o += n) yield buf.subarray(o, o + n);
}
