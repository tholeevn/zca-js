import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import { CookieJar } from 'tough-cookie';
import { downloadPhoneBackupFactory } from '../dist/apis/downloadPhoneBackup.js';

// Dữ liệu giả lập hoàn toàn.
async function makeApi() {
    const jar = new CookieJar();
    await jar.setCookie('zpsid=fake-cookie-value; Path=/', 'https://chat.zalo.me/');
    const ctx = {
        secretKey: 'AAAAAAAAAAAAAAAAAAAAAA==',
        cookie: jar,
        userAgent: 'test-agent',
        API_TYPE: 30,
        API_VERSION: 1,
        uploadCallbacks: new Map(),
        options: { polyfill: globalThis.fetch, selfListen: false, logging: false },
    };
    return downloadPhoneBackupFactory(ctx, {});
}

function serve(handler) {
    return new Promise((resolve) => {
        const seen = [];
        const server = http.createServer((req, res) => {
            seen.push({ cookie: req.headers.cookie, ua: req.headers['user-agent'] });
            handler(req, res, seen.length);
        });
        server.listen(0, '127.0.0.1', () => resolve({ server, seen, url: `http://127.0.0.1:${server.address().port}/f` }));
    });
}

const tmp = () => path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'dl-')), 'out.bin');
const opts = (extra = {}) => ({ maxBytes: 1 << 20, cookieHostPattern: /^127\.0\.0\.1$/, ...extra });

test('200 ghi đúng byte', async () => {
    const body = Buffer.from('du lieu gia lap 123');
    const { server, url, seen } = await serve((_, res) => res.end(body));
    try {
        const dest = tmp();
        const download = await makeApi();
        const r = await download(url, dest, opts());
        assert.deepEqual(r, { bytes: body.length, status: 200 });
        assert.deepEqual(fs.readFileSync(dest), body);
        assert.match(seen[0].cookie, /zpsid=/);
    } finally { server.close(); }
});

test('403 có cookie, thử lại một lần không cookie rồi 200', async () => {
    const { server, url, seen } = await serve((req, res) => {
        if (req.headers.cookie) { res.statusCode = 403; res.end('no'); } else res.end('ok');
    });
    try {
        const dest = tmp();
        const r = await (await makeApi())(url, dest, opts());
        assert.equal(r.status, 200);
        assert.equal(fs.readFileSync(dest, 'utf8'), 'ok');
        assert.equal(seen.length, 2);
        assert.equal(seen[1].cookie, undefined);
    } finally { server.close(); }
});

test('404 trả status, không ném, không thử lại', async () => {
    const { server, url, seen } = await serve((_, res) => { res.statusCode = 404; res.end('x'); });
    try {
        const dest = tmp();
        const r = await (await makeApi())(url, dest, opts());
        assert.deepEqual(r, { bytes: 0, status: 404 });
        assert.equal(seen.length, 1);
        assert.equal(fs.existsSync(dest), false);
    } finally { server.close(); }
});

test('quá maxBytes ném too_large và xóa file tạm', async () => {
    const { server, url } = await serve((_, res) => res.end(Buffer.alloc(5000, 1)));
    try {
        const dest = tmp();
        await assert.rejects((await makeApi())(url, dest, opts({ maxBytes: 1000 })), (e) => e.message === 'too_large');
        assert.equal(fs.existsSync(dest), false);
    } finally { server.close(); }
});

test('thư mục đích không tồn tại: từ chối ngay, không treo, không file', async () => {
    const { server, url } = await serve((_, res) => res.end(Buffer.alloc(300000, 1)));
    const unhandled = [];
    const onUnhandled = (e) => unhandled.push(e);
    process.on('unhandledRejection', onUnhandled);
    try {
        const dest = path.join(os.tmpdir(), 'dl-khong-ton-tai-' + Date.now(), 'out.bin');
        await assert.rejects(
            Promise.race([(await makeApi())(url, dest, opts()), new Promise((_, rej) => setTimeout(() => rej(new Error('treo')), 3000))]),
            (e) => e.message !== 'treo' && e.code === 'ENOENT',
        );
        assert.equal(fs.existsSync(dest), false);
        await new Promise((r) => setTimeout(r, 100));
        assert.deepEqual(unhandled, []);
    } finally { process.off('unhandledRejection', onUnhandled); server.close(); }
});
