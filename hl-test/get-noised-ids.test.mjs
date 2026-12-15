import test from 'node:test';
import assert from 'node:assert/strict';
import { CookieJar } from 'tough-cookie';
import { getNoisedIdsFactory } from '../dist/apis/getNoisedIds.js';
import { encodeAES, decodeAES } from '../dist/utils.js';

// Dữ liệu giả lập hoàn toàn.
const SECRET = Buffer.alloc(32, 7).toString('base64');
const reply = (data) => new Response(JSON.stringify({ error_code: 0, data: encodeAES(SECRET, JSON.stringify({ error_code: 0, data })) }), { status: 200 });

function make(polyfill) {
    const ctx = {
        secretKey: SECRET, cookie: new CookieJar(), userAgent: 'ua', API_TYPE: 30, API_VERSION: 1,
        uploadCallbacks: new Map(), options: { polyfill, logging: false },
    };
    return getNoisedIdsFactory(ctx, { zpwServiceMap: { profile: ['http://127.0.0.1:1'] } });
}

test('map kết quả, bỏ tiền tố g, thiếu -> rỗng', async () => {
    const urls = [];
    const api = make(async (u) => { urls.push(String(u)); return reply({ fids: ['111', '0'], gids: ['g222'] }); });
    const r = await api({ fids: ['1', '2', '3'], gids: ['5'] });
    assert.deepEqual(r, { fids: ['111', '', ''], gids: ['222'] });
    assert.match(urls[0], /^http:\/\/127\.0\.0\.1:1\/api\/znoise/);
});

test('lỗi domain chính thì POST sang zwid', async () => {
    const calls = [];
    const api = make(async (u, o) => {
        calls.push([String(u), o?.method]);
        if (calls.length === 1) throw new Error('down');
        return reply({ fids: ['9'], gids: [] });
    });
    const r = await api({ fids: ['1'], gids: [] });
    assert.deepEqual(r, { fids: ['9'], gids: [] });
    assert.equal(calls[1][0].startsWith('https://zwid.api.zalo.me/api/znoise'), true);
    assert.equal(calls[1][1], 'POST');
});
