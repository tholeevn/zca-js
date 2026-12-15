import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { WebSocketServer } from 'ws';
import { CookieJar } from 'tough-cookie';
import { Listener } from '../dist/apis/listen.js';

// Dữ liệu giả lập hoàn toàn.
const KEY = crypto.randomBytes(32);

function frame(cmd, subCmd, obj) {
    const head = Buffer.alloc(4);
    head[0] = 1; head.writeUInt16LE(cmd, 1); head[3] = subCmd;
    return Buffer.concat([head, Buffer.from(JSON.stringify(obj))]);
}

function encrypted(payload) {
    const iv = crypto.randomBytes(16), aad = crypto.randomBytes(16);
    const c = crypto.createCipheriv('aes-256-gcm', KEY, iv, { authTagLength: 16 });
    c.setAAD(aad);
    const ct = Buffer.concat([c.update(Buffer.from(JSON.stringify(payload))), c.final(), c.getAuthTag()]);
    // encrypt = 3: AES-GCM, không nén; data là base64 đã encodeURIComponent
    return { encrypt: 3, data: encodeURIComponent(Buffer.concat([iv, aad, ct]).toString('base64')) };
}

async function run(controlContent) {
    const wss = new WebSocketServer({ port: 0, host: '127.0.0.1' });
    await new Promise((r) => wss.on('listening', r));
    wss.on('connection', (ws) => {
        ws.send(frame(1, 1, { key: KEY.toString('base64') }));
        setTimeout(() => ws.send(frame(601, 0, encrypted({ data: { controls: [{ content: controlContent }] } }))), 50);
    });
    const ctx = {
        cookie: new CookieJar(), userAgent: 'test-agent', secretKey: 'x', API_TYPE: 30, API_VERSION: 1,
        options: { selfListen: false, logging: false },
        settings: { features: { socket: { retries: {}, ping_interval: 60000, rotate_error_codes: [] } } },
        uid: '1',
    };
    const l = new Listener(ctx, [`ws://127.0.0.1:${wss.address().port}/`]);
    const got = {};
    l.on('phone_backup_event', (e) => { got.phone = e; });
    l.on('sync_event', (e) => { got.sync = e; });
    l.start();
    await new Promise((r) => setTimeout(r, 400));
    try { l.stop(); } catch { /* đã đóng */ }
    wss.close();
    return got;
}

test('syncmsgmb/user_confirm phát phone_backup_event USER_CONFIRM', async () => {
    const got = await run({ act_type: 'syncmsgmb', act: 'user_confirm', data: JSON.stringify({ public_key: 'K1' }) });
    assert.equal(got.phone.type, 'USER_CONFIRM');
    assert.equal(got.phone.data.public_key, 'K1');
    assert.equal(got.sync, undefined);
});

test('transfer_msg/transfer_error và syncmsg_info được map', async () => {
    const a = await run({ act_type: 'transfer_msg', act: 'transfer_error', data: { error_code: 1 } });
    assert.equal(a.phone.type, 'TRANSFER_ERROR');
    const b = await run({ act_type: 'syncmsgmb', act: 'syncmsg_info', data: { url: 'u', public_key: 'K2' } });
    assert.equal(b.phone.type, 'SYNCMSG_INFO');
});

test('transfer_sync2 vẫn phát sync_event', async () => {
    const got = await run({ act_type: 'transfer_sync2', act: 'x', data: { a: 1 } });
    assert.deepEqual(JSON.parse(JSON.stringify(got.sync)), { act: 'x', data: { a: 1 } });
    assert.equal(got.phone, undefined);
});
