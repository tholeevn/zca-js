import fs from "node:fs";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { ZaloApiError } from "../Errors/ZaloApiError.js";
import { apiFactory } from "../utils.js";

export type DownloadPhoneBackupOptions = {
    signal?: AbortSignal;
    /** Vượt ngưỡng này thì hủy tải, xóa file dở và ném `ZaloApiError("too_large")` */
    maxBytes: number;
    /** Chỉ gửi cookie phiên tới host khớp mẫu này. Mặc định: các host của Zalo. */
    cookieHostPattern?: RegExp;
};

export type DownloadPhoneBackupResponse = { bytes: number; status: number };

const ZALO_HOST = /(^|\.)(zalo\.me|zaloapp\.com|zdn\.vn|zadn\.vn)$/i;

function headers(userAgent: string, cookie: string): Record<string, string> {
    const h: Record<string, string> = {
        "User-Agent": userAgent,
        "Accept-Encoding": "gzip, deflate, br",
        "Accept-Language": "en-US",
        "Cache-Control": "no-store, must-revalidate",
        Pragma: "no-cache",
        Expires: "0",
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "no-cors",
        "Sec-Fetch-Site": "none",
    };
    if (cookie) h.Cookie = cookie;
    return h;
}

export const downloadPhoneBackupFactory = apiFactory<unknown>()((_api, ctx, utils) => {
    /**
     * Tải bản sao lưu điện thoại đã tải lên về `destPath` (stream, không đọc hết vào bộ nhớ).
     * Gửi cookie `chat.zalo.me` của phiên; 4xx (trừ 404) thì thử lại một lần không cookie.
     * 404 không ném lỗi và không tự thử lại: trả `{ status: 404 }` để nơi gọi quyết định.
     * Qua proxy của tài khoản như mọi request khác.
     *
     * @throws {ZaloApiError} `too_large` khi vượt `maxBytes`
     */
    return async function downloadPhoneBackup(
        url: string,
        destPath: string,
        o: DownloadPhoneBackupOptions,
    ): Promise<DownloadPhoneBackupResponse> {
        const host = new URL(url).hostname;
        const sessionCookie = (o.cookieHostPattern ?? ZALO_HOST).test(host)
            ? await ctx.cookie.getCookieString("https://chat.zalo.me/")
            : "";

        let res: Response | undefined;
        for (const cookie of sessionCookie ? [sessionCookie, ""] : [""]) {
            res = await utils.request(
                url,
                { method: "GET", headers: headers(ctx.userAgent, cookie), signal: o.signal },
                true,
            );
            if (res.ok || res.status === 404 || res.status < 400 || res.status >= 500) break;
            await res.body?.cancel?.().catch?.(() => undefined);
        }
        if (!res || !res.ok || !res.body) return { bytes: 0, status: res?.status ?? 0 };

        const declared = Number(res.headers.get("content-length"));
        if (Number.isFinite(declared) && declared > o.maxBytes) {
            await res.body.cancel?.().catch?.(() => undefined);
            throw new ZaloApiError("too_large");
        }

        let bytes = 0;
        const source = res.body as unknown as AsyncIterable<Uint8Array>;
        try {
            // body của fetch gốc là web stream, của node-fetch là stream Node; cả hai đều lặp bất đồng bộ được.
            // pipeline tự hủy mọi đầu khi một đầu lỗi (mở file lỗi, đầy đĩa, abort) nên không treo.
            await pipeline(
                Readable.from(source),
                async function* (chunks: AsyncIterable<Uint8Array>) {
                    for await (const chunk of chunks) {
                        bytes += chunk.byteLength;
                        if (bytes > o.maxBytes) throw new ZaloApiError("too_large");
                        yield chunk;
                    }
                },
                fs.createWriteStream(destPath),
            );
        } catch (err) {
            await fs.promises.rm(destPath, { force: true });
            throw err;
        }
        return { bytes, status: res.status };
    };
});
