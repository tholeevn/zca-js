import { ZaloApiError } from "../Errors/ZaloApiError.js";
import { apiFactory } from "../utils.js";

export type GetNoisedIdsParams = {
    fids: string[];
    gids: string[];
};

export type GetNoisedIdsResponse = {
    fids: string[];
    gids: string[];
};

const ZNOISE_FALLBACK_URL = "https://zwid.api.zalo.me/api/znoise";

function toNumbers(ids: string[]): number[] {
    return ids.map((id) => Number.parseInt(String(id), 10));
}

function normalize(list: unknown, expected: number, stripGroupPrefix: boolean): string[] {
    const arr = Array.isArray(list) ? list : [];
    const out: string[] = [];
    for (let i = 0; i < expected; i++) {
        let v = arr[i] == null ? "" : String(arr[i]);
        if (stripGroupPrefix && v.startsWith("g")) v = v.slice(1);
        out.push(v === "0" ? "" : v);
    }
    return out;
}

export const getNoisedIdsFactory = apiFactory<GetNoisedIdsResponse>()((api, ctx, utils) => {
    const serviceURL = utils.makeURL(`${api.zpwServiceMap.profile[0]}/api/znoise`);

    /**
     * Đổi UID / GID dạng số thuần (từ bản sao lưu trên điện thoại) sang mã dùng trên Zalo Web (command `12390`).
     * Một request mỗi lần gọi; phần tử không đổi được trả về chuỗi rỗng. Lỗi thì thử POST `zwid.api.zalo.me`.
     *
     * @throws {ZaloApiError}
     */
    return async function getNoisedIds({ fids, gids }: GetNoisedIdsParams): Promise<GetNoisedIdsResponse> {
        const encryptedParams = utils.encodeAES(JSON.stringify({ fids: toNumbers(fids), gids: toNumbers(gids) }));
        if (!encryptedParams) throw new ZaloApiError("Failed to encrypt params");

        const shape = (data: unknown): GetNoisedIdsResponse => {
            const raw = (data ?? {}) as { fids?: unknown; gids?: unknown };
            return { fids: normalize(raw.fids, fids.length, false), gids: normalize(raw.gids, gids.length, true) };
        };

        try {
            const response = await utils.request(utils.makeURL(serviceURL, { params: encryptedParams }), {
                method: "GET",
            });
            return shape(await utils.resolve(response));
        } catch (primaryErr) {
            try {
                const response = await utils.request(utils.makeURL(ZNOISE_FALLBACK_URL), {
                    method: "POST",
                    body: new URLSearchParams({ params: encryptedParams }).toString(),
                });
                return shape(await utils.resolve(response));
            } catch {
                throw primaryErr;
            }
        }
    };
});
