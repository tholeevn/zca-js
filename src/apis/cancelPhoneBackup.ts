import { ZaloApiError } from "../Errors/ZaloApiError.js";
import { forgetPhoneBackupRequest, lastPhoneBackupRequest } from "../phone-backup/session.js";
import { apiFactory } from "../utils.js";

export const cancelPhoneBackupFactory = apiFactory<unknown>()((api, ctx, utils) => {
    const baseURL = utils.makeURL(`${api.zpwServiceMap.file[0]}/api/message/cancel_pull_mobile_msg`);

    /**
     * Hủy yêu cầu đồng bộ từ điện thoại gần nhất của phiên này (`cancel_pull_mobile_msg`, command `12700`).
     * Không có yêu cầu nào đang chờ thì không làm gì.
     *
     * @throws {ZaloApiError}
     */
    return async function cancelPhoneBackup(): Promise<void> {
        const last = lastPhoneBackupRequest(ctx);
        if (!last) return;

        const payload = { pc_name: last.pcName, public_key: last.publicKeyBase64, imei: ctx.imei };
        const encryptedParams = utils.encodeAES(JSON.stringify(payload));
        if (!encryptedParams) throw new ZaloApiError("Failed to encrypt params");

        const response = await utils.request(utils.makeURL(baseURL, { params: encryptedParams, nretry: 0 }, true), {
            method: "GET",
        });
        await utils.resolve(response);
        forgetPhoneBackupRequest(ctx);
    };
});
