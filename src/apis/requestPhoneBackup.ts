import { ZaloApiError } from "../Errors/ZaloApiError.js";
import { generatePhoneBackupKeys } from "../phone-backup/zdb.js";
import { rememberPhoneBackupRequest } from "../phone-backup/session.js";
import { apiFactory } from "../utils.js";

export type RequestPhoneBackupParams = {
    /** Tên thiết bị hiển thị trên điện thoại khi xin xác nhận */
    pcName: string;
};

export type RequestPhoneBackupResponse = {
    publicKeyBase64: string;
    privateKeyPem: string;
};

export const requestPhoneBackupFactory = apiFactory<unknown>()((api, ctx, utils) => {
    const baseURL = utils.makeURL(`${api.zpwServiceMap.file[0]}/api/message/pull_mobile_msg`);

    /**
     * Yêu cầu điện thoại đóng gói và tải lên bản sao lưu tin nhắn (`pull_mobile_msg`, command `12000`).
     * Sinh cặp khóa RSA mới cho mỗi lần gọi; tiến trình trả về qua `listener.on("phone_backup_event")`.
     *
     * @throws {ZaloApiError}
     */
    return async function requestPhoneBackup({ pcName }: RequestPhoneBackupParams): Promise<RequestPhoneBackupResponse> {
        if (!pcName) throw new ZaloApiError("Missing pcName");

        const keys = generatePhoneBackupKeys();
        const payload = {
            pc_name: pcName,
            public_key: keys.publicKeyBase64,
            from_seq_id: 0,
            is_retry: 0,
            min_seq_id: 0,
            temp_key: "",
            imei: ctx.imei,
        };

        const encryptedParams = utils.encodeAES(JSON.stringify(payload));
        if (!encryptedParams) throw new ZaloApiError("Failed to encrypt params");

        const response = await utils.request(utils.makeURL(baseURL, { params: encryptedParams, nretry: 0 }, true), {
            method: "GET",
        });
        await utils.resolve(response);

        rememberPhoneBackupRequest(ctx, keys.publicKeyBase64, pcName);
        return { publicKeyBase64: keys.publicKeyBase64, privateKeyPem: keys.privateKeyPem };
    };
});
