// Ghi nhớ khóa công khai của lần yêu cầu đồng bộ gần nhất theo từng phiên, để `cancelPhoneBackup()` hủy đúng yêu cầu.
const pending = new WeakMap<object, { publicKeyBase64: string; pcName: string }>();

export function rememberPhoneBackupRequest(ctx: object, publicKeyBase64: string, pcName: string) {
    pending.set(ctx, { publicKeyBase64, pcName });
}

export function lastPhoneBackupRequest(ctx: object) {
    return pending.get(ctx);
}

export function forgetPhoneBackupRequest(ctx: object) {
    pending.delete(ctx);
}
