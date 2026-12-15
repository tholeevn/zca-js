export type PhoneBackupEventType = "USER_CONFIRM" | "SYNCMSG_INFO" | "TRANSFER_ERROR";

/**
 * Sự kiện tiến trình đồng bộ tin nhắn từ điện thoại (`phone_backup_event`).
 * - `USER_CONFIRM`: người dùng đã xác nhận trên điện thoại
 * - `SYNCMSG_INFO`: điện thoại đã tải bản sao lưu lên, `data` mang thông tin tải về
 * - `TRANSFER_ERROR`: điện thoại báo lỗi
 */
export type PhoneBackupEvent = {
    type: PhoneBackupEventType;
    data: Record<string, unknown> & { public_key?: string };
};
