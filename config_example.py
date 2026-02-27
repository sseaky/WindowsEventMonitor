import os

# --- 飞书机器人配置 (Feishu Bot Configuration) ---
# 飞书机器人的 Webhook 地址
FEISHU_WEBHOOK = "https://open.feishu.cn/open-apis/bot/v2/hook/xxxxxxxxxxxx"
# 飞书机器人安全设置中的签名校验密钥 (Secret Key)
FEISHU_SECRET = "xxxxxxxxxxxxxxxx"

# --- 日志配置 (Logging Configuration) ---
# 默认全局日志路径
LOGPATH = r"C:\path\to\your\log\directory"

# --- 监控配置 (Monitor Settings) ---
# 需要监控的 Windows 事件 ID 列表
MONITOR_EIDS = [4624, 4625, 4634, 1074, 6005, 6006]
# 属于 System 日志源的事件 ID
SYSTEM_EIDS = [1074, 6005, 6006]

# 扫描过去 N 秒内的日志
LAG_THRESHOLD = 5
# 夜间强提醒时间段 (触发 @所有人)
ALERT_TIME_RANGE = (23, 9)
# 每次触发时向前回溯查询的最大日志条数
MAX_QUERY = 5000
# 相同事件的静默频率 (分钟)
SILENT_INTERVAL = 3 
# 时间缓冲量（秒），用于抵消系统时钟误差
TIME_BUFFER = 10

# 需要过滤掉的系统级账户正则匹配
EXCLUDE_USERS_RE = r"(UMFD|DWM|SYSTEM|LOCAL SERVICE|NETWORK SERVICE)"
# 即使在告警时间内也不触发 @所有人 的白名单用户
IGNORE_AT_ALL_USERS = ["DefaultAccount", "EDR_Scanner"]

# --- 多主机自定义映射 (Multi-host Custom Mapping) ---
# Key 为系统真实的 Hostname
HOSTS = {
    "YOUR-REAL-HOSTNAME": {
        "hostname": "Friendly-Name",        # 消息中显示的友好名称
        "logpath": r"D:\Custom\Log\Path"    # 该主机特有的日志路径 (可选)
    }
}