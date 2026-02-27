import argparse
import socket
import datetime
import re
import win32evtlog
import win32security
import sys
import io
import os
import msvcrt
from loguru import logger
import config
from feishu_client import FeishuClient

# 解决终端乱码
if sys.stdout.encoding != 'utf-8':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')

class WindowsMonitor:
    def __init__(self, override_lag=None, override_count=None, is_test=False, is_debug=False):
        real_name = socket.gethostname()
        host_config = config.HOSTS.get(real_name, {})
        self.display_hostname = host_config.get("hostname", real_name)
        
        self.is_test = is_test
        self.is_debug = is_debug
        log_level = "DEBUG" if self.is_debug else "INFO"
        logger.remove()
        logger.add(sys.stderr, level=log_level)

        log_dir = host_config.get("logpath", config.LOGPATH)
        log_file = os.path.join(log_dir, f"{self.display_hostname}.log")

        try:
            if not os.path.exists(log_dir):
                os.makedirs(log_dir)
            logger.add(log_file, rotation="10 MB", level=log_level, encoding="utf-8")
        except Exception as e:
            logger.warning(f"无法初始化文件日志: {e}. 仅输出至终端。")

        self.notifier = FeishuClient(config.FEISHU_WEBHOOK, config.FEISHU_SECRET)
        self.lag = override_lag or config.LAG_THRESHOLD
        self.count = override_count or config.MAX_QUERY
        self.silent_sec = getattr(config, 'SILENT_INTERVAL', 10) * 60 # 转换为秒

    def translate_sid(self, sid_string):
        if not sid_string or not sid_string.startswith("S-1-"): return sid_string
        try:
            sid_obj = win32security.ConvertStringSidToSid(sid_string)
            name, _, _ = win32security.LookupAccountSid(None, sid_obj)
            return name
        except: return sid_string

    def get_user_from_data(self, eid, data):
        if eid in [6005, 6006]: return "系统"
        if not data: return "Unknown"
        user = "Unknown"
        if eid in [4624, 4625]:
            if len(data) > 5:
                candidate = data[5]
                # 如果 Slot 5 是空或者是机器名，尝试取 Slot 6
                if (candidate == "-" or candidate.endswith('$')) and len(data) > 6:
                    user = data[6]
                else:
                    user = candidate
        elif eid == 4634: 
            user = data[1] if len(data) > 1 else "Unknown"
        elif eid == 1074: 
            user = data[6] if len(data) > 6 else "系统"
        return self.translate_sid(user)

    def is_valid_user(self, user, eid):
        """标准过滤逻辑：排除系统内置账户和机器账户"""
        if eid in [6005, 6006]: return True
        if not user or user in ["Unknown", "-", "SYSTEM"]: return False
        if user.endswith('$') or user.startswith("@@"): return False
        if re.search(config.EXCLUDE_USERS_RE, user, re.I): return False
        return True

    def should_silence(self, cur_eid, cur_user, cur_time, cur_rid, all_recent):
        """
        修正后的静默逻辑：
        1. 只有当存在比当前事件【更晚】的相同事件时，才静默当前事件。
        2. 这样在逆序扫描中，第一条读到的(最新的)永远不会被静默。
        """
        for evt in all_recent:
            if evt['rid'] == cur_rid: continue 
            time_diff = abs((cur_time - evt['time']).total_seconds())
            
            # 基础重复过滤
            if time_diff <= self.silent_sec:
                if cur_user == evt['user'] and cur_eid == evt['eid']:
                    # 如果列表中存在时间更晚，或者时间相同但记录 ID 更大的事件，则静默当前
                    if evt['time'] > cur_time or (evt['time'] == cur_time and evt['rid'] > cur_rid):
                        return True
            
            # 2s 内忽略登出：如果 2s 内有登录(4624)，则静默当前的登出(4634)
            if cur_eid == 4634 and evt['eid'] == 4624 and cur_user == evt['user']:
                if time_diff <= 2:
                    logger.info(f"忽略并发登录/登出事件 (RID: {cur_rid})")
                    return True
        return False

    def process(self, target_eid):
        lock_file_path = os.path.join(os.environ.get('TEMP', 'C:\\Temp'), f"monitor_{target_eid}.lock")
        try:
            lock_f = open(lock_file_path, 'w')
            msvcrt.locking(lock_f.fileno(), msvcrt.LK_NBLCK, 1)
        except (IOError, PermissionError):
            return

        source = "System" if target_eid in config.SYSTEM_EIDS else "Security"
        try:
            h = win32evtlog.OpenEventLog(None, source)
            flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
            checked_count, all_recent, target_event = 0, [], None
            now = datetime.datetime.now(datetime.timezone.utc)
            
            while checked_count < self.count:
                records = win32evtlog.ReadEventLog(h, flags, 0)
                if not records: break
                for rec in records:
                    checked_count += 1
                    eid = rec.EventID & 0xFFFF
                    evt_time = rec.TimeGenerated.astimezone(datetime.timezone.utc)
                    rid = rec.RecordNumber
                    data = rec.StringInserts if rec.StringInserts else []
                    
                    if (now - evt_time).total_seconds() <= (self.lag + (self.silent_sec) + config.TIME_BUFFER):
                        user = self.get_user_from_data(eid, data)
                        all_recent.append({"eid": eid, "time": evt_time, "rid": rid, "user": user})
                        
                        # 核心修改：持续搜寻，直到找到第一个【合法】的目标事件
                        if not target_event and eid == target_eid:
                            if self.is_valid_user(user, eid):
                                target_event = rec
                if checked_count >= self.count: break
            
            if target_event:
                self.send_dispatch(target_event, all_recent)
            elif self.is_debug:
                logger.debug(f"在指定的 {self.count} 条和 {self.lag}s 范围内未找到合法的 EID {target_eid}")
        except Exception as e: 
            logger.error(f"处理 EID {target_eid} 异常: {e}")
        finally:
            try: lock_f.close()
            except: pass

    def send_dispatch(self, event, all_recent):
        eid, rid = event.EventID & 0xFFFF, event.RecordNumber
        data = event.StringInserts if event.StringInserts else []
        user = self.get_user_from_data(eid, data)
        evt_time = event.TimeGenerated.astimezone(datetime.timezone.utc)

        # 调试输出
        if self.is_debug:
            logger.debug(f"正在分析 RID: {rid} | EID: {eid} | User: {user}")

        if not self.is_test:
            if self.should_silence(eid, user, evt_time, rid, all_recent):
                if self.is_debug: logger.debug(f"事件 RID {rid} 已被静默过滤")
                return

            action_name = {4624:"登录成功", 4625:"登录失败", 4634:"账户登出", 1074:"重启/关机", 6005:"系统启动", 6006:"系统关机"}.get(eid, "系统事件")
            emoji_map = {4624:"✅", 4625:"❌", 4634:"🔌", 1074:"🔄", 6005:"🚀", 6006:"🛑"}
            color_map = {4624:"green", 4625:"red", 4634:"blue", 1074:"orange", 6005:"green", 6006:"orange"}
            
            title = f"{emoji_map.get(eid, '🔔')} {self.display_hostname} {action_name}"
            
            # 提取详细信息
            ip_addr, process_name, logon_type_code = "-", "-", "-"
            if eid == 4625:
                logon_type_code, process_name, ip_addr = (data[10], data[18], data[19].strip()) if len(data) > 19 else ("-","-","-")
            elif eid == 4624:
                logon_type_code, process_name, ip_addr = (data[8], data[17], data[18].strip()) if len(data) > 18 else ("-","-","-")

            content_fields = {
                "主机名称": self.display_hostname,
                "操作用户": user,
                "事件时间": event.TimeGenerated.strftime("%Y-%m-%d %H:%M:%S"),
                "Event ID": str(eid),
                "记录 ID": str(rid)
            }
            if ip_addr != "-": content_fields["来源地址"] = ip_addr
            if logon_type_code != "-": content_fields["登录类型"] = self.translate_logon_type(logon_type_code)
            if process_name != "-": content_fields["进程名称"] = process_name

            now_hour = datetime.datetime.now().hour
            is_night = now_hour >= config.ALERT_TIME_RANGE[0] or now_hour < config.ALERT_TIME_RANGE[1]
            needs_at = (eid == 4625 or (eid == 4624 and is_night) or eid in [1074, 6004, 6005]) and (user not in config.IGNORE_AT_ALL_USERS)

            # --- 修复后的日志记录逻辑 ---
            log_payload = {
                "msg": "SEND_TO_FEISHU",
                "title": title,
                "data": content_fields,
                "at_all": needs_at
            }
            logger.info(f"发送消息详情: {log_payload}")
            # ---------------------------

            self.notifier.send_event_card(title=title, fields=content_fields, color=color_map.get(eid, "blue"), at_all=needs_at)

    def translate_logon_type(self, type_val):
        mapping = {"2": "2-本地登录", "3": "3-网络访问", "4": "4-批处理", "5": "5-服务启动", "7": "7-解锁", "10": "10-远程桌面", "11": "11-缓存凭据"}
        return mapping.get(str(type_val), f"{type_val}-未知类型")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--event", type=int, required=True)
    parser.add_argument("--lag", type=int); parser.add_argument("--count", type=int)
    parser.add_argument("--test", action="store_true")
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()
    WindowsMonitor(args.lag, args.count, args.test, args.debug).process(args.event)