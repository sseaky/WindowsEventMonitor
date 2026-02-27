# Windows Event Monitor

基于 Python 和 PowerShell 开发的 Windows 事件日志实时监控工具。当系统发生登录、关机、重启等关键安全事件时，通过飞书机器人发送即时卡片通知。

<img src="img/1.png" alt="|" style="zoom:75%;" />

## 🌟 核心特性

- **多维度事件监控**：支持登录成功 (4624)、登录失败 (4625)、账户登出 (4634)、系统重启/关机 (1074) 等核心安全事件。
- **交互式飞书卡片**：自动生成格式精美的 Markdown 卡片，根据事件类型（成功/警告/信息）自动切换配色，支持夜间强提醒（@所有人）。
- **智能过滤机制**：
  - **并发冲突拦截**：自动识别并在 2 秒内过滤掉与登录事件冲突的冗余登出记录。
  - **动态静默**：通过 `SILENT_INTERVAL` 配置抑制重复事件，避免消息轰炸。
  - **系统账户过滤**：内置正则过滤，自动屏蔽 DWM、SYSTEM 等系统内置账户的干扰日志。
- **高可靠性设计**：
  - **多主机适配**：支持根据主机名（Hostname）自动映射不同的显示名称及日志存储路径。
  - **异常容错**：若指定日志盘（如 E 盘）未挂载或空间不足，系统会自动降级为终端输出，确保告警不中断。
  - **时钟补偿**：通过 `TIME_BUFFER` 配置抵消系统时钟误差导致的日志漏检。

## 🛠️ 环境准备

- **操作系统**: Windows 10/11 或 Windows Server。

- **运行环境**: Python 3.11+。

- **必要依赖**:

  ```Bash
  pip install pywin32 requests loguru
  ```

## 🚀 快速开始

### 1. 配置项目

参考项目中的 `config.py`，配置您的飞书机器人 Webhook 地址、Secret 以及主机映射信息：

- **FEISHU_WEBHOOK**: 机器人的 Webhook 地址。
- **FEISHU_SECRET**: 机器人安全设置中的签名校验密钥。
- **HOSTS**: 定义不同主机的友好名称与日志路径。

### 2. 部署监控任务

以**管理员权限**打开 PowerShell，执行以下脚本一键安装 Windows 计划任务：

```PowerShell
# 部署所有监控任务
powershell -ExecutionPolicy Bypass -File .\monitor_manager.ps1
```

任务将被安装在任务计划程序的 `\EventMonitor` 文件夹下。

### 3. 测试验证

手动触发扫描以验证飞书通知是否正常工作：

```bash
python .\windows_event_monitor.py --event 4624 --debug --test
```

### 4. 卸载清理

如需移除所有已安装的监控任务：

```powershell
powershell -ExecutionPolicy Bypass -File .\monitor_manager.ps1 clean
```

## 📂 项目结构

- `windows_event_monitor.py`: 核心监控逻辑，负责日志解析、过滤与分发。
- `feishu_client.py`: 飞书 API 封装，处理卡片渲染与发送。
- `config.py`: 全局参数配置文件。
- `monitor_manager.ps1`: PowerShell 管理脚本，支持一键安装/卸载。

## 📝 日志记录

系统会根据配置在指定目录下生成以主机名命名的日志文件。日志会详细记录：

- **发送详情**: 包含标题、数据字段及是否触发强提醒。
- **拦截记录**: 记录被并发策略或重复策略过滤的事件记录 ID。

------

**提示**：请确保运行任务的账户具有读取 `Security` 事件日志的权限。