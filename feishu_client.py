import requests
import time
import hmac
import hashlib
import base64

class FeishuClient:
    def __init__(self, webhook_url, secret=None):
        self.url = webhook_url
        self.secret = secret

    def _generate_signature(self, timestamp):
        if not self.secret: return ""
        string_to_sign = f"{timestamp}\n{self.secret}"
        hmac_code = hmac.new(string_to_sign.encode("utf-8"), digestmod=hashlib.sha256).digest()
        return base64.b64encode(hmac_code).decode("utf-8")

    def send_event_card(self, title, fields, color="blue", at_all=False):
        timestamp = str(int(time.time()))
        # 修改点：不再放在开头
        at_tag = "\n<at id=all></at>" if at_all else ""
        
        md_lines = []
        for k, v in fields.items():
            if v and v != "-":
                md_lines.append(f"**{k}:** {v}") 
        
        # 将内容拼接，并在最后追加 @all
        md_content = "\n".join(md_lines) + at_tag
        
        payload = {
            "msg_type": "interactive",
            "card": {
                "config": {"wide_screen_mode": True},
                "header": {
                    "title": {"content": title, "tag": "plain_text"},
                    "template": color
                },
                "elements": [
                    {
                        "tag": "div",
                        "text": {
                            "content": md_content, 
                            "tag": "lark_md"
                        }
                    }
                ]
            }
        }
        
        if self.secret:
            payload.update({"timestamp": timestamp, "sign": self._generate_signature(timestamp)})

        try:
            resp = requests.post(self.url, json=payload, timeout=10)
            return resp.json()
        except Exception as e:
            print(f"[Feishu] Error: {e}")
            return None