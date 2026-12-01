#!/usr/bin/env python3
"""联通云盘（沃云盘 / WoPan）轻量客户端 —— 按 OpenList 的 wopan-sdk-go 协议复刻。

协议要点（与官方网页客户端一致）：
- 全部请求 POST https://panservice.mail.wo.cn/{channel}/dispatcher
- 信封 {"header": {key,resTime,reqSeq,channel,sign,version}, "body": {...}}
  sign = md5(key + resTime + reqSeq + channel + version)，version 为 ""
- body = other 字段 + "param"，param = base64(AES-CBC-PKCS7(JSON))
  api-user 通道 AES 密钥 = 客户端密钥；wohome 通道 = access_token 前 16 字节
  IV 固定 "wNSOYIB1k1DjY5lA"
- 必须带浏览器 UA，否则边缘节点回 403

token 存放在 ~/.config/wopan/config.json（权限 0600），不打印 token 本身。
用法：
  wopan.py refresh          # 用 refresh_token 换 access_token 并保存
  wopan.py user             # 查看账号信息（userId 即手机号）
  wopan.py quota            # 查看容量
  wopan.py ls [目录id]      # 列目录（默认根目录 0，个人空间）
  wopan.py url <fid>        # 取下载直链
"""
import base64
import hashlib
import json
import os
import random
import sys
import time
import urllib.request

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

BASE = "https://panservice.mail.wo.cn"
CLIENT_ID = "1001000021"
CLIENT_SECRET = "XFmi9GS2hzk98jGX"
IV = b"wNSOYIB1k1DjY5lA"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36 Edg/114.0.1823.37")
CONF_PATH = os.path.expanduser("~/.config/wopan/config.json")


def load_conf():
    if os.path.exists(CONF_PATH):
        with open(CONF_PATH, encoding="utf-8") as f:
            return json.load(f)
    return {}


def save_conf(conf):
    os.makedirs(os.path.dirname(CONF_PATH), exist_ok=True)
    with open(CONF_PATH, "w", encoding="utf-8") as f:
        json.dump(conf, f)
    os.chmod(CONF_PATH, 0o600)


def aes_encrypt(data: bytes, key: bytes) -> str:
    cipher = AES.new(key, AES.MODE_CBC, IV)
    return base64.b64encode(cipher.encrypt(pad(data, 16))).decode()


def aes_decrypt(b64: str, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_CBC, IV)
    return unpad(cipher.decrypt(base64.b64decode(b64)), 16)


class WoPan:
    def __init__(self):
        conf = load_conf()
        self.refresh_token = os.environ.get("WOPAN_REFRESH_TOKEN") or conf.get("refresh_token", "")
        self.access_token = conf.get("access_token", "")
        self.phone = conf.get("phone", "")

    def _key_for(self, channel):
        if channel == "api-user":
            return CLIENT_SECRET.encode()
        if len(self.access_token) < 16:
            raise RuntimeError("access_token 缺失或过短，先运行 refresh")
        return self.access_token[:16].encode()

    def request(self, channel, key, param=None, other=None, retry=True):
        res_time = int(time.time() * 1000)
        req_seq = random.randint(100000, 108998)
        sign = hashlib.md5(f"{key}{res_time}{req_seq}{channel}".encode()).hexdigest()
        body = dict(other or {})
        if param is not None:
            raw = json.dumps(param, separators=(",", ":"), ensure_ascii=False).encode()
            body["param"] = aes_encrypt(raw, self._key_for(channel))
        payload = {
            "header": {"key": key, "resTime": res_time, "reqSeq": req_seq,
                       "channel": channel, "sign": sign, "version": ""},
            "body": body,
        }
        req = urllib.request.Request(
            f"{BASE}/{channel}/dispatcher",
            data=json.dumps(payload).encode(),
            headers={"User-Agent": UA, "Origin": "https://pan.wo.cn",
                     "Referer": "https://pan.wo.cn/", "Content-Type": "application/json",
                     **({"Accesstoken": self.access_token} if self.access_token else {})},
            method="POST")
        with urllib.request.urlopen(req, timeout=60) as resp:
            out = json.loads(resp.read().decode())
        if out.get("STATUS") != "200":
            raise RuntimeError(f"STATUS={out.get('STATUS')} MSG={out.get('MSG')}")
        rsp = out.get("RSP", {})
        code = rsp.get("RSP_CODE")
        if code == "9999" and channel != "api-user" and retry:
            self.refresh()
            return self.request(channel, key, param, other, retry=False)
        if code != "0000":
            raise RuntimeError(f"RSP_CODE={code} {rsp.get('RSP_DESC')}")
        data = rsp.get("DATA")
        if isinstance(data, str):
            plain = aes_decrypt(data, self._key_for(channel))
            return json.loads(plain.decode())
        return data

    # ---- api-user ----
    def refresh(self):
        if not self.refresh_token:
            raise RuntimeError("没有 refresh_token：先把 token 写入配置或设置 WOPAN_REFRESH_TOKEN")
        data = self.request("api-user", "AppRefreshToken",
                            param={"refreshToken": self.refresh_token,
                                   "clientSecret": CLIENT_SECRET},
                            other={"clientId": CLIENT_ID, "secret": True})
        self.access_token = data["access_token"]
        if data.get("refresh_token"):
            self.refresh_token = data["refresh_token"]
        conf = load_conf()
        conf.update({"refresh_token": self.refresh_token,
                     "access_token": self.access_token})
        save_conf(conf)
        return data

    def ensure(self):
        if len(self.access_token) < 16:
            self.refresh()

    def query_user(self):
        self.ensure()
        return self.request("api-user", "AppQueryUser",
                            param={"accessToken": self.access_token},
                            other={"clientId": CLIENT_ID, "secret": True})

    def phone_num(self):
        if not self.phone:
            self.phone = self.query_user()["userId"]
            conf = load_conf()
            conf["phone"] = self.phone
            save_conf(conf)
        return self.phone

    # ---- wohome ----
    def quota(self):
        self.ensure()
        return self.request("wohome", "QueryCloudUsageInfo",
                            param={"phoneNum": self.phone_num(), "clientId": CLIENT_ID},
                            other={"secret": True})

    def ls(self, dir_id="0"):
        self.ensure()
        files, page = [], 0
        while True:
            data = self.request("wohome", "QueryAllFiles",
                                param={"spaceType": "0", "parentDirectoryId": dir_id,
                                       "pageNum": page, "pageSize": 100,
                                       "sortRule": 1, "clientId": CLIENT_ID},
                                other={"secret": True})
            batch = data.get("files", [])
            files.extend(batch)
            if len(batch) < 100:
                return files
            page += 1

    def download_url(self, fid):
        self.ensure()
        data = self.request("wohome", "GetDownloadUrlV2",
                            param={"type": "1", "fidList": [fid]},
                            other={"secret": True})
        return data["list"][0]["downloadUrl"]


def fmt_size(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "ls"
    w = WoPan()
    if cmd == "refresh":
        d = w.refresh()
        print(f"刷新成功，access_token 有效期 {d.get('expires_in')} 秒（token 已存入本机配置）")
    elif cmd == "user":
        u = w.query_user()
        print(f"用户：{u.get('userName')}（userId={u.get('userId')}，注册于 {u.get('registerTime')}）")
    elif cmd == "quota":
        q = w.quota()["usageInfo"]
        total = int(q["byteTotalSize"])
        used = int(q["byteUsedSize"])
        print(f"容量：已用 {fmt_size(used)} / 共 {fmt_size(total)}（{used / total * 100:.1f}%）")
    elif cmd == "ls":
        files = w.ls(sys.argv[2] if len(sys.argv) > 2 else "0")
        for f in files:
            kind = "目录" if f["type"] == 0 else "文件"
            size = "-" if f["type"] == 0 else fmt_size(f["size"])
            print(f"[{kind}] {f['name']}  {size}  id={f['id']} fid={f['fid']}")
        print(f"共 {len(files)} 项")
    elif cmd == "url":
        print(w.download_url(sys.argv[2]))
    else:
        print(__doc__)
        sys.exit(2)


if __name__ == "__main__":
    main()
