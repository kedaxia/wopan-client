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
  wopan.py upload <本地文件> [目录id]   # upload2C 分片上传
  wopan.py mkdir <名称> [父目录id]      # 新建文件夹
  wopan.py rename <type> <id> <新名>    # 重命名（type：0=目录，其余=文件）
  wopan.py rm <type> <id>               # 删除到回收站（type 同上）
  wopan.py mv <目标目录id> d:<目录id> f:<文件id> ...   # 批量移动
  wopan.py rm d:<目录id> f:<文件id> ...                # 批量删除
  wopan.py family                       # 查看家庭云信息
  wopan.py serve [端口]                 # 本地网页模式（默认 8800，仅本机）：列表页 + 流式预览
  空间切换：命令后加 --space=family 或 --space=private（默认 personal）；
  私密空间密码只从环境变量 WOPAN_PRIVATE_PWD 读，不落盘。
"""
import base64
import hashlib
import json
import os
import random
import sys
import time
import urllib.request
import uuid

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

BASE = "https://panservice.mail.wo.cn"
CLIENT_ID = "1001000021"
CLIENT_SECRET = "XFmi9GS2hzk98jGX"
APP_ID = "10000001"
IV = b"wNSOYIB1k1DjY5lA"
DEFAULT_ZONE_URL = "https://tjupload.pan.wo.cn"
PART_SIZE = 8 * 1024 * 1024  # upload2C 协议分片大小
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
        self.ps_token = ""
        self._family_record = None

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

    def ls(self, dir_id="0", space="0"):
        self.ensure()
        files, page = [], 0
        while True:
            param = {"spaceType": space, "parentDirectoryId": dir_id,
                     "pageNum": page, "pageSize": 100,
                     "sortRule": 1, "clientId": CLIENT_ID}
            param.update(self._space_extras(space))
            data = self.request("wohome", "QueryAllFiles",
                                param=param, other={"secret": True})
            batch = data.get("files", [])
            files.extend(batch)
            if len(batch) < 100:
                return files
            page += 1

    def download_url(self, fid, space="0"):
        self.ensure()
        try:
            data = self.request("wohome", "GetDownloadUrlV2",
                                param={"type": "1", "fidList": [fid], "clientId": CLIENT_ID},
                                other={"secret": True})
            return data["list"][0]["downloadUrl"]
        except Exception:
            if space == "0":
                raise
            # 家庭/私密空间按 fid 取链失败时，回退带空间参数的旧版接口
            param = {"fidList": [fid], "clientId": CLIENT_ID, "spaceType": space}
            param.update(self._space_extras(space))
            data = self.request("wohome", "GetDownloadUrl",
                                param=param, other={"secret": True})
            return data[0]["downloadUrl"]

    def _family_record_full(self):
        if self._family_record is None:
            self._family_record = self.request(
                "wohome", "FamilyUserCurrentEncode",
                param={"clientId": CLIENT_ID}, other={"secret": True})
        return self._family_record

    def _family_default_home_id(self):
        if not getattr(self, "_home_id", ""):
            self._home_id = str(self._family_record_full()["defaultHomeId"])
        return self._home_id

    def family_info(self):
        """家庭信息；familyId 实测取 defaultHomeId（管理页已在真实账号验证）。"""
        self.ensure()
        data = self._family_record_full()
        home = data.get("defaultHomeId")
        return {"joined": data.get("id") is not None or home is not None,
                "familyId": str(home) if home is not None else str(data.get("id", "")),
                "groupName": data.get("groupName", ""),
                "count": data.get("count", "")}

    def private_login(self, pwd):
        """私密空间解锁：密码只用于换取 psToken，不保存密码本体。"""
        self.ensure()
        data = self.request("wohome", "PrivateSpaceLogin",
                            param={"pwd": pwd, "clientId": CLIENT_ID},
                            other={"secret": True})
        self.ps_token = data["psToken"]

    def _space_extras(self, space):
        if space == "1":
            return {"familyId": self.family_info()["familyId"]}
        if space == "4":
            if not self.ps_token:
                raise RuntimeError("私密空间未解锁，先调用 private_login")
            return {"psToken": self.ps_token}
        return {}

    def create_directory(self, parent_id, name, space="0"):
        """个人空间建目录也要带 familyId（defaultHomeId）。"""
        self.ensure()
        param = {"spaceType": space, "parentDirectoryId": parent_id,
                 "directoryName": name, "clientId": CLIENT_ID}
        if space == "0":
            param["familyId"] = self._family_default_home_id()
        else:
            param.update(self._space_extras(space))
        data = self.request("wohome", "CreateDirectory",
                            param=param, other={"secret": True})
        return data["id"]

    def get_file_type(self, filename):
        ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
        if not ext:
            return "5"
        if not hasattr(self, "_classify"):
            try:
                data = self.request("wohome", "ClassifyRule", param={}, other={"key": True})
                self._classify = {k.lower(): v["type"]
                                  for k, v in data.get("fileTypes", {}).items()}
            except Exception:
                self._classify = {}
        return self._classify.get(ext, "5")

    def rename_item(self, type_, item_id, name, space="0"):
        self.ensure()
        param = {"spaceType": space, "type": type_,
                 "fileType": "0" if type_ == 0 else self.get_file_type(name),
                 "id": item_id, "name": name, "clientId": CLIENT_ID}
        param.update(self._space_extras(space))
        self.request("wohome", "RenameFileOrDirectory",
                     param=param, other={"secret": True})

    def delete_item(self, type_, item_id, space="0"):
        self.ensure()
        param = {"spaceType": space, "vipLevel": "0",
                 "dirList": [item_id] if type_ == 0 else [],
                 "fileList": [] if type_ == 0 else [item_id],
                 "clientId": CLIENT_ID}
        param.update(self._space_extras(space))
        self.request("wohome", "DeleteFile",
                     param=param, other={"secret": True})

    def delete_items(self, dir_ids, file_ids, space="0"):
        """批量删除到回收站：目录 id 与文件 id 分开传。"""
        self.ensure()
        param = {"spaceType": space, "vipLevel": "0",
                 "dirList": dir_ids, "fileList": file_ids,
                 "clientId": CLIENT_ID}
        param.update(self._space_extras(space))
        self.request("wohome", "DeleteFile",
                     param=param, other={"secret": True})

    def move_items(self, dir_ids, file_ids, target_dir_id,
                   source_space="0", target_space=None):
        """批量移动：把 dir_ids/file_ids 移到 target_dir_id，源与目标可为不同空间。"""
        self.ensure()
        if target_space is None:
            target_space = source_space
        param = {"targetDirId": target_dir_id, "sourceType": source_space,
                 "targetType": target_space, "dirList": dir_ids,
                 "fileList": file_ids, "secret": False, "clientId": CLIENT_ID}
        if source_space == "1":
            param["fromFamilyId"] = self.family_info()["familyId"]
        if target_space == "1":
            param["familyId"] = self.family_info()["familyId"]
        if source_space == "4" or target_space == "4":
            if not self.ps_token:
                raise RuntimeError("私密空间未解锁，先调用 private_login")
            param["psToken"] = self.ps_token
        self.request("wohome", "MoveFile", param=param, other={"secret": True})

    # ---- upload2C 分片上传 ----
    def zone_url(self):
        if not getattr(self, "_zone", ""):
            try:
                data = self.request("wohome", "GetZoneInfo",
                                    param={"appId": APP_ID}, other={"key": True})
                self._zone = data.get("url") or DEFAULT_ZONE_URL
            except Exception:
                self._zone = DEFAULT_ZONE_URL
        return self._zone

    def upload_file(self, path, dir_id="0", space="0"):
        """上传本地文件到目标目录，返回 fid。

        分片规则与 wopan-sdk-go 一致：每片 8 MiB，
        totalPart = size // 8MiB（为 0 取 1），最后一片为剩余全部字节。
        """
        self.ensure()
        name = os.path.basename(path)
        size = os.path.getsize(path)
        info = {"spaceType": space, "directoryId": dir_id,
                "batchNo": time.strftime("%Y%m%d%H%M%S"),
                "fileName": name, "fileSize": size,
                "fileType": self.get_file_type(name)}
        info.update(self._space_extras(space))
        raw = json.dumps(info, separators=(",", ":"), ensure_ascii=False).encode()
        file_info = aes_encrypt(raw, self._key_for("wohome"))
        total_part = size // PART_SIZE or 1
        unique_id = f"{int(time.time() * 1000)}_{uuid.uuid4().hex[:6]}"
        fid = ""
        finished = 0
        with open(path, "rb") as fh:
            for part_index in range(1, total_part + 1):
                part_size = size - finished if part_index == total_part else PART_SIZE
                fh.seek(finished)
                chunk = fh.read(part_size)
                fields = {"uniqueId": unique_id, "accessToken": self.access_token,
                          "fileName": name, "psToken": "undefined",
                          "fileSize": str(size), "totalPart": str(total_part),
                          "channel": "wocloud", "directoryId": dir_id,
                          "fileInfo": file_info, "partSize": str(part_size),
                          "partIndex": str(part_index)}
                last_err = None
                for _ in range(3):
                    try:
                        out = self._post_upload(fields, name, chunk)
                        if out.get("code") != "0000":
                            raise RuntimeError(
                                f"upload2C code={out.get('code')} msg={out.get('msg')}")
                        if (out.get("data") or {}).get("fid"):
                            fid = out["data"]["fid"]
                        last_err = None
                        break
                    except Exception as e:  # 单片重试
                        last_err = e
                if last_err:
                    raise last_err
                finished += part_size
                print(f"\r上传 {name}：{finished}/{size} 字节", end="", flush=True)
        print()
        return fid

    def _post_upload(self, fields, filename, chunk):
        boundary = "----wopan" + uuid.uuid4().hex
        body = bytearray()
        for k, v in fields.items():
            body += (f"--{boundary}\r\nContent-Disposition: form-data; "
                     f"name=\"{k}\"\r\n\r\n{v}\r\n").encode()
        body += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
                 f"filename=\"{filename}\"\r\n"
                 "Content-Type: application/octet-stream\r\n\r\n").encode()
        body += chunk
        body += f"\r\n--{boundary}--\r\n".encode()
        req = urllib.request.Request(
            f"{self.zone_url()}/openapi/client/upload2C",
            data=bytes(body),
            headers={"User-Agent": UA, "Origin": "https://pan.wo.cn",
                     "Referer": "https://pan.wo.cn/",
                     "Content-Type": f"multipart/form-data; boundary={boundary}"},
            method="POST")
        with urllib.request.urlopen(req, timeout=300) as resp:
            return json.loads(resp.read().decode())


def fmt_size(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024


def _parse_refs(refs):
    dir_ids, file_ids = [], []
    for r in refs:
        if r.startswith("d:"):
            dir_ids.append(r[2:])
        elif r.startswith("f:"):
            file_ids.append(r[2:])
        else:
            raise ValueError(f"条目格式应为 d:<目录id> 或 f:<文件id>：{r}")
    return dir_ids, file_ids


# ---- 本地网页模式（serve）----
# 与 OpenList 相同的思路：本机起 HTTP 服务，浏览器里浏览列表；
# 看图/看视频时由本进程流式转发联通直链的字节，并把响应头改对
# （Content-Type 按扩展名、inline 显示、透传 Range 支持边下边播与拖动），
# 浏览器可直接渐进渲染并用自身缓存。仅绑定 127.0.0.1，无鉴权，切勿改绑公网。

_IMG_EXT = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".avif", ".heic"}
_VID_EXT = {".mp4", ".mov", ".webm", ".mkv", ".avi", ".m4v"}


def serve(w, port=8800, space="0"):
    import html as html_mod
    import mimetypes
    import shutil
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs, quote, urlparse

    lock = threading.Lock()

    def api(fn, *a):
        with lock:
            return fn(*a)

    def esc(s):
        return html_mod.escape(str(s), quote=True)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _html(self, code, body):
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _page(self, title, inner):
            return ("<!doctype html><meta charset=utf-8>"
                    "<meta name=viewport content='width=device-width,initial-scale=1'>"
                    f"<title>{esc(title)}</title>"
                    "<style>body{font-family:system-ui;margin:24px;background:#111;color:#eee}"
                    "a{color:#7cc4ff;text-decoration:none}table{border-collapse:collapse;width:100%}"
                    "td{padding:8px;border-bottom:1px solid #333}img.th{height:44px;border-radius:4px}"
                    ".sz{color:#999;font-size:12px}</style>"
                    f"{inner}")

        def do_GET(self):
            try:
                self._route()
            except BrokenPipeError:
                pass
            except Exception as e:  # API 错误（如 token 失效）渲染成错误页，不崩服务
                try:
                    self._html(500, self._page("出错了", f"<p>出错了：{esc(e)}</p>"))
                except Exception:
                    pass

        def _route(self):
            u = urlparse(self.path)
            qs = parse_qs(u.query)
            name = (qs.get("name") or [""])[0]
            parts = [p for p in u.path.split("/") if p]
            if not parts:
                self.send_response(302)
                self.send_header("Location", "/list/0")
                self.end_headers()
                return
            if parts[0] == "list" and len(parts) == 2:
                return self._list(parts[1], (qs.get("up") or [None])[0])
            if parts[0] == "view" and len(parts) == 2:
                return self._view(parts[1], name)
            if parts[0] == "file" and len(parts) == 2:
                return self._file(parts[1], name)
            self._html(404, self._page("404", "<p>没有这个路径</p>"))

        def _list(self, dir_id, up):
            files = api(w.ls, dir_id, space)
            rows = []
            if dir_id != "0":
                back = f"/list/{up}" if up else "/list/0"
                rows.append(f"<tr><td colspan=2><a href='{back}'>⬆ 上一级</a>"
                            "　<a href='/list/0'>根目录</a></td></tr>")
            for f in files:
                fname = esc(f["name"])
                if f["type"] == 0:
                    rows.append(
                        f"<tr><td>📁 <a href='/list/{f['id']}?up={dir_id}'>{fname}</a></td>"
                        "<td class=sz>文件夹</td></tr>")
                else:
                    ext = os.path.splitext(f["name"])[1].lower()
                    q = quote(f["name"])
                    thumb = (f"<img class=th src='{esc(f['thumbUrl'])}' loading=lazy> "
                             if f.get("thumbUrl") else "")
                    if ext in _IMG_EXT or ext in _VID_EXT:
                        link = f"/view/{f['fid']}?name={q}"
                    else:
                        link = f"/file/{f['fid']}?name={q}"
                    rows.append(
                        f"<tr><td>{thumb}<a href='{link}'>{fname}</a></td>"
                        f"<td class=sz>{fmt_size(f['size'])}</td></tr>")
            inner = f"<h3>目录 {esc(dir_id)}</h3><table>{''.join(rows)}</table>"
            self._html(200, self._page("联通云盘", inner))

        def _view(self, fid, name):
            ext = os.path.splitext(name)[1].lower()
            src = f"/file/{fid}?name={quote(name)}"
            if ext in _VID_EXT:
                media = (f"<video controls autoplay style='max-width:100%;max-height:92vh' "
                         f"src='{esc(src)}'></video>")
            else:
                media = f"<img style='max-width:100%;max-height:92vh' src='{esc(src)}'>"
            inner = (f"<p><a href='javascript:history.back()'>← 返回</a>　{esc(name)}</p>"
                     f"<div style='text-align:center'>{media}</div>")
            self._html(200, self._page(name or "预览", inner))

        def _file(self, fid, name):
            url = api(w.download_url, fid, space)
            headers = {"User-Agent": UA}
            if self.headers.get("Range"):
                headers["Range"] = self.headers["Range"]
            req = urllib.request.Request(url, headers=headers, method="GET")
            try:
                resp = urllib.request.urlopen(req, timeout=120)
            except urllib.error.HTTPError as e:
                resp = e
            with resp:
                status = resp.status
                ctype = (mimetypes.guess_type(name)[0]
                         or resp.headers.get("Content-Type")
                         or "application/octet-stream")
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Disposition",
                                 f"inline; filename*=UTF-8''{quote(name)}")
                for h in ("Content-Length", "Content-Range", "Accept-Ranges",
                          "ETag", "Last-Modified"):
                    if resp.headers.get(h):
                        self.send_header(h, resp.headers[h])
                self.send_header("Cache-Control", "private, max-age=3600")
                self.end_headers()
                shutil.copyfileobj(resp, self.wfile, 256 * 1024)

    addr = ("127.0.0.1", port)
    print(f"联通云盘本地模式已启动：http://127.0.0.1:{port}/ （仅本机可访问，Ctrl+C 退出）")
    ThreadingHTTPServer(addr, Handler).serve_forever()


def main():
    args = sys.argv[1:]
    space = "0"
    for a in list(args):
        if a.startswith("--space="):
            space = {"family": "1", "private": "4"}.get(a.split("=", 1)[1], "0")
            args.remove(a)
    cmd = args[0] if args else "ls"
    argv = [sys.argv[0]] + args
    w = WoPan()
    if space == "4" and cmd not in ("refresh",):
        pwd = os.environ.get("WOPAN_PRIVATE_PWD")
        if not pwd:
            print("私密空间需要环境变量 WOPAN_PRIVATE_PWD（不会保存）")
            sys.exit(2)
        w.private_login(pwd)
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
    elif cmd == "family":
        f = w.family_info()
        if f["joined"]:
            print(f"家庭云：「{f['groupName']}」，成员 {f['count']}，familyId={f['familyId']}")
        else:
            print("该账号未加入家庭云")
    elif cmd == "ls":
        files = w.ls(argv[2] if len(argv) > 2 else "0", space)
        for f in files:
            kind = "目录" if f["type"] == 0 else "文件"
            size = "-" if f["type"] == 0 else fmt_size(f["size"])
            print(f"[{kind}] {f['name']}  {size}  id={f['id']} fid={f['fid']}")
        print(f"共 {len(files)} 项")
    elif cmd == "url":
        print(w.download_url(argv[2], space))
    elif cmd == "upload":
        fid = w.upload_file(argv[2], argv[3] if len(argv) > 3 else "0", space)
        print(f"上传成功，fid={fid}")
    elif cmd == "mkdir":
        new_id = w.create_directory(argv[3] if len(argv) > 3 else "0", argv[2], space)
        print(f"已新建文件夹，id={new_id}")
    elif cmd == "rename":
        w.rename_item(int(argv[2]), argv[3], argv[4], space)
        print("已重命名")
    elif cmd == "rm":
        if ":" in argv[2]:
            # 批量形式：rm d:<目录id> f:<文件id> ...
            dir_ids, file_ids = _parse_refs(argv[2:])
            w.delete_items(dir_ids, file_ids, space)
        else:
            w.delete_item(int(argv[2]), argv[3], space)
        print("已删除（回收站）")
    elif cmd == "mv":
        # mv <目标目录id> d:<目录id> f:<文件id> ...（--space 同时作用于源与目标）
        dir_ids, file_ids = _parse_refs(argv[3:])
        w.move_items(dir_ids, file_ids, argv[2], source_space=space, target_space=space)
        print("已移动")
    elif cmd == "serve":
        serve(w, int(argv[2]) if len(argv) > 2 else 8800, space)
    else:
        print(__doc__)
        sys.exit(2)


if __name__ == "__main__":
    main()
