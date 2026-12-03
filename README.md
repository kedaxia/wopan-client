# wopan-client

联通云盘（沃云盘 / WoPan）轻量命令行客户端 —— 不依赖 OpenList，直接按官方网页客户端的协议与联通云盘后端通信。

协议的逆向来源是开源项目 [OpenList](https://github.com/OpenListTeam/OpenList) 的 `wopan` 驱动及其 SDK [wopan-sdk-go](https://github.com/OpenListTeam/wopan-sdk-go)，本项目用 Python 独立复刻并已对真实账号实测通过（查账号、查容量、列目录、取下载直链）。

## 功能

- 用 `refresh_token` 自动换取并续期 `access_token`（联通的 token 是轮换制的，刷新后旧 token 失效，新 token 自动回存）
- 查看账号信息与容量用量
- 列目录（个人空间，支持分页）
- 获取文件下载直链（`GetDownloadUrlV2`）

## 安装

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

唯一的依赖是 `pycryptodome`（协议需要 AES-CBC 加解密）。

## 配置

把你的 `refresh_token` 写进 `~/.config/wopan/config.json`（权限请设为 `0600`）：

```json
{"refresh_token": "<你的 refresh_token>"}
```

也可以用环境变量 `WOPAN_REFRESH_TOKEN` 传入。

### 如何获取 refresh_token

1. 在电脑浏览器登录 [pan.wo.cn](https://pan.wo.cn)
2. 按 F12 打开开发者工具，在「网络」里找发往 `panservice.mail.wo.cn` 的 `dispatcher` 请求，看登录响应里的 `refresh_token`；或在「应用 → 本地存储」里找同名字段

> ⚠️ `refresh_token` 等同于账号凭证：不要提交进任何仓库、不要发到公开场合。本项目只把它存在本机 `0600` 权限的配置文件里，代码中不包含任何真实 token。

## 用法

```bash
.venv/bin/python wopan.py refresh   # 刷新 token
.venv/bin/python wopan.py user      # 账号信息
.venv/bin/python wopan.py quota     # 容量用量
.venv/bin/python wopan.py ls        # 列根目录
.venv/bin/python wopan.py ls <目录id>
.venv/bin/python wopan.py url <文件fid>   # 下载直链
.venv/bin/python wopan.py upload <本地文件> [目录id]   # 分片上传
.venv/bin/python wopan.py mkdir <名称> [父目录id]      # 新建文件夹
.venv/bin/python wopan.py rename <type> <id> <新名>    # 重命名（0=目录，其余=文件）
.venv/bin/python wopan.py rm <type> <id>               # 删除到回收站
.venv/bin/python wopan.py mv <目标目录id> d:<目录id> f:<文件id> ...   # 批量移动
.venv/bin/python wopan.py rm d:<目录id> f:<文件id> ...                # 批量删除
.venv/bin/python wopan.py family                       # 家庭云信息
.venv/bin/python wopan.py serve [端口]                 # 本地网页模式（默认 8800）
```

本地网页模式（serve）：在本机起一个只绑 127.0.0.1 的小 HTTP 服务，浏览器打开就是文件列表，点图片/视频即预览——由客户端流式转发联通直链的字节并修正响应头（图片类型、inline、透传 Range），浏览器可边下边显示并使用自身缓存，与 OpenList 的代理模式同一思路。无鉴权，仅供本机使用，不要改绑公网地址。

空间切换：命令后加 `--space=family` 或 `--space=private`（默认个人空间）；私密空间密码只从环境变量 `WOPAN_PRIVATE_PWD` 读，不落盘。三个空间（个人/家庭/私密）都支持 ls / url / upload / mkdir / rename / rm。

TypeScript 版（`ts/wopan.ts`）命令完全相同，把 `python wopan.py` 换成 `node wopan.ts` 即可。

## 协议速览

- 全部请求 `POST https://panservice.mail.wo.cn/{channel}/dispatcher`，通道有 `api-user`（登录/令牌）、`wohome`（文件）、`wocloud`
- 信封 `{"header": {...}, "body": {...}}`，其中 `sign = md5(key + resTime + reqSeq + channel + version)`，`version` 为空串
- `body = other 字段 + "param"`，`param = base64(AES-CBC-PKCS7(JSON 参数))`，IV 固定 `wNSOYIB1k1DjY5lA`
  - `api-user` 通道的 AES 密钥 = 官方网页客户端的公开客户端密钥
  - `wohome` 通道的 AES 密钥 = `access_token` 的前 16 字节
- 请求必须带浏览器 UA 与 `Origin/Referer: https://pan.wo.cn`，否则边缘节点返回 403
- 响应 `RSP_CODE == "0000"` 为成功；`wohome` 通道返回 `9999` 表示 token 过期，刷新后重试一次
- `DATA` 若为字符串，是 AES 加密的 base64，解密后才是 JSON

## 相关实现

同一套协议还有一个 Web 管理页实现（运行在 Muse 空间「联通云盘管理」里）：支持个人/家庭/私密三个空间的切换与管理、文件浏览/搜索、新建/重命名/删除、批量删除与批量移动、下载直链、upload2C 分片上传，以及图片预览——注意联通的下载直链返回 `application/octet-stream` + `attachment`，浏览器 `<img>` 不会渲染，图片预览需由服务端代理字节并按真实类型返回。私密空间在页面里输密码解锁，服务端只保留 psToken、不保存密码。

该页面服务端所用协议的 TypeScript 同源实现已收录在本仓库 `ts/` 目录（`ts/wopan.ts`，含信封签名、AES 加解密、token 轮换、目录操作与 upload2C 上传；零依赖，Node ≥ 22 可直接运行，命令行用法与 Python 版一致）。空间的页面 UI 代码运行在托管运行时，未包含在本仓库。

## 免责声明

非官方项目，与中国联通无关。仅供个人学习与管理自己账号内文件使用；接口与内置客户端参数来自官方网页客户端及上述开源项目，联通可能随时变更协议导致失效。使用本项目产生的任何后果由使用者自行承担。

## License

MIT
