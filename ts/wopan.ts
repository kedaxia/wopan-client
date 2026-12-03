/**
 * wopan.ts — 联通云盘（沃云盘 / WoPan）客户端的 TypeScript 实现。
 *
 * 与本仓库的 Python 版（../wopan.py）实现同一套协议，也是 Muse 空间
 * 「联通云盘管理」页面服务端所用协议的同源实现：dispatcher 信封 +
 * md5 签名 + AES-CBC 参数加密 + 轮换 refresh_token + upload2C 分片上传。
 * 协议逆向来源：OpenList 的 wopan 驱动与 wopan-sdk-go（见仓库 README）。
 *
 * 运行要求：Node.js >= 22（可直接运行 .ts），零第三方依赖。
 *
 * 用法（库）：
 *   import { WoPanClient } from "./wopan.ts";
 *   const w = new WoPanClient({ refreshToken: "<你的 refresh_token>" });
 *   await w.refresh();
 *   console.log(await w.quota());
 *   for (const f of await w.listFiles("0")) console.log(f.name);
 *
 * 用法（命令行，与 Python 版相同命令）：
 *   WOPAN_REFRESH_TOKEN=xxx node wopan.ts ls
 *   node wopan.ts quota | user | refresh | family | ls [目录id] | url <fid>
 *   node wopan.ts upload <本地文件> [目录id] | mkdir <名称> [父目录id]
 *   node wopan.ts rename <type> <id> <新名> | rm <type> <id>（type：0=目录，其余=文件）
 *   node wopan.ts mv <目标目录id> d:<目录id> f:<文件id> ...（批量移动）
 *   node wopan.ts rm d:<目录id> f:<文件id> ...（批量删除）
 *   node wopan.ts serve [端口]（本地网页模式，默认 8800，仅本机：列表页 + 流式预览）
 *   空间切换：命令后加 --space=family 或 --space=private（默认 personal）；
 *   私密空间密码只从环境变量 WOPAN_PRIVATE_PWD 读，不落盘。
 * token 也可放在 ~/.config/wopan/config.json（{"refresh_token": "..."}）。
 * token 是账号凭证：不要提交进仓库、不要公开分享。
 */
import { createCipheriv, createDecipheriv, createHash, randomInt } from "node:crypto";
import { readFileSync, writeFileSync, existsSync, mkdirSync, chmodSync } from "node:fs";
import { createServer } from "node:http";
import { homedir } from "node:os";
import { basename, join } from "node:path";

const BASE = "https://panservice.mail.wo.cn";
const CLIENT_ID = "1001000021";
const CLIENT_SECRET = "XFmi9GS2hzk98jGX";
const APP_ID = "10000001";
const IV = Buffer.from("wNSOYIB1k1DjY5lA", "utf8");
const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36 Edg/114.0.1823.37";
const DEFAULT_ZONE_URL = "https://tjupload.pan.wo.cn";
const PART_SIZE = 8 * 1024 * 1024; // upload2C 协议分片大小
const CONF_PATH = join(homedir(), ".config", "wopan", "config.json");

type Json = Record<string, unknown>;

export interface WoPanFile {
  id: string;
  fid: string;
  name: string;
  size: number;
  /** 0 = 目录，其余 = 文件 */
  type: number;
  createTime: string;
  fileType: string;
  thumbUrl: string;
}

export interface WoPanTokens {
  accessToken: string;
  refreshToken: string;
}

/** 空间类型：个人 "0"、家庭 "1"、私密 "4" */
export type SpaceType = "0" | "1" | "4";

export interface FamilyInfo {
  joined: boolean;
  familyId: string;
  groupName: string;
  memberCount: string;
}

function aesEncrypt(data: Buffer, key: Buffer): string {
  const c = createCipheriv("aes-128-cbc", key, IV);
  return Buffer.concat([c.update(data), c.final()]).toString("base64");
}

function aesDecrypt(b64: string, key: Buffer): Buffer {
  const d = createDecipheriv("aes-128-cbc", key, IV);
  return Buffer.concat([d.update(Buffer.from(b64, "base64")), d.final()]);
}

function randomLetters(n: number): string {
  const cs = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
  let s = "";
  for (let i = 0; i < n; i++) s += cs[randomInt(cs.length)];
  return s;
}

function batchNoNow(): string {
  const d = new Date();
  const p = (v: number) => String(v).padStart(2, "0");
  return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
}

export class WoPanClient {
  private accessToken = "";
  private refreshToken = "";
  private phone = "";
  private zoneUrl = "";
  private classifyTypes: Record<string, string> | null = null;
  private defaultHomeId = "";
  private familyRecord: Record<string, unknown> | null = null;
  private psToken = "";
  /** token 轮换后回调（新 access/refresh token），由调用方负责持久化 */
  onTokensRefreshed: ((t: WoPanTokens) => void) | null = null;

  constructor(opts: { refreshToken?: string; accessToken?: string } = {}) {
    this.refreshToken = opts.refreshToken ?? "";
    this.accessToken = opts.accessToken ?? "";
  }

  private keyFor(channel: string): Buffer {
    if (channel === "api-user") return Buffer.from(CLIENT_SECRET, "utf8");
    if (this.accessToken.length < 16) throw new Error("access_token 缺失或过短，先 refresh");
    return Buffer.from(this.accessToken.slice(0, 16), "utf8");
  }

  private encryptParam(channel: string, param: Json): string {
    return aesEncrypt(Buffer.from(JSON.stringify(param), "utf8"), this.keyFor(channel));
  }

  /** dispatcher 通用请求：信封签名 + 参数加密 + 9999 自动刷新重试一次 */
  async request(
    channel: string,
    key: string,
    param?: Json,
    other?: Json,
    retry = true,
  ): Promise<unknown> {
    const resTime = Date.now();
    const reqSeq = randomInt(100000, 108999);
    const sign = createHash("md5")
      .update(`${key}${resTime}${reqSeq}${channel}`)
      .digest("hex");
    const body: Json = { ...(other ?? {}) };
    if (param !== undefined) body.param = this.encryptParam(channel, param);
    const resp = await fetch(`${BASE}/${channel}/dispatcher`, {
      method: "POST",
      headers: {
        "User-Agent": UA,
        Origin: "https://pan.wo.cn",
        Referer: "https://pan.wo.cn/",
        "Content-Type": "application/json",
        ...(this.accessToken ? { Accesstoken: this.accessToken } : {}),
      },
      body: JSON.stringify({
        header: { key, resTime, reqSeq, channel, sign, version: "" },
        body,
      }),
    });
    const out = (await resp.json()) as {
      STATUS?: string;
      MSG?: string;
      RSP?: { RSP_CODE?: string; RSP_DESC?: string; DATA?: unknown };
    };
    if (out.STATUS !== "200") throw new Error(`STATUS=${out.STATUS} MSG=${out.MSG}`);
    const code = out.RSP?.RSP_CODE;
    if (code === "9999" && channel !== "api-user" && retry) {
      await this.refresh();
      return this.request(channel, key, param, other, false);
    }
    if (code !== "0000") throw new Error(`RSP_CODE=${code} ${out.RSP?.RSP_DESC ?? ""}`);
    const data = out.RSP?.DATA;
    if (typeof data === "string") {
      return JSON.parse(aesDecrypt(data, this.keyFor(channel)).toString("utf8"));
    }
    return data;
  }

  // ---- api-user ----

  async refresh(): Promise<WoPanTokens> {
    if (!this.refreshToken) throw new Error("没有 refresh_token");
    const data = (await this.request(
      "api-user",
      "AppRefreshToken",
      { refreshToken: this.refreshToken, clientSecret: CLIENT_SECRET },
      { clientId: CLIENT_ID, secret: true },
    )) as { access_token: string; refresh_token?: string };
    this.accessToken = data.access_token;
    if (data.refresh_token) this.refreshToken = data.refresh_token;
    const t = { accessToken: this.accessToken, refreshToken: this.refreshToken };
    this.onTokensRefreshed?.(t);
    return t;
  }

  private async ensure(): Promise<void> {
    if (this.accessToken.length < 16) await this.refresh();
  }

  async queryUser(): Promise<{ userId: string; userName: string; registerTime: string }> {
    await this.ensure();
    return (await this.request(
      "api-user",
      "AppQueryUser",
      { accessToken: this.accessToken },
      { clientId: CLIENT_ID, secret: true },
    )) as { userId: string; userName: string; registerTime: string };
  }

  private async phoneNum(): Promise<string> {
    if (!this.phone) this.phone = (await this.queryUser()).userId;
    return this.phone;
  }

  // ---- wohome ----

  async quota(): Promise<{ total: number; used: number }> {
    await this.ensure();
    const data = (await this.request(
      "wohome",
      "QueryCloudUsageInfo",
      { phoneNum: await this.phoneNum(), clientId: CLIENT_ID },
      { secret: true },
    )) as { usageInfo: { byteTotalSize: string; byteUsedSize: string } };
    return {
      total: Number(data.usageInfo.byteTotalSize),
      used: Number(data.usageInfo.byteUsedSize),
    };
  }

  /** 列目录（自动翻页）。根目录 id 为 "0"；space 为空间类型，默认个人空间。 */
  async listFiles(dirId = "0", space: SpaceType = "0"): Promise<WoPanFile[]> {
    await this.ensure();
    const files: WoPanFile[] = [];
    let page = 0;
    for (;;) {
      const data = (await this.request(
        "wohome",
        "QueryAllFiles",
        {
          spaceType: space,
          parentDirectoryId: dirId,
          pageNum: page,
          pageSize: 100,
          sortRule: 1,
          clientId: CLIENT_ID,
          ...(await this.spaceExtras(space)),
        },
        { secret: true },
      )) as { files: WoPanFile[] };
      const batch = data.files ?? [];
      files.push(...batch);
      if (batch.length < 100) return files;
      page++;
    }
  }

  async downloadUrl(fid: string, space: SpaceType = "0"): Promise<string> {
    await this.ensure();
    try {
      const data = (await this.request(
        "wohome",
        "GetDownloadUrlV2",
        { type: "1", fidList: [fid], clientId: CLIENT_ID },
        { secret: true },
      )) as { list: { downloadUrl: string }[] };
      return data.list[0].downloadUrl;
    } catch (e) {
      if (space === "0") throw e;
      // 家庭/私密空间按 fid 取链失败时，回退带空间参数的旧版接口
      const data = (await this.request(
        "wohome",
        "GetDownloadUrl",
        {
          fidList: [fid],
          clientId: CLIENT_ID,
          spaceType: space,
          ...(await this.spaceExtras(space)),
        },
        { secret: true },
      )) as { downloadUrl: string }[];
      return data[0].downloadUrl;
    }
  }

  /** FamilyUserCurrentEncode 原始记录（家庭信息 + defaultHomeId），缓存复用 */
  private async familyRecordFull(): Promise<Record<string, unknown>> {
    if (!this.familyRecord) {
      this.familyRecord = (await this.request(
        "wohome",
        "FamilyUserCurrentEncode",
        { clientId: CLIENT_ID },
        { secret: true },
      )) as Record<string, unknown>;
    }
    return this.familyRecord;
  }

  /** 个人空间建目录也要带 familyId（FamilyUserCurrentEncode 的 defaultHomeId） */
  private async familyDefaultHomeId(): Promise<string> {
    if (!this.defaultHomeId) {
      const data = await this.familyRecordFull();
      this.defaultHomeId = String(data.defaultHomeId);
    }
    return this.defaultHomeId;
  }

  /** 家庭空间的 familyId：实测取 defaultHomeId（管理页已在真实账号验证），无值时回退记录 id */
  async getFamilyInfo(): Promise<FamilyInfo> {
    await this.ensure();
    const data = await this.familyRecordFull();
    const familyId = data.defaultHomeId != null ? String(data.defaultHomeId) : String(data.id ?? "");
    return {
      joined: Boolean(data.id != null || data.defaultHomeId != null),
      familyId,
      groupName: String(data.groupName ?? ""),
      memberCount: String(data.count ?? ""),
    };
  }

  /** 私密空间解锁：密码只用于换取 psToken，不保存密码本体 */
  async privateSpaceLogin(pwd: string): Promise<void> {
    await this.ensure();
    const data = (await this.request(
      "wohome",
      "PrivateSpaceLogin",
      { pwd, clientId: CLIENT_ID },
      { secret: true },
    )) as { psToken: string };
    this.psToken = data.psToken;
  }

  get privateUnlocked(): boolean {
    return this.psToken !== "";
  }

  /** 各空间请求需附加的参数：家庭带 familyId，私密带 psToken */
  private async spaceExtras(space: SpaceType): Promise<Record<string, string>> {
    if (space === "1") return { familyId: (await this.getFamilyInfo()).familyId };
    if (space === "4") {
      if (!this.psToken) throw new Error("私密空间未解锁，请先调用 privateSpaceLogin");
      return { psToken: this.psToken };
    }
    return {};
  }

  async createDirectory(parentId: string, name: string, space: SpaceType = "0"): Promise<string> {
    await this.ensure();
    const data = (await this.request(
      "wohome",
      "CreateDirectory",
      {
        spaceType: space,
        // 个人空间建目录也要带 defaultHomeId；家庭/私密按各自空间参数
        ...(space === "0"
          ? { familyId: await this.familyDefaultHomeId() }
          : await this.spaceExtras(space)),
        parentDirectoryId: parentId,
        directoryName: name,
        clientId: CLIENT_ID,
      },
      { secret: true },
    )) as { id: string };
    return data.id;
  }

  /** type: 0 = 目录，其余 = 文件（与列表里的 type 一致） */
  async renameItem(type: number, id: string, name: string, space: SpaceType = "0"): Promise<void> {
    await this.ensure();
    await this.request(
      "wohome",
      "RenameFileOrDirectory",
      {
        spaceType: space,
        type,
        fileType: type === 0 ? "0" : await this.getFileType(name),
        id,
        name,
        clientId: CLIENT_ID,
        ...(await this.spaceExtras(space)),
      },
      { secret: true },
    );
  }

  /** 删除到回收站：目录 id 与文件 id 分开传 */
  async deleteItems(dirIds: string[], fileIds: string[], space: SpaceType = "0"): Promise<void> {
    await this.ensure();
    await this.request(
      "wohome",
      "DeleteFile",
      {
        spaceType: space,
        vipLevel: "0",
        dirList: dirIds,
        fileList: fileIds,
        clientId: CLIENT_ID,
        ...(await this.spaceExtras(space)),
      },
      { secret: true },
    );
  }

  /** 批量移动：把 dirIds/fileIds 移到 targetDirId，源与目标可为不同空间 */
  async moveItems(opts: {
    dirIds: string[];
    fileIds: string[];
    targetDirId: string;
    sourceSpace?: SpaceType;
    targetSpace?: SpaceType;
  }): Promise<void> {
    await this.ensure();
    const sourceSpace = opts.sourceSpace ?? "0";
    const targetSpace = opts.targetSpace ?? sourceSpace;
    const param: Json = {
      targetDirId: opts.targetDirId,
      sourceType: sourceSpace,
      targetType: targetSpace,
      dirList: opts.dirIds,
      fileList: opts.fileIds,
      secret: false,
      clientId: CLIENT_ID,
    };
    if (sourceSpace === "1") param.fromFamilyId = (await this.getFamilyInfo()).familyId;
    if (targetSpace === "1") param.familyId = (await this.getFamilyInfo()).familyId;
    if (sourceSpace === "4" || targetSpace === "4") {
      if (!this.psToken) throw new Error("私密空间未解锁，请先调用 privateSpaceLogin");
      param.psToken = this.psToken;
    }
    await this.request("wohome", "MoveFile", param, { secret: true });
  }

  /** 文件类型码（ClassifyRule 的扩展名映射，未知默认 "5"） */
  async getFileType(filename: string): Promise<string> {
    const ext = filename.includes(".") ? filename.split(".").pop()!.toLowerCase() : "";
    if (!ext) return "5";
    if (!this.classifyTypes) {
      try {
        const data = (await this.request(
          "wohome",
          "ClassifyRule",
          {},
          { key: true },
        )) as { fileTypes: Record<string, { type: string }> };
        this.classifyTypes = {};
        for (const [k, v] of Object.entries(data.fileTypes ?? {})) {
          this.classifyTypes[k.toLowerCase()] = v.type;
        }
      } catch {
        this.classifyTypes = {};
      }
    }
    return this.classifyTypes[ext] ?? "5";
  }

  // ---- upload2C 分片上传 ----

  async getZoneUrl(): Promise<string> {
    if (!this.zoneUrl) {
      try {
        const data = (await this.request(
          "wohome",
          "GetZoneInfo",
          { appId: APP_ID },
          { key: true },
        )) as { url: string };
        this.zoneUrl = data.url || DEFAULT_ZONE_URL;
      } catch {
        this.zoneUrl = DEFAULT_ZONE_URL;
      }
    }
    return this.zoneUrl;
  }

  /**
   * 上传一个文件到个人空间的目标目录，返回 fid。
   * 分片规则与 wopan-sdk-go 一致：每片 8 MiB，
   * totalPart = floor(size / 8MiB)（为 0 取 1），最后一片为剩余全部字节。
   */
  async uploadBuffer(
    name: string,
    data: Uint8Array,
    dirId: string,
    opts: {
      contentType?: string;
      space?: SpaceType;
      onProgress?: (done: number, total: number) => void;
    } = {},
  ): Promise<string> {
    await this.ensure();
    const space = opts.space ?? "0";
    const zone = await this.getZoneUrl();
    const size = data.byteLength;
    const fileInfo = this.encryptParam("wohome", {
      spaceType: space,
      directoryId: dirId,
      batchNo: batchNoNow(),
      fileName: name,
      fileSize: size,
      fileType: await this.getFileType(name),
      ...(await this.spaceExtras(space)),
    });
    let totalPart = Math.floor(size / PART_SIZE);
    if (totalPart === 0) totalPart = 1;
    const uniqueId = `${Date.now()}_${randomLetters(6)}`;
    let fid = "";
    let finished = 0;
    for (let partIndex = 1; partIndex <= totalPart; partIndex++) {
      const partSize = partIndex === totalPart ? size - finished : PART_SIZE;
      const part = data.subarray(finished, finished + partSize);
      const form = new FormData();
      form.set("uniqueId", uniqueId);
      form.set("accessToken", this.accessToken);
      form.set("fileName", name);
      form.set("psToken", "undefined");
      form.set("fileSize", String(size));
      form.set("totalPart", String(totalPart));
      form.set("channel", "wocloud");
      form.set("directoryId", dirId);
      form.set("fileInfo", fileInfo);
      form.set("partSize", String(partSize));
      form.set("partIndex", String(partIndex));
      form.set("file", new Blob([part], { type: opts.contentType ?? "application/octet-stream" }), name);
      let lastErr: unknown = null;
      for (let attempt = 0; attempt < 3; attempt++) {
        try {
          const resp = await fetch(`${zone}/openapi/client/upload2C`, {
            method: "POST",
            headers: { "User-Agent": UA, Origin: "https://pan.wo.cn", Referer: "https://pan.wo.cn/" },
            body: form,
          });
          const out = (await resp.json()) as { code: string; msg: string; data?: { fid?: string } };
          if (out.code !== "0000") {
            throw new Error(`upload2C code=${out.code} msg=${out.msg}`);
          }
          if (out.data?.fid) fid = out.data.fid;
          lastErr = null;
          break;
        } catch (e) {
          lastErr = e;
        }
      }
      if (lastErr) throw lastErr;
      finished += partSize;
      opts.onProgress?.(finished, size);
    }
    return fid;
  }
}

// ---- 命令行（与 Python 版相同命令；仅直接运行本文件时生效） ----

function loadConf(): Json {
  try {
    if (existsSync(CONF_PATH)) return JSON.parse(readFileSync(CONF_PATH, "utf8")) as Json;
  } catch {
    /* 忽略损坏的配置 */
  }
  return {};
}

function saveConf(conf: Json): void {
  mkdirSync(join(homedir(), ".config", "wopan"), { recursive: true });
  writeFileSync(CONF_PATH, JSON.stringify(conf));
  chmodSync(CONF_PATH, 0o600);
}

function fmtSize(n: number): string {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return i === 0 ? `${n} B` : `${v.toFixed(1)} ${units[i]}`;
}

function parseRefs(refs: string[]): { dirIds: string[]; fileIds: string[] } {
  const dirIds: string[] = [];
  const fileIds: string[] = [];
  for (const r of refs) {
    if (r.startsWith("d:")) dirIds.push(r.slice(2));
    else if (r.startsWith("f:")) fileIds.push(r.slice(2));
    else throw new Error(`条目格式应为 d:<目录id> 或 f:<文件id>：${r}`);
  }
  return { dirIds, fileIds };
}

// ---- 本地网页模式（serve）----
// 与 OpenList 相同的思路：本机起 HTTP 服务，浏览器里浏览列表；
// 看图/看视频时由本进程流式转发联通直链的字节，并把响应头改对
// （Content-Type 按扩展名、inline 显示、透传 Range 支持边下边播与拖动），
// 浏览器可直接渐进渲染并用自身缓存。仅绑定 127.0.0.1，无鉴权，切勿改绑公网。

const MIME_BY_EXT: Record<string, string> = {
  jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", gif: "image/gif",
  webp: "image/webp", bmp: "image/bmp", avif: "image/avif", heic: "image/heic",
  mp4: "video/mp4", mov: "video/quicktime", webm: "video/webm", mkv: "video/x-matroska",
  mp3: "audio/mpeg", pdf: "application/pdf",
};
const IMG_EXTS = new Set(["jpg", "jpeg", "png", "gif", "webp", "bmp", "avif", "heic"]);
const VID_EXTS = new Set(["mp4", "mov", "webm", "mkv", "avi", "m4v"]);

function escHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function extOf(name: string): string {
  return name.includes(".") ? name.split(".").pop()!.toLowerCase() : "";
}

async function serveLocal(w: WoPanClient, port: number, space: SpaceType): Promise<void> {
  const page = (title: string, inner: string) =>
    `<!doctype html><meta charset=utf-8>` +
    `<meta name=viewport content="width=device-width,initial-scale=1">` +
    `<title>${escHtml(title)}</title>` +
    `<style>body{font-family:system-ui;margin:24px;background:#111;color:#eee}` +
    `a{color:#7cc4ff;text-decoration:none}table{border-collapse:collapse;width:100%}` +
    `td{padding:8px;border-bottom:1px solid #333}img.th{height:44px;border-radius:4px}` +
    `.sz{color:#999;font-size:12px}</style>${inner}`;
  const server = createServer(async (req, res) => {
    try {
      const u = new URL(req.url ?? "/", "http://127.0.0.1");
      const parts = u.pathname.split("/").filter(Boolean).map(decodeURIComponent);
      if (parts.length === 0) {
        res.writeHead(302, { Location: "/list/0" });
        res.end();
        return;
      }
      if (parts[0] === "list" && parts[1]) {
        const dirId = parts[1];
        const up = u.searchParams.get("up");
        const files = await w.listFiles(dirId, space);
        let rows = "";
        if (dirId !== "0") {
          rows += `<tr><td colspan=2><a href="/list/${encodeURIComponent(up ?? "0")}">⬆ 上一级</a>` +
            `　<a href="/list/0">根目录</a></td></tr>`;
        }
        for (const f of files) {
          if (f.type === 0) {
            rows += `<tr><td>📁 <a href="/list/${encodeURIComponent(f.id)}?up=${encodeURIComponent(dirId)}">${escHtml(f.name)}</a></td><td class=sz>文件夹</td></tr>`;
          } else {
            const ext = extOf(f.name);
            const link = IMG_EXTS.has(ext) || VID_EXTS.has(ext)
              ? `/view/${encodeURIComponent(f.fid)}?name=${encodeURIComponent(f.name)}`
              : `/file/${encodeURIComponent(f.fid)}?name=${encodeURIComponent(f.name)}`;
            const thumb = f.thumbUrl ? `<img class=th src="${escHtml(f.thumbUrl)}" loading=lazy> ` : "";
            rows += `<tr><td>${thumb}<a href="${link}">${escHtml(f.name)}</a></td><td class=sz>${fmtSize(f.size)}</td></tr>`;
          }
        }
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(page("联通云盘", `<h3>目录 ${escHtml(dirId)}</h3><table>${rows}</table>`));
        return;
      }
      if (parts[0] === "view" && parts[1]) {
        const name = u.searchParams.get("name") ?? "";
        const src = `/file/${encodeURIComponent(parts[1])}?name=${encodeURIComponent(name)}`;
        const media = VID_EXTS.has(extOf(name))
          ? `<video controls autoplay style="max-width:100%;max-height:92vh" src="${src}"></video>`
          : `<img style="max-width:100%;max-height:92vh" src="${src}">`;
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(page(name || "预览",
          `<p><a href="javascript:history.back()">← 返回</a>　${escHtml(name)}</p><div style="text-align:center">${media}</div>`));
        return;
      }
      if (parts[0] === "file" && parts[1]) {
        const name = u.searchParams.get("name") ?? "";
        const direct = await w.downloadUrl(parts[1], space);
        const headers: Record<string, string> = { "User-Agent": UA };
        if (req.headers.range) headers.Range = req.headers.range;
        const resp = await fetch(direct, { headers });
        const out: Record<string, string> = {
          "Content-Type": MIME_BY_EXT[extOf(name)] ?? resp.headers.get("content-type") ?? "application/octet-stream",
          "Content-Disposition": `inline; filename*=UTF-8''${encodeURIComponent(name)}`,
          "Cache-Control": "private, max-age=3600",
        };
        for (const h of ["content-length", "content-range", "accept-ranges", "etag", "last-modified"]) {
          const v = resp.headers.get(h);
          if (v) out[h] = v;
        }
        res.writeHead(resp.status, out);
        if (resp.body) {
          const reader = resp.body.getReader();
          for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            res.write(value);
          }
        }
        res.end();
        return;
      }
      res.writeHead(404, { "Content-Type": "text/html; charset=utf-8" });
      res.end(page("404", "<p>没有这个路径</p>"));
    } catch (e) {
      // API 错误（如 token 失效）渲染成错误页，不崩服务
      if (!res.headersSent) res.writeHead(500, { "Content-Type": "text/html; charset=utf-8" });
      res.end(page("出错了", `<p>出错了：${escHtml((e as Error).message)}</p>`));
    }
  });
  await new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve));
  console.log(`联通云盘本地模式已启动：http://127.0.0.1:${port}/ （仅本机可访问，Ctrl+C 退出）`);
  await new Promise<void>(() => {});
}

async function main(): Promise<void> {
  const conf = loadConf();
  const w = new WoPanClient({
    refreshToken: process.env.WOPAN_REFRESH_TOKEN ?? (conf.refresh_token as string) ?? "",
    accessToken: (conf.access_token as string) ?? "",
  });
  w.onTokensRefreshed = (t) => {
    conf.refresh_token = t.refreshToken;
    conf.access_token = t.accessToken;
    saveConf(conf);
  };
  const rawArgs = process.argv.slice(2);
  const spaceArg = rawArgs.find((a) => a.startsWith("--space="))?.split("=")[1] ?? "personal";
  const space: SpaceType = spaceArg === "family" ? "1" : spaceArg === "private" ? "4" : "0";
  const argv = rawArgs.filter((a) => !a.startsWith("--space="));
  if (space === "4") {
    const pwd = process.env.WOPAN_PRIVATE_PWD;
    if (!pwd) throw new Error("私密空间需要环境变量 WOPAN_PRIVATE_PWD（不会保存）");
    await w.privateSpaceLogin(pwd);
  }
  const [cmd, arg] = argv;
  if (cmd === "refresh") {
    await w.refresh();
    console.log("刷新成功（token 已回存本机配置）");
  } else if (cmd === "family") {
    const f = await w.getFamilyInfo();
    console.log(
      f.joined
        ? `家庭云：「${f.groupName}」，成员 ${f.memberCount}，familyId=${f.familyId}`
        : "该账号未加入家庭云",
    );
  } else if (cmd === "user") {
    const u = await w.queryUser();
    console.log(`用户：${u.userName}（userId=${u.userId}，注册于 ${u.registerTime}）`);
  } else if (cmd === "quota") {
    const q = await w.quota();
    console.log(`容量：已用 ${fmtSize(q.used)} / 共 ${fmtSize(q.total)}（${((q.used / q.total) * 100).toFixed(1)}%）`);
  } else if (cmd === "url") {
    console.log(await w.downloadUrl(arg, space));
  } else if (cmd === "upload") {
    const data = readFileSync(arg);
    const fid = await w.uploadBuffer(basename(arg), data, argv[2] ?? "0", {
      space,
      onProgress: (done, total) => process.stdout.write(`\r上传 ${basename(arg)}：${done}/${total} 字节`),
    });
    console.log(`\n上传成功，fid=${fid}`);
  } else if (cmd === "mkdir") {
    const id = await w.createDirectory(argv[2] ?? "0", arg, space);
    console.log(`已新建文件夹，id=${id}`);
  } else if (cmd === "rename") {
    await w.renameItem(Number(arg), argv[2], argv[3], space);
    console.log("已重命名");
  } else if (cmd === "rm") {
    if (arg.includes(":")) {
      // 批量形式：rm d:<目录id> f:<文件id> ...
      const { dirIds, fileIds } = parseRefs(argv.slice(1));
      await w.deleteItems(dirIds, fileIds, space);
    } else {
      const type = Number(arg);
      await w.deleteItems(type === 0 ? [argv[2]] : [], type === 0 ? [] : [argv[2]], space);
    }
    console.log("已删除（回收站）");
  } else if (cmd === "mv") {
    // mv <目标目录id> d:<目录id> f:<文件id> ...（--space 同时作用于源与目标）
    const { dirIds, fileIds } = parseRefs(argv.slice(2));
    await w.moveItems({ dirIds, fileIds, targetDirId: arg, sourceSpace: space, targetSpace: space });
    console.log("已移动");
  } else if (cmd === "serve") {
    await serveLocal(w, arg && /^\d+$/.test(arg) ? Number(arg) : 8800, space);
  } else {
    const files = await w.listFiles(cmd === "ls" && arg ? arg : "0", space);
    for (const f of files) {
      const kind = f.type === 0 ? "目录" : "文件";
      const size = f.type === 0 ? "-" : fmtSize(f.size);
      console.log(`[${kind}] ${f.name}  ${size}  id=${f.id} fid=${f.fid}`);
    }
    console.log(`共 ${files.length} 项`);
  }
}

if (process.argv[1] && process.argv[1].endsWith("wopan.ts")) {
  main().catch((e: Error) => {
    console.error(e.message);
    process.exit(1);
  });
}
