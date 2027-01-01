#!/usr/bin/env node
/**
 * 批量加密 / 回滚 zhongyue 时间线照片（AES-256-GCM 信封加密，仅 +32B/张）
 *
 * 格式： [4B magic "WMG1"] + [12B random IV] + [AES-256-GCM 密文 + 16B tag]
 * 密钥： 随机 256-bit DEK，用 PBKDF2-SHA256(6位密码, imgEnc.salt, 100000) 派生的 KEK 包裹
 *       之后修改密码只需重新包裹 32B DEK，无需重加密任何照片。
 *
 * 用法：
 *   node tools/encrypt-zhongyue-images.mjs --dry-run   # 校验密码并预览计划，不改动任何文件
 *   node tools/encrypt-zhongyue-images.mjs             # 加密所有明文照片为 .bin 并更新 timeline.json
 *   node tools/encrypt-zhongyue-images.mjs --decrypt   # 回滚：将全部 .bin 解密还原为 .webp
 *
 * 密码传入：环境变量 ZYPWD=123456，或交互式隐式输入（绝不硬编码/落盘）。
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const ZY_DIR = path.join(ROOT, 'zhongyue');
const TIMELINE_PATH = path.join(ZY_DIR, 'data', 'timeline.json');
const MAGIC = Buffer.from('WMG1', 'ascii');
const ITER = 100000;

const args = new Set(process.argv.slice(2));
const DRY_RUN = args.has('--dry-run');
const DECRYPT = args.has('--decrypt');

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

function deriveKek(password, saltHex, iter = ITER) {
  return crypto.pbkdf2Sync(password, Buffer.from(saltHex, 'hex'), iter, 32, 'sha256');
}

function wrapDek(dek, kek) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', kek, iv);
  const ct = Buffer.concat([cipher.update(dek), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, ct, tag]).toString('base64');
}

function unwrapDek(wrappedB64, kek) {
  const raw = Buffer.from(wrappedB64, 'base64');
  const iv = raw.subarray(0, 12);
  const tag = raw.subarray(raw.length - 16);
  const ct = raw.subarray(12, raw.length - 16);
  const decipher = crypto.createDecipheriv('aes-256-gcm', kek, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

function encryptBuf(plain, dek) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, iv);
  const ct = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([MAGIC, iv, ct, tag]);
}

function decryptBuf(enc, dek) {
  if (enc.length < 32 || !enc.subarray(0, 4).equals(MAGIC)) {
    throw new Error('缺少 WMG1 加密头');
  }
  const iv = enc.subarray(4, 16);
  const tag = enc.subarray(enc.length - 16);
  const ct = enc.subarray(16, enc.length - 16);
  const decipher = crypto.createDecipheriv('aes-256-gcm', dek, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

function promptPassword() {
  if (process.env.ZYPWD) return Promise.resolve(process.env.ZYPWD.trim());
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    rl.question('请输入 zhongyue 当前的 6 位数字密码: ', (ans) => {
      rl.close();
      resolve(ans.trim());
    });
  });
}

function collectRefs(timeline) {
  const refs = new Set();
  for (const ev of timeline) {
    if (Array.isArray(ev.images)) ev.images.forEach((u) => u && refs.add(u));
    if (ev.image) refs.add(ev.image);
  }
  return [...refs];
}

function replacePathInTimeline(timeline, map) {
  for (const ev of timeline) {
    if (Array.isArray(ev.images)) {
      ev.images = ev.images.map((u) => map.get(u) || u);
    }
    if (ev.image && map.has(ev.image)) {
      ev.image = map.get(ev.image);
    }
  }
}

async function main() {
  if (!fs.existsSync(TIMELINE_PATH)) {
    throw new Error(`找不到 ${TIMELINE_PATH}`);
  }
  const data = JSON.parse(fs.readFileSync(TIMELINE_PATH, 'utf8'));
  const cfg = data.config || {};
  const pwd = await promptPassword();
  if (!/^\d{6}$/.test(pwd)) {
    throw new Error('密码必须是 6 位数字');
  }
  if (cfg.passwordHash) {
    const got = sha256Hex(`${cfg.passwordSalt || ''}${pwd}`);
    if (got !== cfg.passwordHash) {
      throw new Error('密码校验失败（与 timeline.json 中 passwordHash 不一致）');
    }
  } else if (cfg.password != null && String(cfg.password) !== pwd) {
    throw new Error('密码校验失败');
  }

  const refs = collectRefs(data.timeline || []);
  let imgEnc = cfg.imgEnc;
  let dek;

  if (DECRYPT) {
    if (!imgEnc || !imgEnc.wrappedKey) {
      throw new Error('timeline.json 中没有 config.imgEnc，无需解密');
    }
    const kek = deriveKek(pwd, imgEnc.salt, imgEnc.iter || ITER);
    dek = unwrapDek(imgEnc.wrappedKey, kek);
    const encRefs = refs.filter((r) => /\.bin$/i.test(r) && !/^https?:/i.test(r));
    console.log(`密码验证通过。待解密图片：${encRefs.length} 张${DRY_RUN ? '（dry-run）' : ''}`);
    if (DRY_RUN) return;

    const map = new Map();
    const toRemove = [];
    for (const rel of encRefs) {
      const src = path.join(ZY_DIR, rel);
      const raw = fs.readFileSync(src);
      const plain = decryptBuf(raw, dek);
      const ext =
        plain[0] === 0xff && plain[1] === 0xd8 ? '.jpg' :
        plain[0] === 0x89 && plain[1] === 0x50 ? '.png' :
        plain[0] === 0x47 && plain[1] === 0x49 ? '.gif' : '.webp';
      const newRel = rel.replace(/\.bin$/i, ext);
      const dst = path.join(ZY_DIR, newRel);
      fs.writeFileSync(dst, plain);
      map.set(rel, newRel);
      toRemove.push(src);
    }
    replacePathInTimeline(data.timeline, map);
    delete data.config.imgEnc;
    fs.writeFileSync(TIMELINE_PATH, JSON.stringify(data, null, 2) + '\n', 'utf8');
    for (const f of toRemove) fs.unlinkSync(f);
    console.log(`已解密还原 ${encRefs.length} 张照片，并移除 config.imgEnc。`);
    return;
  }

  // Encrypt mode
  if (imgEnc && imgEnc.wrappedKey) {
    const kek = deriveKek(pwd, imgEnc.salt, imgEnc.iter || ITER);
    dek = unwrapDek(imgEnc.wrappedKey, kek);
  } else {
    const saltHex = crypto.randomBytes(16).toString('hex');
    dek = crypto.randomBytes(32);
    const kek = deriveKek(pwd, saltHex, ITER);
    imgEnc = {
      v: 1,
      alg: 'AES-256-GCM',
      kdf: 'PBKDF2-SHA256',
      iter: ITER,
      salt: saltHex,
      wrappedKey: wrapDek(dek, kek),
    };
  }

  const plainRefs = refs.filter((r) => !/\.bin$/i.test(r) && !/^https?:/i.test(r));
  console.log(`密码验证通过。待加密图片：${plainRefs.length} 张（总引用 ${refs.length} 张）${DRY_RUN ? '（dry-run）' : ''}`);
  if (DRY_RUN) return;

  let rawTotal = 0;
  let encTotal = 0;
  const map = new Map();
  const toRemove = [];

  for (const rel of plainRefs) {
    const src = path.join(ZY_DIR, rel);
    if (!fs.existsSync(src)) {
      throw new Error(`文件不存在：${src}`);
    }
    const plain = fs.readFileSync(src);
    const enc = encryptBuf(plain, dek);
    // 立即回环校验解密后字节完全一致
    const check = decryptBuf(enc, dek);
    if (!check.equals(plain)) {
      throw new Error(`回环校验失败：${rel}`);
    }
    const newRel = rel.replace(/\.[^./\\]+$/, '.bin');
    const dst = path.join(ZY_DIR, newRel);
    fs.writeFileSync(dst, enc);
    rawTotal += plain.length;
    encTotal += enc.length;
    map.set(rel, newRel);
    toRemove.push(src);
  }

  replacePathInTimeline(data.timeline, map);
  data.config.imgEnc = imgEnc;
  fs.writeFileSync(TIMELINE_PATH, JSON.stringify(data, null, 2) + '\n', 'utf8');
  for (const f of toRemove) fs.unlinkSync(f);

  console.log(
    `加密并回环校验完成：${plainRefs.length} 张 | ${(rawTotal / 1024 / 1024).toFixed(2)} MB → ${(encTotal / 1024 / 1024).toFixed(2)} MB（增加 ${encTotal - rawTotal} 字节）`
  );
  console.log('接下来检查 git status 并提交推送即可。');
}

main().catch((err) => {
  console.error('出错:', err.message);
  process.exit(1);
});
