#!/usr/bin/env node
/**
 * Authenticated backup encryption utility (AES-256-GCM + scrypt KDF).
 * Zero external dependencies — uses Node.js built-in node:crypto.
 *
 * Binary format:
 *   [4 bytes magic "SNT1"] [16 bytes random salt] [12 bytes random IV]
 *   [N bytes AES-256-GCM ciphertext] [16 bytes GCM authentication tag]
 *
 * Header (magic + salt + IV = 32 bytes) is authenticated as AAD so any
 * tampering with header, salt, IV, ciphertext, or tag fails verification.
 */
import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const MAGIC = Buffer.from("SNT1", "ascii");
const SALT_LEN = 16;
const IV_LEN = 12;
const TAG_LEN = 16;
const HEADER_LEN = MAGIC.length + SALT_LEN + IV_LEN; // 32
const SCRYPT_OPTS = { N: 16384, r: 8, p: 1 };

function deriveKey(passphrase, salt) {
  if (!passphrase || passphrase.length < 16) {
    throw new Error("BACKUP_PASSPHRASE must be at least 16 characters");
  }
  return scryptSync(passphrase, salt, 32, SCRYPT_OPTS);
}

function readAllStdin() {
  return new Promise((resolve, reject) => {
    const chunks = [];
    process.stdin.on("data", (chunk) => chunks.push(chunk));
    process.stdin.on("end", () => resolve(Buffer.concat(chunks)));
    process.stdin.on("error", reject);
  });
}

async function encryptFile(outPath, passphrase) {
  const plaintext = await readAllStdin();
  const salt = randomBytes(SALT_LEN);
  const iv = randomBytes(IV_LEN);
  const header = Buffer.concat([MAGIC, salt, iv]);
  const key = deriveKey(passphrase, salt);

  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(header);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();

  const tmpPath = `${outPath}.tmp.${process.pid}`;
  try {
    fs.writeFileSync(tmpPath, Buffer.concat([header, ct, tag]), { mode: 0o600 });
    fs.renameSync(tmpPath, outPath);
  } catch (err) {
    try { fs.unlinkSync(tmpPath); } catch {}
    throw err;
  }
  console.log(`Encrypted backup written: ${outPath} (${HEADER_LEN + ct.length + tag.length} bytes, AES-256-GCM)`);
}

function decryptFile(inPath, outPath, passphrase) {
  const raw = fs.readFileSync(inPath);
  if (raw.length < HEADER_LEN + TAG_LEN) {
    throw new Error("Backup file is truncated or invalid");
  }
  const header = raw.subarray(0, HEADER_LEN);
  const magic = header.subarray(0, MAGIC.length);
  if (!magic.equals(MAGIC)) {
    throw new Error("Unrecognized backup header (expected SNT1 AES-256-GCM format)");
  }
  const salt = header.subarray(MAGIC.length, MAGIC.length + SALT_LEN);
  const iv = header.subarray(MAGIC.length + SALT_LEN, HEADER_LEN);
  const ciphertext = raw.subarray(HEADER_LEN, raw.length - TAG_LEN);
  const tag = raw.subarray(raw.length - TAG_LEN);

  const key = deriveKey(passphrase, salt);
  const decipher = createDecipheriv("aes-256-gcm", key, iv, { authTagLength: TAG_LEN });
  decipher.setAAD(header);
  decipher.setAuthTag(tag);

  let plaintext;
  try {
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new Error("AES-256-GCM authentication failed: backup was modified or passphrase is incorrect");
  }

  const dir = path.dirname(outPath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmpPath = `${outPath}.tmp.${process.pid}`;
  try {
    fs.writeFileSync(tmpPath, plaintext, { mode: 0o600 });
    fs.renameSync(tmpPath, outPath);
  } catch (err) {
    try { fs.unlinkSync(tmpPath); } catch {}
    throw err;
  }
}

const [, , mode, arg1, arg2] = process.argv;
const passphrase = process.env.BACKUP_PASSPHRASE ?? "";

if (mode === "encrypt" && arg1) {
  await encryptFile(path.resolve(arg1), passphrase);
} else if (mode === "decrypt" && arg1 && arg2) {
  decryptFile(path.resolve(arg1), path.resolve(arg2), passphrase);
} else {
  console.error("Usage: backup-crypto.mjs encrypt <out-file> | decrypt <in-file> <out-file>");
  process.exit(2);
}
