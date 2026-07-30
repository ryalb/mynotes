import * as crypto from "crypto";

/**
 * EncNote encrypted-container format.
 *
 * Layout (all multi-byte integers big-endian):
 *
 *   magic      6   "ENCNT1"
 *   version    1   0x01
 *   kdfId      1   0x01 = scrypt
 *   N          4   scrypt cost parameter
 *   r          1   scrypt block size
 *   p          1   scrypt parallelization
 *   saltLen    1
 *   salt       saltLen
 *   ivLen      1
 *   iv         ivLen              (GCM nonce)
 *   tagLen     1
 *   tag        tagLen             (GCM authentication tag)
 *   ciphertext rest
 *
 * The ciphertext decrypts to a plaintext envelope so the original file name
 * (and therefore its language/type) is hidden until the correct password is
 * supplied:
 *
 *   nameLen    2   utf-8 byte length of the original file name
 *   name       nameLen
 *   content    rest
 *
 * Crypto strategy:
 *   - Key derivation: scrypt (memory-hard, resists GPU/ASIC brute force).
 *   - Cipher: AES-256-GCM (authenticated encryption). The GCM tag lets us
 *     detect a wrong password or any tampering: decryption fails loudly
 *     instead of returning garbage.
 *   - A fresh random IV is generated for every encryption; the salt is stable
 *     per file so a cached key can re-save without re-running scrypt.
 */

const MAGIC = Buffer.from("ENCNT1", "ascii");
const VERSION = 0x01;
const KDF_SCRYPT = 0x01;

const KEY_LEN = 32; // AES-256
const SALT_LEN = 16;
const IV_LEN = 12; // GCM standard nonce length

export const SCRYPT_R = 8;
export const SCRYPT_P = 1;
export const DEFAULT_SCRYPT_COST = 32768; // 2^15

export interface KdfParams {
  cost: number;
  r: number;
  p: number;
  salt: Buffer;
}

/** A derived key together with the parameters needed to reproduce it. */
export interface SessionKey {
  key: Buffer;
  params: KdfParams;
}

/** Result of decrypting a container. */
export interface DecryptedContainer {
  name: string;
  content: Buffer;
  /** Key + params, so the caller can re-encrypt on save without re-prompting. */
  sessionKey: SessionKey;
}

/** Thrown when a container cannot be authenticated (wrong password or tamper). */
export class WrongPasswordError extends Error {
  constructor(message = "Decryption failed: wrong password or corrupted file.") {
    super(message);
    this.name = "WrongPasswordError";
  }
}

/** Thrown when the byte stream is not a recognized EncNote container. */
export class InvalidContainerError extends Error {
  constructor(message = "Not a valid EncNote encrypted file.") {
    super(message);
    this.name = "InvalidContainerError";
  }
}

function scryptMaxmem(cost: number): number {
  // scrypt needs roughly 128 * N * r bytes; give it generous headroom.
  return Math.max(64 * 1024 * 1024, 256 * cost * SCRYPT_R);
}

/** Derive a 32-byte AES key from a password using scrypt. */
export function deriveKey(password: string, params: KdfParams): Buffer {
  return crypto.scryptSync(password.normalize("NFKC"), params.salt, KEY_LEN, {
    N: params.cost,
    r: params.r,
    p: params.p,
    maxmem: scryptMaxmem(params.cost),
  });
}

/** Create a fresh session key for a brand-new encrypted file. */
export function newSessionKey(password: string, cost = DEFAULT_SCRYPT_COST): SessionKey {
  const params: KdfParams = {
    cost,
    r: SCRYPT_R,
    p: SCRYPT_P,
    salt: crypto.randomBytes(SALT_LEN),
  };
  return { key: deriveKey(password, params), params };
}

function buildEnvelope(name: string, content: Buffer): Buffer {
  const nameBuf = Buffer.from(name, "utf8");
  const header = Buffer.alloc(2);
  header.writeUInt16BE(nameBuf.length, 0);
  return Buffer.concat([header, nameBuf, content]);
}

function parseEnvelope(plain: Buffer): { name: string; content: Buffer } {
  if (plain.length < 2) {
    throw new InvalidContainerError();
  }
  const nameLen = plain.readUInt16BE(0);
  if (plain.length < 2 + nameLen) {
    throw new InvalidContainerError();
  }
  const name = plain.subarray(2, 2 + nameLen).toString("utf8");
  const content = plain.subarray(2 + nameLen);
  return { name, content };
}

/**
 * Encrypt content with an already-derived key. A fresh IV is generated each
 * call, so this is safe to call repeatedly for the same file on every save.
 */
export function encryptWithKey(session: SessionKey, name: string, content: Buffer): Buffer {
  const iv = crypto.randomBytes(IV_LEN);
  const cipher = crypto.createCipheriv("aes-256-gcm", session.key, iv);
  const envelope = buildEnvelope(name, content);
  const ciphertext = Buffer.concat([cipher.update(envelope), cipher.final()]);
  const tag = cipher.getAuthTag();

  const { params } = session;
  const head = Buffer.alloc(6 + 1 + 1 + 4 + 1 + 1);
  let o = 0;
  MAGIC.copy(head, o);
  o += MAGIC.length;
  head.writeUInt8(VERSION, o++);
  head.writeUInt8(KDF_SCRYPT, o++);
  head.writeUInt32BE(params.cost, o);
  o += 4;
  head.writeUInt8(params.r, o++);
  head.writeUInt8(params.p, o++);

  return Buffer.concat([
    head,
    lenPrefixed(params.salt),
    lenPrefixed(iv),
    lenPrefixed(tag),
    ciphertext,
  ]);
}

/** Encrypt from a password (derives a fresh key + salt). */
export function encrypt(
  password: string,
  name: string,
  content: Buffer,
  cost = DEFAULT_SCRYPT_COST,
): Buffer {
  return encryptWithKey(newSessionKey(password, cost), name, content);
}

/** Decrypt a container, verifying the password via the GCM auth tag. */
export function decrypt(container: Buffer, password: string): DecryptedContainer {
  const r = new Reader(container);

  const magic = r.take(MAGIC.length);
  if (!magic.equals(MAGIC)) {
    throw new InvalidContainerError();
  }
  const version = r.u8();
  if (version !== VERSION) {
    throw new InvalidContainerError(`Unsupported container version: ${version}`);
  }
  const kdfId = r.u8();
  if (kdfId !== KDF_SCRYPT) {
    throw new InvalidContainerError(`Unsupported KDF id: ${kdfId}`);
  }
  const cost = r.u32();
  const rParam = r.u8();
  const pParam = r.u8();
  const salt = r.lenPrefixed();
  const iv = r.lenPrefixed();
  const tag = r.lenPrefixed();
  const ciphertext = r.rest();

  const params: KdfParams = { cost, r: rParam, p: pParam, salt };
  const key = deriveKey(password, params);

  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  let plain: Buffer;
  try {
    plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new WrongPasswordError();
  }

  const { name, content } = parseEnvelope(plain);
  return { name, content, sessionKey: { key, params } };
}

/** Cheap check used to guard against opening non-EncNote files. */
export function isEncNoteContainer(data: Buffer): boolean {
  return data.length >= MAGIC.length && data.subarray(0, MAGIC.length).equals(MAGIC);
}

function lenPrefixed(buf: Buffer): Buffer {
  if (buf.length > 0xff) {
    throw new InvalidContainerError("Length-prefixed field too large.");
  }
  return Buffer.concat([Buffer.from([buf.length]), buf]);
}

class Reader {
  private offset = 0;
  constructor(private readonly buf: Buffer) {}

  take(n: number): Buffer {
    if (this.offset + n > this.buf.length) {
      throw new InvalidContainerError("Unexpected end of container.");
    }
    const out = this.buf.subarray(this.offset, this.offset + n);
    this.offset += n;
    return out;
  }

  u8(): number {
    return this.take(1)[0];
  }

  u32(): number {
    return this.take(4).readUInt32BE(0);
  }

  lenPrefixed(): Buffer {
    const len = this.u8();
    return Buffer.from(this.take(len));
  }

  rest(): Buffer {
    const out = this.buf.subarray(this.offset);
    this.offset = this.buf.length;
    return out;
  }
}
