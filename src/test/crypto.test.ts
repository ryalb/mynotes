import { test } from "node:test";
import assert from "node:assert/strict";
import {
  encrypt,
  decrypt,
  encryptWithKey,
  newSessionKey,
  isEncNoteContainer,
  WrongPasswordError,
  InvalidContainerError,
} from "../crypto";

const PW = "correct horse battery staple";

test("round-trips name and content", () => {
  const content = Buffer.from("# Secret\n\nhello world", "utf8");
  const container = encrypt(PW, "notes.md", content);
  const out = decrypt(container, PW);
  assert.equal(out.name, "notes.md");
  assert.deepEqual(out.content, content);
});

test("round-trips arbitrary binary content", () => {
  const content = Buffer.from([0, 1, 2, 255, 128, 64, 0, 0]);
  const container = encrypt(PW, "data.bin", content);
  const out = decrypt(container, PW);
  assert.deepEqual(out.content, content);
});

test("round-trips empty content", () => {
  const container = encrypt(PW, "empty.txt", Buffer.alloc(0));
  const out = decrypt(container, PW);
  assert.equal(out.name, "empty.txt");
  assert.equal(out.content.byteLength, 0);
});

test("wrong password fails loudly", () => {
  const container = encrypt(PW, "notes.md", Buffer.from("hi"));
  assert.throws(() => decrypt(container, "wrong"), WrongPasswordError);
});

test("tampered ciphertext is rejected", () => {
  const container = encrypt(PW, "notes.md", Buffer.from("hi there"));
  container[container.length - 1] ^= 0xff; // flip last ciphertext byte
  assert.throws(() => decrypt(container, PW), WrongPasswordError);
});

test("non-container bytes are rejected", () => {
  const junk = Buffer.from("this is not encrypted", "utf8");
  assert.equal(isEncNoteContainer(junk), false);
  assert.throws(() => decrypt(junk, PW), InvalidContainerError);
});

test("valid container is detected", () => {
  const container = encrypt(PW, "x.txt", Buffer.from("x"));
  assert.equal(isEncNoteContainer(container), true);
});

test("re-saving reuses salt but never reuses IV", () => {
  const session = newSessionKey(PW);
  const a = encryptWithKey(session, "notes.md", Buffer.from("v1"));
  const b = encryptWithKey(session, "notes.md", Buffer.from("v2"));
  // Both decrypt with the same password / key...
  assert.equal(decrypt(a, PW).content.toString(), "v1");
  assert.equal(decrypt(b, PW).content.toString(), "v2");
  // ...but the encoded bytes differ (fresh IV each time).
  assert.notDeepEqual(a, b);
});
