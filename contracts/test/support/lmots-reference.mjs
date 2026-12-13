// Test-only LMOTS_SHA256_N32_W4 (RFC 8554, sections 4 and 7).
// This reference has no state store. Use a different fixture key for every message.
import { createHash } from "node:crypto";

const P = 67;
const TYPE = 3;
const SIZE = 4 + 32 + P * 32;

export function sha256(...parts) {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return hash.digest();
}

function u16(value) {
  const bytes = Buffer.alloc(2);
  bytes.writeUInt16BE(value);
  return bytes;
}

export function u32(value) {
  if (!Number.isInteger(value)) throw new TypeError("integer expected");
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32BE(value);
  return bytes;
}

function bytes(value, length) {
  if (!(value instanceof Uint8Array) || value.length !== length) {
    throw new TypeError("expected " + length + " bytes");
  }
  return value;
}

function prefix(identifier, q) {
  return Buffer.concat([bytes(identifier, 16), u32(q)]);
}

export function digits(Q) {
  const result = [];
  for (const byte of bytes(Q, 32)) result.push(byte >>> 4, byte & 15);
  const checksum = result.reduce((sum, digit) => sum + 15 - digit, 0) << 4;
  result.push(checksum >>> 12, (checksum >>> 8) & 15, (checksum >>> 4) & 15);
  return result;
}

function coefficients(Iq, C, message) {
  return digits(sha256(Iq, u16(0x8181), bytes(C, 32), message));
}

// RFC 8554 Appendix A. Chio reserves index 0xfffd for the per-key randomizer.
function derive(Iq, i, seed) {
  return sha256(Iq, u16(i), Buffer.of(0xff), bytes(seed, 32));
}

function chain(Iq, i, from, until, value) {
  const address = Buffer.concat([Iq, u16(i)]);
  for (let j = from; j < until; j++) {
    value = sha256(address, Buffer.of(j), value);
  }
  return value;
}

function compress(Iq, ends) {
  return sha256(Iq, u16(0x8080), ...ends);
}

export function publicKey(identifier, q, seed) {
  const Iq = prefix(identifier, q);
  const ends = Array.from({ length: P }, (_, i) => chain(Iq, i, 0, 15, derive(Iq, i, seed)));
  return compress(Iq, ends);
}

export function sign(identifier, q, seed, message) {
  const Iq = prefix(identifier, q);
  const C = derive(Iq, 0xfffd, seed);
  const y = coefficients(Iq, C, message).map((digit, i) =>
    chain(Iq, i, 0, digit, derive(Iq, i, seed)),
  );
  return Buffer.concat([u32(TYPE), C, ...y]);
}

export function candidate(identifier, q, message, signature) {
  if (!(signature instanceof Uint8Array) || signature.length !== SIZE) return null;
  const sig = Buffer.from(signature);
  if (sig.readUInt32BE(0) !== TYPE) return null;
  const Iq = prefix(identifier, q);
  const ends = coefficients(Iq, sig.subarray(4, 36), message).map((digit, i) => {
    const offset = 36 + 32 * i;
    return chain(Iq, i, digit, 15, sig.subarray(offset, offset + 32));
  });
  return compress(Iq, ends);
}

function work(Iq, C, message) {
  return coefficients(Iq, C, message).reduce((sum, digit) => sum + 15 - digit, 0);
}

export function chainHashes({ identifier, q, message, signature }) {
  return work(prefix(identifier, q), bytes(signature, SIZE).subarray(4, 36), message);
}

function fixture(identifier, q, seed, message) {
  const k = publicKey(identifier, q, seed);
  const signature = sign(identifier, q, seed, message);
  return { identifier, q, k, message, signature };
}

export function sample(series, index, q = 0) {
  const tag = "chio.lmots.test.v1/" + series + "/" + index;
  const identifier = sha256(tag, "/I").subarray(0, 16);
  return fixture(identifier, q, sha256(tag, "/seed"), sha256(tag, "/message"));
}

export function worstCase() {
  const identifier = sha256("chio.lmots.search.v1/I").subarray(0, 16);
  const seed = sha256("chio.lmots.search.v1/seed");
  const Iq = prefix(identifier, 0);
  const C = derive(Iq, 0xfffd, seed);
  // Compare only message digests. Sign exactly one message with this key.
  let best;
  let most = -1;
  for (let i = 0; i < 100_000; i++) {
    const message = sha256("chio.lmots.search.v1/message", u32(i));
    const count = work(Iq, C, message);
    if (count > most) {
      most = count;
      best = message;
    }
  }
  return fixture(identifier, 0, seed, best);
}
