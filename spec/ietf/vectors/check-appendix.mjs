// Independent check using only the published prepped XML and Node's crypto API.
import assert from 'node:assert/strict'
import { createHash, createPublicKey, verify } from 'node:crypto'
import { readFileSync } from 'node:fs'

const xml = readFileSync(new URL('../draft-whelan-chio-protocol-00.prepped.xml', import.meta.url), 'utf8')
const unfolded = xml.replace(/\\\r?\n[ \t]*/g, '')
const field = (prefix, size) => {
  const matches = [...unfolded.matchAll(new RegExp('^' + prefix + '\\.([A-Za-z0-9_-]+)$', 'gm'))]
  assert.equal(matches.length, 1)
  const text = matches[0][1]
  const bytes = Buffer.from(text, 'base64url')
  assert.equal(bytes.length, size)
  assert.equal(bytes.toString('base64url'), text)
  return bytes
}
const pub = field('pk1', 2592)
const signature = field('sig1', 4627)
const key = createPublicKey({
  key: { kty: 'AKP', alg: 'ML-DSA-87', pub: pub.toString('base64url') },
  format: 'jwk'
})
const hash = text => createHash('sha512').update(text).digest()
const message = (schema, body) => Buffer.concat([
  Buffer.from('chio.signing-wrapper.v2\0'), hash(schema), hash(body)
])
const schema = 'chio.capability.v1'
const body = '{"a":1}'
const original = message(schema, body)
assert.equal(original.length, 152)
assert.ok(unfolded.includes(original.toString('hex')))
assert.equal(verify(null, original, key, signature), true)
assert.equal(verify(null, message('chio.receipt.v1', body), key, signature), false)
assert.equal(verify(null, message(schema, '{"a":2}'), key, signature), false)
console.log('PASS', process.version, process.versions.openssl, 'Appendix A accepted, changed schema and body rejected')
