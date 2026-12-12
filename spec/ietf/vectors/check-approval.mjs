// Synthetic projection regression, not an admission engine or production vector.
// These fixtures contain only ASCII strings, booleans and safe integers.
import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto'

function canonical(value) {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']'
  if (value !== null && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}'
  }
  return JSON.stringify(value)
}
const hash = value => createHash('sha256').update(canonical(value)).digest('hex')
const sha512 = value => createHash('sha512').update(value).digest()
const message = (schema, body) => Buffer.concat([
  Buffer.from('chio.signing-wrapper.v2\0'), sha512(schema), sha512(canonical(body))
])
function key() {
  const pair = generateKeyPairSync('ml-dsa-87')
  const pub = pair.publicKey.export({ format: 'jwk' }).pub
  const id = createHash('sha256').update('chio.key-id.v1\0pk1\0').update(Buffer.from(pub, 'base64url')).digest('hex')
  return { ...pair, id, text: 'pk1.' + pub }
}
const issuer = key(), other = key(), delegator = key(), subject = key()
const linkSchema = 'chio.delegation-link.v1'
const rootSchema = 'chio.aggregate-budget-root.v1'
const signature = (k, schema, body) => 'sig1.' + sign(null, message(schema, body), k.privateKey).toString('base64url')
function check(k, schema, body, sig) {
  assert.ok(sig.startsWith('sig1.'))
  assert.ok(verify(null, message(schema, body), k.publicKey, Buffer.from(sig.slice(5), 'base64url')), 'invalid signature')
}

// Explicit signing boundaries. Application data named keys or signature survives.
function digest(token, authority) {
  const { signature: sig, keys, ...body } = token
  assert.equal(body.issuer, authority.id)
  assert.deepEqual(keys, { [delegator.id]: delegator.text })
  check(authority, 'chio.capability.v1', body, sig)
  const links = body.delegation_chain.map(({ signature: proof, ...link }) => {
    assert.equal(link.delegator, delegator.id)
    check(delegator, linkSchema, link, proof)
    return link
  })
  const budget = body.aggregate_invocation_budget
  const root = budget.root_binding
  check(authority, rootSchema, root.body, root.signature)
  return hash({ ...body, delegation_chain: links,
    aggregate_invocation_budget: { ...budget, root_binding: root.body } })
}
function issue(authority, limit = 64, marker = 'opaque') {
  const link = { capability_id: 'parent', delegator: delegator.id, delegatee: subject.id,
    timestamp: 10, scope_hash: 'a'.repeat(64) }
  const root = { schema: rootSchema, root_issuer: authority.id, root_capability_id: 'parent', max_invocations: 3 }
  const grant = { server_id: 'test', tool_name: 'probe', operations: ['invoke'],
    constraints: [{ type: 'max_length', value: limit },
      { type: 'application', value: { signature: marker, keys: ['preserve'] } }] }
  const identity = { schema: 'chio.capability.v1', id: 'child', issuer: authority.id, subject: subject.id,
    issued_at: 11, expires_at: 20, scope: { grants: [grant] }, delegation_chain: [link],
    aggregate_invocation_budget: { scope: 'delegation_family', max_invocations: 3, root_binding: root } }
  const body = { ...identity, delegation_chain: [{ ...link, signature: signature(delegator, linkSchema, link) }],
    aggregate_invocation_budget: { ...identity.aggregate_invocation_budget,
      root_binding: { body: root, signature: signature(authority, rootSchema, root) } } }
  const token = { ...body, keys: { [delegator.id]: delegator.text }, signature: signature(authority, body.schema, body) }
  assert.equal(digest(token, authority), hash(identity))
  return token
}
const first = issue(issuer), second = issue(issuer)
const expected = digest(first, issuer)
assert.match(expected, /^[0-9a-f]{64}$/)
assert.notEqual(first.signature, second.signature)
assert.notEqual(first.delegation_chain[0].signature, second.delegation_chain[0].signature)
assert.notEqual(first.aggregate_invocation_budget.root_binding.signature, second.aggregate_invocation_budget.root_binding.signature)
assert.equal(digest(second, issuer), expected)
assert.notEqual(hash(first), expected)
assert.notEqual(hash(second), hash(first))
assert.notEqual(digest(issue(other), other), expected)
assert.notEqual(digest(issue(issuer, 63), issuer), expected)
assert.notEqual(digest(issue(issuer, 64, 'changed'), issuer), expected)
for (const change of [
  body => { body.delegation_chain[0].signature = first.signature },
  body => { body.aggregate_invocation_budget.root_binding.signature = first.signature }
]) {
  const { signature: ignored, keys, ...body } = structuredClone(first)
  change(body)
  const token = { ...body, keys, signature: signature(issuer, body.schema, body) }
  assert.throws(() => digest(token, issuer), /invalid signature/)
}
console.log('PASS synthetic approval identity: re-signatures stable, issuer and constraints distinct, invalid nested signatures refused')
