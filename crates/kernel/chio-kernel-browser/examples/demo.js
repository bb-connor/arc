import init, { PortableKernel, sign_receipt } from "../pkg/chio_kernel_browser.js";

const field = (id) => document.getElementById(id);
const utf8 = new TextEncoder();
let kernel;
let authority;

function run(id, action) {
  try {
    field(id).textContent = JSON.stringify(action(), null, 2);
  } catch (error) {
    field(id).textContent = error.code ? error.code + " / " + error.message : String(error);
  }
}

function release() {
  kernel?.free();
  kernel = undefined;
  authority = undefined;
  field("config").disabled = false;
  field("start").disabled = false;
  for (const id of ["evaluate", "verify", "release"]) field(id).disabled = true;
}

field("start").onclick = () => run("status", () => {
  const raw = field("config").value;
  kernel = new PortableKernel(raw);
  // Use only the authority from the original config accepted by the kernel.
  authority = JSON.parse(raw).proof_replay_authority;
  field("start").disabled = true;
  field("config").disabled = true;
  for (const id of ["evaluate", "verify", "release"]) field(id).disabled = false;
  return "Store reserved. Sign a fresh proof after the current second.";
});

field("release").onclick = () => run("status", () => {
  release();
  return "Store released.";
});

// Preserve duplicate members and number spellings through the binding.
field("evaluate").onclick = () => run("verdict", () => kernel.evaluate(field("request").value));
field("verify").onclick = () => run("result", () => kernel.verify_receipt(field("receipt").value));

function base64url(bytes) {
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

// The host keeps the demo Subject key in its keystore. signWrappedSubject
// signs the canonical body under the given schema and returns sig1. text.
// This helper handles only a direct capability and one string argument.
export async function signAndEvaluate({ capabilityJson, roots, subjectKey, server, tool, message, signWrappedSubject }) {
  const instance = kernel;
  if (!instance) throw new Error("Start the kernel first");
  if ([message, server, tool].some((value) => typeof value !== "string")) {
    throw new Error("The demo requires string arguments");
  }
  // Check the standalone signed input before embedding its original bytes.
  instance.verify_capability(capabilityJson);
  const rootJson = JSON.stringify(roots);
  const checked = instance.verify_capability_with_context(
    '{"token":' + capabilityJson + ',"capability_trust_roots":' + rootJson + "}",
  );
  const args = { message };
  const digest = await crypto.subtle.digest("SHA-256", utf8.encode(JSON.stringify(args)));
  if (kernel !== instance) throw new Error("Kernel was released");
  const nonce = crypto.randomUUID();
  // Fixed lexical member order at each depth. Only strings and safe integers
  // are used here. Arbitrary argument trees require a full JCS encoder.
  const body = {
    action_hash: Array.from(new Uint8Array(digest), (n) => n.toString(16).padStart(2, "0")).join(""),
    agent_key_id: checked.subject_key_id,
    capability_id: checked.id,
    issued_at: Math.floor(Date.now() / 1000),
    nonce,
    replay_authority: {
      destination_store_uuid: authority.destination_store_uuid,
      dpop_authority_id: authority.dpop_authority_id,
      expectation_id: authority.expectation_id,
      max_clock_skew_secs: authority.max_clock_skew_secs,
      proof_ttl_secs: authority.proof_ttl_secs,
    },
    schema: "chio.dpop_proof.v1",
    tool_name: tool,
    tool_server: server,
  };
  const signature = await signWrappedSubject(body.schema, utf8.encode(JSON.stringify(body)));
  if (kernel !== instance) throw new Error("Kernel was released");
  if (typeof signature !== "string" || !signature.startsWith("sig1.")) {
    throw new Error("Subject signer refused the proof");
  }
  const proof = base64url(utf8.encode(JSON.stringify({ body, signature })));
  const request = { request_id: nonce, tool_name: tool, server_id: server, arguments: args };
  const fields = JSON.stringify({ request, subject_key: subjectKey, caller_proof: proof });
  const raw = '{"capability":' + capabilityJson + ',"capability_trust_roots":' + rootJson + "," + fields.slice(1);
  field("request").value = raw;
  const verdict = instance.evaluate(raw);
  field("verdict").textContent = JSON.stringify(verdict, null, 2);
  return verdict;
}

// Only for a host-supplied, disposable Receipt key and a subjectless body.
// Never put a signing seed into a form field or serialize it.
export function signAndVerify(bodyJson, seed) {
  if (!(seed instanceof Uint8Array)) throw new TypeError("Expected a Uint8Array");
  try {
    if (!kernel) throw new Error("Start the kernel first");
    const { receipt_json } = sign_receipt(bodyJson, seed);
    field("receipt").value = receipt_json;
    return kernel.verify_receipt(receipt_json);
  } finally {
    seed.fill(0);
  }
}

window.addEventListener("pagehide", release);
try {
  await init();
  release();
  field("status").textContent = "Ready for host configuration.";
} catch (error) {
  field("status").textContent = String(error);
}
