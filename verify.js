#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 VeriAnchor
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// VeriAnchor record verification kit — standalone verifier (Node.js 18+, no third-party packages).
//
// It checks signed decision records using ONLY the records and a published Ed25519 public key:
//
//   Flat signed records (the format of current governance decisions):
//     signature = valid Ed25519 signature over the record's own canonical JSON
//                 (every field except "signature", object keys sorted at every depth, compact JSON)
//     key id    = if the record names a key (signing_key_id / key_id), it must name the supplied key
//
//   Legacy chain records (canon, 2, the 2026-12-08 snapshot format — still supported):
//     record_hash = SHA-256 of the record's own canonical JSON (seal fields removed, keys sorted)
//     signature   = valid Ed25519 signature over record_hash (key_id must match the supplied key)
//     chain       = seq runs 1, 2, 3, ... with no gap, each prev_hash equals the previous record_hash
//
// It does NOT check decision logic. A valid signature proves the key holder issued the record and that the
// record has not changed since; it does not prove the decision was right.
//
// Usage:
//   node verify.js                                  verify data/records.jsonl with data/public-key.pem (+ data/metadata.json)
//   node verify.js --records <file.jsonl>           verify any JSON-lines file of records (--metadata optional)
//   node verify.js --record <file.json>             verify ONE record file: the record itself, or a bundle that carries
//                                                   { "record": {...}, "public_key_pem": "..." } (key taken from the bundle
//                                                   unless --key is given)
//   node verify.js --key <public key PEM>           public key to verify against (default data/public-key.pem)
//   node verify.js --metadata <file> | --no-metadata
//   node verify.js --json                           machine-readable output
"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const SEAL_FIELDS = new Set(["record_hash", "signature", "key_id", "signature_pq", "key_id_pq"]);
const GENESIS = "0".repeat(64);
const HEX64 = /^[0-9a-f]{64}$/;

function usage(message) {
  if (message) console.error(`verify.js: ${message}`);
  console.error("usage: node verify.js [--records <file>] [--record <file>] [--key <public key PEM>] [--metadata <file> | --no-metadata] [--json]");
  process.exit(2);
}

const here = __dirname;
const defaultRecords = path.join(here, "data", "records.jsonl");
const defaultKey = path.join(here, "data", "public-key.pem");
const defaultMetadata = path.join(here, "data", "metadata.json");

const args = { records: null, record: null, key: null, metadata: undefined, json: false };
for (let i = 2; i < process.argv.length; i++) {
  const a = process.argv[i];
  if (a === "--json") args.json = true;
  else if (a === "--no-metadata") args.metadata = null;
  else if (a === "--records" || a === "--record" || a === "--key" || a === "--metadata") {
    const v = process.argv[++i];
    if (!v) usage(`${a} needs a value`);
    args[a.slice(2)] = v;
  } else if (a === "--help" || a === "-h") usage();
  else usage(`unknown option ${a}`);
}
if (args.records && args.record) usage("use either --records or --record, not both");
if (!args.records && !args.record) {
  args.records = defaultRecords;
  if (args.metadata === undefined) args.metadata = defaultMetadata;
}
if (args.record && args.metadata === undefined) args.metadata = null;

// Deterministic JSON: object keys sorted (JavaScript default string order) at every depth, then JSON.stringify.
// defineProperty keeps a key named "__proto__" as an ordinary data key.
function sortDeep(value) {
  if (Array.isArray(value)) return value.map(sortDeep);
  if (value && typeof value === "object") {
    const out = {};
    for (const k of Object.keys(value).sort()) Object.defineProperty(out, k, { value: sortDeep(value[k]), enumerable: true, writable: true, configurable: true });
    return out;
  }
  return value;
}
function without(record, skip) {
  const body = {};
  for (const k of Object.keys(record)) if (!skip.has(k)) Object.defineProperty(body, k, { value: record[k], enumerable: true, writable: true, configurable: true });
  return Buffer.from(JSON.stringify(sortDeep(body)), "utf8");
}
const canonicalBody = (record) => without(record, SEAL_FIELDS);
const canonicalFlat = (record) => without(record, new Set(["signature"]));

function readFile(file, what) {
  try { return fs.readFileSync(file); } catch (e) { usage(`cannot read ${what} ${file}: ${e.code || e.message}`); }
}

function loadKey(pem, what) {
  let key;
  try { key = crypto.createPublicKey(pem); } catch { usage(`${what} is not a readable public key`); }
  if (key.asymmetricKeyType !== "ed25519") usage(`${what} is not an Ed25519 public key`);
  const pemNorm = key.export({ type: "spki", format: "pem" });
  const fp = "sha256:" + crypto.createHash("sha256").update(pemNorm).digest("hex").slice(0, 32);
  // The engine names its key "ed25519:" + first 16 hex chars of the SHA-256 of the SPKI PEM (same as the key id below);
  // some records / endpoints use the sha256:<32 hex> fingerprint instead. Both are accepted by checkKeyName().
  return { key, pem: pemNorm, keyId: "ed25519:" + fp.slice(7, 23), fingerprint: fp };
}

function checkKeyName(record, k) {
  const named = record.signing_key_id !== undefined ? record.signing_key_id : record.key_id;
  if (named === undefined || named === null) return { ok: true, named: false };
  const ok = named === k.keyId || named === k.fingerprint;
  return { ok, named: true, value: named };
}

const result = { status: "PASS", mode: null, source: null, records: 0, record_ids: [], key_id: null, key_fingerprint: null, checks: {}, failure: null, metadata: null, notes: [] };
function fail(id, reason, detail) {
  result.status = "FAIL";
  result.failure = { record: id, reason, detail };
  finish();
}

function finish() {
  if (args.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    const lines = [];
    lines.push(`VeriAnchor verification kit — ${result.source}`);
    if (result.key_id) lines.push(`public key: ${result.key_id} (${result.key_fingerprint})`);
    if (result.status === "PASS") {
      if (result.mode === "chain") {
        lines.push(`records checked: ${result.records} (legacy chain, seq 1..${result.records})`);
        lines.push(`  record hashes (SHA-256 of own content): ${result.records}/${result.records} match`);
        lines.push(`  Ed25519 signatures by this key:          ${result.records}/${result.records} valid`);
        lines.push(`  chain (seq order + prev_hash links):     intact, no gap, no reorder`);
      } else {
        lines.push(`records checked: ${result.records} (signed decision records)`);
        lines.push(`  Ed25519 signatures by this key:          ${result.records}/${result.records} valid`);
        lines.push(`  signed content (canonical JSON):         ${result.records}/${result.records} unchanged since signing`);
      }
      for (const id of result.record_ids) lines.push(`  record ${id}`);
      if (result.metadata) lines.push(`metadata: ${result.metadata}`);
      for (const n of result.notes) lines.push(`note: ${n}`);
      lines.push("RESULT: PASS");
    } else {
      lines.push(`records verified before the failure: ${result.records}`);
      lines.push(`RESULT: FAIL (${result.failure.record === null ? "?" : result.failure.record}): ${result.failure.reason} — ${result.failure.detail}`);
    }
    console.log(lines.join("\n"));
  }
  process.exit(result.status === "PASS" ? 0 : 1);
}

function isChain(rec) { return "record_hash" in rec || "seq" in rec || "prev_hash" in rec; }

// ---------- load input ----------
let records = [];
let keyPemText = null;
let explicitKey = Boolean(args.key);

if (args.record) {
  result.source = path.basename(args.record);
  let obj;
  try { obj = JSON.parse(readFile(args.record, "record file").toString("utf8")); } catch { usage("the --record file is not valid JSON"); }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) usage("the --record file is not a JSON object");
  const looksLikeBundle = obj.record && typeof obj.record === "object" && !Array.isArray(obj.record) && !("record_id" in obj) && !("signature" in obj);
  records = [looksLikeBundle ? obj.record : obj];
  if (!explicitKey && typeof obj.public_key_pem === "string") {
    keyPemText = obj.public_key_pem;
    result.notes.push("public key taken from the record's public_key_pem (same file); supply --key to check against a key you obtained separately");
  }
} else {
  result.source = path.basename(args.records);
  const text = readFile(args.records, "records file").toString("utf8");
  const lines = text.split("\n");
  if (lines.length && lines[lines.length - 1] === "") lines.pop();
  if (!lines.length) fail(null, "EMPTY", "the records file has no records");
  records = lines.map((raw, i) => {
    const line = raw.endsWith("\r") ? raw.slice(0, -1) : raw;
    let rec;
    try { rec = JSON.parse(line); } catch { fail(null, "MALFORMED", `line ${i + 1} is not valid JSON`); }
    if (!rec || typeof rec !== "object" || Array.isArray(rec)) fail(null, "MALFORMED", `line ${i + 1} is not a JSON object`);
    return rec;
  });
}

if (keyPemText === null) keyPemText = readFile(args.key || defaultKey, "public key").toString("utf8");
const K = loadKey(keyPemText, explicitKey ? "the --key file" : "the public key");
result.key_id = K.keyId;
result.key_fingerprint = K.fingerprint;

// If the record file carried its own public_key_pem AND the caller also passed --key, both must name the same key.
if (args.record && explicitKey) {
  const obj = JSON.parse(readFile(args.record, "record file").toString("utf8"));
  if (typeof obj.public_key_pem === "string") {
    let bundleKey;
    try { bundleKey = loadKey(obj.public_key_pem, "public_key_pem in the record file"); } catch { bundleKey = null; }
    if (bundleKey && bundleKey.keyId !== K.keyId) fail(null, "KEY_MISMATCH", `public_key_pem in the file (${bundleKey.keyId}) is not the --key supplied (${K.keyId})`);
  }
}

const chainFlags = records.map(isChain);
const mixed = chainFlags.some((f) => f) && chainFlags.some((f) => !f);
if (mixed) fail(null, "MIXED_FORMAT", "the file mixes legacy chain records and flat signed records; verify them separately");
const isChainFile = chainFlags.every((f) => f);
result.mode = isChainFile ? "chain" : "flat";

// ---------- verify ----------
if (isChainFile) {
  // Legacy chain record (canon 2): record_hash + signature over record_hash + seq/prev_hash links.
  let prev = GENESIS, expectedSeq = 1;
  const seqs = records.map((r) => r.seq);
  const isPermutation = seqs.every((s) => Number.isSafeInteger(s) && s >= 1) && seqs.slice().sort((a, b) => a - b).every((s, i) => s === i + 1);
  for (const rec of records) {
    const id = Number.isSafeInteger(rec.seq) ? `seq ${rec.seq}` : null;
    if (!Number.isSafeInteger(rec.seq) || rec.seq < 1) fail(null, "MALFORMED", "seq is not a positive integer");
    if (rec.seq !== expectedSeq && isPermutation) fail(id, "REORDERED", `seq ${rec.seq} is at the position of seq ${expectedSeq} (records were reordered)`);
    if (rec.seq < expectedSeq) fail(id, "REORDERED", `seq ${rec.seq} appears after seq ${expectedSeq - 1}`);
    if (rec.seq !== expectedSeq) fail(id, "SEQ_GAP", `expected seq ${expectedSeq}, found ${rec.seq} (a record is missing)`);
    if (rec.canon !== 2) fail(id, "UNSUPPORTED_CANON", `this kit verifies canon 2 chain records only (found ${JSON.stringify(rec.canon)})`);
    if (typeof rec.record_hash !== "string" || !HEX64.test(rec.record_hash)) fail(id, "MALFORMED", "record_hash is not 64 lowercase hex characters");
    const computed = crypto.createHash("sha256").update(canonicalBody(rec)).digest("hex");
    if (computed !== rec.record_hash) fail(id, "HASH_MISMATCH", "the record's content does not match its record_hash (the record was changed after sealing)");
    if (rec.key_id !== K.keyId) fail(id, "WRONG_KEY", `record key_id ${JSON.stringify(rec.key_id)} is not the supplied key ${K.keyId}`);
    if (typeof rec.signature !== "string" || !rec.signature.startsWith("ed25519:")) fail(id, "BAD_SIGNATURE", "missing Ed25519 signature");
    let ok = false;
    try { ok = crypto.verify(null, Buffer.from(rec.record_hash, "ascii"), K.key, Buffer.from(rec.signature.slice(8), "base64")); } catch { ok = false; }
    if (!ok) fail(id, "BAD_SIGNATURE", "the Ed25519 signature does not verify with the supplied public key");
    if (rec.prev_hash !== prev) fail(id, "BROKEN_LINK", `prev_hash does not equal the previous record's record_hash${rec.seq === 1 ? " (first record must point to 64 zeros)" : ""}`);
    if ("signature_pq" in rec || String(rec.sig_alg || "").includes("ml-dsa")) result.notes.push(`seq ${rec.seq} also carries a post-quantum (ML-DSA) signature; this kit does not check it`);
    prev = rec.record_hash; expectedSeq++; result.records++;
    result.record_ids.push(`seq ${rec.seq} (${rec.record_hash.slice(0, 16)}…)`);
  }
  result.checks = { record_hash: "all match", ed25519_signature: "all valid", chain: "intact" };
  result.notes.push("legacy chain records: removal of records at the END is detected only if you compare the last record_hash with a value you obtained independently");
  if (args.metadata) {
    let meta;
    try { meta = JSON.parse(readFile(args.metadata, "metadata file").toString("utf8")); } catch { usage("the metadata file is not valid JSON"); }
    if (meta.record_count !== result.records) fail(null, "METADATA_MISMATCH", `metadata.record_count is ${meta.record_count}, the file has ${result.records} records`);
    if (meta.head !== prev) fail(null, "METADATA_MISMATCH", "metadata.head is not the last record's record_hash");
    if (meta.public_key_id !== K.keyId) fail(null, "METADATA_MISMATCH", "metadata.public_key_id is not the supplied key");
    result.metadata = "record_count, head and public_key_id match";
  }
} else {
  // Flat signed decision record: Ed25519 signature over the canonical JSON of every field except "signature".
  let namedKeySeen = 0, unnamed = 0;
  for (let i = 0; i < records.length; i++) {
    const rec = records[i];
    const id = typeof rec.record_id === "string" && rec.record_id ? rec.record_id : `record ${i + 1}`;
    if (typeof rec.signature !== "string" || !rec.signature.startsWith("ed25519:")) fail(id, "MISSING_SIGNATURE", "the record has no Ed25519 signature (\"signature\": \"ed25519:…\")");
    const named = checkKeyName(rec, K);
    if (!named.ok) fail(id, "WRONG_KEY", `record names key ${JSON.stringify(named.value)}, the supplied key is ${K.keyId} (${K.fingerprint})`);
    if (named.named) namedKeySeen++; else unnamed++;
    let ok = false;
    try { ok = crypto.verify(null, canonicalFlat(rec), K.key, Buffer.from(rec.signature.slice(8), "base64")); } catch { ok = false; }
    if (!ok) fail(id, "BAD_SIGNATURE", "the Ed25519 signature does not verify with the supplied public key (the record was changed after signing, or was signed by a different key)");
    result.records++;
    result.record_ids.push(id);
  }
  const decisions = {};
  for (const rec of records) if (typeof rec.decision === "string") decisions[rec.decision] = (decisions[rec.decision] || 0) + 1;
  result.checks = { ed25519_signature: "all valid", signed_content: "unchanged since signing", decision_counts: decisions, records_naming_the_key: namedKeySeen, records_without_key_name: unnamed };
  if (unnamed) result.notes.push(`${unnamed} record(s) do not name a key id; for those the signature was checked against the supplied key only`);
  result.notes.push("a valid signature proves this key issued the record and that it has not changed since; it does not prove the decision was right");
  if (args.metadata) {
    let meta;
    try { meta = JSON.parse(readFile(args.metadata, "metadata file").toString("utf8")); } catch { usage("the metadata file is not valid JSON"); }
    if (meta.record_count !== undefined && meta.record_count !== result.records) fail(null, "METADATA_MISMATCH", `metadata.record_count is ${meta.record_count}, the file has ${result.records} records`);
    if (Array.isArray(meta.record_ids) && JSON.stringify(meta.record_ids) !== JSON.stringify(result.record_ids)) fail(null, "METADATA_MISMATCH", "metadata.record_ids does not match the record ids in the file, in order");
    if (meta.public_key_id !== undefined && meta.public_key_id !== K.keyId) fail(null, "METADATA_MISMATCH", `metadata.public_key_id ${JSON.stringify(meta.public_key_id)} is not the supplied key ${K.keyId}`);
    if (meta.public_key_fingerprint !== undefined && meta.public_key_fingerprint !== K.fingerprint) fail(null, "METADATA_MISMATCH", "metadata.public_key_fingerprint is not the supplied key");
    result.metadata = "record_count, record_ids and public key match";
  }
}
finish();
