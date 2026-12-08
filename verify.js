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

// VeriAnchor record verification kit — standalone verifier.
// Checks, for every record in a JSON-lines file, using ONLY the records and a published Ed25519 public key:
//   1. record_hash  = SHA-256 of the record's own canonical JSON (seal fields removed, keys sorted)
//   2. signature    = valid Ed25519 signature over record_hash, by the supplied public key (key_id must match it)
//   3. chain        = seq runs 1, 2, 3, ... with no gap, and each prev_hash equals the previous record_hash
//                     (the first record's prev_hash is 64 zeros)
// Optionally compares record count, head hash and key id with a metadata file.
// It does NOT check decision logic, and it cannot detect records removed from the END of the file unless you compare
// the last record_hash with a head value you obtained independently.
// Requirements: Node.js 18 or newer. No third-party packages.
// Usage: node verify.js [--records data/records.jsonl] [--key data/public-key.pem] [--metadata data/metadata.json | --no-metadata] [--json]
"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const SEAL_FIELDS = new Set(["record_hash", "signature", "key_id", "signature_pq", "key_id_pq"]);
const GENESIS = "0".repeat(64);
const HEX64 = /^[0-9a-f]{64}$/;

function usage(message) {
  if (message) console.error(`verify.js: ${message}`);
  console.error("usage: node verify.js [--records <file>] [--key <public key PEM>] [--metadata <file> | --no-metadata] [--json]");
  process.exit(2);
}

const here = __dirname;
const args = { records: path.join(here, "data", "records.jsonl"), key: path.join(here, "data", "public-key.pem"), metadata: path.join(here, "data", "metadata.json"), json: false };
for (let i = 2; i < process.argv.length; i++) {
  const a = process.argv[i];
  if (a === "--json") args.json = true;
  else if (a === "--no-metadata") args.metadata = null;
  else if (a === "--records" || a === "--key" || a === "--metadata") {
    const v = process.argv[++i];
    if (!v) usage(`${a} needs a value`);
    args[a.slice(2)] = v;
  } else if (a === "--help" || a === "-h") usage();
  else usage(`unknown option ${a}`);
}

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
function canonicalBody(record) {
  const body = {};
  for (const k of Object.keys(record)) if (!SEAL_FIELDS.has(k)) Object.defineProperty(body, k, { value: record[k], enumerable: true, writable: true, configurable: true });
  return Buffer.from(JSON.stringify(sortDeep(body)), "utf8");
}

function readFile(file, what) {
  try { return fs.readFileSync(file); } catch (e) { usage(`cannot read ${what} ${file}: ${e.code || e.message}`); }
}

const keyPem = readFile(args.key, "public key").toString("utf8");
let publicKey;
try { publicKey = crypto.createPublicKey(keyPem); } catch { usage("the --key file is not a readable public key"); }
if (publicKey.asymmetricKeyType !== "ed25519") usage("the --key file is not an Ed25519 public key");
const keyId = "ed25519:" + crypto.createHash("sha256").update(publicKey.export({ type: "spki", format: "pem" })).digest("hex").slice(0, 16);

const result = { status: "PASS", records: 0, head_seq: null, head_hash: null, key_id: keyId, checks: {}, failure: null, metadata: null, notes: [] };
function fail(seq, reason, detail) {
  result.status = "FAIL";
  result.failure = { seq, reason, detail };
  finish();
}

function finish() {
  if (args.json) console.log(JSON.stringify(result, null, 2));
  else {
    const lines = [];
    lines.push(`VeriAnchor verification kit — ${path.basename(args.records)}`);
    lines.push(`public key: ${keyId}`);
    if (result.status === "PASS") {
      lines.push(`records checked: ${result.records} (seq 1..${result.head_seq})`);
      lines.push(`  record hashes (SHA-256 of own content): ${result.records}/${result.records} match`);
      lines.push(`  Ed25519 signatures by this key:          ${result.records}/${result.records} valid`);
      lines.push(`  chain (seq order + prev_hash links):     intact, no gap, no reorder`);
      lines.push(`head: seq ${result.head_seq}, record_hash ${result.head_hash}`);
      if (result.metadata) lines.push(`metadata: record_count, head and public_key_id ${result.metadata}`);
      for (const n of result.notes) lines.push(`note: ${n}`);
      lines.push("RESULT: PASS");
    } else {
      lines.push(`records read before the failure: ${result.records}`);
      lines.push(`RESULT: FAIL at seq ${result.failure.seq === null ? "?" : result.failure.seq}: ${result.failure.reason} — ${result.failure.detail}`);
    }
    console.log(lines.join("\n"));
  }
  process.exit(result.status === "PASS" ? 0 : 1);
}

const text = readFile(args.records, "records file").toString("utf8");
const lines = text.split("\n");
if (lines.length && lines[lines.length - 1] === "") lines.pop();
if (!lines.length) fail(null, "EMPTY", "the records file has no records");

const parsed = lines.map((raw, i) => {
  const line = raw.endsWith("\r") ? raw.slice(0, -1) : raw;
  let rec;
  try { rec = JSON.parse(line); } catch (e) { fail(null, "MALFORMED", `line ${i + 1} is not valid JSON`); }
  if (!rec || typeof rec !== "object" || Array.isArray(rec)) fail(null, "MALFORMED", `line ${i + 1} is not a JSON object`);
  if (!Number.isSafeInteger(rec.seq) || rec.seq < 1) fail(null, "MALFORMED", `line ${i + 1}: seq is not a positive integer`);
  return rec;
});
const allSeqs = parsed.map((r) => r.seq);
const isPermutation = allSeqs.slice().sort((a, b) => a - b).every((s, i) => s === i + 1);

let prev = GENESIS, expectedSeq = 1;
for (const rec of parsed) {
  const seq = rec.seq;
  if (seq !== expectedSeq && isPermutation) fail(seq, "REORDERED", `seq ${seq} is at the position of seq ${expectedSeq} (records were reordered)`);
  if (seq < expectedSeq) fail(seq, "REORDERED", `seq ${seq} appears after seq ${expectedSeq - 1}`);
  if (seq !== expectedSeq) fail(seq, "SEQ_GAP", `expected seq ${expectedSeq}, found ${seq} (a record is missing)`);
  if (rec.canon !== 2) fail(seq, "UNSUPPORTED_CANON", `this kit verifies canon 2 records only (found ${JSON.stringify(rec.canon)})`);
  if (typeof rec.record_hash !== "string" || !HEX64.test(rec.record_hash)) fail(seq, "MALFORMED", "record_hash is not 64 lowercase hex characters");
  const computed = crypto.createHash("sha256").update(canonicalBody(rec)).digest("hex");
  if (computed !== rec.record_hash) fail(seq, "HASH_MISMATCH", "the record's content does not match its record_hash (the record was changed after sealing)");
  if (rec.key_id !== keyId) fail(seq, "WRONG_KEY", `record key_id ${JSON.stringify(rec.key_id)} is not the supplied key ${keyId}`);
  if (typeof rec.signature !== "string" || !rec.signature.startsWith("ed25519:")) fail(seq, "BAD_SIGNATURE", "missing Ed25519 signature");
  let ok = false;
  try { ok = crypto.verify(null, Buffer.from(rec.record_hash, "ascii"), publicKey, Buffer.from(rec.signature.slice(8), "base64")); } catch { ok = false; }
  if (!ok) fail(seq, "BAD_SIGNATURE", "the Ed25519 signature does not verify with the supplied public key");
  if (rec.prev_hash !== prev) fail(seq, "BROKEN_LINK", `prev_hash does not equal the previous record's record_hash${seq === 1 ? " (first record must point to 64 zeros)" : ""}`);
  if ("signature_pq" in rec || String(rec.sig_alg || "").includes("ml-dsa")) result.notes.push(`seq ${seq} also carries a post-quantum (ML-DSA) signature; this kit does not check it`);
  prev = rec.record_hash; expectedSeq++; result.records++;
}
result.head_seq = expectedSeq - 1;
result.head_hash = prev;
result.checks = { record_hash: "all match", ed25519_signature: "all valid", chain: "intact" };

if (args.metadata) {
  let meta;
  try { meta = JSON.parse(readFile(args.metadata, "metadata file").toString("utf8")); } catch { usage("the metadata file is not valid JSON"); }
  if (meta.record_count !== result.records) fail(result.head_seq, "METADATA_MISMATCH", `metadata.record_count is ${meta.record_count}, the file has ${result.records} records (records may be missing at the end)`);
  if (meta.head !== result.head_hash) fail(result.head_seq, "METADATA_MISMATCH", "metadata.head is not the last record's record_hash (records may be missing or added at the end)");
  if (meta.public_key_id !== keyId) fail(result.head_seq, "METADATA_MISMATCH", "metadata.public_key_id is not the supplied key");
  result.metadata = "match";
}
result.notes.push("removal of records at the END is detected only if you compare the head with a value you obtained independently (for example the head shown at verianchor.com/demo2/ or given to you directly)");
finish();
