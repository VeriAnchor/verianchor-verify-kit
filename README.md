# VeriAnchor — record verification kit / حزمة التحقق من السجلات

Kit version: 2026-12-24

English first, Arabic below. / الإنجليزية أولًا، والعربية بعدها.

## English

### What this is
A small, offline kit to check VeriAnchor decision records yourself, with your own computer, without trusting our servers or our web page. The kit contains:

| File | What it is |
|---|---|
| `verify.js` | The verifier (Node.js 18+, standard library only, no packages to install). |
| `data/records.jsonl` | 3 signed decision records, one JSON object per line — a snapshot taken on 2026-12-24 from verianchor.com. |
| `data/public-key.pem` | The Ed25519 public key the live engine signs with (fetched from `https://verianchor.com/api/engine/pubkey`). Key id `ed25519:d9ced06fb429914f`, fingerprint `sha256:d9ced06fb429914f9b8ae125ed6b3191`. |
| `data/metadata.json` | Context for the snapshot: where each record was taken from, key id and fingerprint, model, policy version, snapshot time. |
| `LICENSE` | License for `verify.js` (see Licensing below). |

### Where the 3 records come from
All three are **synthetic demo data** from the public sandbox at https://verianchor.com, copied as-is:

| # | Record id | Decision | Source |
|---|---|---|---|
| 1 | `d763b15a-2e6a-4a8b-bd77-3c922d89cd20` | BLOCK (G-premodel) | https://verianchor.com/security/sample-audit-bundle.json (fixed sample record, 2026-12-22) |
| 2 | `4f98213f-7b36-4458-ac02-c12b9b58bee1` | ALLOW | https://verianchor.com/api/governance/1/record (seeded demo row, 2026-12-24) |
| 3 | `ddf4b5d6-3e94-4a7f-aa19-e8a0ef8bc06a` | BLOCK (G-premodel) | https://verianchor.com/api/governance/2/record (seeded demo row, 2026-12-24) |

Record 1 is a fixed record that stays the same. Records 2 and 3 are the two seeded governance rows the demo site created when its demo data was last reset; the site can reset them again, and their ids may change. That is why `verify.js` can also check a single record you download yourself: open https://verianchor.com/api/governance/1/record (or any `/api/governance/<id>/record` or `/api/engine-records/<id>`), save the response, and run `node verify.js --record <file>` (see "Verifying a record from the site" below).

The 2026-12-08 snapshot that earlier versions of this kit shipped (11 legacy chain records, old key `ed25519:b43372bdc6155e02`) is still in the git history of this repository (commit `3a03349`), and `verify.js` still verifies legacy chain files (see "Legacy chain records").

### Record formats
**Flat signed records (current format — the 3 records here).** The record is a flat JSON object. Its `signature` is an Ed25519 signature (base64 after the `ed25519:` prefix) over the record's own canonical JSON: every field except `signature`, object keys sorted at every depth, standard compact `JSON.stringify`, UTF-8. Records that name a key (`signing_key_id` = `sha256:d9ced06fb429914f9b8ae125ed6b3191`, or `key_id` = `ed25519:d9ced06fb429914f`) must name the key supplied.

**Legacy chain records (canon 2 — 2026-12-08 snapshot only).** `record_hash` is the SHA-256 of the record's own canonical JSON with the seal fields (`record_hash`, `signature`, `key_id`, `signature_pq`, `key_id_pq`) left out, keys sorted at every depth; the signature covers `record_hash`; `seq` runs 1, 2, 3, … and each `prev_hash` equals the previous `record_hash`. `verify.js` detects the format and applies the right checks.

### What a PASS proves
For every record checked:
1. **Signed by the supplied key.** Its Ed25519 signature verifies with `data/public-key.pem` (or the `--key` you supply). If the record names a key id, that name is the supplied key.
2. **Unchanged since signing.** For a flat record, the signature covers the whole record except `signature` itself: change one character of any field and the signature no longer verifies, because only the holder of the private key can produce a new valid signature. For a legacy chain record, `record_hash` no longer matches (and the chain link to the next record breaks).
3. **Legacy chain only:** one unbroken, ordered chain — `seq` runs 1, 2, 3, … with no gap, and each `prev_hash` equals the previous `record_hash` (the first points to 64 zeros).

With `data/metadata.json` (the default run), it also checks that the record count, the record ids in order, and the key id and fingerprint match that file.

### What it does NOT prove
- **That the decision was right, or how it was made.** The decision rules are deterministic code, not included in this kit. The kit verifies the records, not the rule engine. Each record names the code version it was produced with (`engine_record_hash`, `policy_version`), but this kit cannot recompute those values.
- **That the recorded fields are a faithful summary of the request.** The frame (`frame_hash`) is filled by an AI model; the decision is derived from it by rule table. Whether the frame correctly represents what was asked is a separate, documented open limitation. A signature proves a record was not changed after it was written; it does not prove the model read the request correctly.
- **That nothing is missing.** Flat signed records carry no local chain, so the kit cannot tell whether other records exist; compare against the source URLs you trust. Legacy chain records can only be truncated at the end undetectably unless you compare the last `record_hash` with a value you obtained independently.
- **Who holds the signing key.** A valid signature shows the record was signed by whoever holds the private key that matches the supplied public key. Obtain the public key, or its fingerprint `sha256:d9ced06fb429914f9b8ae125ed6b3191`, through a channel you trust (it is also shown on https://verianchor.com/trust/ and served at https://verianchor.com/api/engine/pubkey).
- **An approval or a real identity.** These records are demo decisions on synthetic inputs. They are not production traffic and carry no human approval.
- Post-quantum (ML-DSA) signatures are not checked by this kit; these 3 records carry none.

### How to run
You need Node.js 18 or newer. There are no packages to install. Tested on Node.js v26.14.0 on Windows.

```
node verify.js
```

Expected output for the unchanged snapshot:

```
VeriAnchor verification kit — records.jsonl
public key: ed25519:d9ced06fb429914f (sha256:d9ced06fb429914f9b8ae125ed6b3191)
records checked: 3 (signed decision records)
  Ed25519 signatures by this key:          3/3 valid
  signed content (canonical JSON):         3/3 unchanged since signing
  record d763b15a-2e6a-4a8b-bd77-3c922d89cd20
  record 4f98213f-7b36-4458-ac02-c12b9b58bee1
  record ddf4b5d6-3e94-4a7f-aa19-e8a0ef8bc06a
metadata: record_count, record_ids and public key match
note: 1 record(s) do not name a key id; for those the signature was checked against the supplied key only
note: a valid signature proves this key issued the record and that it has not changed since; it does not prove the decision was right
RESULT: PASS
```

Exit codes: `0` = PASS, `1` = a check failed, `2` = usage error or a file cannot be read.

Options:
- `--records <file>`: verify a JSON-lines file of records (default `data/records.jsonl`; only then is `data/metadata.json` checked automatically).
- `--record <file>`: verify ONE record. The file can be the record object itself, or a bundle that carries `{ "record": {...}, "public_key_pem": "..." }` — the shape the site serves at `/security/sample-audit-bundle.json`, `/api/governance/<id>/record` and `/api/engine-records/<id>`. For a bundle the key is taken from the file unless you pass `--key`; if you pass both they must be the same key.
- `--key <public key PEM>`: verify against this key (default `data/public-key.pem`).
- `--metadata <file>` / `--no-metadata`: check / skip the metadata file.
- `--json`: machine-readable output.

### Verifying a record from the site
Option A — a file that carries its own key (sample bundle or a governance record response):

```
curl -s https://verianchor.com/security/sample-audit-bundle.json -o sample-audit-bundle.json
node verify.js --record sample-audit-bundle.json
```

To check it against the key you obtained separately (this kit's `data/public-key.pem`), add `--key data/public-key.pem`.

Option B — a bare record you saved yourself:

1. Save the `record` object from the sample bundle (or the response of `/api/governance/<id>/record`) as `record.json`, and save `public_key_pem` as `public_key.pem` (or use the kit's `data/public-key.pem`, checked against the fingerprint shown on the Trust Center).
2. Run `node verify.js --record record.json --key public_key.pem`.

### Worked example: a changed record
Copy `record.json` to `tampered.json` and change one field, for example `"decision":"ALLOW"` to `"decision":"BLOCK"`, then run:

```
node verify.js --record tampered.json --key public_key.pem
...
RESULT: FAIL (4f98213f-7b36-4458-ac02-c12b9b58bee1): BAD_SIGNATURE — the Ed25519 signature does not verify with the supplied public key (the record was changed after signing, or was signed by a different key)
```

Cases tried on copies of the snapshot:

| Change | Result |
|---|---|
| One field of a record changed (record or bundle) | `BAD_SIGNATURE` |
| A different public key supplied for a record that names its key | `WRONG_KEY` |
| A different public key supplied for the sample record (it names no key) | `BAD_SIGNATURE` |
| `--key` differs from the `public_key_pem` inside a bundle | `KEY_MISMATCH` |
| One line removed from `data/records.jsonl`, or two lines swapped | `METADATA_MISMATCH` |
| A line that is not JSON | `MALFORMED` |

Never edit the kit's own `data/records.jsonl`; edit a copy.

### Legacy chain records (2026-12-08 snapshot)
The earlier kit snapshot (11 records, key `ed25519:b43372bdc6155e02`, recorded 2026-12-07) is in this repository's history, commit `3a03349`. `verify.js` still verifies that format:

```
git show 3a03349:data/records.jsonl > old-records.jsonl
git show 3a03349:data/public-key.pem > old-key.pem
git show 3a03349:data/metadata.json > old-meta.json
node verify.js --records old-records.jsonl --key old-key.pem --metadata old-meta.json
```

That snapshot was published together with an OpenTimestamps proof (`head.txt.ots`) for its head `c83e2f3b9c47398d45e1ea7f37d733034e9c2e0c6d546b6042c90c1ce7dd14c6`; both files remain in commit `3a03349`. The current (flat) records are not chained, so this kit makes no timestamp claim about them.

### Licensing
`verify.js` contains only standard cryptographic verification (SHA-256, Ed25519, hash chaining) and no VeriAnchor decision logic. It is released under the Apache License, Version 2.0 (see `LICENSE`; SPDX: `Apache-2.0`): you may read, run, modify and redistribute it under that license's terms. VeriAnchor's decision engine is not part of this kit and is not open source. "Verifiable, not open": you can check the records without access to the engine. The files under `data/` are VeriAnchor's published demonstration records and public key, included so you can verify them; they are not covered by the Apache License.

---

## العربية

### ما هذه الحزمة
حزمة صغيرة تعمل دون اتصال، لتتحقق بنفسك وعلى جهازك من سجلات قرارات VeriAnchor، دون أن تثق في خوادمنا أو في صفحة الويب. محتوى الحزمة:

| الملف | ما هو |
|---|---|
| `verify.js` | أداة التحقق (Node.js 18 أو أحدث، مكتبته القياسية فقط، بلا أي حزم تحتاج تثبيتًا). |
| `data/records.jsonl` | 3 سجلات قرار موقّعة، كائن JSON في كل سطر — لقطة مأخوذة في 2026-12-24 من verianchor.com. |
| `data/public-key.pem` | المفتاح العام (Ed25519) الذي يوقّع به المحرك الحي (مأخوذ من `https://verianchor.com/api/engine/pubkey`). معرّف المفتاح `ed25519:d9ced06fb429914f`، ببصمة `sha256:d9ced06fb429914f9b8ae125ed6b3191`. |
| `data/metadata.json` | سياق اللقطة: مصدر كل سجل، معرّف المفتاح وبصمته، النموذج، إصدار السياسة، وقت اللقطة. |
| `LICENSE` | ترخيص `verify.js` (انظر «الترخيص» أدناه). |

### من أين أتت السجلات الثلاثة
كلها **بيانات تجريبية اصطناعية** من الساحة العامة على https://verianchor.com، منسوخة كما هي:

| # | معرّف السجل | القرار | المصدر |
|---|---|---|---|
| 1 | `d763b15a-2e6a-4a8b-bd77-3c922d89cd20` | BLOCK (G-premodel) | https://verianchor.com/security/sample-audit-bundle.json (سجل عيّنة ثابت بتاريخ 2026-12-22) |
| 2 | `4f98213f-7b36-4458-ac02-c12b9b58bee1` | ALLOW | https://verianchor.com/api/governance/1/record (صف تجريبي مُهيّأ بتاريخ 2026-12-24) |
| 3 | `ddf4b5d6-3e94-4a7f-aa19-e8a0ef8bc06a` | BLOCK (G-premodel) | https://verianchor.com/api/governance/2/record (صف تجريبي مُهيّأ بتاريخ 2026-12-24) |

السجل 1 سجل ثابت لا يتغيّر. أما السجلان 2 و3 فهما صفّا الحوكمة التجريبيان اللذان أنشأهما الموقع عند آخر إعادة تهيئة لبيانات العرض؛ قد يعيد الموقع تهيئتهما فتتغيّر معرّفاتهما. لهذا يستطيع `verify.js` فحص أي سجل تنزّله بنفسك: افتح https://verianchor.com/api/governance/1/record (أو أي `/api/governance/<id>/record` أو `/api/engine-records/<id>`)، احفظ الاستجابة، وشغّل `node verify.js --record <file>` (انظر «التحقق من سجل من الموقع» أدناه).

لقطة 2026-12-08 التي كانت النسخ السابقة من هذه الحزمة تنشرها (11 سجلًا قديمًا بسلسلة، بالمفتاح القديم `ed25519:b43372bdc6155e02`) لا تزال موجودة في تاريخ git لهذا المستودع (الالتزام `3a03349`)، وما زال `verify.js` يفحص ملفات السلسلة القديمة (انظر «سجلات السلسلة القديمة»).

### صيغ السجلات
**السجلات المسطّحة الموقّعة (الصيغة الحالية — السجلات الثلاثة هنا).** السجل كائن JSON مسطّح، و`signature` توقيع Ed25519 (base64 بعد البادئة `ed25519:`) على الصيغة القانونية للسجل نفسه: كل الحقول ما عدا `signature`، والمفاتيح مرتّبة على كل مستوى، ثم `JSON.stringify` القياسي المضغوط، بترميز UTF-8. وأي سجل يسمّي مفتاحًا (`signing_key_id` = `sha256:d9ced06fb429914f9b8ae125ed6b3191` أو `key_id` = `ed25519:d9ced06fb429914f`) يجب أن يطابق المفتاح المقدَّم.

**سجلات السلسلة القديمة (canon 2 — لقطة 2026-12-08 فقط).** `record_hash` هو SHA-256 للصيغة القانونية للسجل بعد استبعاد حقول الختم (`record_hash` و`signature` و`key_id` و`signature_pq` و`key_id_pq`) وترتيب المفاتيح على كل مستوى؛ والتوقيع يغطّي `record_hash`؛ و`seq` يسير 1، 2، 3، … و`prev_hash` لكل سجل يساوي `record_hash` للسابق. تكتشف الأداة الصيغة وتطبّق الفحوص الصحيحة.

### ماذا تثبت النتيجة PASS
لكل سجل يُفحص:
1. **موقّع بالمفتاح المقدَّم.** توقيع Ed25519 صحيح مع `data/public-key.pem` (أو المفتاح الذي تمرّره بـ`--key`)، وإن سمّى السجل معرّف مفتاح فهو المفتاح المقدَّم.
2. **لم يتغيّر منذ توقيعه.** في السجل المسطّح يغطّي التوقيع السجل كله ما عدا `signature`: غيّر حرفًا واحدًا في أي حقل فلن يصحّ التوقيع، لأن صاحب المفتاح الخاص وحده ينتج توقيعًا صحيحًا جديدًا. وفي سجل السلسلة القديمة لن يطابق `record_hash` (وتنكسر حلقة السلسلة التالية).
3. **للسلسلة القديمة فقط:** سلسلة واحدة مرتّبة بلا انقطاع — `seq` يسير 1، 2، 3، … بلا فجوة، و`prev_hash` لكل سجل يساوي `record_hash` للسابق (والأول يشير إلى 64 صفرًا).

ومع `data/metadata.json` (التشغيل الافتراضي) تتحقق الأداة أيضًا من تطابق عدد السجلات، ومعرّفات السجلات بترتيبها، ومعرّف المفتاح وبصمته مع الملف.

### ما لا تثبته
- **أن القرار كان صحيحًا، أو كيف اتُّخذ.** قواعد القرار كود حتمي غير موجود في هذه الحزمة: الحزمة تتحقق من السجلات، لا من محرّك القواعد. كل سجل يسمّي إصدار الكود الذي أنتجه (`engine_record_hash` و`policy_version`)، لكن الحزمة لا تستطيع إعادة حساب هاتين القيمتين.
- **أن الحقول المسجَّلة ملخص أمين للطلب.** تُملأ الحقول (الإطار، `frame_hash`) بنموذج ذكاء اصطناعي، والقرار يُشتق منها بجدول قواعد. أما هل الإطار يمثّل الطلب الفعلي بدقة، فهذا حدّ مفتوح وموثّق ومنفصل. التوقيع يثبت أن السجل لم يتغيّر بعد كتابته، ولا يثبت أن النموذج فهم الطلب صحيحًا.
- **أن شيئًا غير ناقص.** السجلات المسطّحة لا تحمل سلسلة محلية، فلا تستطيع الحزمة الجزم بوجود سجلات أخرى؛ قارن بمصادر المصدر الذي تثق به. وسجلات السلسلة القديمة يمكن اقتطاع آخرها دون كشف إلا إذا قارنت آخر `record_hash` بقيمة حصلت عليها بشكل مستقل.
- **من يملك مفتاح التوقيع.** التوقيع الصحيح يثبت أن السجل وقّعه من يملك المفتاح الخاص المقابل للمفتاح العام المقدَّم. احصل على المفتاح العام، أو بصمته `sha256:d9ced06fb429914f9b8ae125ed6b3191`، عبر قناة تثق بها (وهي معروضة أيضًا على https://verianchor.com/trust/ وعلى https://verianchor.com/api/engine/pubkey).
- **موافقة أو هوية حقيقية.** هذه السجلات قرارات تجريبية على مدخلات اصطناعية، وليست حركة تشغيل فعلية ولا تحمل موافقة بشرية.
- لا تفحص الحزمة توقيعات ما بعد الكم (ML-DSA)؛ وهذه السجلات الثلاثة لا تحملها.

### طريقة التشغيل
تحتاج Node.js 18 أو أحدث، ولا يلزم تثبيت أي حزمة. جُرّبت على Node.js v26.14.0 على Windows.

```
node verify.js
```

النتيجة المتوقعة للقطة كما هي (النص الإنجليزي كما في القسم الإنجليزي أعلاه) وتنتهي بالسطر `RESULT: PASS`.

رموز الخروج: `0` نجاح، `1` فشل أحد الفحوص، `2` خطأ استعمال أو ملف لا يُقرأ.

الخيارات:
- `--records <file>`: فحص ملف سجلات بصيغة JSON-lines (الافتراضي `data/records.jsonl`، وعندها فقط يُفحص `data/metadata.json` تلقائيًا).
- `--record <file>`: فحص سجل واحد. الملف قد يكون كائن السجل نفسه، أو حزمة تحمل `{ "record": {...}, "public_key_pem": "..." }` — وهي شكل ما يقدّمه الموقع على `/security/sample-audit-bundle.json` و`/api/governance/<id>/record` و`/api/engine-records/<id>`. في الحزمة يُؤخذ المفتاح من الملف نفسه ما لم تمرّر `--key`؛ وإن مرّرت الاثنين وجب أن يكونا المفتاح نفسه.
- `--key <public key PEM>`: التحقق بهذا المفتاح (الافتراضي `data/public-key.pem`).
- `--metadata <file>` / `--no-metadata`: فحص ملف السياق أو تخطّيه.
- `--json`: مخرجات بصيغة JSON.

### التحقق من سجل من الموقع
الطريقة أ — ملف يحمل مفتاحه معه (حزمة العيّنة أو استجابة سجل حوكمة):

```
curl -s https://verianchor.com/security/sample-audit-bundle.json -o sample-audit-bundle.json
node verify.js --record sample-audit-bundle.json
```

وللتحقق منه بالمفتاح الذي حصلت عليه بشكل مستقل (ملف `data/public-key.pem` في الحزمة)، أضف `--key data/public-key.pem`.

الطريقة ب — سجل مجرّد حفظته بنفسك:

1. احفظ كائن `record` من حزمة العيّنة (أو من استجابة `/api/governance/<id>/record`) باسم `record.json`، واحفظ `public_key_pem` باسم `public_key.pem` (أو استعمل `data/public-key.pem` من الحزمة بعد مقارنته بالبصمة المعروضة في Trust Center).
2. شغّل `node verify.js --record record.json --key public_key.pem`.

### مثال عملي: سجل مُعدَّل
انسخ `record.json` إلى `tampered.json` وغيّر حقلًا واحدًا، مثلًا `"decision":"ALLOW"` إلى `"decision":"BLOCK"`، ثم شغّل `node verify.js --record tampered.json --key public_key.pem`. النتيجة: `RESULT: FAIL ... BAD_SIGNATURE`.

حالات مجرّبة على نسخ من اللقطة:

| التعديل | النتيجة |
|---|---|
| تغيير حقل واحد في سجل (سجلًا كان أو حزمة) | `BAD_SIGNATURE` |
| مفتاح عام آخر لسجل يسمّي مفتاحه | `WRONG_KEY` |
| مفتاح عام آخر لسجل العيّنة (لا يسمّي مفتاحًا) | `BAD_SIGNATURE` |
| `--key` مختلف عن `public_key_pem` داخل الحزمة | `KEY_MISMATCH` |
| حذف سطر من `data/records.jsonl` أو تبديل سطرين | `METADATA_MISMATCH` |
| سطر ليس JSON | `MALFORMED` |

لا تعدّل ملف الحزمة `data/records.jsonl` نفسه؛ عدّل نسخة منه.

### سجلات السلسلة القديمة (لقطة 2026-12-08)
اللقطة السابقة للحزمة (11 سجلًا، المفتاح `ed25519:b43372bdc6155e02`، مسجّلة 2026-12-07) موجودة في تاريخ هذا المستودع، الالتزام `3a03349`، وما زال `verify.js` يفحص تلك الصيغة:

```
git show 3a03349:data/records.jsonl > old-records.jsonl
git show 3a03349:data/public-key.pem > old-key.pem
git show 3a03349:data/metadata.json > old-meta.json
node verify.js --records old-records.jsonl --key old-key.pem --metadata old-meta.json
```

نُشرت تلك اللقطة مع إثبات OpenTimestamps (`head.txt.ots`) لرأس `c83e2f3b9c47398d45e1ea7f37d733034e9c2e0c6d546b6042c90c1ce7dd14c6`، والملفان باقيان في الالتزام `3a03349`. أما السجلات الحالية (المسطّحة) فليست مسلسلة، ولا تقدّم الحزمة أي ادعاء زمني بشأنها.

### الترخيص
`verify.js` لا يحتوي إلا تحققًا تشفيريًا قياسيًا (SHA-256 وEd25519 وربط البصمات)، ولا يحتوي أي جزء من منطق القرار في VeriAnchor. هو منشور بترخيص Apache، الإصدار 2.0 (انظر `LICENSE`؛ SPDX: `Apache-2.0`). أما محرّك القرار فليس جزءًا من هذه الحزمة وليس مفتوح المصدر. المبدأ: «قابل للتحقق، لا مفتوح» — تستطيع فحص السجلات دون الوصول إلى المحرّك. ملفات `data/` هي سجلات VeriAnchor التجريبية المنشورة ومفتاحها العام، مرفقة لتتمكن من التحقق منها، ولا يشملها ترخيص Apache.
