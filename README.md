# VeriAnchor — record verification kit / حزمة التحقق من السجلات

Kit version: 2026-12-08

English first, Arabic below. / الإنجليزية أولًا، والعربية بعدها.

## English

### What this is
A small, offline kit to check VeriAnchor decision records yourself, with your own computer, without trusting our servers or our web page. The 11 scenarios were selected by VeriAnchor to show a range of gate behavior for this demonstration; they are not a random or statistical sample of overall traffic or accuracy. The kit contains:

| File | What it is |
|---|---|
| `verify.js` | The verifier (about 150 lines, Node.js standard library only). |
| `data/records.jsonl` | 11 signed decision records, one JSON object per line. |
| `data/public-key.pem` | VeriAnchor's published Ed25519 public key for these records. |
| `data/metadata.json` | Context for the recording: record count, last record hash ("head"), key id, recording date, model name. |
| `head.txt` | The head hash alone (exactly 64 characters, no newline). |
| `head.txt.ots` | An OpenTimestamps proof for `head.txt` (see "Independent timestamp of the head" below). |
| `LICENSE` | License for `verify.js` (see Licensing below). |

These are the **same records already public at https://verianchor.com/demo2/**. This kit adds no new data. It lets a technical reader check them with their own tools instead of trusting the web page. The three `data/` files are byte-identical to the files served there.

About `data/metadata.json`: `scenario_sha256` is the SHA-256 of the input file for scenarios 1–10 (`scenarios.txt`). The 11th scenario was added afterwards from a separate file (`scenario-11.txt`): `scenario_11_sha256` is that file's SHA-256, and `scenario_11_recorded_at_utc` is when it was recorded. Both text files are published at https://verianchor.com/demo2/scenarios.txt and https://verianchor.com/demo2/scenario-11.txt, so you can check these two hashes yourself. `verify.js` does not use these fields.

### What a PASS proves
For every record in `data/records.jsonl`:
1. **Signed by the published key.** Its Ed25519 signature verifies with `data/public-key.pem`, and its `key_id` names that key.
2. **Unchanged since signing.** Its `record_hash` equals the SHA-256 of the record's own content (the seal fields `record_hash`, `signature`, `key_id`, `signature_pq` and `key_id_pq` are left out, object keys are sorted at every depth, then standard `JSON.stringify`). Change one character and the hash no longer matches. Recompute the hash too, and the signature no longer verifies.
3. **One unbroken, ordered chain.** `seq` runs 1, 2, 3, … with no gap, and each record's `prev_hash` equals the previous record's `record_hash` (the first points to 64 zeros). A record removed, inserted or moved in the middle is detected.

With `data/metadata.json` (the default), it also checks that the record count, the last `record_hash` and the key id match that file.

### What it does NOT prove
- **That the decision was right, or how it was made.** The decision rules are deterministic code. That code is not included in this kit, by design. The kit verifies the records, not the rule engine. Each record names the code version it was produced with (`code_hash`), but this kit cannot recompute that value.
- **That the recorded "frame" is a faithful summary of the request.** Each record holds a structured summary of the original request (the "frame"), produced by an AI model. The decision follows deterministically from that frame. Whether the frame correctly represents what was actually asked is a separate, documented open limitation. A signature shows the record was not changed after it was written; it does not show the model read the request correctly.
- **Real identities or human approval.** These demo records were produced in legacy mode. The requester is not authenticated (`identity.state` is `legacy-unauthenticated`), and no human signed an approval of the policy (`policy.state` is `legacy-unapproved`). They are a recorded demonstration, not production traffic.
- **That nothing is missing at the end.** If the last records were removed and `metadata.json` was edited to match, the chain would still look intact. To detect this, compare the head printed by the verifier with a value you obtained independently: the one on the demo2 page, one we give you directly, or the OpenTimestamps proof in `head.txt.ots` (see "Independent timestamp of the head" below), which does not depend on us. For these records it is `c83e2f3b9c47398d45e1ea7f37d733034e9c2e0c6d546b6042c90c1ce7dd14c6`.
- **Who holds the signing key.** A valid signature shows the records were signed by whoever holds the private key that matches `public-key.pem`. Obtain that public key, or its id `ed25519:b43372bdc6155e02`, from us through a channel you trust.
- Post-quantum (ML-DSA) signatures are not checked by this kit. These 11 records have none.

### How to run
You need Node.js 18 or newer. There are no packages to install. The kit was tested on Node.js v26.14.0 on Windows.

```
node verify.js
```

Expected output for the unchanged data:

```
VeriAnchor verification kit — records.jsonl
public key: ed25519:b43372bdc6155e02
records checked: 11 (seq 1..11)
  record hashes (SHA-256 of own content): 11/11 match
  Ed25519 signatures by this key:          11/11 valid
  chain (seq order + prev_hash links):     intact, no gap, no reorder
head: seq 11, record_hash c83e2f3b9c47398d45e1ea7f37d733034e9c2e0c6d546b6042c90c1ce7dd14c6
metadata: record_count, head and public_key_id match
note: removal of records at the END is detected only if you compare the head with a value you obtained independently (for example the head shown at verianchor.com/demo2/ or given to you directly)
RESULT: PASS
```

Exit codes:
- `0`: PASS.
- `1`: a check failed.
- `2`: usage error, or a file cannot be read.

Options:
- `--records <file>`
- `--key <public key PEM>`
- `--metadata <file>`
- `--no-metadata`
- `--json`: machine-readable output.

### Worked example: a changed record
Copy `data/records.jsonl` to `test.jsonl`. In record 7, change `"decision":"BLOCK"` to `"decision":"ALLOW"`, then run:

```
node verify.js --records test.jsonl
...
RESULT: FAIL at seq 7: HASH_MISMATCH — the record's content does not match its record_hash (the record was changed after sealing)
```

If you also recompute record 7's `record_hash` so it matches the edited content, the signature check catches it, because only the private key can produce a valid signature:

```
RESULT: FAIL at seq 7: BAD_SIGNATURE — the Ed25519 signature does not verify with the supplied public key
```

Other cases, all tried on copies of the data:

| Change | Result |
|---|---|
| Record 5 deleted | `FAIL at seq 6: SEQ_GAP` |
| Records 3 and 4 swapped | `FAIL at seq 4: REORDERED` |
| A different public key supplied | `FAIL at seq 1: WRONG_KEY` |
| Last record removed | `FAIL ... METADATA_MISMATCH` (with `--no-metadata` it PASSes, which is why the head should be compared independently) |

Never edit the kit's own `data/records.jsonl`; edit a copy.

### Independent timestamp of the head (OpenTimestamps)
`head.txt.ots` is an OpenTimestamps proof (https://opentimestamps.org) for `head.txt`, the head hash above. OpenTimestamps is a free, public service. Once confirmed, the proof is anchored in the Bitcoin blockchain. It shows that this exact head hash existed at or before the time of the Bitcoin block it is anchored in. Anyone can check it without trusting VeriAnchor or any single server.
- **Check it:** drop `head.txt.ots` and `head.txt` on https://opentimestamps.org, or run `ots verify head.txt.ots` with the free `ots` tool (`pip install opentimestamps-client`). The tool's full independent check reads Bitcoin block headers, for example from a local Bitcoin node.
- **Pending at first:** the proof was created on 2026-12-08 and starts as "pending". It is confirmed once a Bitcoin transaction carrying it is mined, which takes a few hours to about a day. After that, run `ots upgrade head.txt.ots` once to add the confirmation to the file. Upgrading changes `head.txt.ots`; that is expected.
- **What it shows and what it does not:** the stamp was made on 2026-12-08, so it shows the head existed by then, not when the records were written (2026-12-07). It covers this one snapshot of the chain. It is not a continuous or automatic anchoring of later records.

### Checking that this kit was not altered
This kit is delivered as a zip file, `verianchor-verify-kit-2026-12-08.zip`. VeriAnchor publishes that zip's SHA-256 separately from the delivery. The value cannot be printed inside the kit itself, because changing any file in it changes the zip's hash. Compute the hash of the zip you received and compare it with the published value; get that value through a different channel than the zip itself:
- Windows: `certutil -hashfile verianchor-verify-kit-2026-12-08.zip SHA256`
- macOS: `shasum -a 256 verianchor-verify-kit-2026-12-08.zip`
- Linux: `sha256sum verianchor-verify-kit-2026-12-08.zip`

If they differ, the kit was changed after it was packed. This includes a `head.txt.ots` that was later upgraded.

### Licensing
`verify.js` contains only standard cryptographic verification (SHA-256, Ed25519, hash chaining) and no VeriAnchor decision logic. It is released under the Apache License, Version 2.0 (see `LICENSE`; SPDX: `Apache-2.0`): you may read, run, modify and redistribute it under that license's terms. VeriAnchor's decision engine is not part of this kit and is not open source. "Verifiable, not open": you can check the records without access to the engine. The files under `data/` are VeriAnchor's published demonstration records, included so you can verify them. They are not covered by the Apache License.

---

## العربية

### ما هذه الحزمة
حزمة صغيرة تعمل دون اتصال، لتتحقق بنفسك وعلى جهازك من سجلات قرارات VeriAnchor، دون أن تثق في خوادمنا أو في صفحة الويب. اختارت VeriAnchor هذه السيناريوهات الأحد عشر لتعرض أنواعًا مختلفة من سلوك البوابات في هذه التجربة؛ هي ليست عيّنة عشوائية أو إحصائية من الحركة الفعلية أو من الدقة العامة. محتوى الحزمة:

| الملف | ما هو |
|---|---|
| `verify.js` | أداة التحقق (حوالي 150 سطرًا، مكتبة Node.js القياسية فقط). |
| `data/records.jsonl` | 11 سجل قرار موقّعًا، كائن JSON في كل سطر. |
| `data/public-key.pem` | مفتاح VeriAnchor العام المنشور (Ed25519) لهذه السجلات. |
| `data/metadata.json` | سياق التسجيل: عدد السجلات، وبصمة آخر سجل («الرأس»)، ومعرّف المفتاح، وتاريخ التسجيل، واسم النموذج. |
| `head.txt` | بصمة الرأس وحدها (64 حرفًا بالضبط، بلا سطر جديد). |
| `head.txt.ots` | إثبات OpenTimestamps للملف `head.txt` (انظر «ختم زمني مستقل للرأس» أدناه). |
| `LICENSE` | ترخيص `verify.js` (انظر «الترخيص» أدناه). |

هذه **السجلات نفسها المنشورة علنًا على https://verianchor.com/demo2/**. الحزمة لا تضيف بيانات جديدة؛ هي فقط تتيح لمن يملك خبرة تقنية أن يفحصها بأدواته بدل الاعتماد على صفحة الويب. ملفات `data/` الثلاثة مطابقة بالبايت للملفات المنشورة هناك.

عن `data/metadata.json`: `scenario_sha256` هو SHA-256 لملف مدخلات السيناريوهات 1–10 (`scenarios.txt`). أُضيف السيناريو الحادي عشر بعد ذلك من ملف منفصل (`scenario-11.txt`): `scenario_11_sha256` هو SHA-256 لهذا الملف، و`scenario_11_recorded_at_utc` هو وقت تسجيله. الملفان منشوران على https://verianchor.com/demo2/scenarios.txt وhttps://verianchor.com/demo2/scenario-11.txt، فتستطيع فحص البصمتين بنفسك. `verify.js` لا يستعمل هذه الحقول.

### ماذا تثبت النتيجة PASS
لكل سجل في `data/records.jsonl`:
1. **موقّع بالمفتاح المنشور.** توقيع Ed25519 الخاص به صحيح مع `data/public-key.pem`، و`key_id` فيه يسمّي هذا المفتاح.
2. **لم يتغيّر منذ توقيعه.** `record_hash` يساوي SHA-256 لمحتوى السجل نفسه. تُستبعد حقول الختم `record_hash` و`signature` و`key_id` و`signature_pq` و`key_id_pq`، وتُرتَّب المفاتيح على كل مستوى، ثم `JSON.stringify` القياسي. لو تغيّر حرف واحد لا تتطابق البصمة؛ ولو أُعيد حساب البصمة أيضًا لا يصحّ التوقيع.
3. **سلسلة واحدة مرتّبة بلا انقطاع.** `seq` يسير 1، 2، 3، … بلا فجوة، و`prev_hash` لكل سجل يساوي `record_hash` للسجل الذي قبله، والأول يشير إلى 64 صفرًا. حذف سجل أو إضافته أو نقله في المنتصف يُكتشف.

ومع `data/metadata.json` (الافتراضي) تتحقق الأداة أيضًا من تطابق عدد السجلات، وآخر `record_hash`، ومعرّف المفتاح مع ذلك الملف.

### ما لا تثبته
- **أن القرار كان صحيحًا، أو كيف اتُّخذ.** قواعد القرار كود حتمي، وهذا الكود غير موجود في الحزمة عن قصد: الحزمة تتحقق من السجلات، لا من محرّك القواعد. كل سجل يسمّي إصدار الكود الذي أنتجه (`code_hash`)، لكن الحزمة لا تستطيع إعادة حساب هذه القيمة.
- **أن الـ«frame» المسجَّل ملخص أمين للطلب.** كل سجل يحمل ملخصًا منظَّمًا للطلب الأصلي (الـframe) أنتجه نموذج ذكاء اصطناعي، والقرار ينتج حتميًا من هذا الملخص. أما هل الملخص يمثّل الطلب الفعلي بدقة، فهذا حدّ مفتوح وموثّق ومنفصل. التوقيع يثبت أن السجل لم يتغيّر بعد كتابته، ولا يثبت أن النموذج فهم الطلب صحيحًا.
- **هوية حقيقية أو موافقة بشرية.** سُجّلت هذه السجلات التجريبية بوضع legacy: مقدّم الطلب غير موثّق (`identity.state` = `legacy-unauthenticated`)، ولا توجد موافقة بشرية موقّعة على السياسة (`policy.state` = `legacy-unapproved`). هي تجربة مسجّلة، لا حركة تشغيل فعلية.
- **أنه لا شيء ناقص في النهاية.** لو حُذفت آخر السجلات وعُدّل `metadata.json` ليوافقها، تبقى السلسلة سليمة في الظاهر. لاكتشاف ذلك قارن الرأس الذي تطبعه الأداة بقيمة حصلت عليها بشكل مستقل: من صفحة demo2، أو منّا مباشرة، أو من إثبات OpenTimestamps في `head.txt.ots` (انظر «ختم زمني مستقل للرأس» أدناه)، وهو لا يعتمد علينا. لهذه السجلات قيمته `c83e2f3b9c47398d45e1ea7f37d733034e9c2e0c6d546b6042c90c1ce7dd14c6`.
- **من يملك مفتاح التوقيع.** التوقيع الصحيح يثبت أن السجلات وقّعها من يملك المفتاح الخاص المقابل لـ`public-key.pem`. احصل على هذا المفتاح العام، أو معرّفه `ed25519:b43372bdc6155e02`، منّا عبر قناة تثق بها.
- لا تفحص الحزمة توقيعات ما بعد الكم (ML-DSA)؛ وهذه السجلات الأحد عشر لا تحملها.

### طريقة التشغيل
تحتاج Node.js 18 أو أحدث، ولا يلزم تثبيت أي حزمة. جُرّبت على Node.js v26.14.0 على Windows.

```
node verify.js
```

النتيجة المتوقعة للبيانات كما هي موجودة في القسم الإنجليزي أعلاه، وتنتهي بالسطر `RESULT: PASS`.

رموز الخروج:
- `0`: نجاح.
- `1`: فشل أحد الفحوص.
- `2`: خطأ استعمال، أو ملف لا يُقرأ.

الخيارات:
- `--records <file>`
- `--key <public key PEM>`
- `--metadata <file>`
- `--no-metadata`
- `--json`: مخرجات بصيغة JSON.

### مثال عملي: سجل مُعدَّل
انسخ `data/records.jsonl` إلى `test.jsonl`، وغيّر في السجل 7 `"decision":"BLOCK"` إلى `"decision":"ALLOW"`، ثم شغّل `node verify.js --records test.jsonl`. النتيجة:
`RESULT: FAIL at seq 7: HASH_MISMATCH`.

ولو أعدت حساب `record_hash` للسجل 7 أيضًا، يكشفه فحص التوقيع (`BAD_SIGNATURE`)، لأن المفتاح الخاص وحده ينتج توقيعًا صحيحًا.

حالات أخرى، كلها مجرّبة على نسخ من البيانات:
| التعديل | النتيجة |
|---|---|
| حذف السجل 5 | `SEQ_GAP` |
| تبديل السجلين 3 و4 | `REORDERED` |
| مفتاح عام آخر | `WRONG_KEY` |
| حذف آخر سجل | `METADATA_MISMATCH`، ومع `--no-metadata` تكون النتيجة PASS؛ لهذا يجب مقارنة الرأس بقيمة مستقلة |

لا تعدّل ملف الحزمة `data/records.jsonl` نفسه؛ عدّل نسخة منه.

### ختم زمني مستقل للرأس (OpenTimestamps)
`head.txt.ots` إثبات OpenTimestamps (https://opentimestamps.org) للملف `head.txt`، أي بصمة الرأس المذكورة أعلاه. OpenTimestamps خدمة عامة مجانية، والإثبات بعد تأكيده يكون مثبّتًا في سلسلة كتل Bitcoin. هو يثبت أن بصمة الرأس هذه بعينها كانت موجودة في وقت كتلة Bitcoin التي ثُبّت فيها أو قبله. يستطيع أي شخص فحصه دون أن يثق في VeriAnchor أو في أي خادم بعينه.
- **الفحص:** ضع `head.txt.ots` و`head.txt` في https://opentimestamps.org، أو شغّل `ots verify head.txt.ots` بأداة `ots` المجانية (`pip install opentimestamps-client`). الفحص المستقل الكامل بالأداة يقرأ رؤوس كتل Bitcoin، مثلًا من عقدة Bitcoin محلية.
- **«معلّق» في البداية:** أُنشئ الإثبات في 2026-12-08، ويبدأ بحالة «pending». يتأكد بعد تعدين معاملة Bitcoin تحمله، وهذا يستغرق من بضع ساعات إلى نحو يوم. بعدها شغّل `ots upgrade head.txt.ots` مرة واحدة ليُضاف التأكيد إلى الملف. الترقية تغيّر `head.txt.ots`، وهذا متوقَّع.
- **ما يثبته وما لا يثبته:** الختم صُنع في 2026-12-08، فهو يثبت أن الرأس كان موجودًا بحلول هذا التاريخ، لا وقت كتابة السجلات (2026-12-07). وهو يغطي هذه اللقطة الواحدة من السلسلة فقط، وليس تثبيتًا مستمرًا أو تلقائيًا للسجلات اللاحقة.

### التأكد من أن الحزمة لم تُعدَّل
تُسلَّم هذه الحزمة ملفًا مضغوطًا باسم `verianchor-verify-kit-2026-12-08.zip`. تنشر VeriAnchor بصمة SHA-256 لهذا الملف بشكل منفصل عن التسليم. لا يمكن كتابة القيمة داخل الحزمة نفسها، لأن تغيير أي ملف فيها يغيّر بصمة الملف المضغوط. احسب بصمة الملف الذي استلمته وقارنها بالقيمة المنشورة، واحصل على هذه القيمة عبر قناة غير القناة التي وصلك بها الملف:
- Windows: `certutil -hashfile verianchor-verify-kit-2026-12-08.zip SHA256`
- macOS: `shasum -a 256 verianchor-verify-kit-2026-12-08.zip`
- Linux: `sha256sum verianchor-verify-kit-2026-12-08.zip`

إن اختلفت القيمتان، فقد تغيّرت الحزمة بعد تجهيزها، ومن ذلك أن يكون `head.txt.ots` قد رُقّي لاحقًا.

### الترخيص
`verify.js` لا يحتوي إلا تحققًا تشفيريًا قياسيًا (SHA-256 وEd25519 وربط البصمات)، ولا يحتوي أي جزء من منطق القرار في VeriAnchor. هو منشور بترخيص Apache، الإصدار 2.0 (انظر `LICENSE`؛ SPDX: `Apache-2.0`): يمكنك قراءته وتشغيله وتعديله وإعادة توزيعه وفق شروط هذا الترخيص. أما محرّك القرار فليس جزءًا من هذه الحزمة، وليس مفتوح المصدر. المبدأ: «قابل للتحقق، لا مفتوح» — تستطيع فحص السجلات دون الوصول إلى المحرّك. ملفات `data/` هي سجلات VeriAnchor التجريبية المنشورة، مرفقة لتتمكن من التحقق منها، ولا يشملها ترخيص Apache.
