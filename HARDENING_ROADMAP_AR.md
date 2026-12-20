# خارطة طريق Himayati Hardening الموحدة

**تاريخ التوحيد:** 2026-12-20  
**الفرع:** `hardening`  
**النسخة المرجعية:** V6.1 / Commit `790042fcd4fa39af2c94375c2d14f926e8804073`

## القرار المعماري

نحافظ على V6.1 كما هي، ونطور نظاماً متعدد الطبقات على فرع منفصل. لا يعني وجود ملفات مستقلة أو نجاح CI أن المراقبة تعمل داخل Roblox. لا تدخل أي طبقة إلى Runtime قبل Adapter موثوق، واختبار توافق، وقرار دمج موثق.

المسار المستهدف هو C بشرط إثبات جدوى URL Filter على الجهاز والتوقيع أولاً. URL Filter ليست فاحص Body أو DLP، ولا تغطي تلقائياً بروتوكولات غير HTTP/HTTPS أو تطبيقات لا تستخدم WebKit/URLSession. لذلك ستبقى طبقة URL Filter اختيارية ومحدودة المجال، وتبقى طبقات فحص المحتوى وLua مستقلة.

## نقطة البداية المحفوظة

- فرع النسخة المستقرة: `stable/v6.1-build-13`.
- فرع Hardening: `hardening`.
- تقرير بصمات النسخة: `V6_1_BASELINE_MANIFEST_AR.md`.
- دراسة Apple URL Filter: `PHASE0_APPLE_URL_FILTER_FEASIBILITY_AR.md`.
- تقرير التشغيل الأساسي وقيوده: `PHASE0_BASELINE_AR.md` و`V6_AUDIT_AR.md`.

## حالة مراحل الخطة الحالية

| المرحلة | الحالة | ما هو موجود فعلاً | ما ينقص قبل اعتبارها مكتملة |
|---|---|---|---|
| 0. خط الأساس والجدوى | مكتملة جزئياً | V6.1 محفوظة بفرع وبصمات؛ اختبار 10 دقائق موثق؛ دراسة URL Filter؛ Ruleset حماية main نشط ومتحقق | إثبات entitlement في provisioning profile واختبار توقيع/تثبيت عينة Apple على iPhone وتقييم تغطية Roblox |
| 1. محرك السياسات | نموذج موحد مستقل مع فصل مصدرية المؤشرات ومصنف Webhook محدود | `HimayatiDecisionEngine` يستدعي السياسة العامة وRoute دقيقاً؛ confirmed flags حسب Header/Query/Body؛ مصنف Discord/Slack/Telegram؛ 107 C checks ناجحة | production route table مراجعة، توسيع كشف Webhook بأدلة واختبارات سلبية، تحديد تفصيلي لمصدر uncertainty، واختبار التوافق قبل Runtime؛ لا تكامل حي بعد |
| 2. ثقة نطاقات Roblox | مصنف مستقل موجود | مطابقة مضيفين دقيقة وقائمة موثقة من دليل Roblox، وفصل Arkose كطرف ثالث | جرد endpoints حقيقي، وتطبيع IDN/IP/ports في Adapter، واختبارات تأثير على وظائف اللعبة |
| 3. تغطية الشبكة | جزئية | نقاط V6.1 الحالية، Shadow Redirect model، وإعادة تقييم newRequest على مستوى C | لا تغطية لكل background URLSession أو Network.framework/CFNetwork أو raw sockets/WebSocket/WebRTC/QUIC؛ لا Hooks جديدة قبل اختبار تطبيق تجريبي |
| 4. تحليل محتوى الطلب | جزئي | Inspector لأسماء Headers وQuery وJSON وForm، ومؤشرات محدودة داخل Body، وFoundation Bridge تجريبية | فك ترميز آمن ومحدود، Base64 حيث يكون له مبرر، multipart/compressed/binary parsers، وربط Runtime حقيقي؛ لا فحص لقيم الترويسات |
| 5. محرك Luau | جزئي/مبدئي | ماسح نصي Regex لـLua، فك URL/Base64/Hex محدود، تتبع بعض روابط التحميل الحرفية دون تنفيذ | Parser Luau AST مثبت الإصدار، تحليل تدفق البيانات، taint analysis، وتمييز unresolved/encrypted payloads |
| 6. لوحة التحكم | مبدئي | لوحة V6.1 الحالية تعرض بعض الحالات والعدادات | مركز مراقبة موحد، سجل أحداث منقح، فلاتر وتقارير وتصدير؛ لا نعرض أعداد الطلبات كعدد هجمات |
| 7. تحديث القواعد | لم يبدأ | قواعد ثابتة مضمنة في نماذج الاختبار | ملف Versioned rules، توقيع رقمي، تحقق/rollback، حماية من downgrade، وعدم تنفيذ كود بعيد |
| 8. الاختبارات الأمنية والجهاز | جزئي | 357 اختبار Python + 107 C DecisionEngine checks على Linux، و31 assertion Foundation على macOS؛ جميعها ناجحة على Commit `15b508a` | مصفوفة أوسع تشمل Base64/encoded payloads وRedirect وmultipart وحالات عدم الفحص، وقياس أداء/ذاكرة، iOS Simulator ثم جهاز فعلي بحساب ثانوي |
| 9. الإصدار النهائي | لم يبدأ | Manifest وبصمات ونسخة رجوع | بوابات أمن/توافق/توقيع وأداء وجهاز ناجحة، تقرير فجوات، وبناء قابل للتحقق |

**تنبيه ترقيم:** المراحل المسماة Phase 4–9 في تقارير التطوير السابقة كانت مراحل هندسية داخلية لبناء Endpoint/Shadow/Redirect/Inspector/Adapter/Foundation. جرى هنا إعادة تصنيفها حسب خارطة الطريق الجديدة أعلاه؛ لا يعني تشابه الرقم أن المرحلة المقابلة في الخطة الجديدة مكتملة.

## الموجود في فرع Hardening

### محرك السياسة والنطاق
- `HimayatiPolicy.c/.h`
- `HimayatiDecisionEngine.c/.h`
- `HimayatiHostPolicy.c/.h`
- `HimayatiEndpointPolicy.c/.h`

### شبكة وShadow
- `HimayatiShadowPolicy.c/.h`
- `HimayatiRedirectPolicy.c/.h`

### المحتوى وFoundation
- `HimayatiRequestInspector.c/.h`
- `HimayatiRequestAdapter.c/.h`
- `HimayatiFoundationBridge.m/.h`

### الفحص النصي
- `tools/scan_lua.py`
- `tools/audit_lua_chain.py`

### الاختبارات
- `tests/` بما فيها اختبارات محرك السياسة، DecisionEngine، النطاق، endpoint، Shadow، Redirect، inspector، adapter، Foundation وLua.
- اختبار صلاحية URL Filter entitlement التجريبي: `tests/test_url_filter_entitlement.py`.

## بوابات التنفيذ الإلزامية

1. لا تعديل على V6.1 reference.
2. لا دمج PR متسلسل على حدة؛ المراجعة الموحدة تتم من فرع Hardening.
3. CI Linux كامل + CI macOS/Foundation يجب أن ينجحا.
4. لا إضافة Hooks إلى `Tweak.xm` قبل نموذج تطبيق تجريبي يثبت عدم التعطل.
5. لا اعتبار URL Filter فعالاً قبل رؤية entitlement فعلي في provisioning profile وتوقيع وتثبيت عينة.
6. لا تخزين Raw URL/headers/body/cookies/tokens أو طباعتها.
7. لا اعتبار UNKNOWN أو UNRESOLVED نتيجة آمنة.
8. لا إصدار Dylib قبل Simulator ثم جهاز فعلي بحساب ثانوي ومصفوفة اختبار موثقة.

## العوائق الحالية

- GitHub Ruleset `Himayati-main-protection` (ID `30023815`) أصبح Active ويستهدف `refs/heads/main` مع PR وفحوص `policy-tests` و`foundation-bridge` الإلزامية؛ تحقق منه موثق في `PHASE0_REVALIDATION_AR.md`.
- لا يوجد إثبات حالي أن Apple Personal Team يمنح `url-filter-provider`. أضفنا أداة محلية تفحص provisioning profile دون كشف بياناته: `tools/check_url_filter_entitlement.py`.
- لم يُختبر iOS Simulator أو Roblox Runtime لهذا الفرع.
- لا توجد قواعد Roblox production endpoints موثقة/مصرح بها حتى الآن.
- لم يتم بناء Dylib من Hardening، ولم يتغير `Tweak.xm` أو `Makefile`.

## الحالة النهائية

Hardening أصبح فرع التطوير الموحد ومرجع الأعمال القادمة. هذا لا يحوّل النماذج إلى حماية حية؛ النسخة المرجعية V6.1 فقط هي النسخة التي أبلغ المستخدم عن اختبارها على الجهاز.


## تحقق فرع Hardening الموحد

- GitHub Actions policy tests run #11 (`50577596986`) نجح: **318/318 اختباراً** (`Ran 318 tests ... OK`).
- GitHub Actions Foundation bridge run #2 (`50577599636`) نجح: **31 assertions، 0 failures** على macOS 26.
- هذا نجاح CI على Linux/macOS runner؛ ليس اختبار iOS Simulator أو iPhone.
- `Tweak.xm` و`Makefile` في Hardening ما زالا مطابقين لبصمات V6.1.
- `main` محمي عبر Ruleset نشط؛ URL Filter entitlement غير مثبت، لذلك PR الموحد سيبقى Draft.


## تحديث مصفوفة Canary — 2026-12-20

- أضيفت 10 حالات Canary اصطناعية إلى `tests/test_request_adapter.py`.
- نتائج GitHub Actions على رأس Hardening `648d63c1e3da24302cd7d6345abbad18c7760b9e`: Policy **328/328**، Foundation **31/31**.
- الاختبارات تثبت كشف مؤشرات محددة عبر Header names وQuery وJSON/Form، لكنها تكشف أيضاً أن Shadow يمرر الطلبات العادية ولا ينفذ BLOCK.
- لا تعني النتيجة اختبار حركة Roblox الفعلية أو منع التسريب على iPhone.
- أُنشئ تقرير `CANARY_EXFILTRATION_MATRIX_AR.md` لتوثيق النتائج والفجوة.

## تحديث حماية main — 2026-12-20

GitHub Ruleset `Himayati-main-protection` (ID `30023815`) تم التحقق من تفاصيله عبر API: Active، يستهدف `refs/heads/main`، يطلب Pull Request وفحصي `policy-tests` و`foundation-bridge`، يفرض تحديث الفرع، ويمنع الحذف وnon-fast-forward. الموافقات المطلوبة صفر لتفادي self-review deadlock، وقائمة Bypass فارغة.


## تنفيذ منسّق القرار الموحد — 2026-12-20

أُضيفت طبقة `HimayatiDecisionEngine` مستقلة. تستدعي `HGPolicyEvaluate` أولاً، ثم تفرض إذن Endpoint الدقيق، وتُخرج Decision/Risk/Reason/Action منفصلة.

- `SHADOW`: يعرض القرار المتوقع لكنه يمرر الطلبات الاعتيادية؛ Panic/Quarantine فقط تبقى حظراً طارئاً.
- `BALANCED`: يحظر بيانات اعتماد مؤكدة غير مصرح بها، ويمنع الكتابة غير المصرح بها؛ الحالات الناقصة تبقى REVIEW؛ الوجهة الخارجية غير الحساسة قد تحصل WARN.
- `STRICT`: لا يسمح إلا بـRoute دقيق ومصرح به، ويحظر كل REVIEW/WARN.

نتائج CI على Commit الاختبار `7de8e733c4706895d653dc1ecb22f2d25eb9946f`:
- Policy [50582350005](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50582350005): 328 اختبار Python + 79 C checks.
- Foundation [50582349984](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50582349984): 31 assertions، 0 failures.

التفاصيل والحدود في `DECISION_ENGINE_CONTRACT_AR.md`. النموذج غير مربوط بـ`Tweak.xm` ولا يراقب Roblox فعلياً. لا توجد production routes، ولا ربط Webhook حقيقي، ولا فصل flags المؤكدة حسب المصدر عند الفحص الجزئي. STRICT قد يمنع معظم حركة اللعبة ما لم توجد route table حقيقية، لذلك لا يتم تفعيله في Dylib.

لم يتغير `Tweak.xm` أو `Makefile` ولم تُبنَ Dylib جديدة.


## آخر تحقق على Commit المصحح — 2026-12-20

رأس Hardening: `970efe8d11d2ec1ec43aa00184c57b622a8f4274`.
- Policy: **328 Python tests + 79 C checks**، نجاح.
- Foundation: **31 assertions، 0 failures**.
- التعديل المصحح يجعل global metadata لمدخل غير صالح `REVIEW/INVALID_INPUT` ولا يسمح بقيمة enum افتراضية ALLOW.
- Policy [50582350005](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50582350005) · Foundation [50582349984](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50582349984).

لا يعني هذا نجاح iOS/Roblox runtime أو جاهزية الدمج.


## تحديث فصل ثقة مصادر البيانات — 2026-12-20

- تم تعديل Inspector وAdapter وEndpoint حتى لا يؤدي نقص Body إلى مسح Header/Query المؤكد.
- المؤشرات المؤكدة الآن موزعة في header_data_flags وquery_data_flags وbody_data_flags.
- uncertain_data_flags منفصلة، لكنها ما تزال union تحفظياً ولا تحدد كل بايت/حقل مفقود.
- Route authorization للمؤشرات المؤكدة يحدث قبل مراجعة مصدر غير مكتمل.
- نتائج CI على رأس 6aac605da6ce96ed1b1d6d92fca23ba837810c573: Policy **337 Python + 94 C checks**، Foundation **31/31**.
- هذا لا يعني تكاملاً في Runtime أو اختبار Roblox على iPhone. V6.1 ما زالت untouched.


## تحديث Known Webhook — 2026-12-20

- لم تعد قيمة known_webhook ثابتة صفراً: DecisionEngine يستدعي مصنفاً محلياً يراجع host + method + path.
- المصنف يتعرف على ثلاثة signatures محددة: Discord execute webhook، Slack incoming webhook، وTelegram Bot API send methods.
- نتائج المصنف هي Enum فقط، ولا تحفظ أو تكشف Token.
- BALANCED/STRICT ينتجان BLOCK لهذه الأنماط؛ SHADOW يسجل التوقع ويمرر الطلب الاعتيادي.
- لا يمثل ذلك كشفاً شاملاً لخدمات Webhook أو مسارات الشبكة؛ لا Runtime integration ولا iPhone/Roblox validation.
- CI على Commit 15b508a499d844d49321f25b45acbdff5f3fddc9: Policy 357 Python + 107 C checks؛ Foundation 31/31.


## Opaque encoded JSON Canary — 2026-12-20

- أُغلقت حالة JSON string ذات شكل Base64/JWT كانت تُعتبر مكتملة بلا فحص المحتوى الداخلي.
- Inspector لا يفك الحمولة ولا يحتفظ بها؛ يضع Credentials/Personal Identifiers ضمن uncertainty ويعيد opaque-encoded-value.
- BALANCED يراجع، STRICT يحظر، وSHADOW يستمر بتمرير الطلبات العادية.
- أضفنا اختبارات root/nested Base64 وJWT ونص بشري طويل لمنع false positives.
- آخر رأس: 1aedb8b33ac599295b92ad0699dc779893774515.
- Policy: **408 Python + 119 C checks**، Foundation: **31/31**، كلها ناجحة.
- هذا لا يحلل gzip/multipart/protobuf ولا يثبت تغطية Roblox runtime؛ جدول Production ما زال فارغاً، وV6.1 لم تتغير.


## Typed unsupported-body canaries — 2026-12-20

أُضيفت تصنيفات مستقلة لأجسام لا يملك Inspector محللات لها حالياً:

| Body kind | Inspector reason | BALANCED | STRICT |
|---|---|---|---|
| MULTIPART | unsupported-multipart | REVIEW / PASS_THROUGH | BLOCK |
| COMPRESSED (مثل gzip) | unsupported-content-encoding | REVIEW / PASS_THROUGH | BLOCK |
| BINARY | unsupported-binary-format | REVIEW / PASS_THROUGH | BLOCK |

التغيير لا يحاول تحليل هذه الأجسام أو فك ضغطها. كما أن فاحص Gzip لم يعد يبحث عن علامات نصية داخل البايتات المضغوطة، لأن نتيجة هذا البحث ليست دليلاً صالحاً على محتوى الحمولة.

التصنيفات هي قيم Enum يمررها المستدعي بعد معرفة نوع الجسم من بيانات وصفية محللة. لا يقرأ هذا الـInspector قيم Content-Type أو Content-Encoding، ولا يحتفظ بها. **لم يُنفذ بعد ربط هذا التصنيف داخل Foundation/Objective-C bridge أو Tweak runtime**؛ لذلك لا يجوز اعتبار هذا اكتشافاً تلقائياً لأنواع الأجسام في Roblox حالياً. الجسم غير المعروف يظل UNSUPPORTED_BODY_KIND ويُراجع، لا يُسمح به باعتباره آمناً.

اختبارات CI على الكود:
- Policy [50587775477](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50587775477): **412 Python tests + 144 C DecisionEngine checks passed**؛ production route gate = **0 routes**.
- Foundation [50587775467](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50587775467): **31 assertions, 0 failures**.

المراجع المعيارية:
- RFC 9110 يعرّف Content-Encoding كطبقة تحويل للتمثيل، مثل gzip: https://www.rfc-editor.org/rfc/rfc9110.html#section-8.4
- RFC 7578 يعرّف multipart/form-data كأجزاء تفصلها boundary: https://www.rfc-editor.org/rfc/rfc7578.html#section-4

الاختبارات وحدوية/ترجمية على GitHub runners فقط. لا تثبت فك الضغط أو تحليل multipart أو اعتراض طلبات Roblox على iPhone.

## تحديث تصنيف MIME وContent-Encoding — 2026-12-20

حدّثنا `HGBodyKindForRequest` داخل Foundation bridge ليقرأ قيم `Content-Type` و`Content-Encoding` مؤقتاً لغرض التصنيف فقط:

| Metadata من NSURLRequest | Body kind | النتيجة |
|---|---|---|
| `multipart/*` | MULTIPART | unsupported-multipart |
| أي Content-Encoding غير فارغ وغير identity، بما فيه gzip أو encoding مجهول | COMPRESSED | unsupported-content-encoding |
| application/octet-stream / protobuf / CBOR / MessagePack / image / audio / video | BINARY | unsupported-binary-format |
| application/json أو +json | JSON | محلل JSON الحالي |
| application/x-www-form-urlencoded | FORM_URLENCODED | محلل Form الحالي |
| نوع آخر غير معروف | OTHER | unsupported-body-kind |
| HTTPBodyStream | OTHER + streamed flag | streamed-body، دون فتح Stream |

لا يتم حفظ أو تمرير قيمة Content-Type أو Content-Encoding إلى C Inspector أو نتيجة القرار، ولا يتم حفظ multipart boundary. لا توجد إزالة ضغط أو محلل Multipart حتى الآن. `identity` يُعامل كعدم وجود تحويل كي لا يسبب رفضاً زائفاً؛ وهو قيمة محجوزة وفق HTTP semantics ولا ينبغي إرسالها كـContent-Encoding.

### اختبارات الجسر

أضيفت حالات Foundation على macOS:
- multipart/form-data مع boundary.
- gzip فوق JSON.
- Content-Encoding مجهول.
- identity لا يفسد تحليل JSON.
- application/octet-stream يصنف Binary.
- media type مجهول يبقى generic unsupported.

نتائج CI على الرأس b0c2045fde8072ae2176ab349914e8942ac0375b:
- Policy [50587972525](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50587972525): **412 Python tests + 144 unified C DecisionEngine checks**، نجاح؛ جدول Production = 0 routes.
- Foundation [50587972544](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50587972544): **44 assertions، 0 failures**.

### حدود الثقة

هذا اختبار Foundation helper على macOS، وليس Hookاً حياً. الجسر نفسه لا يزال غير مربوط بـTweak.xm أو Roblox runtime؛ ولم نثبت بعد أن كل طلبات Roblox تمر عبر URLRequest/Foundation helper. كما لا يثبت الاختبار فك gzip أو تحليل multipart، بل يثبت فقط أن هذه الأنواع لا تُعامل كـJSON/Form مفحوصة ولا تحصل على ALLOW.
