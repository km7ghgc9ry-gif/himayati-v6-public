# مصفوفة اختبارات Canary لتسريب البيانات

**التاريخ:** 2026-12-20  
**الفرع:** `hardening`  
**Commit آخر اختبار Canary وDecisionEngine:** `7de8e733c4706895d653dc1ecb22f2d25eb9946f`

## هدف الاختبار

تغذية مكونات الفحص بقيم Canary اصطناعية بالكامل، والتأكد من أن Inspector يميز مصادر الاعتماد، وأن Adapter يمرر flags إلى سياسة Endpoint، وأن Shadow لا يخزن النصوص الحساسة في نتيجة القرار.

هذه ليست حركة شبكة حقيقية، ولا تتصل بحساب Roblox، ولا تستخدم Cookies أو Tokens حقيقية.

## النتيجة المعمارية المهمة

المسار المركب الذي تختبره هذه المصفوفة هو:

`RequestInspector → RequestAdapter → EndpointPolicy → ShadowPolicy`

مسار Adapter/Endpoint/Shadow بمفرده لا يستدعي `HimayatiPolicy`. أُضيف لاحقاً منسّق `HimayatiDecisionEngine` الذي يستدعي التقييم العام ثم يفرض صلاحية Route الدقيق.

**Shadow ليس وضع منع عامّاً:** كل الطلبات العادية تمر كما هي (`PASS_THROUGH`). قد يعرض المحرك `REVIEW` أو `WOULD_BLOCK`، لكن هذا لا يمنع الطلب. الحظر الفعلي في Shadow محصور في قفل الطوارئ والحجر الصريح.

## الحالات المضافة

| الحالة | المؤشر المتوقع | قرار Shadow | التنفيذ |
|---|---|---|---|
| اسم Header هو Cookie | Credentials + Sensitive Header | REVIEW | PASS_THROUGH |
| Token داخل Query | Credentials + Sensitive Query | REVIEW | PASS_THROUGH |
| Token داخل JSON | Credentials | REVIEW | PASS_THROUGH |
| Password داخل Form | Credentials | REVIEW | PASS_THROUGH |
| Token إلى collector.example | Credentials + مضيف خارجي | REVIEW | PASS_THROUGH |
| Token على Route أول طرف غير مصرّح | Data Not Authorized | REVIEW | PASS_THROUGH |
| Body Stream | Inspection incomplete | REVIEW | PASS_THROUGH |
| Body ثنائي غير مدعوم | Inspection incomplete | REVIEW | PASS_THROUGH |
| JSON string يحتوي Base64/JWT بشكل واضح | Opaque encoded value / uncertain flags | REVIEW | PASS_THROUGH؛ STRICT يحظر |
| Canary مع Panic Lock | Emergency policy | BLOCK | BLOCK_EMERGENCY |
| Canary مع Quarantine | Emergency policy | BLOCK | BLOCK_EMERGENCY |

## نتائج CI

- Policy workflow run [50582350005](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50582350005): **328 Python tests + 77 unified decision-engine checks, all passed**.
- Foundation workflow run [50582349984](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50582349984): **31 assertions, 0 failures**.

## ما تثبته وما لا تثبته

تثبت الاختبارات:
- اكتشاف أسماء Header المحددة؛ لا تُمرر قيم Headers.
- اكتشاف مفاتيح Query وJSON وForm المحددة ضمن حدود المحلل الحالي.
- تصنيف البيانات المكتشفة إلى flags دون إرجاع قيمها في نتيجة Adapter.
- عدم اعتبار Stream أو تنسيق Body غير مدعوم محتوى آمناً.
- أولوية Panic Lock وQuarantine على التقييم الاعتيادي.

لا تثبت:
- اعتراض كل اتصالات Roblox أو أي مسار شبكة فعلي.
- منع طلبات الشبكة العادية في Shadow.
- اكتشاف كل صيغ Base64 أو التعمية أو التشفير أو protobuf/multipart/compressed bodies.
- تحليل WebSocket/WebRTC/QUIC أو raw sockets.
- خلو المحلل من false negatives.
- تشغيل هذه النماذج داخل Dylib أو Roblox على iPhone.

## الفجوة المطلوب حلها في المرحلة الأولى

هناك اختلاف بين `HimayatiPolicy` و`EndpointPolicy/ShadowPolicy`:
- `HimayatiPolicy` يستطيع إصدار `BLOCK` لبعض مؤشرات الاعتماد إلى وجهة خارجية.
- مسار Adapter الحالي يرد `REVIEW` على المضيف الخارجي أو البيانات غير المصرح بها، ثم يمرر الطلب بسبب وضع Shadow.

لذلك لا يجوز القول إن Himayati حالياً يمنع إرسال Token/Cookie اعتماداً على هذه الاختبارات. المطلوب تصميم عقد موحد، وتعريف وضع Strict Enforcement منفصل عن Shadow، مع اختبار تأثيره على طرق تسجيل الدخول والاتصال قبل أي دمج في Runtime.



## تحديث بعد تنفيذ DecisionEngine — 2026-12-20

مصفوفة Canary الأصلية كانت تقيس `RequestInspector → RequestAdapter → EndpointPolicy → ShadowPolicy`؛ لذلك نتائجها تسجل `REVIEW` مع `PASS_THROUGH` للطلبات الاعتيادية في Shadow.

أُضيف فوق هذا المسار `HimayatiDecisionEngine`:
- يشغّل `HGPolicyEvaluate` للقواعد العامة.
- يجمع النتيجة مع تفويض Endpoint الدقيق.
- يفصل نتيجة القرار عن فعل التنفيذ.
- SHADOW يعرض قرار BALANCED المتوقع دون منع الطلب الاعتيادي.
- BALANCED يحظر بيانات اعتماد مؤكدة خارج التفويض؛ الحالات غير المكتملة تبقى REVIEW.
- STRICT يسمح فقط بالـRoute الدقيق، ويحظر أي REVIEW أو WARN.

**اختبارات DecisionEngine الجديدة:** 79 check. شملت:
- ALLOW لRoute دقيق غير حساس.
- مراجعة السياسة العامة لمؤشرات الاعتماد على مضيف Roblox.
- BLOCK متوقع في BALANCED عند عدم تفويض Cookie/Token/Password.
- ALLOW فقط عندما يسمح Route الدقيق بالبيانات المحددة.
- BLOCK لبيانات الاعتماد إلى مضيف خارجي.
- REVIEW في BALANCED وBLOCK في STRICT لحالات Stream أو Route غير محدد.
- WARN للطلب الخارجي غير الحساس في BALANCED.
- أولوية Panic Lock وQuarantine.
- عدم ظهور قيمة Canary الخام داخل بنية نتيجة القرار.

**حدود متبقية:** لا يوجد ربط Webhook فعلي، ولا مصدرية flags مستقلة عند الفحص الجزئي، ولا production route table، ولا runtime hooks أو iPhone/Roblox tests. لذا هذه نتائج منطق وحدات معزولة، لا إثبات منع تسريب فعلي على الجهاز.

التفاصيل: `DECISION_ENGINE_CONTRACT_AR.md`.


## تصحيح fail-closed — إعادة تحقق

تمت إضافة حالتي C إضافيتين لتأكيد أن المدخل غير الصالح يعيد global policy metadata إلى `REVIEW / INVALID_INPUT`، لا `ALLOW`.

آخر CI على رأس Hardening `970efe8d11d2ec1ec43aa00184c57b622a8f4274`:
- **328 Python tests**.
- **79 unified DecisionEngine checks**.
- **31 Foundation assertions، 0 failures**.


## مصفوفة مصدرية الإشارات — تحديث 2026-12-20

تمت إضافة حالات تثبت الفصل بين finding المؤكد والجزء غير المحسوم:

| الحالة | confirmed flags | uncertain flags | BALANCED |
|---|---|---|---|
| Cookie Header + Body Stream | Credentials + Sensitive Header | Credentials + Personal (Body) | BLOCK إذا لم يسمح Route بالـCookie |
| Cookie Header مصرح بها + Body Stream | Credentials + Sensitive Header | Credentials + Personal (Body) | REVIEW، مع matched route |
| Cookie Header + Body pointer غير صالح | تبقى إشارات Header مؤكدة | Body غير محسوم | يتبع Route: BLOCK عند عدم التفويض، وإلا REVIEW |
| Query key مُرمّز/غامض | لا finding مؤكدة من Query | Sensitive Query | REVIEW |
| Stream بلا مؤشر حساس مؤكد | لا confirmed flags | Body uncertainty | REVIEW |

### ترتيب القرار

Endpoint يطابق Route أولاً، ثم يقارن كل المؤشرات المؤكدة مع allowed_data_flags. إذا وجد finding مؤكدة غير مصرّح بها، يعيد DATA_NOT_AUTHORIZED حتى لو بقي Body ناقصاً. إذا كانت المؤشرات المؤكدة مسموحاً بها لكن هناك مصدر غير محسوم، يعيد UNINSPECTABLE_BODY وmatched rule index بدلاً من ALLOW.

DecisionEngine:
- BALANCED: BLOCK للمؤشر المؤكد غير المصرح به؛ REVIEW لمصدر ناقص بعد تفويض المؤشرات المؤكدة.
- STRICT: يحظر REVIEW أيضاً.
- SHADOW: يعرض القرار المتوقع ويمرر الطلب الاعتيادي.

### آخر CI ناجح

على الرأس 6aac605da6ce96ed1b1d6d92fca23ba837810c573:
- Policy [50582988539](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50582988539): **337 Python tests + 94 C decision-engine checks**.
- Foundation [50582988548](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50582988548): **31 assertions، 0 failures**.

النتائج تثبت سلوك الوحدات فقط. لا توجد production route table أو Runtime integration أو iOS/Roblox device testing، ولم تُبنَ Dylib.


## Known Webhook Canary — 2026-12-20

أُضيف مصنف Known Webhook وربط بمحرك القرار اعتماداً على host + method + path، دون تسجيل قيم Token.

| الحالة | النتيجة المتوقعة |
|---|---|
| Discord POST إلى /api/webhooks/{id}/{token} مع شكل معرف/Token صالح | KNOWN_WEBHOOK |
| Slack POST إلى hooks.slack.com/services/T.../B.../{token} | KNOWN_WEBHOOK |
| Telegram POST/GET إلى Bot API sendMessage أو send* مدرج | KNOWN_WEBHOOK |
| طلب Discord عادي إلى /api/users/@me | NONE |
| Telegram getUpdates | NONE |
| Host مقلد أو مضيف آخر مع نفس مسار Discord | NONE |
| Discord method GET أو Token قصير/معرف غير رقمي | NONE |
| Path يحتوي query/fragment أو يتجاوز الحد | NONE |

### سلوك القرار

- BALANCED وSTRICT: الأنماط المطابقة تتحول إلى BLOCK مع CRITICAL risk.
- SHADOW: يعرض BLOCK المتوقع لكن يبقى PASS_THROUGH للطلب الاعتيادي.
- النتيجة تحتوي تصنيف Enum فقط؛ Token الموجود في المسار لا يُنسخ إلى بنية النتيجة.

### نتائج CI على Commit 15b508a499d844d49321f25b45acbdff5f3fddc9

- Policy [50583474787](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50583474787): **357 Python tests + 107 C decision-engine checks**.
- Foundation [50583474895](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50583474895): **31 assertions، 0 failures**.

هذه تغطية لثلاثة أنماط مصطنعة فقط، وليست فحصاً لحركة شبكة حقيقية أو كل Webhook أو Roblox على iPhone.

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

| Multipart body | unsupported-multipart / incomplete | REVIEW | PASS_THROUGH؛ STRICT يحظر |
| Gzip content coding | unsupported-content-encoding / incomplete | REVIEW | PASS_THROUGH؛ STRICT يحظر |
| Binary غير مدعوم | unsupported-binary-format / incomplete | REVIEW | PASS_THROUGH؛ STRICT يحظر |

## Opaque encoded JSON Canary — 2026-12-20

أُغلقت حالة كانت تعامل JSON string طويلة ذات شكل Base64 أو JWT كأنها JSON مفحوصة بالكامل، رغم أن المحلل لا يفك هذه القيم ولا يفحص المحتوى الداخلي لها.

التغيير:
- يكتشف المحلل Base64-shaped strings التي تتجاوز حد الطول الأدنى وبها علامات Base64 مميزة، وكذلك قيم JWT ذات ثلاثة مقاطع.
- لا يفك الترميز ولا يحتفظ بالنص؛ يضبط فقط علامة داخلية.
- يعيد السبب \`opaque-encoded-value\` ويضع Credentials + Personal Identifiers ضمن uncertainty flags.
- BALANCED يحوّل الحالة إلى REVIEW/PASS_THROUGH؛ STRICT يحظرها. SHADOW يظل غير حاجب للطلبات الاعتيادية.

الاختبارات:
- Base64 في JSON root string.
- Base64 داخل حقل محايد مثل payload.
- JWT-shaped value.
- نص JSON عادي للتأكد من عدم توسيع الرفض بلا داعٍ.
- عدم ظهور النص المشفر في نتيجة Inspector/Adapter/DecisionEngine.

حدود: هذا كشف شكلي محافظ وليس Base64 decoder أو DLP شاملاً. القيم الأقصر، أو المشفرة بطرق أخرى، أو البروتوكولات غير المحللة ما زالت خارج التغطية. الحالات غير المكتشفة لا تعني أن المحتوى آمن.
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
