# عقد محرك القرار الموحد — Himayati

**التاريخ:** 2026-12-20  
**الفرع:** `hardening`  
**الحالة:** نموذج C مستقل اجتاز فحوص Linux وmacOS؛ غير مدمج في Runtime.

## الملفات

- `HimayatiDecisionEngine.h/.c`: واجهة القرار النهائية التي تجمع السياسة العامة وقرار المسار الدقيق.
- `HimayatiPolicy.h/.c`: تقييم الإشارات الأمنية العامة وتصنيف المضيف.
- `HimayatiRequestInspector.h/.c`: استخراج مؤشرات metadata من أسماء Headers وQuery وJSON/Form ضمن الحدود الحالية.
- `HimayatiRequestAdapter.h/.c`: ربط metadata مع فاحص الطلب وسياسة Endpoint.
- `HimayatiEndpointPolicy.h/.c`: التحقق من المضيف والطريقة والمسار والبيانات التي يصرح بها Route دقيق.
- `HimayatiShadowPolicy.h/.c`: وصف قرار Endpoint من دون منع الطلبات الاعتيادية في Shadow.
- `tests/test_decision_engine.c`: اختبارات C مباشرة للقرار والفعل في الأوضاع الثلاثة.

## تسلسل التقييم

1. `RequestInspector` يستخرج flags فقط. لا يعيد نص Header أو Query أو Body.
2. `RequestAdapter` يتحقق من metadata ويحوّل أي نقص إلى حالة غير مكتملة مع flags تحفظية.
3. `HimayatiPolicy` يقيّم قواعد عامة مثل قفل الطوارئ، المضيف الخارجي، ومؤشرات بيانات الاعتماد.
4. `EndpointPolicy` يتحقق من إذن دقيق للـhost + method + path + data flags. السماح العام للمضيف لا يمنح إذناً عاماً لكل المسارات.
5. `DecisionEngine` يدمج النتيجتين ويصدر قراراً موحداً وخطراً وفعلاً منفصلاً.

**ترتيب الثقة:** لا يستطيع سماح Route لاحق إلغاء BLOCK عام صادر عن قاعدة حساسة خارجية. وبالمقابل، لا يستطيع ALLOW عام صادر عن تصنيف المضيف إلغاء REVIEW أو رفض Endpoint؛ لا يسمح إلا Route دقيق تمت مراجعته.

## الفرق بين القرار والفعل

| الوضع | نتيجة السياسة | الفعل |
|---|---|---|
| SHADOW | يعرض نتيجة BALANCED المتوقعة: ALLOW/WARN/BLOCK/REVIEW | PASS_THROUGH لكل الطلبات الاعتيادية |
| BALANCED | يحظر بيانات حساسة مكتشفة بالكامل إذا لم يسمح بها Route دقيق؛ يمنع الكتابة غير المصرح بها؛ يحذر للوجهة الخارجية غير الحساسة القابلة للفحص؛ ويترك الحالات الناقصة REVIEW | BLOCK فقط عند BLOCK؛ وإلا PASS_THROUGH |
| STRICT | يسمح فقط لطلب يطابق Route دقيقاً ويصرح بالطريقة والبيانات؛ كل REVIEW/WARN يتحول إلى BLOCK | BLOCK عند عدم وجود ALLOW صريح |

قفل الطوارئ والحجر الصريح يظلان BLOCK فعلياً حتى في SHADOW. وهذا استثناء مقصود من المراقبة فقط.

## تعامل REVIEW

- Body Stream أو تنسيق غير مدعوم أو metadata ناقصة: REVIEW في BALANCED وBLOCK في STRICT.
- Route أول طرف غير موجود أو غامض: REVIEW في BALANCED وBLOCK في STRICT.
- بيانات اعتماد مؤكدة لا يسمح بها Route: BLOCK في BALANCED وSTRICT.
- بيانات اعتماد مؤكدة إلى مضيف خارجي غير موثوق: BLOCK في BALANCED وSTRICT.
- Route يصرح صراحةً بمؤشر بيانات محدد يمكنه ALLOW، بما في ذلك بيانات اعتماد إذا كان ذلك مقصوداً وموثقاً في القاعدة.

لا نعتبر REVIEW إذناً. في BALANCED يبقى الفعل PASS_THROUGH لتقليل كسر اللعبة أثناء مرحلة التقييم، ولذلك ليس هذا الوضع ضمان منع لكل حالة غير محسومة.

## مستويات الخطورة

- بيانات اعتماد / Header حساس / Query حساس مؤكدة وغير مصرح بها: CRITICAL.
- معرف شخصي غير مصرح به: HIGH.
- طلب ناقص أو Route غير محسوم: MEDIUM.
- بيانات حساسة مسموح بها صراحةً عبر Route دقيق: LOW.
- Route دقيق غير حساس ومسموح: NONE.

## خصوصية النتائج

نتيجة المحرك تتضمن enums وflags وسبب القرار ونتيجة كل طبقة فقط. لا تتضمن نص URL أو قيم Header أو Query أو Body أو Cookie أو Token أو معرف مستخدم/جهاز. كما أضيف اختبار يفحص بنية النتيجة بحثاً عن قيمة Canary اصطناعية.

`detected_data_flags` تحتفظ بالمؤشرات المؤكدة حتى لو كان مصدر آخر غير مكتمل. كما يفصل Inspector المؤشرات المؤكدة حسب `header_data_flags` و`query_data_flags` و`body_data_flags`. أما `uncertain_data_flags` فتجمع العلامات التحفظية غير المؤكدة، و`effective_data_flags` يحتفظ بالاتحاد المحافظ للتشخيص. لا يتم تسجيل قيم Canary الخام.

## ما لم يكتمل

1. لا توجد قائمة Routes حقيقية للإنتاج؛ ملفات الاختبارات تستخدم Route اصطناعياً فقط.
2. إشارة `known_webhook` أصبحت تُشتق من مصنف C محلي لثلاثة أنماط عالية الثقة فقط: Discord Execute Webhook، وSlack Incoming Webhook، وTelegram Bot API send methods. لا يعني ذلك كشفاً عاماً لكل Webhook أو كل وجهة خارجية.
3. المؤشرات المؤكدة أصبحت مفصولة حسب المصدر، لكن `uncertain_data_flags` ما زالت اتحاداً تحفظياً ولا تحدد بدقة أي حقل أو جزء غير مقروء داخل المصدر الناقص.
4. لا يوجد تكامل Objective-C/URLSession hooks مع DecisionEngine.
5. لا يوجد iOS Simulator أو iPhone أو Roblox runtime test.
6. تفعيل STRICT على Roblox قبل وجود Route table حقيقية قد يمنع تسجيل الدخول أو معظم الطلبات. لذلك لا يُفعّل في Dylib.
7. لا يغطي هذا المحرك raw sockets أو WebSocket/WebRTC/QUIC أو كل مسارات الشبكة.

## نتائج التحقق

على رأس Hardening المصحح `970efe8d11d2ec1ec43aa00184c57b622a8f4274`:

- Policy workflow [50582350005](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50582350005): **328 اختبار Python ناجحاً**.
- قرار C الموحد: **79 check ناجحة** ضمن الخطوة نفسها.
- Foundation workflow [50582349984](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50582349984): **31 assertions، 0 failures** على macOS.

هذه فحوص وحدات وبناء للمكونات المنفصلة، وليست اختباراً على iOS أو Roblox ولا إثباتاً لمنع تسريب فعلي على الجهاز.

## قرار الدمج

لا تغيّر `Tweak.xm` أو `Makefile`، ولا تُنتج Dylib جديدة من هذا النموذج. يبقى PR #10 Draft إلى أن تكتمل مراجعة التصميم، وتُضاف قواعد Routes موثقة، وتُختبر حالات عدم اكتمال كل مصدر، ثم يتم اختبار توافق مستقل قبل أي تكامل Runtime.


## تدقيق مدخل غير صالح — 2026-12-20

عند `HGDecisionEngineEvaluate(NULL)` أو وضع غير صالح، تهيّئ النتيجة الآن بيانات السياسة العامة إلى `REVIEW / INVALID_INPUT` صراحةً، وليس قيمة enum الافتراضية صفر التي تعني ALLOW. أضيفت اختبارات رجوع تمنع ظهور ALLOW ضمن metadata لمدخل غير صالح.


## فصل الإشارات المؤكدة عن عدم اليقين — 2026-12-20

### التغيير

تم تعديل عقد الفحص حتى لا يمحو نقص مصدر واحد نتيجة مصدر آخر سليم:

- `detected_data_flags`: المؤشرات التي اكتشفها Inspector فعلياً.
- `header_data_flags`: المؤشرات المؤكدة من أسماء Headers فقط.
- `query_data_flags`: المؤشرات المؤكدة من مفاتيح Query.
- `body_data_flags`: المؤشرات المؤكدة من مفاتيح JSON/Form أو علامات Body المعروفة.
- `uncertain_data_flags`: مؤشرات تحفظية أضيفت لأن جزءاً من الفحص غير مكتمل أو غير صالح.
- `data_flags` / `effective_data_flags`: اتحاد محافظ للتوافق والتشخيص، ولا يُعامل كله كاكتشاف مؤكد.

أصبح HGRequestInspect يفحص Headers وQuery وBody كلّاً على حدة. فإذا كان مؤشر Body غير صالح أو Stream، تبقى أسماء Headers ومفاتيح Query الصالحة قابلة للفحص.

### ترتيب Endpoint بعد التعديل

1. مطابقة Route الدقيق.
2. التحقق أولاً من أن جميع المؤشرات المؤكدة مصرح بها في allowed_data_flags.
3. إذا وُجد مؤشر مؤكد غير مصرح به، يعاد DATA_NOT_AUTHORIZED مع matched rule index.
4. إذا كانت المؤشرات المؤكدة مصرحاً بها لكن Body أو مصدر آخر غير محسوم، يعاد REVIEW / UNINSPECTABLE_BODY مع matched rule index.
5. لا يصدر ALLOW إلا إذا كان Route دقيقاً وكل مصادر الفحص المطلوبة مكتملة ولا توجد flags غير محسومة.

### سلوك DecisionEngine

- Cookie مؤكدة على Route لا يسمح بها: BALANCED = BLOCK.
- Cookie مؤكدة وRoute يسمح بها، لكن Body Stream غير مقروء: BALANCED = REVIEW / PASS_THROUGH.
- الحالة نفسها في STRICT: BLOCK.
- SHADOW يبقى رصدياً ويمرر الطلبات الاعتيادية؛ لا يعني نتيجة BLOCK متوقعة منعاً فعلياً.

### اختبارات CI على رأس Hardening

Commit: 6aac605da6ce96ed1b1d6d92fca23ba837810c573.

- Policy run [50582988539](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50582988539): **337 Python tests + 94 unified DecisionEngine C checks**، نجاح.
- Foundation run [50582988548](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50582988548): **31 assertions، 0 failures**.
- اختبارات إضافية تثبت بقاء Cookie Header مؤكدة مع Body Stream، ومع Body pointer غير صالح، وأن غموض Query يتحول إلى uncertainty لا إلى finding مؤكدة.

هذه اختبارات وحدات على GitHub-hosted Linux/macOS، وليست اختبار شبكة فعلياً أو iOS/Roblox runtime. لا توجد production routes ولا Runtime hooks، ولا تُبنى Dylib من هذا النموذج.


## اشتقاق إشارة Known Webhook — 2026-12-20

أُضيف الملفان HimayatiWebhookPolicy.h/.c، وربطهما DecisionEngine بدلاً من تمرير قيمة ثابتة صفر.

### الأنماط التي يتعرف عليها المصنف

- Discord: المضيفان discord.com وdiscordapp.com مع المسار /api/webhooks/ متبوعاً بمعرّف Snowflake بطول 17–20 رقماً ومقطع Token غير قصير، عبر POST أو PATCH.
- Slack: المضيف hooks.slack.com مع المسار /services/T.../B.../token عبر POST.
- Telegram: المضيف api.telegram.org مع مسار Bot API يحمل Token بالشكل المعروف وينتهي بأحد send methods المحددة، عبر GET أو POST.

المصنف يفحص المضيف والطريقة والمسار فقط. يعيد HGWebhookClass enum؛ لا يعيد قيمة Token أو يخزنها أو يسجلها. لا يصنّف طلب Discord عادي مثل /api/users/@me ولا Telegram getUpdates كـWebhook.

### أثر السياسة

- BALANCED: الإشارة المطابقة تجعل سياسة Known Webhook = BLOCK / CRITICAL.
- STRICT: BLOCK كذلك.
- SHADOW: يحتفظ بقرار BLOCK المتوقع لكنه يمرر الطلب الاعتيادي PASS_THROUGH؛ هذا ليس منعاً فعلياً.
- لا توجد أي Hooks أو ربط Runtime جديد؛ المصنف جزء من نموذج C مستقل.

### الحدود

هذا مصنف أنماط معروفة وليس Web reputation أو تحليل نية. لا يغطي خدمات أخرى أو Webhook مخصصاً أو URL مختصراً/مشوشاً/مشفراً أو كل طرق الإرسال الممكنة. يحتاج توسيع القائمة إلى دليل واختبارات سلبية قبل إضافة أي نمط جديد. ولا يمكنه اكتشاف شيء خارج طلب HTTP وصل أصلاً إلى هذا النموذج.

### CI على Commit 15b508a499d844d49321f25b45acbdff5f3fddc9

- Policy [50583474787](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50583474787): **357 اختبار Python + 107 C decision-engine checks**، نجاح.
- Foundation [50583474895](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50583474895): **31 assertions، 0 failures**.

هذه اختبارات وحدة وربط على GitHub runners، وليست اختباراً داخل iPhone أو Roblox.


## Opaque encoded JSON values — 2026-12-20

أُضيفت حالة HG_INSPECTOR_REASON_OPAQUE_ENCODED_VALUE إلى عقد Inspector. المحلل يتعرف على Base64-shaped وJWT-shaped JSON string values ضمن حدود شكلية فقط. لا ينفذ Base64 decode ولا يحتفظ بالنص.

- تضاف Credentials + Personal Identifiers إلى uncertain_data_flags، ولا تتحول إلى finding مؤكدة لمجرد شكل القيمة.
- detected_data_flags تبقى منفصلة عن الاتحاد المحافظ effective_data_flags.
- BALANCED يراجع الطلب غير القابل للفحص؛ STRICT يحظره؛ SHADOW يعرض القرار المتوقع دون منع الطلب العادي.
- اختبار C يغطي SHADOW/BALANCED/STRICT، واختبارات Python تغطي root/nested Base64 وJWT والإنذار الكاذب لقيمة بشرية طويلة.
- المخرجات تبقى Metadata/Enums/Flags فقط.

نتائج CI على 1aedb8b33ac599295b92ad0699dc779893774515:
- Policy: **408 Python + 119 C checks**، نجاح.
- Foundation: **31/31**، نجاح.

هذه لا تثبت فك التعمية أو كشف كل أشكال Base64 أو التشفير أو ضغط الجسم، ولا تثبت Runtime interception على Roblox/iPhone.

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
