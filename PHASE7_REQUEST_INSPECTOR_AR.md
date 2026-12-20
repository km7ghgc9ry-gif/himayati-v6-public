# المرحلة السابعة: Request Metadata Inspector

**الفرع:** dev/phase7-request-inspector  
**الأساس:** فرع المرحلة السادسة بعد نجاح CI (224/224).  
**الحالة:** فاحص C مستقل محدود النطاق؛ لا يوجد Hook حي أو تكامل في Dylib.

## الهدف

كانت مراحل السياسة السابقة تستقبل أعلام حساسية جاهزة من المستدعي. هذه المرحلة تضيف مصدراً مستقلاً ومحافظاً لهذه الأعلام من أسماء الترويسات ومفاتيح Query والحقول المسماة في أجسام JSON وForm URL Encoded.

## ما يفحصه

- أسماء HTTP headers فقط، دون قيمها. أسماء الحقول في HTTP غير حساسة لحالة الأحرف وفق RFC 9110.
- أسماء مفاتيح Query دون قيمها. الاسم المشفر بـPercent-Encoding أو Plus-Encoding يؤدي إلى نتيجة غير مكتملة بدلاً من تجاهله.
- حقول JSON المتداخلة مع محلل محدود العمق والرموز، مع التعرف على مفاتيح ASCII المهروبة مثل access\u005ftoken.
- حقول application/x-www-form-urlencoded.
- تُفصل أعلام حقول الجسم عن أعلام Query: حقول JSON/Form لا تنتج SENSITIVE_QUERY.
- علامات اعتماد محددة داخل الجسم مثل .ROBLOSECURITY وBearer وaccess_token.

## حدود الفحص

- 64 اسماً للترويسات كحد أقصى.
- 128 محرف ASCII لاسم الترويسة.
- 8192 بايت Query.
- 32768 بايت للجسم.
- عمق JSON أقصى 16 وحد أقصى 4096 قيمة/عنصر محلل.
- أنواع الجسم الأخرى أو المحتوى المتدفق أو الالتقاط الجزئي أو الجسم غير القابل للفهم ترجع inspection_complete=0.
- تجاوز الحد لا يساوي سلامة البيانات. يضيف المحرك أعلاماً محافظة ليبقى القرار النهائي في مرحلة السياسة على REVIEW.

## ناتج الخصوصية

HGRequestInspectorResult يحتوي فقط data_flags وreason وinspection_complete. لا يعيد قيم الترويسات أو query أو body ولا يحتفظ بنسخ منها ولا يسجلها ولا يرسلها. يمكن تمرير data_flags إلى HGEndpointInput.observed_data_flags وتمرير inspection_complete إلى body_inspection_complete، لكن هذا الربط ما زال مسؤولية Adapter مستقبلي ولم يتم دمجه في Runtime.

## الملفات المضافة

- HimayatiRequestInspector.h
- HimayatiRequestInspector.c
- tests/test_request_inspector.py
- PHASE7_REQUEST_INSPECTOR_AR.md

يحتوي ملف الاختبارات الحالي على 56 اختباراً لتصنيف الرؤوس وQuery وJSON وForm، وحالات الترميز، والبيانات غير المكتملة، وحدود الحجم والعمق، وعدم إظهار القيم الحساسة في المخرجات.

### نتيجة GitHub Actions

- التشغيل رقم 6 (`50575663968`) نجح.
- اجتازت المجموعة الكاملة **271/271 اختباراً** (`Ran 271 tests ... OK`)، بما فيها اختبارات Request Inspector الـ47.
- هذه نتيجة اختبارات المستودع على GitHub runner، وليست اختباراً داخل Roblox أو iPhone.

## القيود

1. الفاحص لا يستخرج URL ولا يفك ترميز query بنفسه؛ يجب على Adapter استخدام محلل URL موثوق وتمرير query الخام دون ? أو #.
2. أسماء query المشفرة أو غير القياسية لا يتم تطبيعها؛ يرجع الفاحص مراجعة غير مكتملة.
3. JSON parser محدود ومحافظ؛ فشل الصياغة أو العمق أو حدود الرموز يعني أن الجسم غير مكتمل الفحص.
4. لا يدعم multipart/form-data أو protobuf أو MessagePack أو CBOR أو المحتوى الثنائي العام أو gzip/br. هذه الأنواع يجب أن تبقى غير مفحوصة حتى إضافة محللات مستقلة موثقة.
5. قراءة القيم في الجسم تقتصر على البحث عن علامات اعتماد معروفة؛ لا يدعي الفاحص اكتشاف كل سر أو كل طريقة تعمية.
6. هذه المرحلة لا تغيّر قرار السماح أو الحظر وحدها، ولا تتصل بالشبكة.

## ما لم يتغير

- Tweak.xm لم يتغير.
- Makefile لم يتغير.
- لا Hooks أو Swizzling.
- لم يتم بناء Dylib.
- V6.1 تبقى النسخة المرجعية.

## المصادر الفنية

- RFC 9110، القسم 5.1: أسماء HTTP field غير حساسة لحالة الأحرف. https://www.rfc-editor.org/rfc/rfc9110.html#section-5.1
- OWASP Logging Cheat Sheet: استبعاد Session IDs وAccess Tokens وكلمات المرور وقيم Query الحساسة من السجلات. https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html

## قرار المرحلة

هذا فاحص تصنيف مستقل، وليس DLP كاملاً أو فاحصاً لكل تنسيق. يجب تشغيل كامل GitHub Actions لهذه المرحلة، ثم إنشاء Adapter اختباري يربط نتيجة الفاحص بسياسة Endpoint في وضع Shadow دون تسجيل المحتوى.


## تحديث Opaque JSON values — 2026-12-20

عالجنا حالة JSON string ذات شكل Base64/JWT كانت تمر من المحلل كمحتوى JSON مكتمل رغم أن المحلل لا يفك هذه القيم ولا يفحص محتواها الداخلي.

- يراقب المحلل شكل قيم JSON النصية فقط، دون نسخها أو فك ترميزها.
- Base64-shaped values تُعامل كغير قابلة للفحص إذا تجاوزت حد الطول مع علامة ترميز واضحة، أو بلغت 32 محرفاً متوافقاً مع Base64؛ وقيم JWT ذات ثلاثة مقاطع واضحة تُعامل بالطريقة نفسها.
- يعيد الفاحص opaque-encoded-value ويميز Credentials + Personal Identifiers كـuncertain، لا كاكتشاف مؤكد.
- لا تُفك القيم ولا تُحفظ ولا تظهر في نتيجة الفاحص.
- BALANCED: REVIEW / PASS_THROUGH. STRICT: BLOCK. SHADOW: يبقى مروراً رصدياً.
- أُضيف اختبار مضاد للإنذار الكاذب لقيمة Canary بشرية طويلة تحتوي underscores كي لا تُصنّف وحدها Base64.

آخر CI على Commit 1aedb8b33ac599295b92ad0699dc779893774515:
- Policy [50587335875](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50587335875): **408 Python tests + 119 C DecisionEngine checks**، نجاح.
- Foundation [50587335848](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50587335848): **31 assertions، 0 failures**.

الحدود: هذا كشف شكلي وليس Base64 decoder أو DLP. القيم القصيرة أو التي لا تطابق الشكل المرصود أو الترميزات الأخرى قد تفلت. multipart/gzip/protobuf/MessagePack/CBOR وStreams تبقى غير مكتملة وغير آمنة لقرار ALLOW. ولا يثبت هذا تغطية Runtime أو حركة Roblox الفعلية.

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
