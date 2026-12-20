# مصفوفة اختبارات Canary لتسريب البيانات

**التاريخ:** 2026-12-20  
**الفرع:** `hardening`  
**Commit آخر تصحيح واختبار للـCanary:** `832b80dd831aa4d5d1b6d92fca23ba837810c573`

## هدف الاختبار

تغذية مكونات الفحص بقيم Canary اصطناعية بالكامل، والتأكد من أن Inspector يميز مصادر الاعتماد، وأن Adapter يمرر flags إلى سياسة Endpoint، وأن Shadow لا يخزن النصوص الحساسة في نتيجة القرار.

هذه ليست حركة شبكة حقيقية، ولا تتصل بحساب Roblox، ولا تستخدم Cookies أو Tokens حقيقية.

## النتيجة المعمارية المهمة

المسار المركب الذي تختبره هذه المصفوفة هو:

`RequestInspector → RequestAdapter → EndpointPolicy → ShadowPolicy`

ولا يستدعي هذا المسار محرك `HimayatiPolicy` الأقدم مباشرة.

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
| Canary مع Panic Lock | Emergency policy | BLOCK | BLOCK_EMERGENCY |
| Canary مع Quarantine | Emergency policy | BLOCK | BLOCK_EMERGENCY |

## نتائج CI

- Policy workflow run [50581386367](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50581386367): **328 tests, OK**.
- Foundation workflow run [50581386319](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50581386319): **31 assertions, 0 failures**.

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

