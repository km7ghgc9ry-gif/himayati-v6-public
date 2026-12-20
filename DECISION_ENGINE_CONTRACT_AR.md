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

`detected_data_flags` تُملأ فقط عندما يعلن الفحص الكلي اكتماله. أما `effective_data_flags` فتتضمن flags تحفظية يضيفها Adapter عند عدم اكتمال الفحص. لا يتم تسجيل قيم Canary الخام.

## ما لم يكتمل

1. لا توجد قائمة Routes حقيقية للإنتاج؛ ملفات الاختبارات تستخدم Route اصطناعياً فقط.
2. إدخال `known_webhook` في طبقة القرار ما زال غير مربوط بمصدر كشف حقيقي؛ قيمة الإدخال الحالية صفر.
3. عند عدم اكتمال الفحص الكلي لا نحتفظ حالياً بثقة مستقلة لكل مصدر (Header مقابل Query مقابل Body). هذا قد يحول إشارة Header مع Body غير مكتمل إلى REVIEW؛ يلزم مصدرية flags مستقلة لاحقاً.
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
