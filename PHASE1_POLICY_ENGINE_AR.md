# المرحلة الأولى — بيئة الاختبار ومحرك السياسات

**الحالة:** المحرك العام الأول موجود، وأُضيف فوقه منسّق قرار موحد كنموذج مستقل على فرع `hardening`. لا يزال غير مدمج في Runtime.  
**لا يوجد دمج في V6.1 ولا تعديل للكود الحي في هذه المرحلة.**

## الهدف

بناء محرك قرارات صغير، مستقل عن Objective-C وiOS، يمكن اختباره على Linux بنفس الكود الذي سيُستخدم لاحقاً كطبقة سياسة داخل Himayati. هذا يمنحنا اختبارات فعلية للمنطق، بدلاً من الاكتفاء بفحوص نصية على المصدر.

## الملفات

- `HimayatiPolicy.h`: واجهة C وأنواع القرارات والأسباب والمخاطر، وتستقبل `HGHostClass` بدلاً من علم طرف أول حر.
- `HimayatiPolicy.c`: محرك القرار النقي، دون شبكة أو سجلات أو ذاكرة ديناميكية.
- `tests/test_policy_engine.py`: يترجم المصدر إلى مكتبة مشتركة مؤقتة ويختبر الدوال من خلال ctypes.
- `PHASE1_POLICY_ENGINE_AR.md`: هذا التوثيق.

## أنواع القرارات

- `ALLOW`: الطلب مسموح وفق السياسة.
- `WARN`: الطلب مسموح مع تسجيل تحذير.
- `BLOCK`: الطلب محظور.
- `REVIEW`: لا يمكن تصنيف الطلب بثقة كافية. هذه ليست موافقة ولا رفضاً تلقائياً؛ يجب على طبقة التشغيل أن تحدد سياسة واضحة لها قبل التكامل.

## ترتيب التقييم في النموذج

1. مدخل ناقص أو عنوان غير صالح: `REVIEW`.
2. بروتوكول غير HTTP/HTTPS: `REVIEW`.
3. قفل الطوارئ: `BLOCK`، ويطبق قبل السماح لنطاق Roblox.
4. نطاق خارجي موضوع في الحجر: `BLOCK`.
5. Webhook معروف: `BLOCK` مع طلب حجر النطاق.
6. المضيف الذي يصنف حرفياً `HG_HOST_ROBLOX_DOCUMENTED_EXACT` فقط يحصل على مسار Roblox الطرف الأول. النطاقات الفرعية غير المدرجة ومزود التحقق الخارجي تبقى ضمن سياسة الطرف الثالث.
7. مؤشرات اعتماد في Header أو Query أو Body: `BLOCK`.
8. معرفات شخصية في طلب كتابة خارجي: `BLOCK`.
9. جسم غير قابل للفحص: `REVIEW` في المتوازن و`BLOCK` في الصارم.
10. طلب خارجي في الصارم: `BLOCK`.
11. طلب كتابة خارجي في المتوازن: `WARN`.
12. قراءة خارجية عادية في المتوازن: `ALLOW`.

## ما لا يفعله النموذج

- لا يحلل URL بنفسه.
- لا يستخرج مؤشرات الأسرار من Header أو Query أو Body؛ يستقبل النتائج كحقول منطقية من طبقة التحليل.
- لا يطابق أسماء النطاقات بنفسه؛ يستقبل تصنيف `HGHostClass` من `HimayatiHostPolicy`.
- لا يجري اتصال شبكة، ولا يسجل معلومات، ولا يحجر اتصالات فعلياً.
- لا يستبدل منطق V6.1 الحي في هذه المرحلة.

هذه الحدود مقصودة: نفصل محلل الطلبات عن محرك السياسة. وسنختبر كل طبقة على حدة قبل دمجها.

## الاختبارات

الاختبارات الحالية تغطي:
- السماح للطرف الأول.
- أولوية قفل الطوارئ على السماح للطرف الأول.
- الحظر الصارم لطلبات القراءة والكتابة الخارجية.
- السماح والتحذير في الوضع المتوازن.
- الحجر وWebhooks.
- مؤشرات الاعتماد في Header/Query/Body.
- معرفات شخصية ضمن طلبات الكتابة.
- البيانات غير القابلة للفحص.
- البروتوكولات غير المدعومة والمدخل الناقص.
- ثبات أسماء القرارات والأسباب.

يجب أن تعمل الاختبارات بمترجم C متوفر (`cc` أو `clang` أو `gcc`) مع تفعيل `-Wall -Wextra -Werror -pedantic`. تُترجم المكتبة داخل مجلد مؤقت ولا تنتج ملفاً تنفيذياً دائماً.

## نتيجة التنفيذ الأولية

- تم ترجمة `HimayatiPolicy.c` محلياً باستخدام مترجم C مع الخيارات `-std=c11 -Wall -Wextra -Werror -pedantic`.
- نجحت الاختبارات الـ21/21 بعد إضافة حالتي مدخل NULL وطريقة DELETE، مع ترجمة C بواسطة مترجم النظام.
- الاختبار نُفذ محلياً على بيئة التطوير. لم يتم تشغيل GitHub Actions بعد، لذلك لا ندعي نجاح CI.
- أضيف Workflow مستقل `.github/workflows/policy-tests.yml` يعمل يدوياً فقط، ويتطلب `confirm_tests=true`. لم يتم تشغيل GitHub Actions لهذا الـWorkflow بعد.
- تم تعديل ترتيب Workflow البناء حتى يثبت `build-essential` قبل تشغيل مجموعة اختبارات Python، لكن لم يتم تشغيل Workflow البناء الكامل.
- `Tweak.xm` و`Makefile` بقيا دون تعديل. المحرك ليس جزءاً من Dylib V6.1 ولا يغير سلوكها.

## قرار التكامل

لا يتم ربط المحرك بـ`Tweak.xm` حتى:
1. تنجح اختبارات C المحلية وCI.
2. تُراجع نتائج الحالات المتعارضة وأولوية القواعد.
3. يُحدد سلوك `REVIEW` في طبقة التشغيل؛ لا يجوز إسقاطه بصمت إلى ALLOW.
4. تُضاف اختبارات تكامل تثبت أن adapter Objective-C يحول الطلب إلى المدخلات الصحيحة.

بعد التكامل مع Tweak، يجب أن يبقى الرجوع إلى V6.1 ممكناً دون تغيير. محرك القرار وتصنيف المضيف مستقلان حالياً ولا يعملان داخل Dylib.


## إعادة تدقيق عقد السياسة — 2026-12-20

### نتيجة التدقيق

لا توجد حالياً سلسلة قرار موحدة واحدة. توجد طبقتان منفصلتان:

1. `HimayatiPolicy.c/.h` يعرّف ALLOW/WARN/BLOCK/REVIEW ومستويات المخاطر، ويمكنه إصدار BLOCK لمؤشرات اعتماد على وجهة خارجية، لكنه لا يستقبل URL/path ولا يُستدعى من RequestAdapter.
2. مسار الفحص المركب الحالي هو `RequestInspector → RequestAdapter → EndpointPolicy → ShadowPolicy`. هذا المسار يستعمل بيانات دقيقة عن المضيف والطريقة والمسار والبيانات المكتشفة، لكنه لا يستدعي `HGPolicyEvaluate`.

### السلوك الفعلي لمسار RequestAdapter

- المضيف الخارجي أو غير الموثق يعاد له `REVIEW`، وليس BLOCK.
- بيانات اعتماد غير مصرح بها على Route معروف تعاد لها `REVIEW`.
- الجسم غير القابل للفحص أو Stream أو تنسيق غير مدعوم يعاد له `REVIEW`.
- `ShadowPolicy` يجعل كل نتائج الطلبات العادية `PASS_THROUGH`، حتى لو كان تقييم السياسة الداخلي WOULD_BLOCK.
- الاستثناءات التي تُنفذ حظراً فعلياً داخل Shadow هي قفل الطوارئ والحجر الصريح فقط.

لذلك وجود قرار داخلي اسمه BLOCK في `HimayatiPolicy` أو `EndpointPolicy` لا يعني أن طلب الشبكة سيُحظر في المسار المركب. يجب عدم عرض Shadow على أنه حماية حظر فعّالة.

### مصفوفة Canary الاصطناعية

أضيفت 10 حالات رجوع إلى `tests/test_request_adapter.py` لتغطية Cookie header name وToken Query وJSON/Form body ووجهة خارجية وRoute أول طرف وStream وBody ثنائي غير مدعوم وأولوية Panic/Quarantine.

كل القيم المميزة هي Canary وهمية لا تخص حساباً حقيقياً. نتائج الاختبار لا تحتوي النصوص السرية، كما لا تُمرر قيم Header إلى Inspector أصلاً؛ أسماء الترويسات فقط.

- Policy CI: **328/328 tests passed** على GitHub-hosted Ubuntu.
- Foundation CI: **31 assertions, 0 failures** على macOS runner.

هذه اختبارات وحدات/تكامل داخلية لمكونات C المنفصلة، وليست مراقبة فعلية لحركة Roblox ولا إثباتاً لصدّ تسريب على الجهاز.

### قرار المرحلة الأولى

المرحلة الأولى ما زالت غير مكتملة. قبل أي دمج Runtime يجب تصميم عقد موحد يحافظ على دقة Endpoint authorization ويحدد بوضوح الفرق بين:
- `WOULD_BLOCK` في Shadow (رصد فقط).
- `BLOCK` في Strict Enforcement (منع فعلي).
- `REVIEW` وسلوكه عند نقص المعلومات.

لا يجوز جعل REVIEW يسمح تلقائياً في الوضع الصارم، ولا يجوز تفعيل منع عشوائي قد يعطّل تسجيل الدخول أو وظائف اللعبة. تبقى كل الوحدات منفصلة إلى حين إقرار هذا العقد واجتيازه اختبارات Canary وRegression.


## تنفيذ عقد القرار الموحد — 2026-12-20

أُضيف `HimayatiDecisionEngine.h/.c` لتجميع نتيجة السياسة العامة مع إذن Endpoint الدقيق. بخلاف التدقيق السابق، المنسّق يستدعي الآن `HGPolicyEvaluate` فعلياً، ثم يمرر التقييم إلى `RequestAdapter → EndpointPolicy`.

### قاعدة عدم تجاوز الثقة

- لا يمكن لـALLOW عام بسبب تصنيف مضيف Roblox أن يتجاوز رفض Route.
- لا يمكن لـRoute ALLOW أن يتجاوز BLOCK عاماً لبيانات اعتماد مؤكدة إلى مضيف خارجي.
- بيانات الاعتماد في مضيف Roblox موثق تبقى REVIEW في المحرك العام حتى يصرح بها Route دقيق.
- صلاحية Route تشمل host + method + path + data flags، وليس اسم المضيف فقط.

### الأوضاع

- SHADOW يعرض قرار BALANCED المتوقع، لكن يظل PASS_THROUGH للطلبات الاعتيادية. قفل الطوارئ والحجر يبقيان BLOCK فعلياً.
- BALANCED يحظر بيانات اعتماد مؤكدة غير مصرح بها، ويمنع الكتابة على Route مطابق إذا كانت قاعدة الـRoute ترفض الكتابة، ويصدر WARN للوجهات الخارجية غير الحساسة القابلة للفحص، وREVIEW للبيانات الناقصة أو Route غير المحسوم.
- STRICT يسمح فقط بالـRoute الدقيق المصرح به؛ وكل حالة أخرى، بما فيها REVIEW، تصبح BLOCK.

### نتائج الاختبارات على Commit `7de8e733c4706895d653dc1ecb22f2d25eb9946f`

- `policy-tests`: **328/328** اختبارات Python.
- اختبارات `HimayatiDecisionEngine`: **79 check**.
- `foundation-bridge`: **31 assertions، 0 failures**.
- Policy run: [50582350005](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50582350005).
- Foundation run: [50582349984](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50582349984).

### الفجوات المتبقية

- `known_webhook` أصبح مشتقاً من مصنف C محدود لثلاثة أنماط عالية الثقة (Discord/Slack/Telegram Bot API send methods)، لكنه لا يمثل كشفاً شاملاً لكل Webhook.
- تم فصل المؤشرات المؤكدة حسب Header/Query/Body عن uncertain_data_flags؛ المؤشر المؤكد غير المصرح به يسبق مراجعة مصدر آخر غير مكتمل.
- لا توجد production route rules، ولا Objective-C runtime integration، ولا iPhone/Roblox tests.
- تفعيل STRICT قبل بناء route table حقيقية قد يمنع معظم طلبات Roblox، ولذلك لا يُفعّل في Dylib.

التفاصيل الكاملة في `DECISION_ENGINE_CONTRACT_AR.md`. V6.1 وملفات `Tweak.xm` و`Makefile` لم تتغير، ولم يتم بناء Dylib جديدة.


### تصحيح fail-closed للـmetadata

تم ضبط القيم الافتراضية لنتيجة المنسّق بحيث تكون حقول السياسة العامة `REVIEW / INVALID_INPUT` عند مدخل API غير صالح، بدلاً من enum صفر الذي يساوي ALLOW. أضيفت اختبارات C لهذا الشرط، وأزيل فرع شرطي مكرر في التنفيذ.


### إعادة التحقق بعد تصحيح defaults

على رأس Hardening `970efe8d11d2ec1ec43aa00184c57b622a8f4274`:
- Python policy tests: **328/328**.
- Unified DecisionEngine: **79 checks**.
- Foundation bridge: **31 assertions، 0 failures**.
- Policy run [50582350005](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50582350005).
- Foundation run [50582349984](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50582349984).

هذه النتيجة تشمل اختباراً يثبت أن invalid API input لا ينتج global `ALLOW`.


## حفظ الإشارات المؤكدة أثناء الفحص الجزئي — 2026-12-20

أُصلحت فجوة كانت تجعل Body Stream أو Body pointer غير صالح يمحو مؤشراً مؤكداً في Header أو Query.

### العقد الجديد

- Inspector يملأ detected_data_flags ويقسمها إلى Header/Query/Body.
- العلامات التحفظية تبقى في uncertain_data_flags.
- Adapter لا يوسّع مصدرية uncertainty بسبب نقص Body إلى كل flags؛ يحتفظ فقط بما حدده Inspector، بينما يبقي union محافظاً في data_flags.
- Inspector لا يتوقف مبكراً عند فساد Body أو Query، بل يفحص كل مصدر مستقل صالح.

### أولوية Endpoint

- إذا كانت هناك Cookie/Token مؤكدة وغير مصرح بها في Route مطابق، تصنف DATA_NOT_AUTHORIZED قبل REVIEW الخاص بـBody غير المكتمل.
- إذا كانت البيانات المؤكدة مصرحاً بها، لكن Body بقي Stream أو غير قابل للفحص، تكون النتيجة REVIEW مع حفظ matched rule index.
- BALANCED يحظر الأولى، ويترك الثانية REVIEW؛ STRICT يحظر REVIEW أيضاً.

### بوابة CI

على Commit 6aac605da6ce96ed1b1d6d92fca23ba837810c573:
- Policy: **337 Python tests + 94 C decision-engine checks** — نجاح.
- Foundation: **31 assertions، 0 failures**.
- [Policy run 50582988539](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50582988539).
- [Foundation run 50582988548](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50582988548).

لم يتم دمج هذا النموذج في Tweak.xm، ولم يتم بناء Dylib. ما زالت production routes واختبارات الجهاز وRuntime خارج نطاق ما أُثبت.


## ربط Known Webhook بمصنف فعلي محدود — 2026-12-20

أُضيف HimayatiWebhookPolicy.h/.c وربطته في HimayatiDecisionEngine. بدلاً من تعيين known_webhook = 0 دائماً، يُشتق الآن من host + method + path.

### تغطية المصنف

- Discord webhook path على discord.com أو discordapp.com: /api/webhooks/{snowflake}/{token}، مع POST/PATCH.
- Slack incoming webhook على hooks.slack.com/services/T.../B.../{token}، مع POST.
- Telegram Bot API send methods على api.telegram.org/bot{id}:{token}/sendMessage وما شابه من send methods المدرجة، مع GET/POST.

لا يلتقط المصنف قيم Token ولا يخرجها؛ يرجع Enum فقط. أُضيفت اختبارات إيجابية وسلبية تشمل host والطريقة وشكل المعرف والـToken، وDiscord API العادي وTelegram getUpdates.

### أثر القرار

- BALANCED: تصنيف النمط كـKnown Webhook يؤدي BLOCK / CRITICAL.
- STRICT: BLOCK.
- SHADOW: القرار المتوقع BLOCK لكن الفعل PASS_THROUGH للطلبات العادية.

هذا ليس كشفاً عاماً: الخدمات الأخرى، المسارات المخصصة، والتعمية قد لا تُكتشف. لا توجد Runtime hooks، ولا دليل بعد على التغطية الفعلية لكل طلبات Roblox.

### CI

Commit 15b508a499d844d49321f25b45acbdff5f3fddc9:
- Policy [50583474787](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50583474787): 357 Python tests + 107 C checks.
- Foundation [50583474895](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50583474895): 31 assertions, 0 failures.
