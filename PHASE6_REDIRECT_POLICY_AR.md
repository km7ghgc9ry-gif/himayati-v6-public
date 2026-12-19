# المرحلة السادسة: إعادة تقييم تحويلات HTTP

**الفرع:** \`dev/phase6-redirect-guard\`  
**الأساس:** فرع المرحلة الخامسة بعد نجاح CI (187/187).  
**الحالة:** محرك Redirect مستقل واختباراته؛ لا يوجد Hook حي أو تكامل داخل Dylib.

## سبب المرحلة

V6.1 يفحص الطلب عند \`NSURLSessionTask -resume\` فقط ولا يعيد تقييم \`newRequest\` الناتج عن التحويل. لهذا قد يبدأ الطلب إلى مضيف مسموح ثم يوجّه الخادم العميل إلى وجهة مختلفة.

توثيق Apple يحدد callback \`URLSessionTaskDelegate.urlSession(_:task:willPerformHTTPRedirection:newRequest:completionHandler:)\` لاستلام الطلب الجديد، ويذكر أن callback لا يُستدعى لجلسات الخلفية التي تتبع التحويلات تلقائياً. لذلك لا يصح وصف هذه الآلية بأنها تغطي كل تحويلات URLSession.

## التصميم

- تمرير معلومات المصدر والوجهة بعد تحليل URL موثوق، مع عنوان \`newRequest\` الفعلي الذي أعادته URLSession.
- إعادة تقييم المضيف والطريقة والمسار والمخطط وفئات البيانات للوجهة الجديدة باستخدام محرك Endpoint ثم Shadow.
- لا يستنتج المحرك طريقة الطلب من Status Code. يستخدم الطريقة الموجودة في \`newRequest\` لأن سلوك 301/302/303 قد يغيّر الطريقة، بينما 307/308 يحافظان عليها وفق دلالات HTTP. <https://www.rfc-editor.org/rfc/rfc9110.html>
- يدعم نموذج الحالة رموز التحويل 300/301/302/303/307/308. لا يعامل 304 أو 305 أو 306 كتحويل يتبعه هذا النموذج.
- يتحقق من أن الوجهة HTTPS وعلى المنفذ الفعال 443.
- يقارن الـOrigin باستخدام المخطط والمضيف والمنفذ، دون الاحتفاظ بهذه القيم في النتيجة.
- حد المراقبة 10 قفزات لكل مهمة، ويجب على الـAdapter عدّها لكل Task. تجاوزه ينتج \`HOP_LIMIT_REVIEW\` ولا يقطع الطلب في وضع Shadow.
- كل نتيجة عادية تعيد \`PASS_THROUGH\` حتى لو كان القرار الافتراضي \`WOULD_BLOCK\` أو \`NEEDS_REVIEW\`. قفل الطوارئ وحجر المضيف فقط يحتفظان بـ\`BLOCK_EMERGENCY\`.

## الخصوصية

\`HGRedirectResult\` لا يخزن URL أو Host أو Path أو Query أو Headers أو Body أو Cookies أو Tokens أو Task ID أو اسم حساب أو Device ID. يحوي فقط:
- فئة الحدث والسبب.
- إجراء Shadow.
- قرار الوجهة وسببه.
- Status Code ورقم القفزة.
- علم تغير الـOrigin.
- رقم قاعدة المطابقة.

الملف لا يسجل ولا يحفظ ولا يرسل شيئاً، ولا يخصص ذاكرة ديناميكياً.

## الملفات المضافة

- \`HimayatiRedirectPolicy.h\`
- \`HimayatiRedirectPolicy.c\`
- \`tests/test_redirect_policy.py\`
- \`PHASE6_REDIRECT_POLICY_AR.md\`

## الاختبارات

ملف الاختبار يغطي رموز التحويل، والوجهة الدقيقة، والتحويل إلى نطاق خارجي، وDowngrade من HTTPS، والمنفذ غير القياسي، وتغير الـOrigin، وطريقة الطلب الفعلية، وحد القفزات، والطوارئ والحجر، والبيانات الحساسة، وعدم تسريب بيانات الطلب.

يجب تشغيل كامل مجموعة GitHub Actions على هذا الفرع. لا يعلن هذا التقرير نجاح CI قبل رؤية التشغيل.

## القيود الحاسمة

1. هذه مكتبة سياسة مستقلة وليست Hookاً على URLSession.
2. Apple تذكر صراحةً أن callback يُستدعى في جلسات default وephemeral فقط؛ جلسات background تتبع التحويلات تلقائياً، لذلك لا تغطيها هذه الآلية. <https://developer.apple.com/documentation/foundation/urlsessiontaskdelegate/urlsession%28_%3Atask%3Awillperformhttpredirection%3Anewrequest%3Acompletionhandler%3A%29>
3. الـAdapter المستقبلي يجب أن يحلل URL الجديد بواسطة Foundation URL parser، ويمرر \`newRequest\` نفسه والطريقة الفعلية، ولا يعيد بناء العنوان من Location يدوياً.
4. يجب إنشاء عدّاد قفزات مرتبط بعمر URLSessionTask، ومنع إعادة استخدام عداد Task من طلب آخر، دون تخزين URL أو هوية المستخدم.
5. نتيجة Shadow العادية لا تمنع التحويل؛ هذا متعمد حتى لا تتعطل وظائف اللعب خلال مرحلة الرصد. لا يجوز تسويق هذه المرحلة كحماية تنفيذية.
6. لا توجد بيانات جهاز فعلية أو Endpoint inventory هنا، ولا يوجد تحقق على iPhone أو Roblox أو LiveContainer.

## ما لم يتغير

- \`Tweak.xm\` لم يتغير.
- \`Makefile\` لم يتغير.
- لا Hooks أو Swizzling جديدة.
- لم يتم إنشاء Dylib.
- لم يتم دمج PR #3 أو PR #4.
- V6.1 تبقى النسخة المرجعية.

## قرار المرحلة

هذا تنفيذ نموذج إعادة تقييم Redirect مستقل فقط. يتطلب الانتقال إلى التكامل الحي Adapterاً موثوقاً، وإثباتاً بأن delegate callback يستهدف جلسات التطبيق المعنية، وتحقيقاً منفصلاً لمسارات background sessions، ثم Shadow runtime بحساب ثانوي. لا تعني نتائج الاختبارات الوحدوية تغطية كل مسارات iOS.
