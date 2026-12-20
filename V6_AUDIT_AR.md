# تقرير التوافق واختبار التشغيل لـ Himayati V6.1

**مرجع مصدر V6.1:** commit البناء `790042fcd4fa39af2c94375c2d14f926e8804073`  
**رأس `main` عند فحص المرحلة صفر:** `c9819ad9a59804dff6ed093f39769d7ede2a6acd`  
**نوع التحقق:** بناء ناجح، 37 اختبار مصدر، فحص بصمات الحزمة، واختبار تشغيل أولي على جهاز فعلي وفق إفادة المستخدم.

## سبب تعديل التوافق

أبلغ المستخدم سابقاً أن Roblox يغلق بعد تحميل Dylib V6. لم يتوفر Crash Log يحدد السبب. لذلك عُدلت V6.1 احترازياً لتقليل نقاط الربط منخفضة المستوى.

## التغيير في V6.1

- تعطيل خطافات C الاختيارية `%hookf` لـNetwork.framework وCFNetwork.
- حذف روابط Frameworks غير اللازمة لهذه الخطافات من Makefile.
- الإبقاء على خطافات Objective-C لـNSURLSessionTask وNSURLConnection.
- حذف عدادات NW/CF من اللوحة والتوثيق.
- إضافة اختبارات عقدية تمنع إعادة إدخال خطافات C الاختيارية دون مراجعة مستقلة.

## التحقق من البناء والحزمة

- نجحت الاختبارات الـ37 في GitHub Actions run #13 (`50417409633`) ثم نجحت بعد فك الحزمة الكاملة.
- نجح بناء Theos وإنتاج Mach-O 64-bit arm64.
- Target البناء iOS 15.0 مع iPhoneOS 16.5 SDK.
- نجح تعديل install name واعتماد Substrate إلى `@rpath/CydiaSubstrate.framework/CydiaSubstrate`.
- أعيد تنزيل Artifacts في 2026-12-20 وفحص ZIP integrity.
- بصمة Dylib الداخلية تطابق ملف `SHA256SUMS.txt`.

| العنصر | القيمة |
|---|---|
| Dylib SHA-256 | `92ec3fae5f45d64ee405754d7eb67265f5d2f1f43b584ad35c19051efea6db7f` |
| Complete ZIP SHA-256 | `6e85ef5a5f12878ed8bcbb6fc7f9ebc58a0bfe2323e6378741ea06ccf2bdd2f2` |
| Workflow run | `50417409633` |
| Build commit | `790042fcd4fa39af2c94375c2d14f926e8804073` |

مقارنة commit البناء مع رأس `main` الحالي أظهرت سبعة commits لاحقة شملت تعديلات التوثيق وحذف Workflow مؤقت. لم تتغير `Tweak.xm` أو `Makefile` أو Workflow البناء الرسمي.

## اختبار الجهاز الذي أبلغ عنه المستخدم

في 2026-12-20 أفاد المستخدم بأنه شغّل V6.1 داخل Roblox لمدة 10 دقائق في الوضع الصارم، ولم يلاحظ تعطّل أي وظيفة أثناء تلك الجلسة.

هذه نتيجة اختبار تشغيل أولي (smoke test) ناجحة بحسب ملاحظة المستخدم. وهي تدعم أن النسخة أقل عرضة لمشكلة الإقلاع التي ظهرت سابقاً في بيئة الاختبار، لكنها لا تثبت أن سبب العطل الأصلي قد شُخّص، ولا تثبت اكتمال تغطية الحماية.

لم يتم توفير Crash Log أو trace شبكي تفصيلي أو مصفوفة طلبات اختبار ضمن هذه الجلسة.

## ما لا يزال غير مثبت

- مراقبة كل اتصالات الشبكة أو كل واجهات iOS.
- تغطية Network.framework وCFNetwork وBSD/raw sockets وWebSocket/WebRTC/QUIC ومسارات Delta/Executor الأصلية.
- لم تتم مراجعة تحويلات HTTP بالكامل؛ خطاف `NSURLSessionTask -resume` يفحص الطلب الأولي ولا يعترض `willPerformHTTPRedirection`.
- فحص أجسام HTTP streams أو كل البيانات الثنائية والمشفرة.
- كشف كل أنواع التعمية أو التحميل والتنفيذ الديناميكي في Luau.
- اختبارات هجوم مصطنعة تؤكد صحة قرارات ALLOW/BLOCK/REVIEW.
- اختبار شامل للوضع المتوازن وقفل الطوارئ والأداء تحت الضغط.

## قرار التوافق

- تبقى V6.1 النسخة المرجعية المستقرة للاختبار.
- لا تُعاد خطافات C المعطلة دون اختبار مستقل وإثبات توافق.
- لا تُستخدم أرقام الحظر كمقياس لعدد الهجمات.
- لا يوصف Tweak بأنه VPN أو جدار حماية شامل للنظام.
- لا تُجرى تغييرات كود على V6.1 خلال المرحلة صفر.

## ملاحظات Apple URL Filter

تم توثيق دراسة أولية لواجهة Apple URL Filter في `PHASE0_BASELINE_AR.md`. واجهة URL Filter في iOS 26+ تفلتر طلبات URL التي تمر عبر WebKit وURLSession، ولا تفلتر الحزم أو البروتوكولات الأخرى تلقائياً. كما تتطلب URL Filter app extension و`url-filter-provider` entitlement وBloom prefilter وخادم PIR وPrivacy Pass Issuer. تتطلب موافقة Apple على OHTTP Relay قبل التوزيع الموقّع؛ أما البناء التطويري الموقّع فمستثنى وفق WWDC25. يجب إثبات صلاحية entitlement والتوقيع والتثبيت على الجهاز قبل اعتماد هذا المسار.

## سياسة البناء

Workflow العام الرسمي على `main` يعمل عبر `workflow_dispatch` فقط ويتطلب `confirm_build=true`. يستخدم Ubuntu 24.04 وTheos وiPhoneOS16.5 SDK المثبتين بالإصدارات والمعرفات المحددة. هذا Workflow يبني Dylib، ولا يبني تطبيق Xcode أو URL Filter app extension. تنفيذ تطبيق iOS مستقل سيحتاج مسار بناء وتوقيع منفصلاً، ولن تُضاف له أسرار توقيع إلى المستودع العام.

هذا التقرير يوثق اختبار تشغيل أولي فقط. لا يثبت اكتمال الحماية أو تغطية الشبكة أو جاهزية التوزيع العام.


## تحديث خط الأساس الموحد — 2026-12-20

تم إنشاء فرع مرجعي مستقل `stable/v6.1-build-13` يشير إلى commit البناء `790042fcd4fa39af2c94375c2d14f926e8804073`. بصمات Git blob لـ`Tweak.xm` و`Makefile` بقيت مطابقة لنسخة V6.1 عبر `main` الحالي وفرع Hardening.

فرع `hardening` يحتوي نماذج مستقلة لمراحل Endpoint/Shadow/Redirect/Inspector/Adapter/Foundation. لا يوجد تكامل لهذه النماذج داخل `Tweak.xm` ولا بناء Dylib جديد.

GitHub يعرض `main protected=false`؛ يجب تفعيل Branch Protection قبل اعتبار main محمياً. دراسة Apple URL Filter المحدثة في `PHASE0_APPLE_URL_FILTER_FEASIBILITY_AR.md` تترك entitlement والتوقيع وتثبيت العينة كعناصر غير مثبتة.


## تحقق Hardening الموحد — 2026-12-20

- Linux policy suite: 318/318 ناجحة في run #11 (`50577596986`).
- macOS Foundation suite: 31 assertions و0 failures في run #2 (`50577599636`).
- فاحص entitlement اجتاز 9 اختبارات fixtures؛ لم يفحص provisioning profile حقيقياً.
- V6.1 بقيت كما هي؛ لم يتم بناء Dylib من فرع Hardening.
- `main` غير محمي حتى تاريخ هذا الفحص (`protected=false`).
