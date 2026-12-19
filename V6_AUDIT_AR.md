# تقرير التدقيق الساكن لـ Himayati V6

**الفرع:** `main` في المستودع العام `himayati-v6-public`  
**المصدر:** لقطة مصدر V6 نظيفة منشورة بتاريخ 2026-12-19 من دون نقل سجل Git الأصلي.  
**نوع التدقيق:** مراجعة مصدر وتوثيق، وليست نتيجة بناء أو اختبار على iPhone.

## ما تمت مراجعته

- خطاف `nw_connection_create` وتواقيعه وفق واجهة Apple Network.
- خطاف `CFHTTPMessageCreateRequest`.
- خطافا `CFReadStreamCreateForHTTPRequest` و`CFReadStreamCreateForStreamedHTTPRequest`.
- وضع خطافات الدوال داخل مجموعة Logos وتهيئتها من `%ctor`.
- استمرار استدعاء الدالة الأصلية عبر `%orig` في كل خطاف تمت مراجعته.
- سياسة Workflow في فرع التطوير: تشغيل يدوي فقط عبر `workflow_dispatch` مع تأكيد صريح `confirm_build` افتراضيه `false`.
- تطابق إصدار SDK في `Makefile` مع أرشيف `iPhoneOS16.5.sdk` المثبت عبر معرف Release وAsset من Theos.

## النتائج

1. تواقيع الدوال الأربع المرصودة تتطابق مع واجهات Apple الموثقة.
2. كل خطاف مراقبة يستدعي التسجيل قبل إعادة نتيجة الدالة الأصلية، ولا يحتوي جسم الخطافات على استدعاء إلغاء اتصال.
3. الرصد يسجل اسم المضيف أو تصنيف endpoint عام فقط؛ لا يجمع body أو headers أو query.
4. أحداث Network.framework هي أحداث إنشاء/تهيئة، ولا تثبت بدء الاتصال أو اكتماله أو إرسال بيانات.
5. دوال CFReadStream المستخدمة قديمة ومعلّمة Deprecated من Apple. قد ترصد تطبيقات أو مسارات توافق قديمة فقط، ولا ينبغي الاعتماد عليها لتغطية HTTP الحديثة.
6. العدادات قد تتداخل بين URLSession وNetwork.framework وCFNetwork، ولا تمثل عدد اتصالات فريدة.
7. Workflow في المستودع العام يعمل من `main` عبر `workflow_dispatch` فقط؛ لا يوجد محفز `push`، ويشترط تفعيل `confirm_build` صراحةً قبل تخصيص Runner.
8. تم تثبيت `TARGET` على `iphone:clang:16.5:15.0`، مع تثبيت SDK نفسه عبر Release `master-146e41f` ومعرّف الأصل `137098925` بدلاً من جلب أحدث قائمة SDK وقت البناء.

## ما تم التحقق منه في بناء V6

- نجحت اختبارات Python الـ42 في GitHub Actions run #3 (`50414328332`).
- نجح بناء Theos وإنتاج `Himayati.dylib` بصيغة Mach-O 64-bit arm64.
- يعلن Mach-O منصة iOS، وSDK 16.5، والحد الأدنى iOS 15.0.
- نجح تعديل install name وفحص اعتماد Substrate إلى `@rpath/CydiaSubstrate.framework/CydiaSubstrate`.
- نجح رفع Artifact للـDylib والحزمة الكاملة، وتم تنزيل الحزمة وفحص جميع قيم SHA-256 بنجاح.
- معلومات البناء موثقة في `Build-Info.txt`، وبصمات الملفات في `SHA256SUMS.txt`.

## ما لم يتم إثباته بعد

- لم يتم إثبات تحميل dylib أو ربط الخطافات داخل Roblox/LiveContainer.
- لم يتم اختبار السلوك على iPhone فعلي.
- لم يتم إثبات تغطية Delta/Executor أو Network.framework أو CFNetwork بالكامل.
- لم تتم مراجعة تحويلات HTTP في URLSession بصورة تغطي كل أنواع الجلسات؛ `NSURLSessionTask -resume` يفحص الطلب الأولي، لكن V6 لا يعترض `URLSessionTaskDelegate` callback المسمى `willPerformHTTPRedirection`. قد يبقى تحويل من نطاق first-party مسموح إلى مضيف خارجي خارج سياسة الحظر الحالية. وتوضح Apple أن callback يخص جلسات default وephemeral، بينما جلسات background تتبع التحويلات تلقائياً.

## بوابة القبول قبل اعتبار V6 جاهزاً للاستخدام

نجاح Compile والاختبارات لا يساوي إثبات عمل الحماية أثناء التشغيل. قبل اعتبار V6 جاهزاً للاستخدام:

- اختبار تحميل على بيئة LiveContainer تجريبية.
- اختبار Roblox بحساب غير أساسي.
- اختبار سلوك الواجهة والحظر والرصد من دون تعطيل الاتصالات المشروعة.
- توثيق أي قيود أو تعطل في Roblox أو Delta بدل الادعاء بالحماية الكاملة.

## مراجع الواجهات

- Theos Logos `%hookf`: https://theos.dev/docs/logos-syntax
- Apple `nw_connection_create`: https://developer.apple.com/documentation/network/nw_connection_create
- Apple `nw_endpoint_get_hostname`: https://developer.apple.com/documentation/network/nw_endpoint_get_hostname
- Apple `CFHTTPMessageCreateRequest`: https://developer.apple.com/documentation/cfnetwork/cfhttpmessagecreaterequest
- Apple `CFReadStreamCreateForHTTPRequest`: https://developer.apple.com/documentation/cfnetwork/cfreadstreamcreateforhttprequest
- Apple `CFReadStreamCreateForStreamedHTTPRequest`: https://developer.apple.com/documentation/cfnetwork/cfreadstreamcreateforstreamedhttprequest
- Apple URLSession redirect callback: https://developer.apple.com/documentation/foundation/urlsessiontaskdelegate/urlsession%28_%3Atask%3Awillperformhttpredirection%3Anewrequest%3Acompletionhandler%3A
## تحديث سياسة البناء وتثبيت SDK
بعد التدقيق، تم تعديل Workflow على فرع التطوير ليعمل يدوياً فقط، مع إدخال تأكيد boolean افتراضيه `false`. كما أضيف فحص مسبق لوجود Theos clang ومسارات ترويسات Foundation وNetwork وCFNetwork قبل التجميع، وتم تحديث الحزمة لتشمل هذا التقرير واختبارات المصدر الجديدة.

ثُبّت `TARGET` في Makefile على `iphone:clang:16.5:15.0`، ويجلب Workflow أرشيف SDK المحدد بالـRelease ID `131254570` والـAsset ID `137098925` ثم يتحقق من وجود SDK وترويسات الأطر المطلوبة. يستخدم Workflow صورة `ubuntu-24.04` صراحةً. هذا يقلل تغيّر مصادر البناء، لكنه لا يثبت سلامة الأرشيف بتوقيع مستقل لأن GitHub لم يعرض digest مسبقاً لهذا الأصل.

هذا تعديل إعدادات واختبارات ساكنة فقط. لا يثبت نجاح تثبيت Theos أو تجميع Mach-O أو تحميل Dylib. يجب اختبار هذه المراحل في تشغيل بناء مؤكد لاحقاً.
