# تقرير التوافق وإعادة الاختبار لـ Himayati V6.1

**الفرع:** `main` في المستودع العام `himayati-v6-public`  
**المصدر:** لقطة مصدر V6 نظيفة منشورة بتاريخ 2026-12-19 من دون نقل سجل Git الأصلي.  
**نوع التدقيق:** تعديل توافق مع بناء Theos ناجح وفحص حزمة، دون اختبار تحميل على iPhone.

## سبب التعديل
أبلغ المستخدم أن Roblox يغلق مباشرة بعد تحميل Dylib V6، وتكرر ذلك بعد محاولة ثانية. لم يتوفر Crash Log، لذلك لا يمكن الجزم بسبب الخروج.

## التغيير في V6.1
- تعطيل خطافات C الاختيارية `%hookf` لـNetwork.framework وCFNetwork.
- حذف روابط Frameworks غير اللازمة لهذه الخطافات من Makefile.
- الإبقاء على خطافات Objective-C لـNSURLSessionTask وNSURLConnection.
- حذف عدادات NW/CF من اللوحة والتوثيق حتى لا تدعي النسخة رصداً لم يعد موجوداً.
- إضافة اختبارات عقدية تمنع إعادة إدخال خطافات C الاختيارية دون مراجعة منفصلة.

## ما تم التحقق منه في بناء V6.1
- نجحت الاختبارات الـ37 في GitHub Actions run #13 (`50417409633`) ونجحت مرة أخرى بعد فك الحزمة الكاملة.
- نجح بناء Theos وإنتاج `Himayati.dylib` بصيغة Mach-O 64-bit arm64.
- هدف البناء iOS 15.0 مع iPhoneOS 16.5 SDK.
- نجح تعديل install name وفحص اعتماد Substrate إلى `@rpath/CydiaSubstrate.framework/CydiaSubstrate`.
- نجح رفع Dylib والحزمة الكاملة، وجميع قيم SHA-256 في `SHA256SUMS.txt` مطابقة.
- SHA-256 لملف Dylib: `92ec3fae5f45d64ee405754d7eb67265f5d2f1f43b584ad35c19051efea6db7f`.

## ما لم يتم إثباته بعد
- لم يتم اختبار تحميل V6.1 أو سلوك الخطافات داخل Roblox/LiveContainer على iPhone فعلي.
- تعطيل خطافات C الاختيارية تغيير احترازي لتقليل تعقيد الإقلاع؛ لا يوجد Crash Log يثبت أنها السبب الأصلي للخروج.
- لم تتم مراجعة تحويلات HTTP في URLSession بصورة تغطي كل أنواع الجلسات؛ خطاف `NSURLSessionTask -resume` يفحص الطلب الأولي فقط، ولا يعترض `willPerformHTTPRedirection`. جلسات الخلفية تتبع التحويلات تلقائياً، لذلك تبقى هذه فجوة معلنة.

## الخطوة المطلوبة قبل اعتبار النسخة مستقرة
- إزالة نسخة V6.0 وأي نسخة مكررة من LiveContainer.
- وضع Dylib V6.1 مرة واحدة في مجلد Tweak مخصص لنسخة Roblox التجريبية.
- التأكد من تعيين المجلد إلى Roblox ومن أن TweakLoader غير معطل، ثم إعادة Sign إذا لزم.
- إذا استمر الخروج، تعطيل TweakLoader وإرفاق Crash Log من iOS بدلاً من التخمين أو تكرار المحاولات.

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
