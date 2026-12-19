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

## ما يجب التحقق منه بعد البناء
- نجاح مجموعة اختبارات Python كاملة.
- نجاح بناء Theos وإنتاج Mach-O arm64 وفحص اعتماد Substrate.
- اختبار الإقلاع في LiveContainer مع نسخة واحدة فقط من Dylib ضمن مجلد Roblox الخاص.
- إذا استمر الخروج، يلزم Crash Log من iOS لتحديد السبب الدقيق؛ لا نستمر في التخمين.
- لم تتم مراجعة تحويلات HTTP في URLSession بصورة تغطي كل أنواع الجلسات؛ خطاف `NSURLSessionTask -resume` يفحص الطلب الأولي فقط، ولا يعترض `willPerformHTTPRedirection`. جلسات الخلفية تتبع التحويلات تلقائياً، لذلك تبقى هذه فجوة معلنة.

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
