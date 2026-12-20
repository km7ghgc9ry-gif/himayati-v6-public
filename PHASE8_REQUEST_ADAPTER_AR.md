# المرحلة الثامنة: Request-to-Policy Adapter

**الفرع:** dev/phase8-request-adapter  
**الأساس:** فرع المرحلة السابعة بعد نجاح CI (271/271).  
**الحالة:** Adapter C مستقل واختبارات تكامل؛ لا يوجد URLSession Hook أو تكامل في Dylib.

## الهدف
تربط هذه المرحلة Request Metadata Inspector وExact Endpoint Policy وShadow Observer دون إعادة تحليل URL أو تمرير القيم السرية إلى نتيجة السياسة.

## عقد Foundation للـAdapter المستقبلي
يجب على طبقة Objective-C/Swift المستقبلية استخدام:
- URLComponents(url:resolvingAgainstBaseURL:false) للتحقق من مكونات URL.
- scheme وhost من URLComponents.
- percentEncodedPath وليس path، لأن path يزيل percent encoding.
- percentEncodedQuery وليس queryItems المعاد بناؤها.
- المنفذ الفعال من port أو المنفذ الافتراضي الصحيح للمخطط.
- فحص user/password في URLComponents.
- أسماء الترويسات فقط من URLRequest.allHTTPHeaderFields.keys. لا تمرر القيم.
- httpBody Data فقط عندما يكون الالتقاط كاملاً. لا تستهلك httpBodyStream؛ مرره streamed/incomplete.
- تحديد BodyKind من Content-Type؛ أي تنسيق غير مدعوم يبقى OTHER/incomplete.

هذا العقد موثق فقط، وليس Foundation bridge منفذاً في هذه المرحلة.

## سلوك الـAdapter
- يستدعي HGRequestInspect على أسماء الترويسات وQuery والجسم.
- ينقل data_flags إلى HGEndpointInput.observed_data_flags.
- ينقل inspection_complete إلى body_inspection_complete.
- يمرر scheme/host/method/path إلى محرك Endpoint عبر Shadow.
- يشترط HTTPS والمنفذ الفعال 443، ويرفض userinfo، ويشترط أن تكون path/query من مصدر percent-encoded موثوق.
- أي نقص أو غموض في URL أو الطلب يضيف أعلام حساسية محافظة ويجعل الفحص غير مكتمل. لا يتحول النقص إلى سماح.
- قفل الطوارئ والحجر يبقيان أعلى أولوية. القرارات العادية تبقى Shadow pass-through.

## الخصوصية
النتيجة تحتوي فقط adapter reason وinspector reason وdata flags وحالة اكتمال الفحص وحقول HGShadowResult. لا تحتوي URL أو Host أو Path أو Query أو قيم Header أو Body أو Cookie أو Token أو هوية مهمة أو حساب أو جهاز. لا يوجد logging أو persistence أو network I/O أو تخصيص ديناميكي.

## الملفات المضافة
- HimayatiRequestAdapter.h
- HimayatiRequestAdapter.c
- tests/test_request_adapter.py
- PHASE8_REQUEST_ADAPTER_AR.md

يحتوي ملف الاختبارات على 38 اختبار تكامل تشمل السماح الدقيق، تصنيف البيانات، عدم اكتمال URL، المنافذ والمخططات، userinfo، أنواع الجسم، الكتابة، المضيف الخارجي، الطوارئ، وعدم تسريب بيانات الطلب.

## القيود
1. C adapter لا ينشئ URLComponents ولا يقرأ URLRequest بنفسه؛ Foundation bridge تبقى منفصلة.
2. لا يقرأ قيم HTTP headers.
3. لا يستهلك streams. Apple توضح أن httpBodyStream مخصص للفحص فقط ولا ينبغي العبث به.
4. لا يدعم multipart أو protobuf أو MessagePack أو CBOR أو الضغط أو WebSocket أو UDP أو WebRTC.
5. لا يثبت أن كل طلبات iOS تمر عبر URLSession أو أن كل الجلسات مرئية.
6. لا توجد قواعد Roblox إنتاجية؛ مسارات الاختبار اصطناعية.
7. Shadow لا يمنع الطلبات العادية حتى إذا كان القرار المتوقع would-block. هذه مرحلة رصد لا حظر تنفيذي.

## ما لم يتغير
- Tweak.xm لم يتغير.
- Makefile لم يتغير.
- لا Hooks أو Swizzling.
- لم يتم بناء Dylib.
- V6.1 تبقى نقطة الرجوع.

## المصادر الفنية
- Apple URLComponents percentEncodedPath: https://developer.apple.com/documentation/foundation/nsurlcomponents/percentencodedpath
- Apple URLComponents percentEncodedQuery: https://developer.apple.com/documentation/foundation/nsurlcomponents/percentencodedquery
- Apple URLRequest allHTTPHeaderFields: https://developer.apple.com/documentation/foundation/urlrequest/allhttpheaderfields
- Apple URLRequest httpBodyStream: https://developer.apple.com/documentation/foundation/urlrequest/httpbodystream
- RFC 9110 HTTP field names: https://www.rfc-editor.org/rfc/rfc9110.html

## نتيجة CI والإصلاح

- التشغيل رقم 7 (`50576190439`) فشل أثناء ترجمة C بسبب ثلاثة محارف نهاية سطر مكتوبة كـ`'\\\\0'` بدلاً من `'\\0'` في مقارنة مخطط HTTPS داخل `HimayatiRequestAdapter.c`.
- تم تصحيح المحارف الثلاثة إلى إنهاء C الصحيح `'\\0'`.
- أضيف تشغيل تلقائي عند push إلى `dev/phase8-request-adapter` فقط، مع بقاء التشغيل اليدوي متاحاً.
- التشغيل رقم 8 (`50576400829`) نجح: **309/309 اختباراً** (`Ran 309 tests ... OK`)، بما يشمل ترجمة Adapter + Inspector + Shadow + Endpoint + Host واختبارات التكامل الـ38.
- نتيجة CI تثبت نجاح مجموعة الاختبارات على GitHub runner، ولا تثبت تشغيل الكود داخل Roblox أو iOS.

## قرار المرحلة
هذا Adapter تكاملي على مستوى C فقط. يجب تشغيل GitHub Actions الكامل على هذا الفرع. بعد نجاح CI، يمكن بناء Foundation bridge منفصلة مع اختبارات Simulator، ثم Shadow device test بحساب ثانوي. لا يصح وصف الفرع بأنه حماية حية داخل Roblox.
