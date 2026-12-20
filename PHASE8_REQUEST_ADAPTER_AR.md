# المرحلة الثامنة: Request-to-Policy Adapter

**الفرع:** dev/phase8-request-adapter  
**الأساس:** فرع المرحلة السابعة بعد نجاح CI (271/271).  
**الحالة:** Adapter C مستقل واختبارات تكامل؛ لا يوجد URLSession Hook أو تكامل في Dylib.

## الهدف

تربط هذه المرحلة ثلاثة مكونات سبق اختبارها بشكل مستقل:
1. Request Metadata Inspector.
2. Exact Endpoint Policy.
3. Shadow Observer.

المقصود هو توحيد تدفق البيانات والقرار دون تكرار محلل URL أو تمرير قيم سرية إلى نتيجة السياسة.

## عقد Foundation للـAdapter المستقبل

على طبقة Objective-C/Swift المستقبلية أن تأخذ بيانات الطلب الفعلي من Foundation:
- URLComponents(url:resolvingAgainstBaseURL:false) للتحقق من مكونات URL.
- scheme وhost من URLComponents.
- percentEncodedPath وليس path، لأن path يزيل percent encoding.
- percentEncodedQuery وليس queryItems المعاد بناؤها، حتى تبقى أسماء المفاتيح الملتبسة قابلة للكشف.
- المنفذ الفعال من port، مع استخدام الافتراضي الصحيح للمخطط.
- كشف user/password في URLComponents وتمرير userinfo flag.
- أسماء الترويسات فقط من URLRequest.allHTTPHeaderFields.keys. لا تمرر القيم.
- httpBody Data إذا كان متاحاً كاملاً. لا يُستهلك httpBodyStream ولا يُقرأ؛ يمرر كـ streamed/incomplete.
- تحديد BodyKind من Content-Type بعد تحليل نوع الوسائط، وأي ترميز/تنسيق غير مدعوم يبقى OTHER/incomplete.

هذا العقد موثق فقط، وليس كود Foundation bridge منفذاً في هذه المرحلة.

## سلوك الـAdapter

- يستدعي HGRequestInspect على بيانات الترويسات والاستعلام والجسم.
- ينقل data_flags إلى HGEndpointInput.observed_data_flags.
- ينقل inspection_complete إلى HGEndpointInput.body_inspection_complete.
- يمرر scheme/host/method/path إلى HGEndpointPolicy عبر Shadow.
- يطلب HTTPS والمنفذ الفعال 443، ويرفض URL userinfo، ويشترط أن تكون path/query من المصدر percent-encoded الموثوق.
- أي نقص أو غموض في تحليل URL أو محتوى الطلب يضيف أعلاماً حساسة محافظة ويجعل فحص الطلب غير مكتمل، وبذلك لا يسمح Exact Endpoint Policy بالطلب.
- قفل الطوارئ والحجر يبقيان أعلى أولوية ويصدران EMERGENCY_BLOCK.
- القرارات الاعتيادية تبقى Shadow pass-through، ولا تغير حركة الشبكة.

## الخصوصية

النتيجة تحتوي فقط على:
- Adapter reason.
- Inspector reason.
- data flags.
- inspection_complete.
- HGShadowResult enum/index fields.

لا تحتوي النتيجة على URL أو Host أو Path أو Query أو Header value أو Body أو Cookie أو Token أو هوية مهمة أو حساب أو جهاز. لا ينفذ هذا المكوّن logging أو persistence أو network I/O أو تخصيص ذاكرة ديناميكي.

## الملفات المضافة

- HimayatiRequestAdapter.h
- HimayatiRequestAdapter.c
- tests/test_request_adapter.py
- PHASE8_REQUEST_ADAPTER_AR.md

يحتوي الاختبار على 38 حالة تكامل تشمل السماح الدقيق في Shadow، التصنيفات الحساسة، عدم اكتمال URL، المنافذ والمخططات، userinfo، أنواع الجسم، الكتابة، المضيف الخارجي، الطوارئ، وعدم تسريب بيانات الطلب.

## حدود مهمة

1. هذا C adapter لا ينشئ URLComponents ولا يقرأ URLRequest بنفسه. يجب أن تبقى Foundation bridge منفصلة ومراجعة.
2. C adapter لا يقرأ قيم HTTP headers؛ يأخذ أسماءها فقط.
3. لا يستهلك streams. Apple توضح أن httpBodyStream مخصص للفحص فقط، ولا ينبغي للمتصل العبث به.
4. لا يعالج multipart، protobuf، MessagePack، CBOR، الضغط، WebSocket، UDP أو WebRTC.
5. لا يثبت أن كل الطلبات تمر عبر URLSession أو أن كل جلسات iOS مرئية للـAdapter.
6. لا توجد حالياً قواعد Roblox إنتاجية؛ مسارات الاختبارات اصطناعية فقط.
7. Shadow لا يمنع الطلبات العادية حتى لو كان قرار السياسة would-block. هذه مرحلة رصد وليست حظراً تنفيذياً.

## ما لم يتغير

- Tweak.xm لم يتغير.
- Makefile لم يتغير.
- لا Hooks أو Swizzling.
- لم يتم بناء Dylib.
- لم يتم دمج PRs السابقة.
- V6.1 تبقى نقطة الرجوع.

## المصادر الفنية

- Apple URLComponents وpercentEncodedPath: https://developer.apple.com/documentation/foundation/nsurlcomponents/percentencodedpath
- Apple percentEncodedQuery: https://developer.apple.com/documentation/foundation/nsurlcomponents/percentencodedquery
- Apple URLRequest allHTTPHeaderFields: https://developer.apple.com/documentation/foundation/urlrequest/allhttpheaderfields
- Apple URLRequest httpBodyStream: https://developer.apple.com/documentation/foundation/urlrequest/httpbodystream
- RFC 9110: أسماء HTTP field غير حساسة لحالة الأحرف: https://www.rfc-editor.org/rfc/rfc9110.html

## قرار المرحلة

هذا Adapter تكاملي على مستوى C فقط. يجب تشغيل مجموعة GitHub Actions كاملة على هذا الفرع. بعد نجاح CI، الخطوة التالية الممكنة هي Foundation bridge منفصلة مع اختبارات macOS/iOS simulator، ثم Shadow device test بحساب ثانوي. لا يجوز وصف هذا الفرع بأنه حماية حية داخل Roblox.
