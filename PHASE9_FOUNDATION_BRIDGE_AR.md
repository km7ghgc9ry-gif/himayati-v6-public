# المرحلة التاسعة: Foundation Bridge

**الفرع:** dev/phase9-foundation-bridge  
**الأساس:** Phase 8 بعد نجاح CI (309/309).  
**الحالة:** Objective-C Foundation bridge مع اختبار أصلي على macOS؛ لا يوجد Runtime hook أو Dylib build.

## الهدف

تحويل عقد Phase 8 من مواصفات إدخال C إلى جسر Foundation فعلي يستقبل NSURLRequest ويستخرج بياناته الآمنة ثم يمررها إلى HGRequestAdapterEvaluate.

## ما تنفذه Foundation Bridge

- تنشئ NSURLComponents من URL الفعلي للطلب باستخدام resolvingAgainstBaseURL:NO.
- تقرأ scheme وhost وHTTPMethod.
- تستخدم percentEncodedPath وpercentEncodedQuery، ولا تستخدم المسارات أو الاستعلامات المنزوعة الترميز.
- تحسب المنفذ الفعال: المنفذ الصريح، أو 443 لـHTTPS، أو 80 لـHTTP.
- تكشف وجود URL userinfo عبر user/password.
- تمرر أسماء allHTTPHeaderFields فقط إلى Request Inspector، ولا تمرر قيمها.
- تقرأ Content-Type وحده لتحديد JSON أو application/x-www-form-urlencoded أو نوع غير مدعوم.
- تفحص NSData الموجودة في httpBody عندما لا يوجد stream.
- إذا كان httpBodyStream موجوداً، لا تفتحه ولا تقرأه ولا تنسخه؛ ترسل علامة streamed/incomplete إلى C Inspector.
- تعيد HGRequestAdapterResult الذي يتكون من metadata/enums فقط.

## اختبارات Foundation

أضيفت 10 مجموعات اختبار مع 31 assertion تشمل:
1. طلب HTTPS يطابق المسار الاختباري ويصدر WOULD_ALLOW مع PASS_THROUGH.
2. Authorization header يرفع أعلام الاعتمادات والترويسات الحساسة.
3. جسم JSON يحوي access_token يُراجع.
4. جسم Form يحوي password يُراجع.
5. httpBodyStream يبقى NSStreamStatusNotOpen بعد الفحص.
6. Body type غير مدعوم لا يُعامل كجسم آمن.
7. HTTP وURL userinfo يُرفضان إلى REVIEW.
8. المسار Percent-Encoded لا يُفك أو يطابق مساراً مختلفاً.
9. Query key المشفر يسبب incomplete inspection.
10. كتابة POST مصرّح بها على قاعدة اختبارية مع Body JSON آمن تصدر WOULD_ALLOW.

كل المضيفين والمسارات والبيانات في الاختبارات fixtures اصطناعية؛ لا يتم الاتصال بـRoblox أو إرسال أي طلب شبكة.

## CI

- Workflow منفصل: .github/workflows/foundation-bridge-tests.yml
- Runner: macos-26 مع Apple Foundation وclang.
- build script: scripts/test-foundation-bridge.sh
- يتم ترجمة ملفات C مع -std=c11 -Wall -Wextra -Werror -pedantic، ثم ترجمة Objective-C بـARC وربط Foundation وتشغيل الاختبارات.
- أضيف تشغيل Linux للمجموعة السابقة على فرع المرحلة التاسعة.
- لا يعلن التقرير نجاح CI حتى اكتمال تشغيل macOS وLinux بنجاح.

## نتائج CI

- Workflow macOS رقم 1 (`50576951723`) نجح على `macos-26`: ترجمة C الصارمة، ترجمة Objective-C، وربط Foundation وتشغيل الاختبارات. خرج الاختبار: **31 assertion، 0 failures**.
- Workflow Linux رقم 10 (`50576967758`) نجح: **309/309 اختباراً** (`Ran 309 tests ... OK`).
- هذان التشغيلان استخدما كامل ملفات Foundation Bridge والاختبارات المضافة لهذه المرحلة؛ تعديل التقرير اللاحق لم يغيّر ملفات الكود أو الاختبار.
- نتيجة macOS لا تعادل اختبار iOS Simulator أو جهاز iPhone، ولا تثبت التكامل مع Roblox.

## قيود وحدود

1. هذه bridge تستقبل NSURLRequest فقط؛ لا تنفذ Hook على URLSessionTask ولا تتعامل مع callbacks التحويلات.
2. لا تثبت أن كل Roblox traffic يمر عبر NSURLSession أو يصل إلى هذه الـBridge.
3. لا تستهلك httpBodyStream، ولذلك يبقى غير قابل للفحص ويُوسم incomplete.
4. لا تدعم multipart أو protobuf أو MessagePack أو CBOR أو ضغط gzip/br أو أجساماً ثنائية غير مدعومة.
5. يستخدم المسار المرمّز كما أعادته Foundation؛ محرك Endpoint الحالي يرفض percent-escapes في path عمداً، فهذه الطلبات ستبقى REVIEW حتى توضع سياسة تطبيع آمنة ومختبرة.
6. يقرأ الجسر Content-Type فقط من قيم الترويسات لاختيار parser؛ بقية الترويسات تمر بأسمائها فقط.
7. لا توجد قواعد Roblox إنتاجية مضافة. المسارات في الاختبارات اصطناعية فقط.

## ما لم يتغير

- Tweak.xm لم يتغير.
- Makefile لم يتغير.
- لا Hooks أو Swizzling أو URLSession delegate replacement.
- لم يتم إنشاء Dylib أو تعديل V6.1.
- V6.1 تبقى النسخة المرجعية.

## المصادر الفنية

- Apple NSURLRequest: https://developer.apple.com/documentation/foundation/nsurlrequest
- Apple NSURLComponents.percentEncodedPath: https://developer.apple.com/documentation/foundation/nsurlcomponents/percentencodedpath
- Apple NSURLComponents.percentEncodedQuery: https://developer.apple.com/documentation/foundation/nsurlcomponents/percentencodedquery
- Apple URLRequest.allHTTPHeaderFields: https://developer.apple.com/documentation/foundation/urlrequest/allhttpheaderfields
- Apple URLRequest.httpBodyStream: https://developer.apple.com/documentation/foundation/urlrequest/httpbodystream
- GitHub-hosted macOS runners: https://docs.github.com/en/actions/reference/runners/github-hosted-runners

## قرار المرحلة

Foundation Bridge منفذة كـObjective-C module مستقل. لا يجوز دمجها أو ربطها داخل Roblox قبل نجاح CI الأصلي على macOS، ومراجعة API/ABI، ثم اختبار Simulator منفصل، ثم Shadow device test بحساب ثانوي. هذه المرحلة لا تدعي حماية حية.
## تحديث تصنيف MIME وContent-Encoding — 2026-12-20

حدّثنا `HGBodyKindForRequest` داخل Foundation bridge ليقرأ قيم `Content-Type` و`Content-Encoding` مؤقتاً لغرض التصنيف فقط:

| Metadata من NSURLRequest | Body kind | النتيجة |
|---|---|---|
| `multipart/*` | MULTIPART | unsupported-multipart |
| أي Content-Encoding غير فارغ وغير identity، بما فيه gzip أو encoding مجهول | COMPRESSED | unsupported-content-encoding |
| application/octet-stream / protobuf / CBOR / MessagePack / image / audio / video | BINARY | unsupported-binary-format |
| application/json أو +json | JSON | محلل JSON الحالي |
| application/x-www-form-urlencoded | FORM_URLENCODED | محلل Form الحالي |
| نوع آخر غير معروف | OTHER | unsupported-body-kind |
| HTTPBodyStream | OTHER + streamed flag | streamed-body، دون فتح Stream |

لا يتم حفظ أو تمرير قيمة Content-Type أو Content-Encoding إلى C Inspector أو نتيجة القرار، ولا يتم حفظ multipart boundary. لا توجد إزالة ضغط أو محلل Multipart حتى الآن. `identity` يُعامل كعدم وجود تحويل كي لا يسبب رفضاً زائفاً؛ وهو قيمة محجوزة وفق HTTP semantics ولا ينبغي إرسالها كـContent-Encoding.

### اختبارات الجسر

أضيفت حالات Foundation على macOS:
- multipart/form-data مع boundary.
- gzip فوق JSON.
- Content-Encoding مجهول.
- identity لا يفسد تحليل JSON.
- application/octet-stream يصنف Binary.
- media type مجهول يبقى generic unsupported.

نتائج CI على الرأس b0c2045fde8072ae2176ab349914e8942ac0375b:
- Policy [50587972525](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50587972525): **412 Python tests + 144 unified C DecisionEngine checks**، نجاح؛ جدول Production = 0 routes.
- Foundation [50587972544](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50587972544): **44 assertions، 0 failures**.

### حدود الثقة

هذا اختبار Foundation helper على macOS، وليس Hookاً حياً. الجسر نفسه لا يزال غير مربوط بـTweak.xm أو Roblox runtime؛ ولم نثبت بعد أن كل طلبات Roblox تمر عبر URLRequest/Foundation helper. كما لا يثبت الاختبار فك gzip أو تحليل multipart، بل يثبت فقط أن هذه الأنواع لا تُعامل كـJSON/Form مفحوصة ولا تحصل على ALLOW.

## بوابة اختبار iOS Simulator

أضيفت مرحلة منفصلة لتنفيذ حالات Foundation نفسها داخل iOS Simulator. راجع [PHASE10_IOS_SIMULATOR_AR.md](PHASE10_IOS_SIMULATOR_AR.md). نجاح المحاكي لا يُعد اختبار iPhone حقيقياً ولا يثبت تغطية Roblox runtime.
