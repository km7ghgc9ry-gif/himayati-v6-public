# حوكمة جدول المسارات الدقيقة — Himayati

**التاريخ:** 2026-12-20  
**الفرع:** hardening  
**الحالة:** مخطط ومتحقق بنيوي وأثر منقّح؛ جدول الإنتاج فارغ ومقفول في CI.

## القرار الحالي

config/production-routes.json يحتوي routes: [] عمداً. لا توجد حالياً أي قاعدة Route إنتاجية معتمدة. لم نُنشئ مسارات Roblox من التخمين أو من أسماء مضيفات عامة، ولم نحوّل أمثلة الاختبارات الاصطناعية إلى سماح إنتاجي.

## الملفات

- config/production-routes.json: جدول الإنتاج الفارغ.
- config/production-routes.schema.json: JSON Schema لعقد Route.
- tools/validate_route_table.py: متحقق Python يعتمد المكتبة القياسية فقط.
- tests/test_route_table.py: اختبارات بنية وأدلة.
- evidence/route-capture.schema.json: عقد أثر الالتقاط المنقّح.
- evidence/route-captures/README_AR.md: تعليمات حماية الخصوصية وحفظ الأثر.

## عقد Route المستقبلية

كل Route يجب أن يحمل معرّفاً ثابتاً، ومضيف DNS حرفياً من قائمة roblox_documented_hosts في HimayatiHostPolicy.c، وطريقة HTTP كبيرة الأحرف، ومساراً مطلقاً دقيقاً، وغرضاً محدداً، ومرجع دليل، وفئات البيانات المصرح بها، وقرار الكتابة.

يجب أن يكون الدليل توثيقاً رسمياً أو التقاطاً منقّحاً. يلزم سجل مراجعة بشرية بحالة approved يغطي endpoint والغرض وصلاحيات البيانات.

## أثر الالتقاط المنقّح

لم يعد SHA-256 وحده مقبولاً كادعاء. عند نوع verified_capture يجب أن يوجد الملف نفسه في evidence/route-captures/EVD-<ID>.json، ويحسب المتحقق بصمته من البايتات ويتأكد من مطابقة host/method/path مع Route.

الأثر لا يحتفظ إلا بـ:
- scheme + host + method + static path.
- علامة Boolean لوجود Query، من دون مفاتيح أو قيم Query.
- أسماء Headers فقط، دون قيم.
- تصنيف عام لنوع Body، دون أي Body bytes.
- تأكيدات إزالة قيم Headers وCookie وAuthorization وQuery وBody والبيانات الشخصية.

تُرفض الحقول الإضافية، والملفات الأكبر من 32 KiB، والملفات المفقودة، والبصمة غير المطابقة، والمسار الذي يختلف عن Route، والملف خارج المستودع أو الرابط الرمزي.

## قيود مهمة

- لا تحفظ PCAP أو HAR خاماً أو HTTP logs كاملة.
- لا تحفظ Cookies أو Tokens أو Authorization values أو Query values أو Body bytes أو user/device/session identifiers.
- لا تثبّت Root Certificate ولا تستخدم TLS MITM لاعتراض جلسة Roblox.
- المسارات ذات المقاطع التي تبدو كمعرّفات رقمية طويلة أو UUID أو Tokens مرفوضة؛ محرك Endpoint الحالي يطابق المسار حرفياً ولا يدعم Path parameters أو wildcard.
- لا تُقبل wildcard أو suffix matching أو مضيفات التحدي الخارجية.
- لا يُطبّع المسار: تُرفض percent-escapes وquery/fragment وbackslash وdouble slash ومقاطع . و.. والمسافات والمحارف غير ASCII.
- السقف 32 Route لمطابقة HG_ENDPOINT_MAX_RULES.

## بوابة التفعيل

GitHub Actions يشغّل المتحقق دون خيار تفعيل Routes. لذلك تفشل CI تلقائياً إذا أصبح جدول الإنتاج غير فارغ. الخيار --allow-reviewed-routes يفحص بنية وأدلة Route بعد مراجعة مستقلة، لكنه غير موجود في workflow. رفع قفل CI يحتاج تغييراً منفصلاً ومراجعة واعية.

المتحقق يقرأ قائمة المضيفات من مصدر C نفسه حتى لا تنحرف قائمة Python عن قواعد المحرك.

## ما الذي لا يثبته المتحقق؟

النجاح يثبت شكل الأثر وتطابقه مع Route وبصمة الملف فقط. لا يصادق على أصالة أداة الالتقاط أو صحة وقت الجهاز أو أن رابط المصدر رسمي أو هوية المراجع. ولا يثبت أن Roblox يستخدم المسار حالياً أو أن مشاركة فئة بيانات لازمة وآمنة. يلزم فحص بشري للمصدر والغرض والصلاحيات.

هذا الجدول غير مربوط بمحرك C أو Objective-C ولا يتم تحميله داخل التطبيق. لا توجد production routes، ولا يثبت ذلك تغطية حركة الشبكة أو حماية Runtime.

## حدود التغيير

لم يتم تعديل HimayatiEndpointPolicy.c/.h أو HimayatiHostPolicy.c/.h أو HimayatiDecisionEngine أو Tweak.xm أو Makefile. لم تُنشأ Dylib ولم يتغير خط أساس V6.1. PR #10 يبقى Draft وغير مدمج.


## فحص مؤشرات التسريب في النصوص والمسارات — تحديث 2026-12-20

أضيفت قواعد تحفظية ترفض عناوين البريد وJWT وصيغ Tokens المعروفة وقيم Bearer وحقول token/secret المعيّنة ومقاطع المسارات الطويلة المعتمة. كما تُرفض Query وfragment في روابط الأدلة، وتُفحص الحقول الوصفية مثل purpose وtitle وreview rationale لمؤشرات البريد والأسرار.

هذه Heuristics وليست DLP كاملة: قد توجد أسرار بصيغ غير معروفة وقد تظهر false positives لمسارات ثابتة طويلة. لا يتم تعطيل القواعد لتجاوز Route؛ يجب مراجعة الدليل خارجياً مع الحفاظ على تنقيحه.

كما يرفض قارئ الأثر مفاتيح JSON المكررة باستخدام object-pairs validation؛ لأن قبول آخر قيمة فقط قد يخفي قيمة حساسة سابقة في البايتات الأصلية رغم أن الكائن المحلل يبدو سليماً.
