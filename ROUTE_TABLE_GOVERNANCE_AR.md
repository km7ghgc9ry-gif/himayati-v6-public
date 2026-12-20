# حوكمة جدول المسارات الدقيقة — Himayati

**التاريخ:** 2026-12-20  
**الفرع:** hardening  
**الحالة:** مخطط ومتحقق بنيوي وسجل Metadata يدوي منقّح؛ جدول الإنتاج فارغ ومقفول في CI.

## القرار الحالي

config/production-routes.json يحتوي routes: [] عمداً. لا توجد حالياً أي قاعدة Route إنتاجية معتمدة. لم نُنشئ مسارات Roblox من التخمين أو من أسماء مضيفات عامة، ولم نحوّل أمثلة الاختبارات الاصطناعية إلى سماح إنتاجي.

## الملفات

- config/production-routes.json: جدول الإنتاج الفارغ.
- config/production-routes.schema.json: JSON Schema لعقد Route.
- tools/validate_route_table.py: متحقق Python يعتمد المكتبة القياسية فقط.
- tests/test_route_table.py: اختبارات بنية وأدلة.
- evidence/route-metadata-record.schema.json: عقد سجل Metadata اليدوي المنقّح.
- evidence/route-metadata/README_AR.md: تعليمات الخصوصية والمنشأ.
- evidence/route-metadata/INTAKE_TEMPLATE.json: قالب إدخال يدوي غير صالح للاعتماد قبل استبدال الحقول النائبة والتحقق منها.

## عقد Route المستقبلية

كل Route يجب أن يحمل معرّفاً ثابتاً، ومضيف DNS حرفياً من قائمة roblox_documented_hosts في HimayatiHostPolicy.c، وطريقة HTTP كبيرة الأحرف، ومساراً مطلقاً دقيقاً، وغرضاً محدداً، ومرجع دليل، وفئات البيانات المصرح بها، وقرار الكتابة.

نوعا الدليل المسموحان هما التوثيق الرسمي أو redacted_metadata_record. يلزم سجل مراجعة بشرية بحالة approved يغطي endpoint والغرض وصلاحيات البيانات. سجل Metadata اليدوي مساعد فقط ولا يجوز أن يكون أساس اعتماد Route بمفرده؛ يلزم corroboration مستقل.

## سجل Metadata اليدوي المنقّح — Schema v2

أُلغي الاسم المضلل verified_capture واستُبدل بـ redacted_metadata_record. هذا ليس التقاطاً آلياً ولا دليلاً موثّق المصدر. لا يوجد حالياً جامع بيانات مثبت على iPhone.

يحوي السجل فقط:
- HTTPS host/method/static path.
- علامة Boolean لوجود Query، دون مفاتيح أو قيم.
- أسماء Headers فقط، دون قيم.
- تصنيف عام لنوع Body، دون أي Body bytes.
- تأكيدات إزالة القيم الحساسة والبيانات الشخصية.
- منشأ ثابت يصرّح بأن الإدخال يدوي من iOS/Roblox، وأن الإفادة ذاتية، ومصدرها غير موثّق، ووقت الحدث غير مسجل، وتغطية Runtime غير مثبتة، ولم يُستخدم TLS interception، ولم تُحتفظ بقيم Payload أو معرّفات الحساب/الجهاز.

recorded_at وقت تدوين السجل فقط، وليس timestamp لطلب الشبكة. يرفض المتحقق أي تغيير في حقول المنشأ الثابتة أو إضافة حقول غير معروفة.

يحسب المتحقق SHA-256 من بايتات الملف الفعلية ويتأكد من مطابقة host/method/exact path مع Route. البصمة تثبت سلامة الملف بعد تدوينه فقط، ولا تصادق على المصدر الذي نُقلت منه المعلومة.

تُرفض الحقول الإضافية، والملفات الأكبر من 32 KiB، والملفات المفقودة، والبصمة غير المطابقة، والمسار الذي يختلف عن Route، والملف خارج المستودع أو الرابط الرمزي.

## قيود الخصوصية والتحقق

- لا تحفظ PCAP أو HAR خاماً أو HTTP logs كاملة.
- لا تحفظ Cookies أو Tokens أو Authorization values أو Query values أو Body bytes أو user/device/session identifiers.
- لا تثبّت Root Certificate ولا تستخدم TLS MITM لاعتراض جلسة Roblox.
- المسارات ذات المقاطع التي تبدو كمعرّفات رقمية طويلة أو UUID أو Tokens مرفوضة؛ محرك Endpoint الحالي يطابق المسار حرفياً ولا يدعم Path parameters أو wildcard.
- لا تُقبل wildcard أو suffix matching أو مضيفات التحدي الخارجية.
- لا يُطبّع المسار: تُرفض percent-escapes وquery/fragment وbackslash وdouble slash ومقاطع . و.. والمسافات والمحارف غير ASCII.
- السقف 32 Route لمطابقة HG_ENDPOINT_MAX_RULES.
- فلاتر البريد وJWT وBearer/token والرموز المعروفة والمقاطع الطويلة Heuristics تحفظية وليست DLP كاملة؛ قد تفوّت صيغاً مجهولة أو ترفض مسارات ثابتة مشروعة.

## بوابة التفعيل

GitHub Actions يشغّل المتحقق دون خيار تفعيل Routes. لذلك تفشل CI تلقائياً إذا أصبح جدول الإنتاج غير فارغ. الخيار --allow-reviewed-routes يفحص بنية وأدلة Route بعد مراجعة مستقلة، لكنه غير موجود في workflow. رفع قفل CI يحتاج تغييراً منفصلاً ومراجعة واعية.

المتحقق يقرأ قائمة المضيفات من مصدر C نفسه حتى لا تنحرف قائمة Python عن قواعد المحرك.

## ما الذي لا يثبته المتحقق؟

النجاح يثبت شكل السجل وتطابقه مع Route وبصمة الملف فقط. لا يصادق على أصالة أداة الالتقاط أو صحة وقت الحدث أو هوية المراجع أو مصدر المعلومة. ولا يثبت أن Roblox يستخدم المسار حالياً أو أن مشاركة فئة بيانات لازمة وآمنة. يلزم فحص بشري ومصدر corroboration مستقل.

هذا الجدول غير مربوط بمحرك C أو Objective-C ولا يتم تحميله داخل التطبيق. لا توجد production routes، ولا يثبت ذلك تغطية حركة الشبكة أو حماية Runtime.

## حدود التغيير

لم يتم تعديل HimayatiEndpointPolicy.c/.h أو HimayatiHostPolicy.c/.h أو HimayatiDecisionEngine أو Tweak.xm أو Makefile. لم تُنشأ Dylib ولم يتغير خط أساس V6.1. PR #10 يبقى Draft وغير مدمج.
