# المرحلة الثانية — تصنيف الثقة بالنطاقات

**الفرع:** `dev/phase0-preflight`  
**المرجع:** Roblox Support — Troubleshooting Education Networks، تمت مراجعته بتاريخ 2026-12-20.  
**الحالة:** مصنف مضيفين مستقل مع اختبارات؛ غير مربوط بـDylib.

## لماذا هذه المرحلة؟

كان V6.1 يثق بجذور واسعة:
- `roblox.com`
- `rbxcdn.com`
- `robloxusercontent.com`
- `rbx.com`

وتعتبر كل نطاق فرعي تابع لهذه الجذور طرفاً أول. هذا أوسع من الأدلة الرسمية المتاحة، وقد يمنح مضيفاً غير مدقق مسار سماح مبكراً.

## المصدر الرسمي وحدود ما يثبته

مقال Roblox الرسمي للشبكات التعليمية يسرد أسماء المضيفين التي توصي بالسماح باتصال HTTP/HTTPS إليها:
- `www.roblox.com`
- `api.roblox.com`
- `clientsettings.api.roblox.com`
- `versioncompatibility.api.roblox.com`
- `chat.roblox.com`
- `chatsite.roblox.com`
- `assetgame.roblox.com`
- `setup.roblox.com`
- `setup.rbxcdn.com`
- `js.rbxcdn.com`
- `static.rbxcdn.com`
- `captcha.roblox.com`
- `cdn.arkoselabs.com`
- `roblox-api.arkoselabs.com`

الرابط: https://en.help.roblox.com/hc/ar/articles/115005744663

هذا مرجع رسمي لقائمة اتصال الشبكات التعليمية، وليس ضماناً بأن هذه هي كل المضيفين الذين تستخدمهم نسخة iOS أو كل تجربة Roblox. لذلك نستخدم القائمة كـKnown/Documented endpoints فقط، ولا نزعم اكتمالها.

كما أن نطاقي Arkose Labs تابعان لمزود تحقق خارجي، لا إلى Roblox نفسها؛ لذلك لهما تصنيف مستقل ولا يحصلان على صفة Roblox first-party.

## التصميم المنفذ

الملفات:
- `HimayatiHostPolicy.h`: أنواع تصنيف المضيف.
- `HimayatiHostPolicy.c`: مطابقة مضيف DNS بعد التطبيع.
- `tests/test_host_policy.py`: اختبارات نطاقات موثقة وهجمات تشابه ومداخل غير صالحة.
- `PHASE2_HOST_TRUST_AR.md`: هذا التقرير.

التصنيفات:
- `INVALID`: قيمة ليست اسم مضيف DNS صالحاً أو تتضمن URL/منفذاً/مسافات أو محارف غير ASCII.
- `UNTRUSTED`: مضيف صالح لكنه غير موجود حرفياً في القائمة.
- `ROBLOX_DOCUMENTED_EXACT`: مضيف Roblox موثق ومطابق بالكامل.
- `REQUIRED_CHALLENGE_VENDOR_EXACT`: مضيف تحقق خارجي ورد في قائمة Roblox الرسمية، لكنه ليس نطاقاً مملوكاً لـRoblox.

قواعد المطابقة:
1. يتم تحويل ASCII إلى lowercase.
2. تزال نقطة نهائية واحدة فقط (DNS absolute-name).
3. يتم التحقق من طول الاسم وأطوال labels وصياغة DNS ASCII.
4. تتم المطابقة الكاملة الحرفية فقط.
5. لا توجد wildcard أو suffix matching أو ثقة تلقائية بكل `*.roblox.com`.
6. عناوين IP ونطاقات IDN/Punycode غير المدرجة تبقى غير موثوقة.
7. التصنيف ليس قرار السماح. يجب أن تمر الطلبات لاحقاً عبر محرك السياسة، وتبقى مؤشرات الاعتماد والبيانات الحساسة خاضعة للفحص.

## اختبارات القبول

تشمل الاختبارات:
- كل أسماء المضيفين الـ12 المدرجة تحت Roblox.
- نطاقي Arkose منفصلين.
- case folding والنقطة النهائية.
- منع الثقة بجذر `roblox.com` أو `rbxcdn.com` تلقائياً.
- رفض النطاقات الفرعية غير المدرجة.
- كشف suffix/prefix attacks.
- رفض URL كامل أو منفذ أو مسافات أو Unicode أو DNS labels غير صالحة.
- تصنيف IP literals على أنها غير موثوقة.

## حدود المرحلة

- لا يوجد تغيير في `Tweak.xm` أو `Makefile`.
- لا يتم استبدال دالة السماح الحية في V6.1 بهذه الوحدة بعد.
- لا نضيف Arkose إلى قائمة Roblox first-party.
- لا نضيف `apis.roblox.com` لمجرد وجود Open Cloud؛ مرجع Open Cloud يصف واجهات مطورين، ولا يثبت أنه endpoint مطلوب من Roblox client.
- لا نعتبر القائمة كاملة أو ثابتة للأبد؛ يجب مراجعة المصدر الرسمي وسلوك التطبيق قبل دمجها.
- لا تشغّل الوحدة اتصالات DNS أو HTTP، ولا تحاول حل أسماء المضيفين.

## بوابة الانتقال

لا يتم تعديل سلوك Roblox حتى:
1. نجاح اختبارات Host Policy محلياً وCI.
2. دمج مجموعة اختبارات Host Policy مع اختبارات Policy Engine.
3. إضافة وضع Shadow/Observe لقياس تصنيف المضيفين دون حظر.
4. جمع أحداث اختبار خالية من الأسرار، ثم تصنيف الوجهات المجهولة يدوياً مع مصدرها.
5. اعتماد قرار مستقل حول ما إذا كانت بعض المضيفين المجهولة لازمة لتشغيل Roblox.

V6.1 تبقى نقطة الرجوع ولا تُعدل.


## نتائج التنفيذ

- تم ترجمة وحدة Host Policy محلياً بخيارات C11 الصارمة `-Wall -Wextra -Werror -pedantic`.
- نجحت اختبارات Host Policy المحلية: **26/26**، بما فيها الحالات الهجومية الخاصة بالـsuffix/prefix وأسماء DNS الحدية.
- تم ربط محرك السياسات النموذجي بتصنيف المضيف: أزيل الحقل الحر `first_party_roblox` من واجهة `HGPolicyInput` واستبدل بـ`HGHostClass`، ومصدر القيمة هو `HGHostClassify()`.
- تم تجميع `HimayatiPolicy.c` و`HimayatiHostPolicy.c` معاً محلياً، ونجح اختبار C تكاملي صغير يغطي مضيف Roblox الموثق، ونطاقاً مزيفاً، ومزود تحقق خارجي، ومؤشر ترويسة حساسة، وتصنيف مضيف غير صالح.
- أضيفت ثلاثة اختبارات تكامل إلى `tests/test_policy_engine.py`، لكن لم يتم إعادة تشغيل مجموعة Python الخاصة بمحرك السياسات بعد تعديل الواجهة؛ لذلك لا نعلن نجاح 24/24 بعد.
- تم تحديث `.github/workflows/policy-tests.yml` ليشغل مجموعة الاختبارات كاملة بعد تثبيت Python ومترجم C. لم يتم تشغيل Workflow على GitHub Actions بعد.
- لم يتم تعديل `Tweak.xm` أو `Makefile`، ولم يُربط التصنيف بالاتصالات الحية في Roblox.
