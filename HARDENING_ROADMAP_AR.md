# خارطة طريق Himayati Hardening الموحدة

**تاريخ التوحيد:** 2026-12-20  
**الفرع:** `hardening`  
**النسخة المرجعية:** V6.1 / Commit `790042fcd4fa39af2c94375c2d14f926e8804073`

## القرار المعماري

نحافظ على V6.1 كما هي، ونطور نظاماً متعدد الطبقات على فرع منفصل. لا يعني وجود ملفات مستقلة أو نجاح CI أن المراقبة تعمل داخل Roblox. لا تدخل أي طبقة إلى Runtime قبل Adapter موثوق، واختبار توافق، وقرار دمج موثق.

المسار المستهدف هو C بشرط إثبات جدوى URL Filter على الجهاز والتوقيع أولاً. URL Filter ليست فاحص Body أو DLP، ولا تغطي تلقائياً بروتوكولات غير HTTP/HTTPS أو تطبيقات لا تستخدم WebKit/URLSession. لذلك ستبقى طبقة URL Filter اختيارية ومحدودة المجال، وتبقى طبقات فحص المحتوى وLua مستقلة.

## نقطة البداية المحفوظة

- فرع النسخة المستقرة: `stable/v6.1-build-13`.
- فرع Hardening: `hardening`.
- تقرير بصمات النسخة: `V6_1_BASELINE_MANIFEST_AR.md`.
- دراسة Apple URL Filter: `PHASE0_APPLE_URL_FILTER_FEASIBILITY_AR.md`.
- تقرير التشغيل الأساسي وقيوده: `PHASE0_BASELINE_AR.md` و`V6_AUDIT_AR.md`.

## حالة مراحل الخطة الحالية

| المرحلة | الحالة | ما هو موجود فعلاً | ما ينقص قبل اعتبارها مكتملة |
|---|---|---|---|
| 0. خط الأساس والجدوى | مكتملة جزئياً | V6.1 محفوظة بفرع وبصمات؛ اختبار 10 دقائق موثق؛ دراسة URL Filter ومحددات التوقيع | إثبات entitlement في provisioning profile واختبار توقيع/تثبيت عينة Apple على iPhone؛ إعداد حماية main |
| 1. محرك السياسات | نموذج مستقل موجود | `HimayatiPolicy.c/.h` واختبارات C وقرارات ALLOW/WARN/BLOCK/REVIEW في النموذج الأول | توحيد المخاطر/القرارات في العقد النهائي وربط آمن بعد مراجعة التوافق؛ لا تكامل حي بعد |
| 2. ثقة نطاقات Roblox | مصنف مستقل موجود | مطابقة مضيفين دقيقة وقائمة موثقة من دليل Roblox، وفصل Arkose كطرف ثالث | جرد endpoints حقيقي، وتطبيع IDN/IP/ports في Adapter، واختبارات تأثير على وظائف اللعبة |
| 3. تغطية الشبكة | جزئية | نقاط V6.1 الحالية، Shadow Redirect model، وإعادة تقييم newRequest على مستوى C | لا تغطية لكل background URLSession أو Network.framework/CFNetwork أو raw sockets/WebSocket/WebRTC/QUIC؛ لا Hooks جديدة قبل اختبار تطبيق تجريبي |
| 4. تحليل محتوى الطلب | جزئي | Inspector لأسماء Headers وQuery وJSON وForm، ومؤشرات محدودة داخل Body، وFoundation Bridge تجريبية | فك ترميز آمن ومحدود، Base64 حيث يكون له مبرر، multipart/compressed/binary parsers، وربط Runtime حقيقي؛ لا فحص لقيم الترويسات |
| 5. محرك Luau | جزئي/مبدئي | ماسح نصي Regex لـLua، فك URL/Base64/Hex محدود، تتبع بعض روابط التحميل الحرفية دون تنفيذ | Parser Luau AST مثبت الإصدار، تحليل تدفق البيانات، taint analysis، وتمييز unresolved/encrypted payloads |
| 6. لوحة التحكم | مبدئي | لوحة V6.1 الحالية تعرض بعض الحالات والعدادات | مركز مراقبة موحد، سجل أحداث منقح، فلاتر وتقارير وتصدير؛ لا نعرض أعداد الطلبات كعدد هجمات |
| 7. تحديث القواعد | لم يبدأ | قواعد ثابتة مضمنة في نماذج الاختبار | ملف Versioned rules، توقيع رقمي، تحقق/rollback، حماية من downgrade، وعدم تنفيذ كود بعيد |
| 8. الاختبارات الأمنية والجهاز | جزئي | اختبارات C، 31 assertion Foundation على macOS، وتشغيل Linux سابق 309 اختباراً | مجموعة هجمات Canary موحدة، قياس أداء/ذاكرة، iOS Simulator، ثم جهاز فعلي بحساب ثانوي |
| 9. الإصدار النهائي | لم يبدأ | Manifest وبصمات ونسخة رجوع | بوابات أمن/توافق/توقيع وأداء وجهاز ناجحة، تقرير فجوات، وبناء قابل للتحقق |

**تنبيه ترقيم:** المراحل المسماة Phase 4–9 في تقارير التطوير السابقة كانت مراحل هندسية داخلية لبناء Endpoint/Shadow/Redirect/Inspector/Adapter/Foundation. جرى هنا إعادة تصنيفها حسب خارطة الطريق الجديدة أعلاه؛ لا يعني تشابه الرقم أن المرحلة المقابلة في الخطة الجديدة مكتملة.

## الموجود في فرع Hardening

### محرك السياسة والنطاق
- `HimayatiPolicy.c/.h`
- `HimayatiHostPolicy.c/.h`
- `HimayatiEndpointPolicy.c/.h`

### شبكة وShadow
- `HimayatiShadowPolicy.c/.h`
- `HimayatiRedirectPolicy.c/.h`

### المحتوى وFoundation
- `HimayatiRequestInspector.c/.h`
- `HimayatiRequestAdapter.c/.h`
- `HimayatiFoundationBridge.m/.h`

### الفحص النصي
- `tools/scan_lua.py`
- `tools/audit_lua_chain.py`

### الاختبارات
- `tests/` بما فيها اختبارات محرك السياسة، النطاق، endpoint، Shadow، Redirect، inspector، adapter، Foundation وLua.
- اختبار صلاحية URL Filter entitlement التجريبي: `tests/test_url_filter_entitlement.py`.

## بوابات التنفيذ الإلزامية

1. لا تعديل على V6.1 reference.
2. لا دمج PR متسلسل على حدة؛ المراجعة الموحدة تتم من فرع Hardening.
3. CI Linux كامل + CI macOS/Foundation يجب أن ينجحا.
4. لا إضافة Hooks إلى `Tweak.xm` قبل نموذج تطبيق تجريبي يثبت عدم التعطل.
5. لا اعتبار URL Filter فعالاً قبل رؤية entitlement فعلي في provisioning profile وتوقيع وتثبيت عينة.
6. لا تخزين Raw URL/headers/body/cookies/tokens أو طباعتها.
7. لا اعتبار UNKNOWN أو UNRESOLVED نتيجة آمنة.
8. لا إصدار Dylib قبل Simulator ثم جهاز فعلي بحساب ثانوي ومصفوفة اختبار موثقة.

## العوائق الحالية

- GitHub API يعرض `main protected=false` ولا توجد Branch Protection/required checks حالية. يلزم تفعيل الحماية من إعدادات GitHub يدوياً؛ صلاحيات الربط الحالية لا توفر endpoint كتابة لهذه الإعدادات.
- لا يوجد إثبات حالي أن Apple Personal Team يمنح `url-filter-provider`. أضفنا أداة محلية تفحص provisioning profile دون كشف بياناته: `tools/check_url_filter_entitlement.py`.
- لم يُختبر iOS Simulator أو Roblox Runtime لهذا الفرع.
- لا توجد قواعد Roblox production endpoints موثقة/مصرح بها حتى الآن.
- لم يتم بناء Dylib من Hardening، ولم يتغير `Tweak.xm` أو `Makefile`.

## الحالة النهائية

Hardening أصبح فرع التطوير الموحد ومرجع الأعمال القادمة. هذا لا يحوّل النماذج إلى حماية حية؛ النسخة المرجعية V6.1 فقط هي النسخة التي أبلغ المستخدم عن اختبارها على الجهاز.


## تحقق فرع Hardening الموحد

- GitHub Actions policy tests run #11 (`50577596986`) نجح: **318/318 اختباراً** (`Ran 318 tests ... OK`).
- GitHub Actions Foundation bridge run #2 (`50577599636`) نجح: **31 assertions، 0 failures** على macOS 26.
- هذا نجاح CI على Linux/macOS runner؛ ليس اختبار iOS Simulator أو iPhone.
- `Tweak.xm` و`Makefile` في Hardening ما زالا مطابقين لبصمات V6.1.
- `main` ما زال غير محمي، وURL Filter entitlement غير مثبت؛ لذلك PR الموحد سيبقى Draft.
