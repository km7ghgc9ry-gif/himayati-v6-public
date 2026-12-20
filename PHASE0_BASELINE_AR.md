# المرحلة صفر — تثبيت خط أساس Himayati

**تاريخ الفحص:** 2026-12-20  
**الفرع:** `dev/phase0-preflight`  
**الفرع المرجعي المحمي:** `main`  
**الحالة:** فحص وتوثيق فقط؛ لا تغييرات على كود الحماية ولا بناء جديد.

## 1. تثبيت V6.1

- Commit البناء رقم 13: `790042fcd4fa39af2c94375c2d14f926e8804073`.
- رأس `main` عند بدء المرحلة صفر: `c9819ad9a59804dff6ed093f39769d7ede2a6acd`.
- أظهر compare بين commit البناء ورأس `main` وجود 7 commits لاحقة. التغييرات المسجلة كانت في التوثيق وحذف Workflow بناء مؤقت؛ لم تتغير `Tweak.xm` أو `Makefile` أو Workflow البناء الرسمي.
- Workflow الرسمي في `main` يعمل عبر `workflow_dispatch` ويشترط `confirm_build=true`؛ لا يوجد محفز `push`. لم يتم تشغيل بناء أثناء المرحلة صفر.
- GitHub Artifacts للبناء #13 ما زالت متاحة عند الفحص، وتنتهي صلاحيتها في 2026-12-26 حوالي 00:23 UTC.

### بصمات النسخ المعتمدة

| العنصر | القيمة |
|---|---|
| Dylib SHA-256 | `92ec3fae5f45d64ee405754d7eb67265f5d2f1f43b584ad35c19051efea6db7f` |
| حجم Dylib | 87,904 bytes |
| Complete ZIP SHA-256 | `6e85ef5a5f12878ed8bcbb6fc7f9ebc58a0bfe2323e6378741ea06ccf2bdd2f2` |
| حجم Complete ZIP | 67,706 bytes |
| Workflow run | `50417409633` |
| Dylib artifact ID | `17279468020` |
| Complete artifact ID | `17278544559` |

أعيد تنزيل مرفقات البناء وفحص ZIP integrity وبصمة Dylib الداخلية ووجود بصمتها في ملف `SHA256SUMS.txt`. النسخة المرجعية لا تُستبدل أو تُعدّل في هذه المرحلة.

## 2. نتيجة اختبار الجهاز المبلغ عنها

في 2026-12-20 أفاد المستخدم بأنه اختبر Himayati V6.1 داخل Roblox لمدة 10 دقائق في الوضع الصارم، ولم يلاحظ تعطلاً في وظائف اللعبة.

هذا اختبار تشغيل أولي (smoke test) مهم، لكنه لا يثبت:
- اعتراض كل اتصالات HTTP أو الاتصالات الأصلية.
- منع كل تسريب أو تجاوز.
- صحة كل قرارات ALLOW/BLOCK.
- تغطية Redirect أو Body Streams أو البيانات الثنائية.
- سلامة الوضع المتوازن أو قفل الطوارئ في كل الظروف.

لا يوجد Crash Log أو trace شبكي تفصيلي مرتبط بهذا الاختبار؛ لذلك لا نرفع نتيجة الاختبار إلى ادعاء أمني أوسع.

## 3. فحص قابلية استخدام Apple Network Extension URL Filter

### توافق النظام

- توثيق Apple يحدد iOS 26.0 كحد أدنى لامتداد URL Filter.
- نسخة iOS 27.2.1 المذكورة في بيئة المشروع أعلى من الحد الأدنى؛ توافق إصدار النظام مبدئياً متحقق.

### ما تغطيه الواجهة فعلاً

- يستخدم النظام `NEURLFilterManager` لإعداد وإدارة الفلتر.
- يتطلب امتداد تطبيق يطبق `NEURLFilterControlProvider` ويعيد Bloom prefilter.
- يتعامل النظام تلقائياً مع طلبات URL الصادرة عبر WebKit و`URLSession`.
- حركة HTTP الخاصة بتطبيق لا يستخدم هذه الواجهات لا تُفلتر تلقائياً بهذه الآلية؛ يحتاج التطبيق إلى استدعاء `NEURLFilter.verdict(for:)` بنفسه. لا نملك تحكماً بمصدر Roblox لإضافة هذا الاستدعاء.
- URL Filter يقرر بناء على URL؛ ليس فاحصاً لأجسام الطلبات أو جدار حزم عام. توثيق Apple يذكر عدم دعم packet filtering أو بروتوكولات غير HTTP/HTTPS لهذه الواجهة.

### البنية الخلفية والخصوصية

يتطلب الحل الكامل:
1. قاعدة بيانات URL على خادم Private Information Retrieval (PIR).
2. Bloom filter مبني بالخوارزميات والمعلمات المحددة في توثيق Apple.
3. Privacy Pass Issuer.
4. Oblivious HTTP Gateway واستعمال Apple-hosted OHTTP Relay حسب متطلبات التوزيع.
5. تطبيق iOS وامتداد URL Filter مع entitlement `url-filter-provider`.

### تبعات التنفيذ والتشغيل

- تطبيق Himayati الحالي Workflow البناء لديه يعمل على Ubuntu لبناء Dylib فقط. بناء تطبيق iOS وApp Extension يتطلب مسار Xcode منفصلاً على macOS مع إعداد توقيع وملفات provisioning؛ لا يمكن اعتبار Workflow الحالي كافياً لهذا الغرض.
- يحتاج كل entitlement مطلوب أن يكون موجوداً ضمن allowlist في provisioning profile. وجود القيمة في ملف entitlements بالمصدر وحده لا يكفي لقبول تثبيت التطبيق على iOS.
- عينة Apple الرسمية `apple/pir-service-example` توصف من أصحابها بأنها خدمة مثال وظيفية للاختبار وليست جاهزة للإنتاج. README الخاص بها يطلب Swift 6.3 أو أحدث، ويقبل macOS أو Linux لبناء الخادم؛ لذلك لن نستخدمها كخدمة إنتاج قبل مراجعة أمنية وتشغيلية مستقلة.
- يجب اختبار خيار `shouldFailClosed` عند تعطل الامتداد أو PIR: السماح عند تعطل خدمة الفلترة يحافظ على الاتصال لكنه يقلل الحماية، والمنع عند التعطل قد يقطع Roblox والاتصالات الأخرى. لا نعتمد قيمة افتراضية دون اختبار سلوكها الفعلي.
- توجد تقارير تاريخية في منتديات Apple عن صعوبات تفعيل/توزيع URL Filter وOHTTP onboarding. هذه ليست دليلاً أن الميزة لا تعمل الآن، لكنها سبب إضافي لإثبات التوقيع والتثبيت بعينة حديثة قبل تخصيص وقت أو مال.


Bloom filter هو prefilter؛ النتيجة الإيجابية قد تكون false positive وتحتاج تحقق PIR. لا يجوز بناء قرار حظر نهائي من positive Bloom match وحده.

حسب عرض Apple في WWDC25:
- URL Filter يدعم سيناريوهات consumer وenterprise.
- إعداد URL Filter عبر MDM يتطلب إشراف الجهاز.
- طلب الموافقة على OHTTP Relay مطلوب للتوزيع الموقّع، بما في ذلك App Store وTestFlight وAd Hoc وEnterprise؛ البناء التطويري الموقّع مستثنى من طلب OHTTP Relay أثناء التطوير.

### متطلبات لم تُحسم بعد

- هل حساب Apple المتاح للمشروع يملك entitlement `url-filter-provider` ضمن ملف provisioning فعلي؟
- هل يسمح Personal Team بالتطوير والتثبيت على الجهاز لهذه capability؟ توثيق Apple العام لا يثبت ذلك، فلا نفترض نجاحه.
- ما مسار التوقيع والتثبيت الممكن على iPhone دون Mac محلي؟ يمكن دراسة macOS CI للبناء، لكن التوقيع يحتاج ملفات وشهادات صالحة تُدار خارج المستودع.
- هل تشغيل URL Filter يتوافق مع حالة LiveContainer وRoblox وهدف المشروع، وهل ستمر طلبات Roblox المطلوبة عبر WebKit/URLSession؟
- هل يمكن تشغيل عينة Apple الرسمية أولاً على الجهاز قبل دمج أي كود في Himayati؟

**قرار المرحلة صفر:** لا نبدأ تنفيذ امتداد URL Filter ولا ندفع اشتراكاً أو نستأجر خادماً. يجب أولاً إثبات entitlement والتوقيع والتثبيت بعينة صغيرة، ثم تقييم تغطية حركة Roblox الواقعية.


ويجب اعتبار URL Filter طبقة حظر URL فقط، لا طبقة DLP أو فحص أسرار. النظام ينفذ قرار الفلترة دون أن يتيح للتطبيق أو امتداده رؤية URL أثناء مسار الفلترة؛ لذلك لا يمكن الاعتماد عليه لفحص Cookies أو Authorization داخل ترويسات/أجسام الطلبات.

## 4. ملفات ومراجع Apple الرسمية

- URL Filters: https://developer.apple.com/documentation/networkextension/url-filters
- NEURLFilterManager: https://developer.apple.com/documentation/networkextension/neurlfiltermanager
- NEURLFilterControlProvider: https://developer.apple.com/documentation/networkextension/neurlfiltercontrolprovider
- NEURLFilterPrefilter: https://developer.apple.com/documentation/networkextension/neurlfilterprefilter
- Apple sample — Filtering traffic by URL: https://developer.apple.com/documentation/networkextension/filtering-traffic-by-url
- Apple WWDC25 — Filter and tunnel network traffic with NetworkExtension: https://developer.apple.com/videos/play/wwdc2025/234/
- Apple Network Extensions entitlement: https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension
- Apple Technote TN3134: https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment
- Apple Developer Account / Personal Team provisioning limits: https://developer.apple.com/help/account/basics/about-your-developer-account/

## 5. بوابة إغلاق المرحلة صفر

لا تنتقل المرحلة إلى تصميم الامتداد أو كتابة الكود قبل إكمال ما يلي:

- [x] حفظ مرجع V6.1 وبصمات الملفات.
- [x] مقارنة مصدر البناء مع `main` الحالي.
- [x] إنشاء فرع تطوير منفصل.
- [x] توثيق اختبار الجهاز الأولي مع حدوده.
- [x] مراجعة وثائق Apple ومجال تغطية URL Filter.
- [ ] إثبات entitlement `url-filter-provider` في provisioning profile مناسب.
- [ ] إثبات إمكانية توقيع وتثبيت عينة Apple على iPhone.
- [ ] اختبار ما إذا كانت طلبات Roblox المطلوبة تُغطى عبر URL Filter أو تحتاج بدائل.
- [ ] تقدير تشغيل PIR/Privacy Pass/OHTTP من دون التزام مالي.

حتى تكتمل العناصر الثلاثة الأخيرة المتعلقة بالـentitlement والتوقيع والتوافق، يظل قرار البنية النهائية **معلّقاً**. لا يتم إدخال تغييرات أمنية إلى V6.1.


## تحديث إعادة التحقق وتوحيد Hardening — 2026-12-20

### حالة المصدر والفروع

- رأس `main` الحالي: `57c7bd47c646e601e2221f820ec7a9b853915780`.
- رأس `main` عند مرحلة صفر الأصلية: `c9819ad9a59804dff6ed093f39769d7ede2a6acd`.
- المقارنة الحالية تظهر 38 commit بين هذين المرجعين، تشمل دمج محرك السياسة ومصنف النطاقات وتقارير واختبارات مستقلة. هذا لا يعني دمجها في Tweak.
- بصمة Git blob لـ`Tweak.xm` بقيت `fd751033f7d27beb27ac1f5d4727d91af80a0687` في commit البناء، و`c9819ad`، و`main` الحالي، وفرع التطوير حتى Foundation Bridge.
- بصمة Git blob لـ`Makefile` بقيت `9cc698e02531e18409f9572f33d542ae08bbf404` في المراجع نفسها.
- PR #1 وPR #2 مدمجان؛ PR #3 إلى PR #8 تبقى Draft ولا تدمج منفردة.
- تم إنشاء `stable/v6.1-build-13` من commit البناء الأصلي `790042fcd4fa39af2c94375c2d14f926e8804073`.
- تم إنشاء فرع `hardening` ليجمع مراحل التطوير 0–9 في مسار موحد، دون تعديل `main`.

### الحفظ والبصمات

التفاصيل الكاملة في `V6_1_BASELINE_MANIFEST_AR.md`. GitHub Actions artifacts رقم `17279468020` و`17278544559` ما زالت غير منتهية عند إعادة الفحص، لكن تنتهي صلاحيتها في 2026-12-26 حوالي 00:23 UTC. فرع المصدر يحفظ المصدر ولا يحفظ binary artifact بذاته.

### حماية main

GitHub API يعرض `protected=false` للفرع `main` ولا توجد required status checks. لذلك عبارة "main محمي" غير صحيحة حالياً. يلزم تفعيل Branch Protection أو Ruleset يفرض Pull Request ومراجعة ونتائج CI. أداة الربط المتاحة هنا تتيح قراءة إعداد الحماية ولا تتيح كتابتها؛ لا ندعي أننا فعّلناها.

### تحديث قرار Apple URL Filter

تم توثيق المراجعة المحدّثة في `PHASE0_APPLE_URL_FILTER_FEASIBILITY_AR.md`. واجهة URL Filter تدعم HTTP/HTTPS عبر WebKit وURLSession، لكنها لا تعرض URL أو Body للتطبيق، ولا تغطي تلقائياً تطبيقاً يستخدم مسار شبكة آخر. entitlement الفعلي لا يزال غير مثبت.

أضيفت أداة محلية `tools/check_url_filter_entitlement.py` و9 اختبارات لها. الأداة تفحص ملف provisioning محلياً على macOS وتطبع فقط ما إذا كان `url-filter-provider` موجوداً. لا ترفع الملف إلى المستودع.

### تحديث بوابة المرحلة صفر

- [x] مرجع build #13 محفوظ بفرع مستقل.
- [x] بصمات Tweak وMakefile مطابقة لمرجع V6.1.
- [x] توحيد فروع التطوير في `hardening`.
- [x] توثيق حدود URL Filter الحالية.
- [ ] إثبات entitlement `url-filter-provider` من provisioning profile حقيقي.
- [ ] اختبار توقيع وتثبيت عينة على iPhone.
- [ ] تقييم تغطية Roblox الفعلية عبر WebKit/URLSession.
- [ ] تفعيل حماية `main` عبر إعدادات GitHub.


## تحقق إضافي بعد توحيد Hardening — 2026-12-20

- أُنشئ `stable/v6.1-build-13` عند commit البناء الأصلي.
- أُنشئ `hardening` كفرع موحد.
- اختبارات فرع Hardening: Linux `318/318` ناجحة وFoundation macOS `31/31` assertions ناجحة.
- اختبار entitlement الجديد يستخدم Plist fixtures اصطناعية، ولا يثبت الصلاحية في حساب Apple الحقيقي.
- `main` ما زال `protected=false` حسب GitHub API؛ حماية الفرع لا تزال عائقاً إدارياً.
