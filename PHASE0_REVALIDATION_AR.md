# إعادة التحقق من المرحلة صفر — 2026-12-20

**الفرع:** `hardening`  
**رأس Hardening وقت الفحص:** `e73af0d540f746176be09dabe30e8c2777fac554`  
**PR:** [#10 — Hardening consolidated roadmap](https://github.com/km7ghgc9ry-gif/himayati-v6-public/pull/10)  
**النسخة المرجعية:** V6.1، commit `790042fcd4fa39af2c94375c2d14f926e8804073`

## 1. سلامة نقطة رجوع V6.1

تمت إعادة قراءة الملفات من الفروع الثلاثة والتحقق من تطابق Git blob SHA-1:

| الملف | main | stable/v6.1-build-13 | hardening |
|---|---|---|---|
| `Tweak.xm` | `fd751033f7d27beb27ac1f5d4727d91af80a0687` | مطابق | مطابق |
| `Makefile` | `9cc698e02531e18409f9572f33d542ae08bbf404` | مطابق | مطابق |

هذه Git blob SHA-1 وليست SHA-256. لا يوجد اختلاف في الملفين بين الفروع الثلاثة وقت الفحص. لم يتم تعديل `Tweak.xm` أو `Makefile` ولم يتم إنتاج Dylib جديدة في هذه الخطوة.

## 2. إعادة التحقق من بناء V6.1 وحفظ نسخة إضافية

مصدر البناء:
- Workflow run: [50417409633](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50417409633)
- Commit: `790042fcd4fa39af2c94375c2d14f926e8804073`
- Dylib الداخلية SHA-256: `92ec3fae5f45d64ee405754d7eb67265f5d2f1f43b584ad35c19051efea6db7f`
- Complete ZIP الداخلية SHA-256: `6e85ef5a5f12878ed8bcbb6fc7f9ebc58a0bfe2323e6378741ea06ccf2bdd2f2`

تم تنزيل مرفقي GitHub Actions الأصليين والتحقق منهما:
- Artifact `17279468020`: digest `53074d3a758fe0e9a7946fef7cc273af26fe405b0c04ace39bab18385b3ea838`, الحجم 20,212 bytes.
- Artifact `17278544559`: digest `da88cad42aa81fc8daf73bf031785dce048dc7d33cb8e9a4a4b811570fa32ed0`, الحجم 64,477 bytes.
- كلا ZIP الخارجيين اجتاز `unzip -t`.
- استُخرجت Dylib الأصلية (87,904 bytes) وComplete ZIP الأصلية (67,706 bytes)، وطابقت SHA-256 الداخلية القيم أعلاه.
- احتوى Complete ZIP على `Tweak.xm` و`Makefile` و`Himayati.dylib` وملف `SHA256SUMS.txt`، وطابقت بصمة Dylib الداخلية القيمة المرجعية.

**تنبيه الأرشفة:** نسخة إضافية من الملفين حُفظت كمرفقات في جلسة ChatGPT الحالية للتنزيل. هذا لا ينشئ GitHub Release ولا يعد أرشفة دائمة داخل المستودع. مرفقا Actions الأصليان ما زالا غير منتهيي الصلاحية عند الفحص وينتهيان في 2026-12-26 الساعة 00:23 UTC تقريباً؛ يجب على مالك المشروع الاحتفاظ بنسخة محلية دائمة.

## 3. فحوص Hardening على رأس الفرع الحالي

رأس Hardening وقت الفحص: `e73af0d540f746176be09dabe30e8c2777fac554`.

| Workflow / job | Run ID | النتيجة المسجلة من سجل التنفيذ |
|---|---:|---|
| `policy-tests` | `50578232106` | 318 tests — OK |
| `foundation-bridge` | `50578232069` | 31 assertions, 0 failures |

كلا التشغيلين اكتمل بنجاح على نفس Commit. هذه اختبارات وحدات/جسر على runners مستضافة (Ubuntu 24.04 وmacOS 26)، وليست اختبار iOS Simulator أو جهاز iPhone أو Roblox runtime.

ظهر تحذير غير مانع بأن `actions/checkout@v4.2.2` يستخدم Node.js 20 runtime القديم. نجحت المهمتان رغم التحذير. يجب جدولة تحديث Actions بعد مراجعة release notes وتثبيت SHA كامل؛ لا نخلط التحذير مع فشل الاختبار.

## 4. مقارنة الفروع وحالة PR

- `main` الحالي: `57c7bd47c646e601e2221f820ec7a9b853915780`.
- `hardening` الحالي وقت الفحص: `e73af0d540f746176be09dabe30e8c2777fac554`.
- المقارنة `main...hardening`: ahead 78, behind 0.
- `stable/v6.1-build-13` يشير إلى commit بناء V6.1 الأصلي `790042f...`.
- PR #10 ما زال Draft ومفتوحاً وغير مدمج.

المقارنة لا تعني أن ملفات النماذج المنفصلة مدمجة في Runtime؛ لا يزال `Tweak.xm` و`Makefile` مطابقين لخط الأساس.

## 5. Apple URL Filter — قرار التحقق

المصادر الرسمية:
- [Apple URL filters](https://developer.apple.com/documentation/networkextension/url-filters)
- [NEURLFilterControlProvider](https://developer.apple.com/documentation/networkextension/neurlfiltercontrolprovider)
- [Network Extensions entitlement](https://developer.apple.com/documentation/BundleResources/Entitlements/com.apple.developer.networking.networkextension)
- [Apple TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)
- [WWDC25 — Filter and tunnel network traffic with NetworkExtension](https://developer.apple.com/videos/play/wwdc2025/234/)

ما تم التحقق منه:
- Apple توثق URL Filter ابتداءً من iOS 26، كـ App Extension.
- يقوم النظام بفلترة طلبات WebKit وURLSession باستخدام Bloom prefilter وPIR.
- التطبيقات التي تستخدم Network APIs أخرى تحتاج إلى استدعاء Participation API بنفسها؛ لا نملك مصدر Roblox لإضافة ذلك الاستدعاء.
- URL Filter ليست فاحصاً لـHTTP headers أو body أو Cookies أو Authorization، ولا تكفي وحدها كـDLP.
- يتطلب الإعداد entitlement الدقيق `url-filter-provider`، وامتداد `NEURLFilterControlProvider`، وPIR configuration. وتوجد متطلبات OHTTP Relay للتوزيع الموقّع؛ البناء التطويري الموقّع مستثنى من طلب الموافقة أثناء التطوير وفق شرح Apple.
- لا يوجد حتى الآن دليل على أن Personal Team للحساب المتاح يمنح هذا entitlement.

ما لم يتم إثباته:
- لم يتم فحص provisioning profile حقيقي للحساب.
- لم يتم توقيع أو تثبيت Apple sample capability probe.
- لم يتم اختبار URL Filter على iPhone أو قياس مرور طلبات Roblox عبر واجهات Apple المدعومة.
- لم يتم تشغيل PIR/Privacy Pass/OHTTP backend.

اختبارات أداة entitlement الحالية تستخدم Plist fixtures اصطناعية فقط. نجاحها يثبت منطق الأداة، ولا يثبت صلاحية Apple الفعلية.

## 6. حالة المرحلة صفر والقرار

**مكتمل داخل المستودع والبيئة المتاحة:**
- حفظ خط أساس V6.1 وفرع رجوع مستقل.
- التحقق من بصمات `Tweak.xm` و`Makefile` بين الفروع.
- إعادة تنزيل البناء الأصلي والتحقق من ZIP integrity وSHA-256.
- توثيق اختبار التشغيل الأولي الذي أفاد به المستخدم: 10 دقائق في Strict Mode دون ملاحظة تعطّل. هذا Smoke Test فقط.
- إعادة تشغيل والتحقق من مجموعتي CI على رأس Hardening الحالي.
- مراجعة نطاق URL Filter ومتطلبات Apple وحدوده.

**ما زال حاجزاً خارجياً قبل إغلاق المرحلة صفر:**
1. تفعيل Ruleset على `main` يستهدف `main` فعلياً ويلزم Pull Request ونجاح `policy-tests` و`foundation-bridge`. لقطة إعداد Ruleset التي أظهرت أن Target branches غير مهيأ وأن status checks غير مفعلة لا تثبت الحماية؛ يجب حفظ القاعدة ثم التحقق من GitHub API.
2. إثبات entitlement `url-filter-provider` من provisioning profile حقيقي دون نشر الملف.
3. توقيع وتثبيت عينة Apple على iPhone.
4. تقييم تغطية مسارات Roblox الفعلية بواجهة URL Filter.

**قرار:** تبقى المرحلة صفر مكتملة جزئياً. لا نبدأ امتداد URL Filter كاملاً، ولا ندمج أي Hook جديد، ولا نغير V6.1 أو نبني Dylib بديلة حتى تنجح البوابات الخارجية أعلاه.

## 7. مخاطر استخدام Roblox

تعليمات Roblox الحالية تحذر من البرامج التي تعدّل تطبيق Roblox أو تغيّر طريقة عمله، وقد تؤدي إلى قيود على الحساب. لذلك لا يُستخدم الحساب الأساسي للاختبارات، ويجب أن يظل الاختبار على حساب ثانوي مع إدراك أن ذلك لا يلغي خطر الإنفاذ.

مرجع: [Roblox — Third-Party Programs and Your Roblox Account](https://en.help.roblox.com/hc/en-us/articles/56300668614548-Third-Party-Programs-and-Your-Roblox-Account).


## 8. تأكيد حماية main — تحديث 2026-12-20

بعد إعداد المالك للقاعدة، تمت قراءة تفاصيل Ruleset من GitHub API:

- الاسم: `Himayati-main-protection`.
- ID: `30023815`.
- Enforcement: `active`.
- الاستهداف: `refs/heads/main` تحديداً.
- Pull Request مطلوب قبل الدمج.
- Required checks: `policy-tests` و`foundation-bridge`.
- `strict_required_status_checks_policy = true`، أي يجب أن يكون الفرع محدثاً قبل الدمج.
- الموافقات المطلوبة: `0` لتجنب تعطل مراجعة المالك الوحيد لنفسه.
- حذف الفرع ممنوع.
- non-fast-forward ممنوع، وبالتالي force-push ممنوع.
- قائمة Bypass فارغة، وGitHub يعرض أن المستخدم الحالي لا يملك bypass.

إذن بوابة حماية `main` أصبحت **متحققة** عبر تفاصيل Ruleset الفعلية، وليست مجرد إعداد غير محفوظ في واجهة GitHub. لم نختبر تجاوز القاعدة بمحاولة دفع ضارة؛ لم تكن هناك حاجة لتعريض الفرع لذلك.

**تحديث الحالة:** حاجز تفعيل Ruleset لم يعد مانعاً للمرحلة صفر. تبقى بوابات Apple الفعلية: provisioning entitlement، توقيع وتثبيت عينة على iPhone، وتقييم تغطية حركة Roblox.
