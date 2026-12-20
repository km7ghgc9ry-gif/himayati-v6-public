# سجل خط أساس V6.1 — Himayati

**تاريخ إعادة التحقق:** 2026-12-20  
**الغرض:** حفظ مرجع مصدر V6.1 وبصمات البناء مع منع خلط النسخة المستقرة بفرع Hardening.

## مرجع البناء

| البند | القيمة |
|---|---|
| إصدار البناء | V6.1 |
| Workflow run | 50417409633 |
| Commit البناء | 790042fcd4fa39af2c94375c2d14f926e8804073 |
| فرع النسخة المرجعية | `stable/v6.1-build-13` |
| Dylib SHA-256 | `92ec3fae5f45d64ee405754d7eb67265f5d2f1f43b584ad35c19051efea6db7f` |
| حجم Dylib الداخلي | 87,904 bytes |
| Complete ZIP SHA-256 الداخلي | `6e85ef5a5f12878ed8bcbb6fc7f9ebc58a0bfe2323e6378741ea06ccf2bdd2f2` |
| حجم Complete ZIP الداخلي | 67,706 bytes |

## GitHub Actions artifacts

تم التحقق من أن المرفقين ما زالا غير منتهيي الصلاحية وقت إعداد هذا السجل:

| Artifact | ID | GitHub artifact digest | الحجم | انتهاء الصلاحية |
|---|---:|---|---:|---|
| Himayati-V6.1-dylib | 17279468020 | `53074d3a758fe0e9a7946fef7cc273af26fe405b0c04ace39bab18385b3ea838` | 20,212 bytes | 2026-12-26 00:23:15 UTC |
| Himayati-V6.1-Complete | 17278544559 | `da88cad42aa81fc8daf73bf031785dce048dc7d33cb8e9a4a4b811570fa32ed0` | 64,477 bytes | 2026-12-26 00:23:17 UTC |

ملاحظة: GitHub artifact digest يخص حزمة الـArtifact التي يخزنها Actions؛ أما SHA-256 الداخلي لـDylib وComplete ZIP فهما القيمتان في جدول مرجع البناء. لا تخلط بينهما.

## بصمات مصدر التشغيل

هذه بصمات Git blob للملفين الرئيسيين، وقد تطابقت في الفروع التالية: Commit البناء #13، وخط أساس main السابق، وmain الحالي، وفرع Hardening:

| الملف | SHA-1 Git blob |
|---|---|
| `Tweak.xm` | `fd751033f7d27beb27ac1f5d4727d91af80a0687` |
| `Makefile` | `9cc698e02531e18409f9572f33d542ae08bbf404` |

هذه ليست SHA-256 للملفات؛ إنها Git blob SHA-1 كما يعيدها GitHub Contents API.

## حالة الفروع

- `stable/v6.1-build-13` يشير مباشرة إلى Commit بناء V6.1: `790042f...`.
- `hardening` هو فرع التطوير الموحد، ومشتق من سلسلة التطوير حتى Foundation Bridge.
- `main` هو الفرع الافتراضي الحالي. رأسه عند إعادة الفحص: `57c7bd47c646e601e2221f820ec7a9b853915780`.
- المقارنة من خط أساس main السابق `c9819ad...` إلى main الحالي تُظهر 38 commit إضافياً، منها محرك السياسة ومصنف النطاقات وتقارير واختبارات. مع ذلك بقيت بصمتا `Tweak.xm` و`Makefile` أعلاه مطابقتين.
- PR #1 وPR #2 مدمجان؛ PR #3 إلى PR #8 ما زالت Draft. لا تدمجها فرادى؛ فرع `hardening` يجمع المسار الحالي للمراجعة.

## اختبار الجهاز

المستخدم أفاد باختبار V6.1 داخل Roblox لمدة 10 دقائق في Strict Mode دون ملاحظة تعطل الوظائف. هذا Smoke Test تشغيلي فقط، وليس دليلاً على اكتمال التغطية أو اكتشاف كل التسريبات. لا يوجد Crash Log أو trace شبكي تفصيلي مرفق بهذا الاختبار.

## قواعد الحفاظ على النسخة

1. لا تعدل `Tweak.xm` أو `Makefile` في فرع V6.1 المرجعي.
2. كل أعمال Hardening تبقى على فرع `hardening` أو فروع تجريبية مشتقة منه.
3. لا تبنِ Dylib بديلة ولا تستبدل V6.1 قبل اجتياز بوابات الإصدار.
4. صلاحية GitHub artifacts تنتهي في 2026-12-26. فرع المصدر يحفظ المصدر، لكنه لا يحفظ binary artifact؛ لذلك لا تدّع أن ملف Dylib تم أرشفته بشكل دائم من خلال إنشاء الفرع فقط.
5. بصمة GitHub تقول إن main غير محمي حالياً (`protected=false`). يلزم تفعيل Branch Protection أو Ruleset يفرض PR ومراجعة واختبارات قبل السماح بالدمج. لم أتمكن من تغيير إعداد الحماية عبر صلاحيات GitHub المتاحة في هذه الجلسة.


## تحقق فرع Hardening الموحد

- Backup branch: `stable/v6.1-build-13` عند Commit `790042f...`.
- Hardening branch: `hardening`.
- GitHub Actions run #11: `318/318` اختبارات ناجحة.
- Foundation macOS run #2: `31` assertion ناجح و`0` failures.
- لا تزال GitHub Actions artifacts الأصلية محددة بانتهاء 2026-12-26؛ لم يتم حفظ binary artifact بشكل دائم في GitHub Release.
