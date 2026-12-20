# المرحلة 10: اختبار Foundation Bridge على iOS Simulator

## الهدف

نقل اختبار الجسر من الاعتماد على macOS Foundation فقط إلى تنفيذ نفس حالات الاختبار داخل عملية تطبيق على iOS Simulator.

## التنفيذ

- يعاد استخدام حالات `tests/test_foundation_bridge.m` نفسها؛ لا توجد مجموعة اختبارات ثانية بمنطق مختلف.
- يُبنى الجسر ووحدات C باستخدام iOS Simulator SDK.
- يُشغّل تطبيق اختبار صغير على محاكي iPhone، ويكتب النتيجة إلى ملف داخل Sandbox التطبيق.
- لا يحتاج هذا المسار إلى شهادة توزيع أو Provisioning Profile أو أسرار توقيع. يستخدم توقيعاً محلياً ad-hoc خاصاً بالمحاكي.
- لا يرسل أي طلب شبكة، ولا يقرأ حساب Roblox أو بيانات مستخدم فعلية. كل القيم Fixtures اصطناعية.

## ما الذي يثبته

عند نجاح GitHub Actions، يثبت أن كود Objective-C والجسر وحالات الاختبار تُبنى وتعمل على إصدار iOS Simulator الذي وفره Runner، بما في ذلك استعمال Foundation APIs مثل `NSURLRequest` و`NSURLComponents` و`NSData` و`NSInputStream`.

## ما الذي لا يثبته

- لا يثبت التشغيل على iPhone حقيقي أو على إصدار iOS المثبت على جهاز المستخدم.
- لا يثبت أن Roblox يستخدم المسار نفسه أو أن كل طلباته تصل إلى هذا الجسر.
- لا يثبت اعتراض URLSession أو أي API شبكي آخر، ولا يضيف Hook أو Swizzling.
- لا يحلل Multipart أو يفك Gzip؛ يختبر فقط أن الأجسام غير المدعومة تبقى غير مكتملة ولا تُعامل كأنها آمنة.
- ليس اختباراً لحماية حية أو لاكتشاف/حجب سكربت Roblox داخل التطبيق.

## فصل URL Filter عن فحص محتوى HTTP

هذا الاختبار لا يستخدم Network Extension ولا يحتاج entitlement باسم `url-filter-provider`. توضح Apple أن URL Filter يفحص عناوين الطلبات عبر WebKit وURLSession، وأن التطبيقات التي تستخدم APIs أخرى تحتاج إلى المشاركة طوعاً عبر `NEURLFilter`. وهو ليس محللاً لمحتوى HTTP أو أجسام الطلبات، ولا يعطي التطبيق مساراً لفحص أسرار محتوى الطلبات.

مرجع Apple: https://developer.apple.com/documentation/networkextension/url-filters

## حدود الإصدار

- لا تعديل على `Tweak.xm` أو `Makefile`.
- لا تعديل على ملفات V6.1 أو بناء Dylib جديد.
- لا قواعد إنتاجية جديدة؛ `config/production-routes.json` يبقى فارغاً.
- PR #10 يبقى Draft وغير مدمج.
- بعد نجاح هذا المسار، يبقى اختبار الجهاز الحقيقي بحساب ثانوي وحاجز التوقيع/التثبيت مستقلاً ولا يُستبدل بنتيجة Simulator.

## المرحلة 11: اختبار iPhone فعلي

### ما أُضيف

- Workflow يبني تطبيق اختبار مستقل بمعمارية arm64 لأجهزة iPhone.
- يعيد استخدام الدالة نفسها `HGRunFoundationBridgeTests` وحالات Foundation الـ44، دون نسخة اختبارات منفصلة.
- يعرض التطبيق على الشاشة PASS/FAIL وعدد Assertions والإخفاقات وإصدار iOS، ويتيح نسخ التقرير.
- ينتج IPA غير موقّع عمداً. لا توجد شهادات أو مفاتيح خاصة أو Provisioning Profile في GitHub أو في الـArtifact.
- لا يرسل اتصالاً شبكياً، ولا يقرأ Roblox، ولا يحتوي Hooks.

### التثبيت على جهاز المالك

استورد ملف IPA إلى أداة توقيع موثوقة ووقّعه محلياً بشهادة المالك وملف provisioning صالح ومتوافق مع Bundle ID والجهاز. لا ترفع P12 أو كلمة مروره أو ملفات provisioning إلى هذا المستودع أو إلى GitHub Actions.

في توزيع Apple Ad Hoc الرسمي، يجب أن يتضمن الملف App ID وشهادة توزيع والجهاز المسجل في حساب المطور. راجع [Apple: Ad Hoc provisioning profiles](https://developer.apple.com/help/account/provisioning-profiles/create-an-ad-hoc-provisioning-profile) و[Apple: distributing to development devices](https://developer.apple.com/documentation/xcode/distributing-apps-to-your-development-devices).

بعد التثبيت، افتح التطبيق وصوّر الشاشة. النجاح المطلوب: PASS، و44 assertions على الأقل، و0 failures. أرسل التقرير أو لقطة الشاشة حتى نتحقق من تشغيل الاختبارات على iPhone حقيقي.

### حدود النتيجة

نجاح هذا الاختبار يثبت تشغيل Foundation bridge على طراز الجهاز وإصدار iOS الفعليين. لكنه لا يثبت أن Roblox يمر عبر هذا الجسر أو أن طلباته تُعترض، ولا يثبت حماية من تسريب حي. لا تفعّل أي Runtime Hook ضمن هذه المرحلة.
