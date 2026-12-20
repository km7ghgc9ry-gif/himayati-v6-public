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
