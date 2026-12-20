# المرحلة صفر: جدوى Apple Network Extension URL Filter

**تاريخ المراجعة:** 2026-12-20  
**النظام المستهدف:** iOS 27.2.1 حسب بيئة المشروع  
**الحالة:** تحليل وثائق رسمي + أداة تحقق من entitlement؛ لا يوجد إثبات provisioning أو تثبيت iOS بعد.

## خلاصة القرار

URL Filter يستحق اختبار capability صغيراً؛ لكنه لا يستبدل Himayati Inspector ولا يحقق وحده جدار حماية متعدد البروتوكولات. لا ننفق على خادم PIR ولا نبدأ امتداداً كاملاً قبل إثبات entitlement والتوقيع على جهاز فعلي.

## ما توفره Apple

Apple قدمت Network Extension URL Filter في iOS 26. تعمل فلترة URL النظامية على طلبات HTTP وHTTPS التي تمر عبر WebKit وNSURLSession، باستخدام `NEURLFilterManager` وامتداد يطبق `NEURLFilterControlProvider` لإحضار Bloom prefilter. إذا كان التطبيق يستخدم Networking API آخر غير WebKit/URLSession، فعليه أن يستدعي `NEURLFilter.verdict(for:)` بنفسه ويحترم القرار. لا يمكننا تعديل مصدر Roblox لإضافة هذا الاستدعاء.

مصادر:
- https://developer.apple.com/documentation/networkextension/url-filters
- https://developer.apple.com/documentation/networkextension/neurlfiltermanager
- https://developer.apple.com/documentation/networkextension/neurlfiltercontrolprovider
- https://developer.apple.com/documentation/networkextension/filtering-traffic-by-url
- https://developer.apple.com/videos/play/wwdc2025/234/

## ما لا تفعله URL Filter

1. تفحص URL مقابل مجموعة URLs التي يحددها التطبيق للحظر؛ ليست محرك سماح لكل نطاقات Roblox.
2. لا تسلم محتوى URL للتطبيق أو للامتداد أثناء مسار الفلترة.
3. لا تفحص HTTP headers أو body أو Cookies أو Authorization أو POST payload.
4. لا تعترض UDP أو WebRTC أو QUIC أو raw sockets تلقائياً.
5. إذا لم يستخدم التطبيق WebKit/URLSession، لا يتم فحص اتصالاته تلقائياً بهذه الآلية ما لم يتكامل مع Participation API.
6. نتيجة Bloom الإيجابية قد تكون false positive ويجب أن يتبعها تحقق PIR. السلبية تعني عدم وجود تطابق في مجموعة الحظر وفق وصف Apple.

لذلك دورها الممكن في Himayati: حظر URL معروف وخبيث على مستوى النظام ضمن واجهات Apple المدعومة؛ أما فحص الأسرار في Header/Body وتحليل Luau فيحتاج طبقات مستقلة.

## متطلبات تشغيل وتوزيع URL Filter

- Entitlement: `com.apple.developer.networking.networkextension` بقيمة `url-filter-provider`.
- تطبيق iOS يهيّئ `NEURLFilterManager`.
- App extension تطبق `NEURLFilterControlProvider` وتوفر `NEURLFilterPrefilter`.
- Bloom Filter مطابق لمواصفات Apple.
- خادم Private Information Retrieval (PIR).
- Privacy Pass Issuer.
- OHTTP Gateway يخص مقدم التطبيق، مع Apple-hosted OHTTP Relay.

Apple تقول إن طلب استخدام Apple OHTTP Relay يجب أن يرسل للموافقة قبل التوزيع عبر App Store أو TestFlight أو Ad Hoc أو Developer ID أو Enterprise-signed builds. البناء التطويري الموقّع مستثنى من هذا الشرط في مرحلة التطوير. هذا الاستثناء لا يعني أن entitlement يمكن إضافته دون أن يكون مسموحاً في provisioning profile.

مصادر:
- https://developer.apple.com/videos/play/wwdc2025/234/
- https://developer.apple.com/documentation/BundleResources/Entitlements/com.apple.developer.networking.networkextension
- https://developer.apple.com/documentation/networkextension/using-the-bloom-filter-tool
- https://developer.apple.com/documentation/networkextension/neurlfiltercontrolprovider

## حساب Apple والتكلفة

Apple تفرق بين حساب مطور مجاني واشتراك Apple Developer Program السنوي. الحساب المجاني يتيح الوصول إلى أدوات ونسخ النظام التجريبية واختبار التطبيقات على أجهزة الشخص عبر Xcode، بينما عضوية البرنامج السنوية تبلغ 99 USD وتوفر خدمات وقدرات وتوزيعاً إضافياً، منها TestFlight. المصادر:
- https://developer.apple.com/programs/
- https://developer.apple.com/programs/whats-included/

لكن صفحة Apple العامة لا تحسم وحدها ما إذا كان Personal Team للحساب المجاني سيصدر provisioning profile يتضمن `url-filter-provider`. لا أفترض السماح ولا الرفض. نحتاج دليلاً من profile صادر فعلياً لحسابك.

أيضاً، بناء iOS app/extension يتطلب Xcode وmacOS. GitHub macOS runner يستطيع ترجمة المشروع، لكنه لا يمنح حساب Apple entitlement أو شهادة توقيع صالحة. لا نضع ملفات شهادات أو provisioning profiles أو مفاتيح خاصة في المستودع العام أو GitHub Actions logs.

## إجراء التحقق قبل كتابة الامتداد

أضفنا:
- `tools/check_url_filter_entitlement.py`: يفك `.mobileprovision` محلياً على macOS باستخدام `security cms` ويتحقق من القيمة الدقيقة `url-filter-provider`.
- `tests/test_url_filter_entitlement.py`: اختبارات للقراءة الصحيحة والغياب والقيم المشابهة وأنواع البيانات الخاطئة.

الاستخدام المحلي، بعد توفر ملف provisioning مناسب:
`python3 tools/check_url_filter_entitlement.py /path/to/embedded.mobileprovision`

المخرجات لا تعرض Team ID أو App ID أو شهادات أو UDID أو محتوى الملف. لا ترفع ملف provisioning profile إلى GitHub العام ولا ترسله في محادثة؛ شغّل الأداة محلياً وأرسل فقط سطر النتيجة.

## قرار المرحلة صفر

- توافق إصدار النظام مع iOS 26+ مبدئياً متحقق.
- جدوى واجهات URL Filter موثقة.
- صلاحية الحساب الفعلية: غير مثبتة.
- OHTTP distribution approval: لم تُطلب.
- PIR/Privacy Pass infrastructure: لم تُبنَ.
- iOS app extension: لم تُبنَ.
- iOS Simulator / iPhone install: لم يُختبر.

**لا نبدأ تنفيذ المسار B الكامل ولا ننفق على backend حتى يظهر PASS من provisioning profile مناسب.**


## نتيجة أداة فحص Entitlement

أضيفت أداة محلية `tools/check_url_filter_entitlement.py`، مع 9 اختبارات لاختبار منطق قراءة قيمة provisioning profile. نجحت ضمن GitHub Actions run #11، حيث اجتازت المجموعة **318/318 اختباراً**.

هذه الاختبارات تستخدم بيانات Plist اصطناعية فقط؛ لم يتم فحص ملف provisioning profile تابع لحساب Apple الحقيقي، ولذلك حالة entitlement ما زالت **غير مثبتة**. لا ترفع ملف provisioning إلى المستودع العام.
