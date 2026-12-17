# همس خيبر — HAMS KHAIBAR

منصة رسائل مجهولة بصناديق خاصة. الواجهة مستضافة بصورة ثابتة، والـAPI يعمل على Neon Functions، والبيانات في مشروع PostgreSQL مستقل باسم hams-khaibar.

## الخدمات
- الواجهة: GitHub Pages عبر GitHub Actions.
- قاعدة البيانات: Neon PostgreSQL، المشروع `restless-silence-04979029`، المنطقة Frankfurt.
- الخادم: Neon Functions، الوظيفة `hamsapi`.
- لا تضع كلمات المرور أو مفاتيح الاتصال داخل ملفات المتصفح أو GitHub.

## نشر الخادم
أضف هذين السرّين في GitHub → Settings → Secrets and variables → Actions:
- `NEON_API_KEY`: مفتاح Neon API من حسابك.
- `HAMS_SESSION_SECRET`: قيمة عشوائية طويلة (على الأقل 64 حرفاً) تستخدم لتوقيع جلسات المالك.

بعدها شغّل workflow المسمى **Deploy Hams Khaibar API** من Actions. أو ادفع تحديثاً داخل `functions/api/` ليعمل تلقائياً. لا تنشر الأسرار في Issues أو المحادثات أو ملفات المستودع.

## واجهات API المبدئية
- `GET /api/health`
- `POST /api/owners/register` — إنشاء حساب صاحب الصندوق ورمز دخوله.
- `POST /api/owners/login` و `POST /api/owners/logout`
- `POST /api/links` و `GET /api/owner/links`
- `POST /api/messages` — إرسال مجهول وإرجاع رمز متابعة خاص.
- `GET /api/receipts/{token}` — حالة الرسالة والرد الخاص.
- `GET /api/owner/messages?link_id=...`
- `POST /api/owner/messages/{id}/seen` و `/reply`
- `POST /api/messages/{id}/report`

## الحماية الحالية في API
- كلمات مرور المالك تُخزّن بصيغة scrypt مع salt، ولا تُحفظ كنص صريح.
- جلسات المالك في HttpOnly Secure SameSite cookie.
- رسائل المرسل لا تتطلب حساباً، ورمز المتابعة لا يُخزّن إلا كـ SHA-256 hash.
- استعلامات PostgreSQL parameterized، مع حدود طول الرسالة ومعدل الطلبات.
- صلاحية القراءة للرسائل عبر مسارات المالك بعد التحقق من ملكية الرابط.
- لا توجد بعد لوحة إدارة رئيسية منفصلة ولا Turnstile ولا Web Push ولا رفع خلفيات القوالب؛ لا تعتبر هذه الميزات منجزة حتى تضاف وتُختبر.

## الخصوصية
صاحب الرابط يرى رسائله فقط بعد تسجيل الدخول. مشغّل الخدمة قد يملك صلاحيات تشغيلية على قاعدة البيانات؛ يجب توضيح ذلك في سياسة الخصوصية قبل الإطلاق العام. لا نعد المرسل بإخفاء الهوية عن سجلات الشبكة على نحو مطلق.

## الحالة
الـAPI source والـdeployment workflow أضيفا إلى المستودع. النشر الفعلي يتطلب إضافة GitHub Actions secrets المذكورة أعلاه وتشغيل workflow بنجاح. واجهة `index.html` لم تُربط بعد بهذه المسارات، لذلك لا تستخدم الموقع لاستقبال رسائل حقيقية قبل اكتمال الربط والاختبار.
