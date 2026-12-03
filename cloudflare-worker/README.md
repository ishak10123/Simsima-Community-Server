# Simsima Community Gateway (Cloudflare Worker)

لتشغيل إصدار المجتمع المدمج باستخدام D1 وSupabase Storage اتبع [دليل النشر والرجوع](RELEASE_AR.md). الأوامر التالية تصف إعداد بوابة الحزم القديمة.

بوابة خفيفة مجانية على Cloudflare Workers تُكمل تخزين الحزم والفهارس في مستودع [Simsima-Community-Packs](https://github.com/ishak10123/Simsima-Community-Packs):

- **المصادقة عبر GitHub:** تبادل `code` باستخدام `SIMSIMA_GITHUB_CLIENT_SECRET` دون تخزين رمز GitHub إطلاقًا، وإصدار رمز جلسة موقّع (`HMAC-SHA256`).
- **رفع الحزم وتحديثها:** تمرير الملف بثًا (`stream()`) إلى `staging-inbox` ثم إطلاق `repository_dispatch` (`ingest-submission.yml`) ليتولى GitHub Actions التحقق بلغة Python وتحديث الفهرس أو فتح Pull Request.
- **البلاغات:** فتح GitHub Issue مصنّف بـ `pack-report` في مستودع الحزم.

## الاختبار محليًا

```powershell
node --test tests\*.test.mjs
```

## النشر على Cloudflare Free Plan

1. أنشئ مساحة KV واحدة:
   ```powershell
   npx wrangler login
   npx wrangler kv namespace create AUTH_KV
   ```
   ثم ضع `id` الناتج داخل `wrangler.toml`.
2. أضف الأسرار الأربعة:
   ```powershell
   npx wrangler secret put SIMSIMA_GITHUB_CLIENT_ID
   npx wrangler secret put SIMSIMA_GITHUB_CLIENT_SECRET
   npx wrangler secret put SIMSIMA_SESSION_SECRET
   npx wrangler secret put SIMSIMA_REPO_TOKEN
   ```
3. انشر البوابة:
   ```powershell
   npx wrangler deploy
   ```
4. أضف رابط العودة `<WORKER_URL>/v1/auth/github/callback` داخل إعدادات GitHub App.
