# Simsima Community Server

خادم مجتمع **Simsima LiveTranslate** لتسجيل هوية المساهمين عبر GitHub وإدارة حزم الترجمة المستقلة (`pack_id` + `version`) لكل لعبة (`game_id`).

## المعمارية

- **القراءة والتنزيل للّاعبين (`GET /v1/games/{game_id}/packs`، `GET /v1/packs/{pack_id}/download`):** عامة ولا تتطلب تسجيل دخول.
- **المصادقة (`POST /v1/auth/github/start` → `GET /v1/auth/github/callback` → `POST /v1/auth/github/poll`):** عبر GitHub لتحديد هوية المساهم فقط (`github_user_id`) دون طلب أي صلاحيات مستودعات، ولا يُحتفظ برموز GitHub في قاعدة البيانات.
- **نشر الحزم وتحديثها (`POST /v1/packs`، `POST /v1/packs/{pack_id}/versions`):** يتحقق الخادم من تطابق الحزمة مع عقد `simsima.translation_pack` (الإصدار `1`)، ويزيل مسارات نظام التشغيل والحقول غير المعروفة، ويحسب `pack_sha256` على البايتات المعتمدة قبل التخزين في القرص المحلي أو `Cloudflare R2`.
- **المراجعة والبلاغات (`/v1/moderation/...` و`POST /v1/packs/{pack_id}/report`):** الحزم الجديدة تبدأ بحالة `pending_review` حتى يعتمدها المشرف (ويمكن ترقية المساهم إلى `trusted` للنشر المباشر في التحديثات اللاحقة).

## التشغيل المحلي

```powershell
cd SimsimaCommunityServer
.\.venv\Scripts\python.exe -m simsima_community_server.main
```

## تشغيل الاختبارات

```powershell
.\SimsimaCommunityServer\.venv\Scripts\python.exe -m unittest discover -s SimsimaCommunityServer\tests -t SimsimaCommunityServer\tests -v
```
