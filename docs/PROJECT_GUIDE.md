# WIDS AI — دليل المشروع الكامل

نظام كشف تسلل واي فاي مبني على التحليل السلبي للفريمات، مع تحليل بالـ AI وتنبيهات تليجرام.

## 1. خريطة المستودع

```
wids-ai/
├── ai_agent/          # الوكيل الذكي (Ollama) والقوالب والحراسة
├── backend/           # FastAPI: التنبيهات، الـ API، إرسال تليجرام
├── config/            # الإعدادات والـ logging
├── dashboard/         # واجهة الويب (HTML/JS)
├── detection/         # الكشف: الموديل، النوافذ، القواعد، pcap
├── scripts/           # أدوات تشغيل، استيراد، اختبار، تصدير
├── tests/             # اختبارات pytest
├── docs/              # التوثيق
├── data/              # قاعدة البيانات والتقارير (غير متتبع)
└── models/            # أوزان الموديل
```

## 2. مصفوفة الكشف

| النوع | المصدر | الشرط | الثقة |
|---|---|---|---|
| Deauth | قاعدة حتمية | ≥ 50 فريم subtype 12 / 5ث | 0.00 |
| Deauth | RandomForest | ≥ 60 فريم + ثقة ≥ 0.5 | الموديل |
| Auth anomaly | قاعدة حتمية | ≥ 50 فريم subtype 10 / 5ث | 0.00 |
| Auth anomaly | RandomForest | Disas/(Re)Assoc ≥ 60 فريم | الموديل |
| Scanning | قاعدة حتمية | ≥ 100 probe (subtype 4) / 5ث من نفس المصدر | 0.00 |
| Evil twin | قاعدة حتمية | نفس SSID من BSSIDين بشركتين مختلفتين، ≥ 20 فريم | 0.00 |
| Evil twin (clone) | قاعدة حتمية | BSSID واحد + تكرار seq + TSF غير تصاعدي | 0.00 |
| Beacon flood | قاعدة حتمية | ≥ 60 BSSID و≥ 150 فريم | 0.00 |
| Rogue AP | RandomForest | ≥ 30 فريم + ثقة ≥ 0.5 + إشارة ≥ -80 dBm | الموديل |

## 3. طبقة الـ AI

| المكوّن | الملف | الدور |
|---|---|---|
| الموديل | `detection/model.py` | RandomForest مدرَّب على AWID3 (15 خاصية) |
| النوافذ | `detection/windows.py` | تجميع 5 ثواني + القواعد الحتمية |
| الوكيل | `ai_agent/analyst.py` | توليد تقرير عربي/إنجليزي عبر Ollama |
| القوالب | `ai_agent/templates.py` | نصوص مبنية على الأدلة فقط |
| الحراسة | `ai_agent/guardrails.py` | منع اختراع MAC/أرقام |

المبدأ: **احتمال الموديل ليس دليلاً**، والقاعدة الحتمية تُعلن نفسها بثقة `0.0`.

## 4. الـ API

| المسار | الوظيفة |
|---|---|
| `GET /api/health` | حالة النظام |
| `GET /api/stats` | إحصاءات التنبيهات والتقارير |
| `GET /api/alerts` | قائمة التنبيهات (فلترة بالنوع/الخطورة) |
| `POST /api/alerts` | استقبال تنبيه من المونيتور |
| `GET /api/alerts/{id}` | تنبيه واحد |
| `GET /api/alerts/{id}/report` | تقرير الـ AI |
| `POST /api/alerts/{id}/analyze` | توليد التحليل |
| `GET /api/incidents` | ربط التنبيهات إلى حوادث (نافذة `gap_seconds`) |
| `POST /api/incidents/analyze` | تحليل حادثة كاملة مرة واحدة (`alert_ids`) |
| `GET /api/control/status` | حالة الالتقاط |

## 5. الداشبورد

`dashboard/index.html` — صفحة واحدة: جدول التنبيهات الحية، فلاتر، خرائط معدل الفريمات، تقرير الـ AI، وتصدير HTML.

لوحة **Incidents** تحت Alerts تجمع التنبيهات المتقاربة على نفس الـ BSSID في حادثة واحدة (فجوة 10 دقائق). الضغط على صف حادثة يفتح نافذة فيها التفاصيل وزر **Analyze incident** اللي يبعت كل تنبيهات الحادثة للـ LLM مرة واحدة (`POST /api/incidents/analyze`) بدل طلب لكل تنبيه.

## 6. البيانات والإعدادات

| المسار | المحتوى |
|---|---|
| `data/wids.db` | SQLite: التنبيهات والتقارير |
| `models/awid3_rf_v1_temporal.*` | أوزان الموديل |
| `/etc/default/wids` | التوكن والإعدادات (chmod 600) |
| `.env` | إعدادات بديلة للتطوير |

## 7. التشغيل

```bash
sudo systemctl start wids-api wids-monitor
systemctl is-active wids-api wids-monitor
sudo journalctl -u wids-monitor -f
```

الواجهة: `http://127.0.0.1:8000/`

## 8. الاختبار

```bash
./.venv/bin/python -m pytest tests -q          # كل الاختبارات
./.venv/bin/python scripts/verify_detection.py  # مصفوفة الأنواع السبعة
./.venv/bin/python scripts/ingest_pcap.py file.pcap --post
./.venv/bin/python scripts/make_test_pcap.py --kind probe --count 150
```

## 9. الحدود المعروفة

- الكشف سلبي: لا يوقف الهجوم ولا يعرف نية المهاجم.
- يحتاج كارت يدعم monitor mode وقناة ثابتة.
- الشبكات المخفية تظهر `SSID = None`.
- احتمال الموديل تقدير إحصائي، وليس دليلاً.

## 10. ملفات ذات صلة

- `README.md` — نظرة عامة وتثبيت
- `docs/SCANNING_DETECTION.md` — قاعدة المسح
- `docs/KALI_DEPLOY.md` — النشر على Kali
- `docs/VM_TEST_CHECKLIST.md` — قائمة اختبار الـ VM
