# Plush Studios · HR Attendance

ระบบลงเวลา/roster สำหรับ Plush Studios (เว็บภาษาไทย ใช้บนมือถือและคอม)

- **Frontend:** `index.html` (ไฟล์เดียว, static)
- **API:** `api/index.js` + `server/core.js` (Vercel serverless, Node 22)
- **Database:** Neon Postgres — schema ใน `schema.sql`
- **Env vars (Vercel):** `DATABASE_URL`, `SESSION_SECRET` (≥32 ตัวอักษร), `CRON_SECRET`
- **ทดสอบ:** `npm install && npm test` (ใช้ PGlite ในหน่วยความจำ ไม่แตะฐานข้อมูลจริง)
- Cron รายวัน `/api/purge` ลบรูป Clock in/out ที่เก่ากว่า 3 เดือน
