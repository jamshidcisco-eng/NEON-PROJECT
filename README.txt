QÖRIQLAŞ DEPARTAMENTI

Administrator login:
1) backend\.env.example faylidan backend\.env nusxa yarating.
2) backend\.env ichida ADMIN_USERNAME, ADMIN_DISPLAY_NAME va ADMIN_PASSWORD qiymatlarini belgilang.
3) Backendni ishga tushiring:
   cd backend
   python -m venv venv
   venv\Scripts\activate
   pip install -r requirements.txt
   uvicorn main:app --reload --port 8000
4) Chrome'da http://127.0.0.1:8000 manzilini oching.

HTML faylni file:// yoki Live Server orqali emas, backend manzili orqali oching.
Login sessiyasi 8 soat amal qiladi; 5 marta xato urinishdan keyin login 15 daqiqaga bloklanadi.

Foydalanuvchilar:
- Administrator tizimga kirgandan so'ng chap menyudagi "Foydalanuvchilar" bo'limidan akkaunt qo'shadi.
- Login, ko'rsatiladigan ism va kamida 10 belgili parol kiritiladi; rasm qo'shish ixtiyoriy.
- Yangi akkauntlar administrator huquqiga ega emas. Foydalanuvchilar va parol xeshlari backend\users.sqlite3 ichida saqlanadi.
- Yaratilgan foydalanuvchi shu login/parol bilan tizimga kiradi; uning rasmi va ismi yuqori o'ng qismda ko'rinadi.

Kameralar:
- "Kameralar" bo'limida jonli tasvirlar 4, 8, 12 yoki 36 oynali tartibda ko'rsatiladi.
- Jonli tasvir backend/main.py ichida CAMERAS ro'yxatiga sozlangan va ishlayotgan kameralar uchun chiqadi; qolgan oynalarda signal yo'qligi ko'rsatiladi.
