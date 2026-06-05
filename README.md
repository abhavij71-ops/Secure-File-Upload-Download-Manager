# Secure-File-Upload-Download-Manager


# Secure File Upload & Download Manager

A lightweight and secure single-file PHP application for managing file uploads and protected downloads using SQLite.

This project is designed for websites and organizations that need controlled access to downloadable files without exposing direct file URLs.

## Features

### File Management

* Admin-only file uploads
* Automatic file registration
* Recursive directory scanning
* File deletion from disk and database
* Enable/disable download links
* Unique password generation for each file

### Secure Downloads

* No direct file access
* Password-protected downloads
* Unique download token per file
* Resume download support
* HTTP Range Request support

### Security

* CSRF protection
* Rate limiting
* Argon2id password hashing
* Session hardening
* Security headers
* Clickjacking protection

### User Interface

* Modern responsive design
* Single-file architecture
* Lightweight and fast
* No external frameworks required

## Requirements

* PHP 8+
* PDO SQLite Extension
* Apache or Nginx

## Installation

1. Upload the project files to your server.
2. Enable PHP 8 and SQLite.
3. Ensure write permissions for the project directory.
4. Open the application in your browser.
5. Update the default administrator credentials.

## Use Cases

* Digital product delivery
* Software distribution
* Educational content sharing
* Client file delivery
* Internal file repositories

## License

Released under the MIT License.





# سامانه امن مدیریت آپلود و دانلود فایل

یک سیستم سبک، امن و تک‌فایلی برای مدیریت آپلود و دانلود فایل که با PHP و SQLite توسعه داده شده است.

این پروژه برای وب‌سایت‌هایی طراحی شده که نیاز دارند فایل‌ها را به صورت کنترل‌شده، رمزدار و بدون دسترسی مستقیم در اختیار کاربران قرار دهند.

## امکانات

### مدیریت فایل

* آپلود فایل فقط توسط مدیر
* ثبت خودکار فایل‌ها در پایگاه داده
* اسکن بازگشتی پوشه‌ها
* حذف فایل از دیسک و پایگاه داده
* فعال یا غیرفعال کردن لینک دانلود
* تولید رمز اختصاصی برای هر فایل

### دانلود امن

* عدم دسترسی مستقیم به فایل‌ها
* دانلود فقط از طریق فرم و رمز عبور
* توکن اختصاصی برای هر فایل
* پشتیبانی از Resume Download
* پشتیبانی از HTTP Range Requests

### امنیت

* محافظت در برابر CSRF
* محدودسازی تعداد تلاش‌ها (Rate Limiting)
* هش رمزها با Argon2id
* امنیت نشست‌ها (Session Hardening)
* هدرهای امنیتی HTTP
* جلوگیری از Clickjacking

### رابط کاربری

* کاملاً فارسی و RTL
* طراحی مدرن
* واکنش‌گرا (Responsive)
* بدون نیاز به فریمورک

## نیازمندی‌ها

* PHP 8 یا بالاتر
* PDO SQLite
* وب سرور Apache یا Nginx

## نصب

1. فایل پروژه را روی سرور کپی کنید.
2. PHP 8 و SQLite را فعال کنید.
3. دسترسی نوشتن برای پوشه پروژه فراهم کنید.
4. پروژه را اجرا کنید.
5. اطلاعات ورود مدیر را در فایل تنظیمات تغییر دهید.

## کاربردها

* اشتراک فایل برای مشتریان
* دانلود محصولات دیجیتال
* انتشار فایل‌های آموزشی
* آرشیو نرم‌افزار و رسانه
* مدیریت فایل در شبکه‌های داخلی

## مجوز

این پروژه تحت مجوز MIT منتشر شده است.




# نظام إدارة رفع وتنزيل الملفات الآمن

تطبيق PHP خفيف وآمن يعمل بملف واحد لإدارة رفع الملفات وتنزيلها بشكل محمي باستخدام SQLite.

تم تصميم هذا المشروع للمواقع والشركات التي تحتاج إلى مشاركة الملفات بطريقة آمنة ومنظمة دون توفير روابط مباشرة للملفات.

## المميزات

### إدارة الملفات

* رفع الملفات من قبل المدير فقط
* تسجيل الملفات تلقائياً
* فحص المجلدات بشكل متكرر
* حذف الملفات من القرص وقاعدة البيانات
* تفعيل أو تعطيل روابط التنزيل
* إنشاء كلمة مرور مستقلة لكل ملف

### التنزيل الآمن

* منع الوصول المباشر للملفات
* تنزيل محمي بكلمة مرور
* رمز وصول فريد لكل ملف
* دعم استكمال التنزيل
* دعم HTTP Range Requests

### الأمان

* حماية CSRF
* تحديد عدد المحاولات
* تشفير كلمات المرور باستخدام Argon2id
* حماية الجلسات
* رؤوس أمان HTTP
* منع Clickjacking

### واجهة المستخدم

* تصميم حديث ومتجاوب
* تطبيق خفيف وسريع
* ملف واحد فقط
* بدون الحاجة إلى أطر عمل خارجية

## المتطلبات

* PHP 8 أو أحدث
* PDO SQLite
* Apache أو Nginx

## التثبيت

1. ارفع ملفات المشروع إلى الخادم.
2. فعّل PHP 8 و SQLite.
3. امنح صلاحيات الكتابة للمجلد.
4. افتح التطبيق من المتصفح.
5. قم بتغيير بيانات المدير الافتراضية.

## الاستخدامات

* توزيع البرامج
* بيع المنتجات الرقمية
* مشاركة المحتوى التعليمي
* تسليم ملفات العملاء
* أرشفة الملفات الداخلية

## الترخيص

يتم نشر المشروع تحت رخصة MIT.
