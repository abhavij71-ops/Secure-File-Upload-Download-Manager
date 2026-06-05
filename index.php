<?php
declare(strict_types=1);

/**
 * app.php - Single file secure upload/download manager
 *
 * Features:
 * - Admin-only upload (fixed username/password)
 * - Recursive scan from script directory, registers only allowed file types
 * - For each registered file => download page + password (password is hashed in DB)
 * - Download requires token + password via form (NO direct link)
 * - Admin panel:
 *    - List files
 *    - Disable/Enable download link
 *    - Reset download password (shows new password once)
 *    - Delete file (remove from disk + remove from DB)
 * - Security:
 *    - CSRF
 *    - Rate limiting for admin login + download password attempts
 *    - Security headers (CSP, frame-ancestors, etc.)
 *    - Session hardening + regenerate ID on login
 * - Download Resume support (HTTP Range 206)
 *
 * Requirements:
 * - PHP 8+
 * - PDO SQLite enabled
 */

//////////////////////
// CONFIG
//////////////////////
const ADMIN_USERNAME = 'Username';
const ADMIN_PASSWORD = 'Password';

// Upload size
const MAX_UPLOAD_BYTES = 200 * 1024 * 1024; // 200MB

// Storage
const UPLOAD_DIR_NAME = '_uploads';
const DB_FILE_NAME    = '_fileapp.sqlite';

// Rate limits
const ADMIN_MAX_ATTEMPTS   = 5;
const ADMIN_WINDOW_SEC     = 600; // 10 minutes
const DOWNLOAD_MAX_ATTEMPTS = 12;
const DOWNLOAD_WINDOW_SEC   = 600; // 10 minutes

// Allowed extensions (compressed + media)
const ALLOWED_EXTENSIONS = [
  // archives / compressed
  'zip','rar','7z','tar','gz','tgz','bz2','xz','zst',

  // images
  'jpg','jpeg','png','gif','webp','bmp','tif','tiff','svg',

  // audio
  'mp3','wav','ogg','flac','m4a','aac',

  // video
  'mp4','mkv','mov','avi','webm','mpg','mpeg'
];

// Excludes
const EXCLUDE_DIRS  = ['.', '..', '.git', '.svn', 'node_modules', 'vendor'];
const EXCLUDE_FILES = ['app.php', DB_FILE_NAME];


// Language
const DEFAULT_LANG = 'en';

$TRANSLATIONS['fa'] = [

    // General
    'home' => 'صفحه اصلی',
    'back' => 'بازگشت',
    'error' => 'خطا',
    'success' => 'انجام شد',
    'info' => 'اطلاع',
    'not_found' => 'یافت نشد',
    'disabled' => 'غیرفعال',
    'active' => 'فعال',

    // Home
    'download_file' => 'دانلود فایل',
    'upload_disabled' => 'آپلود غیرفعال',
    'upload_admin_only' => 'آپلود فقط توسط مدیر انجام می‌شود.',
    'admin_login' => 'ورود مدیر',
    'admin_mode' => 'حالت مدیر',
    'logged_in_message' => 'شما وارد شده‌اید. امکان آپلود فعال است.',
    'upload_file' => 'آپلود فایل',
    'upload_description' => 'پس از آپلود، فایل ثبت می‌شود و پوشه‌ها هم اسکن می‌شوند.',
    'select_file' => 'انتخاب فایل',
    'upload' => 'آپلود',
    'dashboard' => 'پنل مدیریت',
    'logout' => 'خروج',

    // Download Section
    'download_section' => 'دانلود فایل',
    'download_description' => 'دانلود فقط از طریق فرم و رمز انجام می‌شود.',
    'download_link' => 'لینک دانلود',
    'download_requires_password' => 'در صفحه دانلود، رمز را وارد می‌کنید و فایل دانلود می‌شود.',
    'resume_supported' => 'اگر دانلود قطع شود، مرورگر می‌تواند ادامه دهد.',

    // Download Form
    'download_password' => 'رمز دانلود',
    'enter_password' => 'رمز را وارد کنید',
    'download_button' => 'دانلود',
    'download_only_via_form' => 'دانلود فقط با فرم انجام می‌شود.',
    'token_missing' => 'توکن دانلود ارسال نشده است.',
    'file_not_found' => 'فایل موردنظر وجود ندارد یا حذف شده است.',
    'download_disabled' => 'لینک دانلود این فایل توسط مدیر غیرفعال شده است.',
    'wrong_password' => 'رمز اشتباه است.',
    'too_many_attempts' => 'تعداد تلاش بیش از حد. چند دقیقه بعد دوباره امتحان کنید.',

    // Admin Login
    'admin_login_title' => 'ورود مدیر',
    'admin_login_desc' => 'آپلود فقط برای مدیر فعال است.',
    'enter_credentials' => 'یوزرنیم و پسورد را وارد کنید.',
    'username' => 'نام کاربری',
    'password' => 'رمز عبور',
    'invalid_credentials' => 'نام کاربری یا رمز عبور اشتباه است.',

    // Dashboard
    'admin_dashboard' => 'داشبورد مدیر',
    'dashboard_desc' => 'اسکن بازگشتی • ریست رمز • غیرفعال‌سازی • حذف فایل',
    'admin' => 'مدیر',

    // Scan Results
    'new_registration' => 'ثبت جدید',
    'new_files_registered' => 'فایل جدید ثبت شد.',
    'new_registered_files' => 'فایل‌های تازه ثبت‌شده',
    'save_passwords' => 'رمزهای جدید را ذخیره کنید.',
    'no_new_files' => 'فایل جدیدی برای ثبت پیدا نشد.',

    // File Table
    'file_list' => 'لیست فایل‌ها',
    'file_list_desc' => 'برای هر فایل: ریست رمز، غیرفعال/فعال، حذف.',
    'file_name' => 'نام فایل',
    'path' => 'مسیر',
    'size' => 'سایز',
    'status' => 'وضعیت',
    'link' => 'لینک',
    'operations' => 'عملیات',
    'date' => 'زمان',

    // Actions
    'copy' => 'کپی',
    'copy_link' => 'کپی لینک',
    'copy_done' => 'کپی شد',
    'new_password' => 'رمز جدید',
    'enable' => 'فعال کن',
    'disable' => 'غیرفعال کن',
    'delete' => 'حذف',

    // Password Reset
    'password_created' => 'رمز جدید ساخته شد',

    // Delete
    'delete_confirm' => 'آیا از حذف کامل فایل مطمئن هستید؟ این کار برگشت‌پذیر نیست.',
    'file_deleted' => 'فایل حذف شد.',
    'file_not_found_short' => 'فایل یافت نشد.',

    // Upload
    'upload_success' => 'آپلود موفق',
    'upload_completed' => 'فایل آپلود شد و پوشه‌ها بازگشتی اسکن شدند.',
    'upload_failed' => 'آپلود ناموفق بود.',
    'invalid_file_size' => 'حجم فایل نامعتبر است یا بیش از حد مجاز است.',
    'file_save_failed' => 'ذخیره فایل روی سرور ناموفق بود.',
    'invalid_extension' => 'پسوند فایل مجاز نیست.',
    'allowed_extensions' => 'پسوندهای مجاز',
    'max_file_size' => 'حداکثر حجم',

    // Upload Result
    'download_links_passwords' => 'لینک‌ها و رمزهای دانلود',
    'uploaded_file' => 'فایل آپلود شده',
    'already_registered' => 'قبلاً ثبت شده',
    'detected_file' => 'فایل شناسایی‌شده از قبل',

    // Errors
    'something_wrong' => 'مشکلی رخ داده است.',
    'request_not_found' => 'آدرس درخواستی وجود ندارد.',
    'file_missing_disk' => 'فایل روی دیسک پیدا نشد.',
    'file_open_failed' => 'باز کردن فایل ناموفق بود.',
    'file_size_failed' => 'خواندن اندازه فایل ناموفق بود.',
    'method_not_allowed' => 'متد مجاز نیست.',
    'csrf_failed' => 'اعتبارسنجی CSRF ناموفق بود.',

    // Footer
    'footer_title' => 'مدیریت آپلود و دانلود فایل',
    'resume_download' => 'پشتیبانی از ادامه دانلود',

];

$TRANSLATIONS['en'] = [

    // General
    'home' => 'Home',
    'back' => 'Back',
    'error' => 'Error',
    'success' => 'Success',
    'info' => 'Information',
    'not_found' => 'Not Found',
    'disabled' => 'Disabled',
    'active' => 'Active',

    // Home
    'download_file' => 'Download File',
    'upload_disabled' => 'Upload Disabled',
    'upload_admin_only' => 'Uploads can only be performed by the administrator.',
    'admin_login' => 'Admin Login',
    'admin_mode' => 'Admin Mode',
    'logged_in_message' => 'You are logged in. Uploading is enabled.',
    'upload_file' => 'Upload File',
    'upload_description' => 'After uploading, the file will be registered and folders will be scanned as well.',
    'select_file' => 'Select File',
    'upload' => 'Upload',
    'dashboard' => 'Dashboard',
    'logout' => 'Logout',

    // Download Section
    'download_section' => 'Download File',
    'download_description' => 'Downloads are available only through the form and password.',
    'download_link' => 'Download Link',
    'download_requires_password' => 'On the download page, enter the password to download the file.',
    'resume_supported' => 'If the download is interrupted, the browser can resume it.',

    // Download Form
    'download_password' => 'Download Password',
    'enter_password' => 'Enter the password',
    'download_button' => 'Download',
    'download_only_via_form' => 'Downloads are available only through the form.',
    'token_missing' => 'Download token was not provided.',
    'file_not_found' => 'The requested file does not exist or has been removed.',
    'download_disabled' => 'The download link for this file has been disabled by the administrator.',
    'wrong_password' => 'Incorrect password.',
    'too_many_attempts' => 'Too many attempts. Please try again in a few minutes.',

    // Admin Login
    'admin_login_title' => 'Admin Login',
    'admin_login_desc' => 'Uploads are enabled only for the administrator.',
    'enter_credentials' => 'Enter your username and password.',
    'username' => 'Username',
    'password' => 'Password',
    'invalid_credentials' => 'Incorrect username or password.',

    // Dashboard
    'admin_dashboard' => 'Admin Dashboard',
    'dashboard_desc' => 'Recursive Scan • Reset Password • Disable Links • Delete Files',
    'admin' => 'Administrator',

    // Scan Results
    'new_registration' => 'New Registration',
    'new_files_registered' => 'New file registered.',
    'new_registered_files' => 'Newly Registered Files',
    'save_passwords' => 'Save the new passwords.',
    'no_new_files' => 'No new files found for registration.',

    // File Table
    'file_list' => 'File List',
    'file_list_desc' => 'For each file: reset password, enable/disable, delete.',
    'file_name' => 'File Name',
    'path' => 'Path',
    'size' => 'Size',
    'status' => 'Status',
    'link' => 'Link',
    'operations' => 'Actions',
    'date' => 'Date',

    // Actions
    'copy' => 'Copy',
    'copy_link' => 'Copy Link',
    'copy_done' => 'Copied',
    'new_password' => 'New Password',
    'enable' => 'Enable',
    'disable' => 'Disable',
    'delete' => 'Delete',

    // Password Reset
    'password_created' => 'New password created',

    // Delete
    'delete_confirm' => 'Are you sure you want to permanently delete this file? This action cannot be undone.',
    'file_deleted' => 'File deleted.',
    'file_not_found_short' => 'File not found.',

    // Upload
    'upload_success' => 'Upload Successful',
    'upload_completed' => 'The file was uploaded and folders were scanned recursively.',
    'upload_failed' => 'Upload failed.',
    'invalid_file_size' => 'Invalid file size or exceeds the allowed limit.',
    'file_save_failed' => 'Failed to save the file on the server.',
    'invalid_extension' => 'File extension is not allowed.',
    'allowed_extensions' => 'Allowed Extensions',
    'max_file_size' => 'Maximum File Size',

    // Upload Result
    'download_links_passwords' => 'Download Links and Passwords',
    'uploaded_file' => 'Uploaded File',
    'already_registered' => 'Already Registered',
    'detected_file' => 'Previously Detected File',

    // Errors
    'something_wrong' => 'Something went wrong.',
    'request_not_found' => 'The requested address does not exist.',
    'file_missing_disk' => 'File not found on disk.',
    'file_open_failed' => 'Failed to open the file.',
    'file_size_failed' => 'Failed to read the file size.',
    'method_not_allowed' => 'Method not allowed.',
    'csrf_failed' => 'CSRF validation failed.',

    // Footer
    'footer_title' => 'File Upload and Download Management',
    'resume_download' => 'Resume Download Support',

];


$TRANSLATIONS['ar'] = [

    // General
    'home' => 'الرئيسية',
    'back' => 'رجوع',
    'error' => 'خطأ',
    'success' => 'تم بنجاح',
    'info' => 'معلومات',
    'not_found' => 'غير موجود',
    'disabled' => 'معطل',
    'active' => 'مفعل',

    // Home
    'download_file' => 'تنزيل ملف',
    'upload_disabled' => 'الرفع معطل',
    'upload_admin_only' => 'الرفع متاح للمشرف فقط.',
    'admin_login' => 'تسجيل دخول المشرف',
    'admin_mode' => 'وضع المشرف',
    'logged_in_message' => 'تم تسجيل دخولك. الرفع مفعل.',
    'upload_file' => 'رفع ملف',
    'upload_description' => 'بعد الرفع سيتم تسجيل الملف وفحص المجلدات أيضًا.',
    'select_file' => 'اختر ملفًا',
    'upload' => 'رفع',
    'dashboard' => 'لوحة التحكم',
    'logout' => 'تسجيل الخروج',

    // Download Section
    'download_section' => 'تنزيل ملف',
    'download_description' => 'التنزيل متاح فقط عبر النموذج وكلمة المرور.',
    'download_link' => 'رابط التنزيل',
    'download_requires_password' => 'في صفحة التنزيل، أدخل كلمة المرور لتنزيل الملف.',
    'resume_supported' => 'إذا انقطع التنزيل، يمكن للمتصفح استئنافه.',
    
    // Download Form
    'download_password' => 'كلمة مرور التنزيل',
    'enter_password' => 'أدخل كلمة المرور',
    'download_button' => 'تنزيل',
    'download_only_via_form' => 'التنزيل متاح فقط عبر النموذج.',
    'token_missing' => 'لم يتم إرسال رمز التنزيل.',
    'file_not_found' => 'الملف المطلوب غير موجود أو تم حذفه.',
    'download_disabled' => 'تم تعطيل رابط تنزيل هذا الملف بواسطة المشرف.',
    'wrong_password' => 'كلمة المرور غير صحيحة.',
    'too_many_attempts' => 'عدد المحاولات كبير جدًا. يرجى المحاولة مرة أخرى بعد بضع دقائق.',

    // Admin Login
    'admin_login_title' => 'تسجيل دخول المشرف',
    'admin_login_desc' => 'الرفع متاح للمشرف فقط.',
    'enter_credentials' => 'أدخل اسم المستخدم وكلمة المرور.',
    'username' => 'اسم المستخدم',
    'password' => 'كلمة المرور',
    'invalid_credentials' => 'اسم المستخدم أو كلمة المرور غير صحيحة.',

    // Dashboard
    'admin_dashboard' => 'لوحة تحكم المشرف',
    'dashboard_desc' => 'فحص متكرر • إعادة تعيين كلمة المرور • تعطيل الروابط • حذف الملفات',
    'admin' => 'المشرف',

    // Scan Results
    'new_registration' => 'تسجيل جديد',
    'new_files_registered' => 'تم تسجيل ملف جديد.',
    'new_registered_files' => 'الملفات المسجلة حديثًا',
    'save_passwords' => 'احفظ كلمات المرور الجديدة.',
    'no_new_files' => 'لم يتم العثور على ملفات جديدة للتسجيل.',

    // File Table
    'file_list' => 'قائمة الملفات',
    'file_list_desc' => 'لكل ملف: إعادة تعيين كلمة المرور، تفعيل/تعطيل، حذف.',
    'file_name' => 'اسم الملف',
    'path' => 'المسار',
    'size' => 'الحجم',
    'status' => 'الحالة',
    'link' => 'الرابط',
    'operations' => 'العمليات',
    'date' => 'التاريخ',

    // Actions
    'copy' => 'نسخ',
    'copy_link' => 'نسخ الرابط',
    'copy_done' => 'تم النسخ',
    'new_password' => 'كلمة مرور جديدة',
    'enable' => 'تفعيل',
    'disable' => 'تعطيل',
    'delete' => 'حذف',

    // Password Reset
    'password_created' => 'تم إنشاء كلمة مرور جديدة',

    // Delete
    'delete_confirm' => 'هل أنت متأكد من حذف الملف نهائيًا؟ لا يمكن التراجع عن هذا الإجراء.',
    'file_deleted' => 'تم حذف الملف.',
    'file_not_found_short' => 'الملف غير موجود.',

    // Upload
    'upload_success' => 'تم الرفع بنجاح',
    'upload_completed' => 'تم رفع الملف وفحص المجلدات بشكل متكرر.',
    'upload_failed' => 'فشل الرفع.',
    'invalid_file_size' => 'حجم الملف غير صالح أو يتجاوز الحد المسموح.',
    'file_save_failed' => 'فشل حفظ الملف على الخادم.',
    'invalid_extension' => 'امتداد الملف غير مسموح به.',
    'allowed_extensions' => 'الامتدادات المسموح بها',
    'max_file_size' => 'الحد الأقصى للحجم',

    // Upload Result
    'download_links_passwords' => 'روابط التنزيل وكلمات المرور',
    'uploaded_file' => 'الملف المرفوع',
    'already_registered' => 'مسجل مسبقًا',
    'detected_file' => 'ملف تم اكتشافه مسبقًا',

    // Errors
    'something_wrong' => 'حدث خطأ ما.',
    'request_not_found' => 'العنوان المطلوب غير موجود.',
    'file_missing_disk' => 'الملف غير موجود على القرص.',
    'file_open_failed' => 'فشل فتح الملف.',
    'file_size_failed' => 'فشل قراءة حجم الملف.',
    'method_not_allowed' => 'الطريقة غير مسموح بها.',
    'csrf_failed' => 'فشل التحقق من CSRF.',

    // Footer
    'footer_title' => 'إدارة رفع وتنزيل الملفات',
    'resume_download' => 'دعم استئناف التنزيل',

];

//////////////////////
// BOOTSTRAP
//////////////////////
ini_set('session.cookie_httponly', '1');
ini_set('session.use_strict_mode', '1');
ini_set('session.cookie_samesite', 'Lax');
session_name('FILEAPPSESSID');
session_start();

// If HTTPS, mark cookie secure
if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
  ini_set('session.cookie_secure', '1');
}

date_default_timezone_set('Europe/Berlin');

$BASE_DIR = __DIR__;
$DB_PATH  = $BASE_DIR . DIRECTORY_SEPARATOR . DB_FILE_NAME;

$UPLOAD_DIR = $BASE_DIR . DIRECTORY_SEPARATOR . UPLOAD_DIR_NAME;
if (!is_dir($UPLOAD_DIR)) @mkdir($UPLOAD_DIR, 0775, true);

$db = db_connect($DB_PATH);
db_init($db);

security_headers();

$action = (string)($_GET['action'] ?? 'home');

//////////////////////
// ROUTER
//////////////////////
switch ($action) {
  case 'home':
    page_home();
    break;

  // Admin-only upload
  case 'upload':
    require_admin();
    ensure_post();
    csrf_verify($_POST['csrf'] ?? null);
    handle_upload($db, $BASE_DIR, $UPLOAD_DIR);
    break;

  // Download (form)
  case 'download':
    page_download_form($db);
    break;

  case 'download_do':
    ensure_post();
    csrf_verify($_POST['csrf'] ?? null);
    handle_download_form($db, $BASE_DIR);
    break;

  // Admin
  case 'admin_login':
    page_admin_login();
    break;

  case 'admin_login_do':
    ensure_post();
    csrf_verify($_POST['csrf'] ?? null);
    handle_admin_login($db);
    break;

  case 'admin_logout':
    session_destroy();
    redirect(url_for('admin_login'));
    break;

  case 'admin_dashboard':
    require_admin();
    page_admin_dashboard($db, $BASE_DIR);
    break;

  case 'admin_reset_pass':
    require_admin();
    ensure_post();
    csrf_verify($_POST['csrf'] ?? null);
    handle_admin_reset_password($db);
    break;

  case 'admin_toggle_disable':
    require_admin();
    ensure_post();
    csrf_verify($_POST['csrf'] ?? null);
    handle_admin_toggle_disable($db);
    break;

  case 'admin_delete_file':
    require_admin();
    ensure_post();
    csrf_verify($_POST['csrf'] ?? null);
    handle_admin_delete_file($db, $BASE_DIR);
    break;

  default:
    http_response_code(404);
    ui_error("یافت نشد", "آدرس درخواستی وجود ندارد.");
}

//////////////////////
// PAGES
//////////////////////
function page_home(): void {
  $isAdmin = !empty($_SESSION['is_admin']);
  $csrf = csrf_token();

  ui_header('دانلود فایل', 'کاربران فقط دانلود • آپلود فقط مدیر • بدون لینک مستقیم');
  echo ui_container_start();

  if ($isAdmin) {
    echo ui_alert('success', 'حالت مدیر', 'شما وارد شده‌اید. امکان آپلود فعال است.');
    echo ui_card_start('آپلود فایل (فقط مدیر)', 'پس از آپلود، فایل ثبت می‌شود و پوشه‌ها هم اسکن می‌شوند.');
    echo <<<HTML
      <form class="form" method="post" action="?action=upload" enctype="multipart/form-data">
        <input type="hidden" name="csrf" value="{$csrf}">
        <div class="field">
          <label>انتخاب فایل</label>
          <input class="input" type="file" name="file" required>
          <small class="hint">پسوندهای مجاز: zip, rar, 7z, tar, gz, tgz, bz2, xz, jpg, png, mp3, mp4, ...</small>
          <small class="hint">حداکثر حجم: <b>200MB</b></small>
        </div>
        <div class="actions">
          <button class="btn btn-primary" type="submit">آپلود</button>
          <a class="btn btn-ghost" href="?action=admin_dashboard">پنل مدیریت</a>
          <a class="btn btn-danger" href="?action=admin_logout">خروج</a>
        </div>
      </form>
HTML;
    echo ui_card_end();
  } else {
    echo ui_alert('info', 'آپلود غیرفعال', 'آپلود فقط توسط مدیر انجام می‌شود.');
    echo ui_card_start('ورود مدیر', 'برای آپلود و مدیریت فایل‌ها وارد شوید.');
    echo "<div class='actions'><a class='btn btn-primary' href='?action=admin_login'>ورود مدیر</a></div>";
    echo ui_card_end();
  }

  echo ui_card_start('دانلود فایل', 'دانلود فقط از طریق فرم و رمز انجام می‌شود (Resume هم پشتیبانی می‌شود).');
  echo <<<HTML
    <ul class="list">
      <li>لینک دانلود: <span class="mono">?action=download&token=TOKEN</span></li>
      <li>در صفحه دانلود، رمز را وارد می‌کنید و فایل دانلود می‌شود.</li>
      <li>اگر دانلود قطع شود، مرورگر می‌تواند ادامه دهد (HTTP Range).</li>
    </ul>
HTML;
  echo ui_card_end();

  echo ui_container_end();
  ui_footer();
}

function page_download_form(PDO $db): void {
  $token = trim((string)($_GET['token'] ?? ''));
  if ($token === '') ui_error("خطا", "توکن دانلود ارسال نشده است.");

  $file = get_file_by_token($db, $token);
  if (!$file) ui_error("یافت نشد", "فایل موردنظر وجود ندارد یا حذف شده است.");

  if ((int)$file['is_disabled'] === 1) {
    ui_error("غیرفعال", "لینک دانلود این فایل توسط مدیر غیرفعال شده است.");
  }

  $csrf = csrf_token();
  $fn = htmlspecialchars($file['filename'], ENT_QUOTES);
  $rp = htmlspecialchars($file['rel_path'], ENT_QUOTES);
  $sz = htmlspecialchars(human_bytes((int)$file['size_bytes']), ENT_QUOTES);

  ui_header('دانلود فایل', 'رمز دانلود را وارد کنید.');
  echo ui_container_start();

  $err = $_SESSION['flash_error'] ?? '';
  unset($_SESSION['flash_error']);
  if ($err) echo ui_alert('error', 'خطا', $err);

  echo ui_card_start("دانلود: {$fn}", "مسیر: <span class='mono'>{$rp}</span> • حجم: {$sz}");
  echo <<<HTML
    <form class="form" method="post" action="?action=download_do">
      <input type="hidden" name="csrf" value="{$csrf}">
      <input type="hidden" name="token" value="{$token}">
      <div class="field">
        <label>رمز دانلود</label>
        <input class="input" type="password" name="password" required placeholder="رمز را وارد کنید">
        <small class="hint">دانلود فقط با فرم انجام می‌شود (لینک مستقیم حذف شده است).</small>
      </div>
      <div class="actions">
        <button class="btn btn-primary" type="submit">دانلود</button>
        <a class="btn btn-ghost" href="?action=home">بازگشت</a>
      </div>
    </form>
HTML;
  echo ui_card_end();

  echo ui_container_end();
  ui_footer();
}

function page_admin_login(): void {
  $csrf = csrf_token();
  ui_header('ورود مدیر', 'آپلود فقط برای مدیر فعال است.');
  echo ui_container_start();

  $err = $_SESSION['flash_error'] ?? '';
  unset($_SESSION['flash_error']);
  if ($err) echo ui_alert('error', 'خطا', $err);

  echo ui_card_start('ورود مدیر', 'یوزرنیم و پسورد را وارد کنید.');
  echo <<<HTML
    <form class="form" method="post" action="?action=admin_login_do">
      <input type="hidden" name="csrf" value="{$csrf}">
      <div class="field">
        <label>Username</label>
        <input class="input" name="username" required placeholder="username">
      </div>
      <div class="field">
        <label>Password</label>
        <input class="input" type="password" name="password" required placeholder="••••••••••">
      </div>
      <div class="actions">
        <button class="btn btn-primary" type="submit">ورود</button>
        <a class="btn btn-ghost" href="?action=home">بازگشت</a>
      </div>
    </form>
HTML;
  echo ui_card_end();

  echo ui_container_end();
  ui_footer();
}

function page_admin_dashboard(PDO $db, string $BASE_DIR): void {
  ui_header('داشبورد مدیر', 'اسکن بازگشتی • ریست رمز • غیرفعال‌سازی • حذف فایل');
  echo ui_container_start();

  echo "<div class='topbar'>";
  echo "<div class='badge'>مدیر</div>";
  echo "<div class='spacer'></div>";
  echo "<a class='btn btn-ghost' href='?action=home'>صفحه اصلی (آپلود)</a>";
  echo "<a class='btn btn-danger' href='?action=admin_logout'>خروج</a>";
  echo "</div>";

  // Scan base dir (register only new allowed files)
  $new = scan_and_register_recursive($db, $BASE_DIR);

  if (!empty($new)) {
    echo ui_alert('success', 'ثبت جدید', count($new) . " فایل جدید ثبت شد. (رمز فقط همینجا نمایش داده می‌شود)");
    echo ui_card_start('فایل‌های تازه ثبت‌شده', 'رمزهای جدید را ذخیره کنید.');
    echo "<div class='grid'>";
    foreach ($new as $it) {
      $fn = htmlspecialchars($it['filename'], ENT_QUOTES);
      $page = htmlspecialchars(download_link($it['token']), ENT_QUOTES);
      $pw = htmlspecialchars($it['download_password_plain'], ENT_QUOTES);
      $rp = htmlspecialchars($it['rel_path'], ENT_QUOTES);
      $sz = htmlspecialchars(human_bytes((int)$it['size_bytes']), ENT_QUOTES);

      echo <<<HTML
        <div class="mini-card">
          <div class="mini-title">{$fn}</div>
          <div class="mini-meta"><span class="mono">{$rp}</span> • {$sz}</div>
          <div class="mini-row">
            <a class="btn btn-primary btn-sm" href="{$page}">صفحه دانلود</a>
            <button class="btn btn-ghost btn-sm" type="button" onclick="copyText('{$page}')">کپی لینک</button>
          </div>
          <div class="pw">
            رمز: <span class="mono">{$pw}</span>
            <button class="btn btn-ghost btn-sm" type="button" onclick="copyText('{$pw}')">کپی</button>
          </div>
        </div>
HTML;
    }
    echo "</div>";
    echo ui_card_end();
  } else {
    echo ui_alert('info', 'اطلاع', 'فایل جدیدی برای ثبت پیدا نشد.');
  }

  $flashOk = $_SESSION['flash_ok'] ?? '';
  unset($_SESSION['flash_ok']);
  if ($flashOk) echo ui_alert('success', 'انجام شد', $flashOk);

  $flashErr = $_SESSION['flash_error'] ?? '';
  unset($_SESSION['flash_error']);
  if ($flashErr) echo ui_alert('error', 'خطا', $flashErr);

  $files = list_files($db, 2000);
  $csrf = csrf_token();

  echo ui_card_start('لیست فایل‌ها', 'برای هر فایل: ریست رمز، غیرفعال/فعال، حذف.');
  echo "<div class='table-wrap'><table class='table'>";
  echo "<thead><tr>
    <th>نام فایل</th>
    <th>مسیر</th>
    <th>سایز</th>
    <th>وضعیت</th>
    <th>لینک</th>
    <th>عملیات</th>
    <th>زمان</th>
  </tr></thead><tbody>";

  foreach ($files as $f) {
    $token = (string)$f['token'];
    $fn = htmlspecialchars($f['filename'], ENT_QUOTES);
    $rp = htmlspecialchars($f['rel_path'], ENT_QUOTES);
    $sz = htmlspecialchars(human_bytes((int)$f['size_bytes']), ENT_QUOTES);
    $page = htmlspecialchars(download_link($token), ENT_QUOTES);
    $t  = htmlspecialchars(date('Y-m-d H:i:s', (int)$f['created_at']), ENT_QUOTES);

    $disabled = ((int)$f['is_disabled'] === 1);
    $statusBadge = $disabled
      ? "<span class='pill pill-danger'>غیرفعال</span>"
      : "<span class='pill pill-ok'>فعال</span>";

    $toggleText = $disabled ? "فعال کن" : "غیرفعال کن";

    echo "<tr>
      <td><div class='filecell'><span class='dot'></span><span>{$fn}</span></div></td>
      <td><span class='mono'>{$rp}</span></td>
      <td>{$sz}</td>
      <td>{$statusBadge}</td>
      <td>
        <div class='linkcell'>
          <a class='link' href='{$page}'>صفحه دانلود</a>
          <button class='btn btn-ghost btn-sm' type='button' onclick=\"copyText('{$page}')\">کپی</button>
        </div>
      </td>
      <td>
        <div style='display:flex; gap:8px; flex-wrap:wrap;'>
          <form method='post' action='?action=admin_reset_pass' style='margin:0;'>
            <input type='hidden' name='csrf' value='{$csrf}'>
            <input type='hidden' name='token' value='" . htmlspecialchars($token, ENT_QUOTES) . "'>
            <button class='btn btn-primary btn-sm' type='submit'>رمز جدید</button>
          </form>

          <form method='post' action='?action=admin_toggle_disable' style='margin:0;'>
            <input type='hidden' name='csrf' value='{$csrf}'>
            <input type='hidden' name='token' value='" . htmlspecialchars($token, ENT_QUOTES) . "'>
            <button class='btn btn-ghost btn-sm' type='submit'>{$toggleText}</button>
          </form>

          <form method='post' action='?action=admin_delete_file' style='margin:0;' onsubmit=\"return confirm('آیا از حذف کامل فایل مطمئن هستید؟ این کار برگشت‌پذیر نیست.');\">
            <input type='hidden' name='csrf' value='{$csrf}'>
            <input type='hidden' name='token' value='" . htmlspecialchars($token, ENT_QUOTES) . "'>
            <button class='btn btn-danger btn-sm' type='submit'>حذف</button>
          </form>
        </div>
      </td>
      <td>{$t}</td>
    </tr>";
  }

  echo "</tbody></table></div>";
  echo ui_card_end();

  echo ui_container_end();
  ui_footer();
}

//////////////////////
// HANDLERS
//////////////////////
function handle_upload(PDO $db, string $BASE_DIR, string $UPLOAD_DIR): void {
  if (empty($_FILES['file']) || ($_FILES['file']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
    ui_error("خطا", "آپلود ناموفق بود.");
  }

  $size = (int)($_FILES['file']['size'] ?? 0);
  if ($size <= 0 || $size > MAX_UPLOAD_BYTES) {
    ui_error("خطا", "حجم فایل نامعتبر است یا بیش از حد مجاز است.");
  }

  $tmp = (string)$_FILES['file']['tmp_name'];
  $orig = basename((string)($_FILES['file']['name'] ?? 'file'));
  $orig = preg_replace('/[^\w\-.() ]+/u', '_', $orig);
  if ($orig === '' || $orig === '.' || $orig === '..') $orig = 'file';

  // Extension restriction (upload)
  if (!is_allowed_filename($orig)) {
    ui_error("خطا", "پسوند فایل مجاز نیست. فقط فایل‌های فشرده و رسانه‌ای مجازند.");
  }

  $subdir = date('Y/m/d');
  $targetDir = $UPLOAD_DIR . DIRECTORY_SEPARATOR . $subdir;
  if (!is_dir($targetDir)) @mkdir($targetDir, 0775, true);

  $finalName = time() . '_' . random_int(1000, 9999) . '_' . $orig;
  $targetPath = $targetDir . DIRECTORY_SEPARATOR . $finalName;

  if (!move_uploaded_file($tmp, $targetPath)) {
    ui_error("خطا", "ذخیره فایل روی سرور ناموفق بود.");
  }

  // Register uploaded file
  $registeredUpload = register_file_if_missing($db, $BASE_DIR, $targetPath);

  // Scan recursively from script directory (register new allowed files)
  $newFromScan = scan_and_register_recursive($db, $BASE_DIR);

  $items = [];

  if ($registeredUpload && isset($registeredUpload['download_password_plain'])) {
    $items[] = build_item($registeredUpload, 'فایل آپلود شده');
  } elseif ($registeredUpload) {
    // Already registered before
    $items[] = [
      'title' => 'فایل آپلود شده (قبلاً ثبت شده)',
      'filename' => $registeredUpload['filename'],
      'rel_path' => $registeredUpload['rel_path'],
      'size' => (int)$registeredUpload['size_bytes'],
      'page' => download_link($registeredUpload['token']),
      'password' => '(قبلاً تولید شده)',
    ];
  }

  foreach ($newFromScan as $r) {
    if ($registeredUpload && $r['rel_path'] === $registeredUpload['rel_path']) continue;
    $items[] = build_item($r, 'فایل شناسایی‌شده از قبل');
  }

  ui_header('نتیجه آپلود', 'لینک و رمز دانلود را ذخیره کنید.');
  echo ui_container_start();
  echo ui_alert('success', 'آپلود موفق', 'فایل آپلود شد و پوشه‌ها بازگشتی اسکن شدند.');

  if (empty($items)) {
    echo ui_alert('info', 'اطلاع', 'موردی برای نمایش وجود ندارد.');
  } else {
    echo ui_card_start('لینک‌ها و رمزهای دانلود', 'دانلود فقط با فرم انجام می‌شود.');
    echo "<div class='grid'>";
    foreach ($items as $it) {
      $t = htmlspecialchars($it['title'], ENT_QUOTES);
      $fn = htmlspecialchars($it['filename'], ENT_QUOTES);
      $rp = htmlspecialchars($it['rel_path'], ENT_QUOTES);
      $sz = htmlspecialchars(human_bytes((int)$it['size']), ENT_QUOTES);
      $page = htmlspecialchars($it['page'], ENT_QUOTES);
      $pw = htmlspecialchars($it['password'], ENT_QUOTES);

      echo <<<HTML
      <div class="mini-card">
        <div class="mini-title">{$fn}</div>
        <div class="mini-sub">{$t}</div>
        <div class="mini-meta"><span class="mono">{$rp}</span> • {$sz}</div>

        <div class="mini-row">
          <a class="btn btn-primary btn-sm" href="{$page}">صفحه دانلود</a>
          <button class="btn btn-ghost btn-sm" type="button" onclick="copyText('{$page}')">کپی لینک</button>
        </div>

        <div class="pw">
          رمز: <span class="mono">{$pw}</span>
          <button class="btn btn-ghost btn-sm" type="button" onclick="copyText('{$pw}')">کپی</button>
        </div>
      </div>
HTML;
    }
    echo "</div>";
    echo ui_card_end();
  }

  echo "<div class='actions' style='margin-top:16px;'>
          <a class='btn btn-ghost' href='?action=home'>بازگشت</a>
          <a class='btn btn-primary' href='?action=admin_dashboard'>پنل مدیریت</a>
        </div>";

  echo ui_container_end();
  ui_footer();
}

function handle_download_form(PDO $db, string $BASE_DIR): void {
  $token = trim((string)($_POST['token'] ?? ''));
  $pass  = (string)($_POST['password'] ?? '');

  if ($token === '') ui_error("خطا", "توکن ارسال نشده است.");

  // Rate limit download attempts per token+IP
  if (!rate_limit_allow($db, 'download', $token, DOWNLOAD_MAX_ATTEMPTS, DOWNLOAD_WINDOW_SEC)) {
    $_SESSION['flash_error'] = 'تعداد تلاش بیش از حد. چند دقیقه بعد دوباره امتحان کنید.';
    redirect(download_link($token));
  }

  $file = get_file_by_token($db, $token);
  if (!$file) ui_error("یافت نشد", "فایل موردنظر وجود ندارد.");

  if ((int)$file['is_disabled'] === 1) {
    ui_error("غیرفعال", "لینک دانلود این فایل توسط مدیر غیرفعال شده است.");
  }

  if (!password_verify($pass, (string)$file['download_password_hash'])) {
    // small delay to slow brute force
    usleep(200000);
    $_SESSION['flash_error'] = 'رمز اشتباه است.';
    redirect(download_link($token));
  }

  send_file_with_resume($BASE_DIR, $file);
}

function handle_admin_login(PDO $db): void {
  if (!rate_limit_allow($db, 'admin_login', 'admin', ADMIN_MAX_ATTEMPTS, ADMIN_WINDOW_SEC)) {
    $_SESSION['flash_error'] = 'تعداد تلاش بیش از حد. چند دقیقه بعد دوباره امتحان کنید.';
    redirect(url_for('admin_login'));
  }

  $u = (string)($_POST['username'] ?? '');
  $p = (string)($_POST['password'] ?? '');

  if (!hash_equals(ADMIN_USERNAME, $u) || !hash_equals(ADMIN_PASSWORD, $p)) {
    usleep(250000);
    $_SESSION['flash_error'] = 'نام کاربری یا رمز عبور اشتباه است.';
    redirect(url_for('admin_login'));
  }

  session_regenerate_id(true);
  $_SESSION['is_admin'] = true;
  redirect(url_for('admin_dashboard'));
}

function handle_admin_reset_password(PDO $db): void {
  $token = trim((string)($_POST['token'] ?? ''));
  if ($token === '') {
    $_SESSION['flash_error'] = 'توکن نامعتبر است.';
    redirect(url_for('admin_dashboard'));
  }

  $file = get_file_by_token($db, $token);
  if (!$file) {
    $_SESSION['flash_error'] = 'فایل یافت نشد.';
    redirect(url_for('admin_dashboard'));
  }

  $newPlain = generate_download_password(12);
  $newHash  = password_hash($newPlain, PASSWORD_ARGON2ID);

  $upd = $db->prepare("UPDATE files SET download_password_hash = :h WHERE token = :t");
  $upd->execute([':h' => $newHash, ':t' => $token]);

  $_SESSION['flash_ok'] =
    "رمز جدید ساخته شد: {$newPlain} | لینک: " . download_link($token);

  redirect(url_for('admin_dashboard'));
}

function handle_admin_toggle_disable(PDO $db): void {
  $token = trim((string)($_POST['token'] ?? ''));
  if ($token === '') {
    $_SESSION['flash_error'] = 'توکن نامعتبر است.';
    redirect(url_for('admin_dashboard'));
  }

  $file = get_file_by_token($db, $token);
  if (!$file) {
    $_SESSION['flash_error'] = 'فایل یافت نشد.';
    redirect(url_for('admin_dashboard'));
  }

  $newVal = ((int)$file['is_disabled'] === 1) ? 0 : 1;

  $upd = $db->prepare("UPDATE files SET is_disabled = :d WHERE token = :t");
  $upd->execute([':d' => $newVal, ':t' => $token]);

  $_SESSION['flash_ok'] = $newVal ? 'لینک دانلود غیرفعال شد.' : 'لینک دانلود فعال شد.';
  redirect(url_for('admin_dashboard'));
}

function handle_admin_delete_file(PDO $db, string $BASE_DIR): void {
  $token = trim((string)($_POST['token'] ?? ''));
  if ($token === '') {
    $_SESSION['flash_error'] = 'توکن نامعتبر است.';
    redirect(url_for('admin_dashboard'));
  }

  $file = get_file_by_token($db, $token);
  if (!$file) {
    $_SESSION['flash_error'] = 'فایل یافت نشد.';
    redirect(url_for('admin_dashboard'));
  }

  // delete from disk
  $abs = safe_join($BASE_DIR, (string)$file['rel_path']);
  if ($abs && is_file($abs)) {
    @unlink($abs);
  }

  // delete row from db
  $del = $db->prepare("DELETE FROM files WHERE token = :t");
  $del->execute([':t' => $token]);

  $_SESSION['flash_ok'] = 'فایل حذف شد (دیسک + دیتابیس).';
  redirect(url_for('admin_dashboard'));
}

//////////////////////
// DOWNLOAD (Resume)
//////////////////////
function send_file_with_resume(string $BASE_DIR, array $file): void {
  $abs = safe_join($BASE_DIR, (string)$file['rel_path']);
  if (!$abs || !is_file($abs)) {
    ui_error("خطا", "فایل روی دیسک پیدا نشد.");
  }

  $size = filesize($abs);
  if ($size === false) ui_error("خطا", "خواندن اندازه فایل ناموفق بود.");

  $mime = $file['mime'] ?: 'application/octet-stream';
  $filename = basename((string)$file['filename']);

  // Disable output buffering
  while (ob_get_level() > 0) { @ob_end_clean(); }

  header('Content-Type: ' . $mime);
  header('Content-Disposition: attachment; filename="' . $filename . '"');
  header('Accept-Ranges: bytes');
  header('X-Content-Type-Options: nosniff');

  $range = $_SERVER['HTTP_RANGE'] ?? '';
  if ($range && preg_match('/bytes=(\d+)-(\d*)/i', $range, $m)) {
    $start = (int)$m[1];
    $end = ($m[2] === '') ? ($size - 1) : (int)$m[2];

    if ($start > $end || $start >= $size) {
      header("Content-Range: bytes */{$size}");
      http_response_code(416);
      exit;
    }

    $end = min($end, $size - 1);
    $length = $end - $start + 1;

    http_response_code(206);
    header("Content-Length: {$length}");
    header("Content-Range: bytes {$start}-{$end}/{$size}");

    $fp = fopen($abs, 'rb');
    if (!$fp) ui_error("خطا", "باز کردن فایل ناموفق بود.");
    fseek($fp, $start);

    stream_copy_range($fp, $length);
    fclose($fp);
    exit;
  }

  header("Content-Length: {$size}");
  $fp = fopen($abs, 'rb');
  if (!$fp) ui_error("خطا", "باز کردن فایل ناموفق بود.");
  stream_copy_range($fp, (int)$size);
  fclose($fp);
  exit;
}

function stream_copy_range($fp, int $bytesToSend): void {
  $chunk = 1024 * 1024; // 1MB
  $left = $bytesToSend;

  while ($left > 0 && !feof($fp)) {
    $read = ($left > $chunk) ? $chunk : $left;
    $data = fread($fp, $read);
    if ($data === false) break;
    $len = strlen($data);
    if ($len === 0) break;
    echo $data;
    flush();
    $left -= $len;
  }
}

//////////////////////
// DB + FILES
//////////////////////
function db_connect(string $path): PDO {
  $pdo = new PDO('sqlite:' . $path);
  $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
  $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
  return $pdo;
}

function db_init(PDO $db): void {
  $db->exec("
    CREATE TABLE IF NOT EXISTS files (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      token TEXT NOT NULL UNIQUE,
      rel_path TEXT NOT NULL UNIQUE,
      filename TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      mime TEXT,
      download_password_hash TEXT NOT NULL,
      is_disabled INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    );
  ");

  $db->exec("
    CREATE TABLE IF NOT EXISTS rate_limits (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      scope TEXT NOT NULL,
      ip TEXT NOT NULL,
      key TEXT NOT NULL,
      hit_at INTEGER NOT NULL
    );
  ");
  $db->exec("CREATE INDEX IF NOT EXISTS idx_files_created ON files(created_at)");
  $db->exec("CREATE INDEX IF NOT EXISTS idx_rl_scope_ip_key_time ON rate_limits(scope, ip, key, hit_at)");

  // Migration (if old table existed without is_disabled)
  try {
    $cols = $db->query("PRAGMA table_info(files)")->fetchAll();
    $has = false;
    foreach ($cols as $c) {
      if (($c['name'] ?? '') === 'is_disabled') { $has = true; break; }
    }
    if (!$has) {
      $db->exec("ALTER TABLE files ADD COLUMN is_disabled INTEGER NOT NULL DEFAULT 0");
    }
  } catch (\Throwable $e) {
    // ignore migration errors
  }
}

function scan_and_register_recursive(PDO $db, string $BASE_DIR): array {
  $results = [];

  $it = new RecursiveIteratorIterator(
    new RecursiveDirectoryIterator($BASE_DIR, FilesystemIterator::SKIP_DOTS)
  );

  foreach ($it as $info) {
    /** @var SplFileInfo $info */
    if (!$info->isFile()) continue;

    $bn = $info->getBasename();
    if (in_array($bn, EXCLUDE_FILES, true)) continue;
    if ($bn === DB_FILE_NAME) continue;
    if (str_starts_with($bn, '.')) continue;

    // Only allowed file extensions
    if (!is_allowed_filename($bn)) continue;

    $path = $info->getPathname();

    // Skip excluded dirs
    $parts = explode(DIRECTORY_SEPARATOR, str_replace(['/', '\\'], DIRECTORY_SEPARATOR, $path));
    foreach ($parts as $p) {
      if (in_array($p, EXCLUDE_DIRS, true)) continue 2;
    }

    $registered = register_file_if_missing($db, $BASE_DIR, $path);
    if ($registered && isset($registered['download_password_plain'])) {
      $results[] = $registered;
    }
  }

  return $results;
}

function register_file_if_missing(PDO $db, string $BASE_DIR, string $absPath): ?array {
  $real = realpath($absPath);
  if (!$real || !is_file($real)) return null;

  $base = rtrim($BASE_DIR, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
  if (!str_starts_with($real, $base)) return null;

  $rel = str_replace('\\', '/', substr($real, strlen($base)));
  $filename = basename($real);

  // Only allowed types
  if (!is_allowed_filename($filename)) return null;

  $stmt = $db->prepare("SELECT * FROM files WHERE rel_path = :rel LIMIT 1");
  $stmt->execute([':rel' => $rel]);
  $existing = $stmt->fetch();
  if ($existing) return $existing;

  $token = random_token(24);
  $passPlain = generate_download_password(12);
  $passHash = password_hash($passPlain, PASSWORD_ARGON2ID);

  $size = filesize($real) ?: 0;
  $mime = safe_mime($real);
  $now = time();

  $ins = $db->prepare("
    INSERT INTO files(token, rel_path, filename, size_bytes, mime, download_password_hash, is_disabled, created_at)
    VALUES(:token,:rel,:fn,:sz,:mime,:ph,0,:t)
  ");
  $ins->execute([
    ':token' => $token,
    ':rel'   => $rel,
    ':fn'    => $filename,
    ':sz'    => $size,
    ':mime'  => $mime,
    ':ph'    => $passHash,
    ':t'     => $now
  ]);

  return [
    'token' => $token,
    'rel_path' => $rel,
    'filename' => $filename,
    'size_bytes' => $size,
    'mime' => $mime,
    'download_password_plain' => $passPlain,
    'created_at' => $now,
  ];
}

function get_file_by_token(PDO $db, string $token): ?array {
  $stmt = $db->prepare("SELECT * FROM files WHERE token = :t LIMIT 1");
  $stmt->execute([':t' => $token]);
  $row = $stmt->fetch();
  return $row ?: null;
}

function list_files(PDO $db, int $limit = 500): array {
  $stmt = $db->prepare("
    SELECT token, rel_path, filename, size_bytes, mime, is_disabled, created_at
    FROM files
    ORDER BY created_at DESC
    LIMIT :lim
  ");
  $stmt->bindValue(':lim', $limit, PDO::PARAM_INT);
  $stmt->execute();
  return $stmt->fetchAll();
}

function safe_mime(string $path): string {
  $finfo = finfo_open(FILEINFO_MIME_TYPE);
  $mime = $finfo ? finfo_file($finfo, $path) : 'application/octet-stream';
  if ($finfo) finfo_close($finfo);
  return $mime ?: 'application/octet-stream';
}

function safe_join(string $BASE_DIR, string $rel): ?string {
  $base = rtrim($BASE_DIR, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
  $rel = str_replace(['..', "\0"], '', $rel);
  $abs = $BASE_DIR . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $rel);
  $real = realpath($abs);
  if (!$real) return null;
  if (!str_starts_with($real, $base)) return null;
  return $real;
}

//////////////////////
// VALIDATION
//////////////////////
function is_allowed_filename(string $name): bool {
  $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
  if ($ext === '') return false;
  return in_array($ext, ALLOWED_EXTENSIONS, true);
}

//////////////////////
// RATE LIMIT
//////////////////////
function client_ip(): string {
  // Keep it simple/safer: REMOTE_ADDR only
  return $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
}

function rate_limit_allow(PDO $db, string $scope, string $key, int $max, int $windowSec): bool {
  $ip = client_ip();
  $now = time();
  $since = $now - $windowSec;

  // cleanup old
  $del = $db->prepare("DELETE FROM rate_limits WHERE scope=:s AND hit_at < :since");
  $del->execute([':s' => $scope, ':since' => $since]);

  $cnt = $db->prepare("SELECT COUNT(*) AS c FROM rate_limits WHERE scope=:s AND ip=:ip AND key=:k AND hit_at >= :since");
  $cnt->execute([':s' => $scope, ':ip' => $ip, ':k' => $key, ':since' => $since]);
  $row = $cnt->fetch(PDO::FETCH_ASSOC);
  $c = (int)($row['c'] ?? 0);

  if ($c >= $max) return false;

  $ins = $db->prepare("INSERT INTO rate_limits(scope, ip, key, hit_at) VALUES(:s,:ip,:k,:t)");
  $ins->execute([':s'=>$scope, ':ip'=>$ip, ':k'=>$key, ':t'=>$now]);
  return true;
}

//////////////////////
// SECURITY + HELPERS
//////////////////////
function security_headers(): void {
  header('X-Content-Type-Options: nosniff');
  header('X-Frame-Options: DENY');
  header('Referrer-Policy: no-referrer');
  header('Permissions-Policy: geolocation=(), microphone=(), camera=()');

  // CSP (allows Google Fonts)
  header("Content-Security-Policy: default-src 'self'; ".
         "img-src 'self' data:; ".
         "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; ".
         "font-src 'self' https://fonts.gstatic.com; ".
         "script-src 'self' 'unsafe-inline'; ".
         "base-uri 'self'; form-action 'self'; frame-ancestors 'none'");
}

function ensure_post(): void {
  if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    http_response_code(405);
    exit('Method not allowed');
  }
}

function csrf_token(): string {
  if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
  }
  return $_SESSION['csrf'];
}

function csrf_verify(?string $token): void {
  if (!$token || empty($_SESSION['csrf']) || !hash_equals($_SESSION['csrf'], $token)) {
    http_response_code(400);
    exit('CSRF validation failed.');
  }
}

function random_token(int $bytes = 24): string {
  return rtrim(strtr(base64_encode(random_bytes($bytes)), '+/', '-_'), '=');
}

function generate_download_password(int $len = 12): string {
  $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%';
  $out = '';
  for ($i = 0; $i < $len; $i++) {
    $out .= $alphabet[random_int(0, strlen($alphabet) - 1)];
  }
  return $out;
}

function human_bytes(int $bytes): string {
  $units = ['B','KB','MB','GB','TB'];
  $i = 0;
  $val = (float)$bytes;
  while ($val >= 1024 && $i < count($units) - 1) {
    $val /= 1024;
    $i++;
  }
  return ($i === 0) ? "{$bytes} {$units[$i]}" : rtrim(rtrim(number_format($val, 2, '.', ''), '0'), '.') . " {$units[$i]}";
}

function url_for(string $action, array $params = []): string {
  $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
  $host = $_SERVER['HTTP_HOST'] ?? 'localhost';
  $script = $_SERVER['SCRIPT_NAME'] ?? '/app.php';
  $u = "{$scheme}://{$host}{$script}?action=" . urlencode($action);
  foreach ($params as $k => $v) {
    $u .= '&' . urlencode((string)$k) . '=' . urlencode((string)$v);
  }
  return $u;
}

function download_link(string $token): string {
  return url_for('download', ['token' => $token]);
}

function redirect(string $url): void {
  header('Location: ' . $url);
  exit;
}

function require_admin(): void {
  if (empty($_SESSION['is_admin'])) {
    redirect(url_for('admin_login'));
  }
}

function build_item(array $r, string $title): array {
  return [
    'title' => $title,
    'filename' => $r['filename'],
    'rel_path' => $r['rel_path'],
    'size' => (int)$r['size_bytes'],
    'page' => download_link($r['token']),
    'password' => $r['download_password_plain'],
  ];
}

//////////////////////
// UI (Modern RTL)
//////////////////////
function ui_header(string $title, string $subtitle = ''): void {
  $t = htmlspecialchars($title, ENT_QUOTES);
  $sub = htmlspecialchars($subtitle, ENT_QUOTES);

  echo <<<HTML
<!doctype html>
<html lang="fa" dir="rtl">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{$t}</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@200;300;400;500;600;700&display=swap" rel="stylesheet">
  <style>
    :root{
      --bg1:#0b1220; --bg2:#0f1b33;
      --stroke: rgba(255,255,255,.10);
      --text: rgba(255,255,255,.92);
      --muted: rgba(255,255,255,.70);
      --muted2: rgba(255,255,255,.55);
      --primary: #5eead4;
      --danger:#fb7185;
      --ok:#34d399;
      --shadow: 0 16px 60px rgba(0,0,0,.45);
      --radius: 18px;
    }
    *{ box-sizing:border-box; }
    body{
      margin:0;
      font-family: "Vazirmatn", system-ui, -apple-system, Segoe UI, Roboto, Arial, sans-serif;
      color: var(--text);
      background:
        radial-gradient(1200px 700px at 80% 15%, rgba(94,234,212,.18), transparent 60%),
        radial-gradient(1000px 600px at 10% 5%, rgba(59,130,246,.16), transparent 55%),
        linear-gradient(160deg, var(--bg1), var(--bg2));
      min-height:100vh;
    }
    a{ color:inherit; text-decoration:none; }
    .hero{ padding: 28px 16px 8px; max-width: 1120px; margin: 0 auto; }
    .brand{
      display:flex; align-items:center; gap:12px;
      padding: 14px 16px;
      border: 1px solid var(--stroke);
      background: linear-gradient(180deg, rgba(255,255,255,.06), rgba(255,255,255,.03));
      border-radius: var(--radius);
      box-shadow: var(--shadow);
      backdrop-filter: blur(10px);
    }
    .logo{
      width:42px; height:42px; border-radius:14px;
      background: radial-gradient(circle at 30% 30%, var(--primary), rgba(94,234,212,.15));
      border: 1px solid rgba(94,234,212,.35);
      box-shadow: 0 12px 40px rgba(94,234,212,.10);
      position:relative;
    }
    .logo::after{ content:""; position:absolute; inset:10px; border-radius:10px; border:1px solid rgba(255,255,255,.25); }
    .brand h1{ font-size: 18px; margin:0; font-weight:700; }
    .brand p{ margin:2px 0 0; color: var(--muted); font-size: 13px; }

    .container{ max-width: 1120px; margin: 16px auto 48px; padding: 0 16px; }
    .grid{ display:grid; grid-template-columns: repeat(12, 1fr); gap: 14px; }
    .card{
      grid-column: span 12;
      border:1px solid var(--stroke);
      background: linear-gradient(180deg, rgba(255,255,255,.07), rgba(255,255,255,.035));
      border-radius: var(--radius);
      box-shadow: var(--shadow);
      padding: 16px;
      backdrop-filter: blur(10px);
    }
    .card h2{ margin:0 0 6px; font-size: 16px; font-weight: 700; }
    .card .desc{ color: var(--muted); font-size: 13px; margin:0 0 12px; line-height: 1.8; }

    .form{ display:flex; flex-direction:column; gap: 12px; }
    .field label{ display:block; margin-bottom: 6px; font-size: 13px; color: var(--muted); }
    .input{
      width:100%;
      border-radius: 14px;
      border: 1px solid var(--stroke);
      background: rgba(0,0,0,.22);
      color: var(--text);
      padding: 12px 12px;
      outline: none;
      transition: .2s;
    }
    .input:focus{ border-color: rgba(94,234,212,.5); box-shadow: 0 0 0 4px rgba(94,234,212,.12); }
    .hint{ color: var(--muted2); font-size: 12px; margin-top: 6px; display:block; }

    .actions{ display:flex; flex-wrap:wrap; gap: 10px; align-items:center; }
    .btn{
      border: 1px solid var(--stroke);
      background: rgba(255,255,255,.05);
      color: var(--text);
      padding: 11px 14px;
      border-radius: 14px;
      cursor:pointer;
      font-weight: 600;
      font-size: 13px;
      transition: .18s;
      display:inline-flex; align-items:center; justify-content:center;
      gap: 8px;
    }
    .btn:hover{ transform: translateY(-1px); background: rgba(255,255,255,.07); }
    .btn:active{ transform: translateY(0); }
    .btn-primary{
      border-color: rgba(94,234,212,.35);
      background: linear-gradient(180deg, rgba(94,234,212,.22), rgba(52,211,153,.10));
      box-shadow: 0 10px 28px rgba(94,234,212,.10);
    }
    .btn-danger{
      border-color: rgba(251,113,133,.35);
      background: linear-gradient(180deg, rgba(251,113,133,.20), rgba(251,113,133,.08));
    }
    .btn-ghost{ background: rgba(255,255,255,.03); }
    .btn-sm{ padding: 8px 10px; border-radius: 12px; font-size: 12px; }

    .mono{
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
      font-size: 12px;
      color: rgba(255,255,255,.82);
    }
    .list{ margin:0; padding: 0 18px 0 0; line-height: 2; color: var(--muted); font-size: 13px; }

    .alert{
      border-radius: 16px;
      padding: 12px 14px;
      border: 1px solid var(--stroke);
      margin-bottom: 14px;
      background: rgba(255,255,255,.04);
      display:flex; gap:10px; align-items:flex-start;
    }
    .alert .title{ font-weight: 800; font-size: 13px; margin:0; }
    .alert .msg{ color: var(--muted); font-size: 13px; margin:2px 0 0; line-height: 1.8; }
    .alert.success{ border-color: rgba(52,211,153,.35); background: rgba(52,211,153,.08); }
    .alert.error{ border-color: rgba(251,113,133,.35); background: rgba(251,113,133,.08); }
    .alert.info{ border-color: rgba(59,130,246,.35); background: rgba(59,130,246,.08); }
    .alert .dot{ width:10px; height:10px; border-radius:50%; margin-top:4px; background: rgba(255,255,255,.45); }
    .alert.success .dot{ background: rgba(52,211,153,.85); }
    .alert.error .dot{ background: rgba(251,113,133,.85); }
    .alert.info .dot{ background: rgba(59,130,246,.85); }

    .mini-card{
      border: 1px solid var(--stroke);
      background: rgba(255,255,255,.04);
      border-radius: 16px;
      padding: 14px;
      box-shadow: 0 10px 30px rgba(0,0,0,.22);
    }
    .mini-title{ font-weight: 800; font-size: 13px; margin-bottom: 4px; }
    .mini-sub{ color: var(--muted2); font-size: 12px; margin-bottom: 8px; }
    .mini-meta{ color: var(--muted); font-size: 12px; line-height:1.8; margin-bottom: 10px; }
    .mini-row{ display:flex; gap: 10px; flex-wrap: wrap; margin-bottom: 10px; }
    .pw{
      padding-top: 10px;
      border-top: 1px dashed rgba(255,255,255,.14);
      display:flex; gap: 10px; align-items:center; flex-wrap: wrap;
      color: var(--muted);
      font-size: 12px;
    }

    .table-wrap{ overflow:auto; border-radius: 16px; border: 1px solid rgba(255,255,255,.10); }
    .table{ width:100%; border-collapse: collapse; min-width: 980px; background: rgba(0,0,0,.18); }
    .table th, .table td{
      padding: 12px 12px;
      border-bottom: 1px solid rgba(255,255,255,.08);
      text-align:right;
      font-size: 13px;
      color: rgba(255,255,255,.86);
      vertical-align: middle;
    }
    .table th{
      color: rgba(255,255,255,.72);
      font-size: 12px;
      font-weight: 700;
      background: rgba(255,255,255,.04);
      position: sticky; top: 0;
      backdrop-filter: blur(8px);
    }

    .filecell{ display:flex; align-items:center; gap:10px; }
    .filecell .dot{
      width:8px; height:8px; border-radius:50%;
      background: rgba(94,234,212,.75);
      box-shadow: 0 0 0 4px rgba(94,234,212,.12);
    }
    .linkcell{ display:flex; gap: 10px; align-items:center; flex-wrap: wrap; }
    .link{
      color: rgba(94,234,212,.92);
      font-weight: 700;
      text-decoration: underline;
      text-underline-offset: 4px;
    }

    .topbar{ display:flex; align-items:center; gap:10px; margin-bottom: 14px; }
    .badge{
      padding: 8px 10px;
      border-radius: 999px;
      border:1px solid rgba(52,211,153,.30);
      background: rgba(52,211,153,.08);
      color: rgba(255,255,255,.86);
      font-size: 12px;
      font-weight: 700;
    }
    .spacer{ flex:1; }

    .pill{
      display:inline-flex;
      align-items:center;
      padding: 6px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 700;
      border:1px solid rgba(255,255,255,.12);
      background: rgba(255,255,255,.04);
    }
    .pill-ok{
      border-color: rgba(52,211,153,.35);
      background: rgba(52,211,153,.08);
    }
    .pill-danger{
      border-color: rgba(251,113,133,.35);
      background: rgba(251,113,133,.08);
    }

    .footer{
      max-width: 1120px;
      margin: 0 auto 26px;
      padding: 0 16px;
      color: rgba(255,255,255,.55);
      font-size: 12px;
      display:flex; justify-content: space-between; gap: 10px; flex-wrap: wrap;
    }
  </style>
  <script>
    function copyText(text){
      try{ navigator.clipboard.writeText(text); toast("کپی شد ✅"); }
      catch(e){ prompt("کپی کنید:", text); }
    }
    function toast(msg){
      const el = document.createElement("div");
      el.style.position="fixed";
      el.style.bottom="18px";
      el.style.left="18px";
      el.style.zIndex="9999";
      el.style.padding="12px 14px";
      el.style.borderRadius="14px";
      el.style.background="rgba(0,0,0,.55)";
      el.style.border="1px solid rgba(255,255,255,.16)";
      el.style.backdropFilter="blur(10px)";
      el.style.color="rgba(255,255,255,.9)";
      el.style.fontFamily="Vazirmatn, sans-serif";
      el.style.fontSize="13px";
      el.style.boxShadow="0 18px 50px rgba(0,0,0,.55)";
      el.textContent = msg;
      document.body.appendChild(el);
      setTimeout(()=>{ el.style.opacity="0"; el.style.transition="opacity .35s"; }, 1400);
      setTimeout(()=>{ el.remove(); }, 1900);
    }
  </script>
</head>
<body>
  <div class="hero">
    <div class="brand">
      <div class="logo"></div>
      <div>
        <h1>{$t}</h1>
        <p>{$sub}</p>
      </div>
    </div>
  </div>
HTML;
}

function ui_container_start(): string { return "<div class='container'>"; }
function ui_container_end(): string { return "</div>"; }

function ui_card_start(string $title, string $desc = ''): string {
  return "<div class='card'><h2>{$title}</h2><p class='desc'>{$desc}</p>";
}
function ui_card_end(): string { return "</div>"; }

function ui_alert(string $type, string $title, string $msg): string {
  $t = htmlspecialchars($title, ENT_QUOTES);
  $m = htmlspecialchars($msg, ENT_QUOTES);
  $type = in_array($type, ['success','error','info'], true) ? $type : 'info';
  return "<div class='alert {$type}'><div class='dot'></div><div><div class='title'>{$t}</div><div class='msg'>{$m}</div></div></div>";
}

function ui_error(string $title, string $msg): void {
  ui_header($title, 'مشکلی رخ داده است.');
  echo ui_container_start();
  echo ui_alert('error', $title, $msg);
  echo "<div class='actions'><a class='btn btn-ghost' href='?action=home'>بازگشت</a></div>";
  echo ui_container_end();
  ui_footer();
  exit;
}

function ui_footer(): void {
  $ver = htmlspecialchars(PHP_VERSION, ENT_QUOTES);
  $year = date('Y');
  echo <<<HTML
  <div class="footer">
    <div>© {$year} • File Upload & Download Manager</div>
    <div class="mono">PHP {$ver} • SQLite • Resume download</div>
  </div>
</body>
</html>
HTML;
}
