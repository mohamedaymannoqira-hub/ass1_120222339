<?php
// aes_cipher.php
// PHP AES-256-CBC encrypt/decrypt demo (single-file)

// Configuration / Helpers
$method = 'AES-256-CBC';
$default_passphrase = 'change_this_to_a_strong_passphrase'; // غيّره قبل الاستخدام الحقيقي

function derive_key(string $passphrase): string {
    // نحول العبارة السرية إلى مفتاح 32 بايت (SHA-256 binary)
    return hash('sha256', $passphrase, true);
}

function encrypt_aes256cbc(string $plaintext, string $passphrase): string {
    $key = derive_key($passphrase);
    $iv = openssl_random_pseudo_bytes(16); // AES block size = 16
    $cipher_raw = openssl_encrypt($plaintext, 'AES-256-CBC', $key, OPENSSL_RAW_DATA, $iv);
    // نحفظ IV كبادئة ثم نعمل base64
    return base64_encode($iv . $cipher_raw);
}

function decrypt_aes256cbc(string $b64_input, string $passphrase): ?string {
    $data = base64_decode($b64_input, true);
    if ($data === false || strlen($data) < 17) {
        return null;
    }
    $iv = substr($data, 0, 16);
    $cipher_raw = substr($data, 16);
    $key = derive_key($passphrase);
    $decrypted = openssl_decrypt($cipher_raw, 'AES-256-CBC', $key, OPENSSL_RAW_DATA, $iv);
    return $decrypted === false ? null : $decrypted;
}

// Handle form
$plaintext = $_POST['plaintext'] ?? '';
$passphrase = $_POST['passphrase'] ?? $default_passphrase;
$action = $_POST['action'] ?? '';

$result = '';
$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if ($action === 'encrypt') {
        if ($plaintext === '') {
            $error = 'أدخل نصًّا للتشفير.';
        } else {
            $result = encrypt_aes256cbc($plaintext, $passphrase);
        }
    } elseif ($action === 'decrypt') {
        if ($plaintext === '') {
            $error = 'أدخل النص المشفَّر (Base64) لفكه.';
        } else {
            $decrypted = decrypt_aes256cbc($plaintext, $passphrase);
            if ($decrypted === null) {
                $error = 'فشل فك التشفير — تأكد من العبارة السرية وصيغة Base64 وصلاحية النص.';
            } else {
                $result = $decrypted;
            }
        }
    }
}

// Helper for safe output
function e($s) { return htmlspecialchars((string)$s, ENT_QUOTES|ENT_SUBSTITUTE, 'UTF-8'); }
?>
<!doctype html>
<html lang="ar">
<head>
<meta charset="utf-8">
<title>تشفير AES-256-CBC (PHP) — Assignment 1</title>
<style>
body{font-family: Tahoma, Arial; max-width:900px;margin:30px auto;color:#111}
label{display:block;margin-top:10px;font-weight:700}
textarea {width:100%;min-height:160px;padding:8px;font-size:14px}
input[type="text"]{width:100%;padding:8px}
button{margin-top:8px;padding:10px 14px;font-weight:700;cursor:pointer}
.notice{background:#f3f3f3;padding:10px;margin-top:10px;border-left:4px solid #888}
.error{color:#a00;margin-top:8px;font-weight:700}
.result{white-space:pre-wrap;background:#eef;padding:10px;border-radius:6px;margin-top:8px}
small{color:#555}
</style>
</head>
<body>
<h2>PHP AES-256-CBC — تشفير / فك تشفير (Base64)</h2>

<div class="notice">
  <strongملاحظة:</strong> يستخدم هذا المثال عبارة سرّية (passphrase) لتحويلها إلى مفتاح 32 بايت. عند التشفير يتم إنشاء IV عشوائي ويُضمّن كبادئة في الناتج Base64، لذا لا تحتاج لإرسال IV بشكل منفصل عند فك التشفير.
</div>

<?php if ($error): ?>
  <div class="error"><?= e($error) ?></div>
<?php endif; ?>

<form method="post" autocomplete="off">
  <label for="passphrase">Passphrase / Key (استخدم عبارة سرية قوية)</label>
  <input type="text" id="passphrase" name="passphrase" value="<?= e($passphrase) ?>" />

  <label for="plaintext">النص (Plaintext أو النص المشفَّر Base64 عند فك التشفير)</label>
  <textarea id="plaintext" name="plaintext"><?= e($plaintext) ?></textarea>

  <div style="margin-top:10px">
    <button type="submit" name="action" value="encrypt">تشفير</button>
    <button type="submit" name="action" value="decrypt">فك تشفير</button>
  </div>
</form>

<?php if ($result !== ''): ?>
  <h3>النتيجة:</h3>
  <div class="result"><?= e($result) ?></div>
<?php endif; ?>
</body>
</html>
