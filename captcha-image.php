<?php
declare(strict_types=1);

require_once __DIR__ . DIRECTORY_SEPARATOR . 'session.php';
startHeatmiserSession();

if (!extension_loaded('gd') || !function_exists('imagecreatetruecolor')) {
    http_response_code(503);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'PHP GD is required to render the CAPTCHA.';
    exit;
}

$answer = $_SESSION['captcha_answer'] ?? '';
if (!is_string($answer) || strlen($answer) !== 8) {
    http_response_code(404);
    exit;
}

$image = imagecreatetruecolor(340, 112);
$background = imagecolorallocate($image, 245, 246, 241);
imagefill($image, 0, 0, $background);

for ($dot = 0; $dot < 450; $dot++) {
    $color = imagecolorallocate($image, random_int(150, 220), random_int(150, 220), random_int(150, 220));
    imagesetpixel($image, random_int(0, 339), random_int(0, 111), $color);
}
for ($line = 0; $line < 24; $line++) {
    $color = imagecolorallocate($image, random_int(95, 190), random_int(95, 190), random_int(95, 190));
    imageline($image, random_int(0, 339), random_int(0, 111), random_int(0, 339), random_int(0, 111), $color);
}

$font = getenv('HEATMISER_CAPTCHA_FONT');
$fontPaths = [
    $font !== false ? $font : '',
    'C:\\Windows\\Fonts\\arialbd.ttf',
    '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf',
    '/usr/share/fonts/truetype/liberation2/LiberationSans-Bold.ttf',
];
$fontPath = '';
if (function_exists('imagettftext')) {
    foreach ($fontPaths as $candidate) {
        if ($candidate !== '' && is_file($candidate)) {
            $fontPath = $candidate;
            break;
        }
    }
}

for ($index = 0; $index < strlen($answer); $index++) {
    $color = imagecolorallocate($image, random_int(20, 75), random_int(25, 80), random_int(25, 75));
    $x = 17 + ($index * 40) + random_int(-2, 2);
    if ($fontPath !== '') {
        imagettftext($image, random_int(24, 31), random_int(-20, 20), $x, random_int(63, 83), $color, $fontPath, $answer[$index]);
    } else {
        imagestring($image, 5, $x, random_int(42, 62), $answer[$index], $color);
    }
}

for ($line = 0; $line < 12; $line++) {
    $color = imagecolorallocate($image, random_int(90, 165), random_int(90, 165), random_int(90, 165));
    imageline($image, random_int(0, 339), random_int(20, 92), random_int(0, 339), random_int(20, 92), $color);
}

header('Content-Type: image/png');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('X-Content-Type-Options: nosniff');
imagepng($image);
imagedestroy($image);
