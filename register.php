<?php
declare(strict_types=1);

require_once __DIR__ . DIRECTORY_SEPARATOR . 'session.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'admin-roles.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'subscriptions.php';
startHeatmiserSession();

final class FormError extends RuntimeException
{
}

const REQUIRED_CONFIRMATIONS = 5;

$currentAction = $_GET['action'] ?? '';
set_exception_handler(function (Throwable $error) use (&$currentAction): void {
    if ($error instanceof FormError) {
        $_SESSION['form_message'] = $error->getMessage();
    } else {
        error_log('Heatmiser registration error: ' . get_class($error) . ': ' . $error->getMessage());
        $_SESSION['form_message'] = 'The registration service could not complete the request. Check the server configuration and logs.';
    }

    if ($currentAction === 'signin') {
        $target = 'index.php#signin';
    } elseif ($currentAction === 'payment-status') {
        $target = 'index.php?step=payment#account';
    } elseif (isset($_SESSION['pending_registration'])) {
        $target = 'index.php?step=sign#account';
    } else {
        $target = 'index.php#account';
    }
    header('Location: ' . $target, true, 303);
    exit;
});

function redirectTo(string $location): void
{
    header('Location: ' . $location, true, 303);
    exit;
}

function requirePost(): void
{
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        throw new FormError('Submit the form to continue.');
    }
}

function requireSiteAccess(): void
{
    $expiresAt = filter_var($_SESSION['site_access_until'] ?? null, FILTER_VALIDATE_INT);
    if ($expiresAt === false || $expiresAt < time()) {
        throw new FormError('Complete the CAPTCHA before continuing.');
    }
}

function requireCsrfToken(): void
{
    $provided = $_POST['csrf_token'] ?? '';
    $expected = $_SESSION['csrf_token'] ?? '';
    if (!is_string($provided) || !is_string($expected) || !hash_equals($expected, $provided)) {
        throw new FormError('The form expired. Reload the page and try again.');
    }
}

function postString(string $key, int $maxLength): string
{
    $value = $_POST[$key] ?? null;
    if (!is_string($value) || $value === '' || strlen($value) > $maxLength) {
        throw new FormError('A required field is missing or too long.');
    }
    return $value;
}

function runGpg(array $arguments, string $input, string $home): array
{
    if (!function_exists('proc_open')) {
        throw new FormError('GnuPG command execution is unavailable on this server.');
    }
    $binary = getenv('HEATMISER_GPG_PATH');
    if ($binary === false || $binary === '') {
        $binary = 'gpg';
    }
    $command = array_merge([$binary, '--homedir', $home, '--batch', '--no-tty', '--no-autostart'], $arguments);
    $pipes = [];
    $process = @proc_open(
        $command,
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]],
        $pipes,
        null,
        null,
        ['bypass_shell' => true]
    );
    if (!is_resource($process)) {
        error_log('Heatmiser registration: could not start the configured GnuPG executable.');
        throw new FormError('GnuPG is not installed or configured on this server.');
    }

    fwrite($pipes[0], $input);
    fclose($pipes[0]);
    $output = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    $exitCode = proc_close($process);
    $output = $output === false ? '' : $output;
    return ['exit_code' => $exitCode, 'output' => $output];
}

function withGpgHome(callable $operation)
{
    $home = rtrim(sys_get_temp_dir(), DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'heatmiser-gpg-' . bin2hex(random_bytes(16));
    if (!mkdir($home, 0700)) {
        throw new FormError('The registration service could not create a temporary GnuPG keyring.');
    }

    try {
        return $operation($home);
    } finally {
        foreach (new DirectoryIterator($home) as $entry) {
            if ($entry->isDot()) {
                continue;
            }
            if ($entry->isFile() || $entry->isLink()) {
                if (!@unlink($entry->getPathname())) {
                    error_log('Heatmiser registration: could not remove a temporary GnuPG file.');
                }
            } else {
                error_log('Heatmiser registration: unexpected directory left in temporary GnuPG keyring.');
            }
        }
        if (!@rmdir($home)) {
            error_log('Heatmiser registration: could not remove a temporary GnuPG keyring.');
        }
    }
}

function importAndInspectKey(string $publicKey, string $home): array
{
    $import = runGpg(['--import'], $publicKey, $home);
    if ($import['exit_code'] !== 0) {
        throw new FormError('GnuPG could not import that public key. Check that it is a valid ASCII-armored OpenPGP public key.');
    }

    $listing = runGpg(['--with-colons', '--fingerprint', '--list-keys'], '', $home);
    if ($listing['exit_code'] !== 0) {
        throw new FormError('GnuPG could not read the submitted public key.');
    }

    $primaryCount = 0;
    $primaryFingerprint = '';
    $fingerprints = [];
    foreach (preg_split('/\r?\n/', $listing['output']) as $line) {
        $fields = explode(':', $line);
        if (($fields[0] ?? '') === 'pub') {
            $primaryCount++;
            if ($primaryCount === 1) {
                $validity = $fields[1] ?? '';
                $expiresAt = (int)($fields[6] ?? 0);
                if (in_array($validity, ['r', 'e', 'd'], true) || ($expiresAt > 0 && $expiresAt <= time())) {
                    throw new FormError('The public key is revoked, expired, or disabled.');
                }
            }
        } elseif (($fields[0] ?? '') === 'fpr' && $primaryCount === 1) {
            $fingerprint = strtoupper($fields[9] ?? '');
            if ($fingerprint !== '') {
                $fingerprints[] = $fingerprint;
                if ($primaryFingerprint === '') {
                    $primaryFingerprint = $fingerprint;
                }
            }
        }
    }

    if ($primaryCount !== 1 || $primaryFingerprint === '') {
        throw new FormError('Submit exactly one valid OpenPGP public key.');
    }
    return ['primary' => $primaryFingerprint, 'all' => $fingerprints];
}

function verifyOwnership(string $publicKey, string $challenge, string $signature): bool
{
    return withGpgHome(function (string $home) use ($publicKey, $challenge, $signature): bool {
        $key = importAndInspectKey($publicKey, $home);
        $challengeFile = $home . DIRECTORY_SEPARATOR . 'challenge.txt';
        $signatureFile = $home . DIRECTORY_SEPARATOR . 'signature.asc';
        if (file_put_contents($challengeFile, $challenge, LOCK_EX) === false
            || file_put_contents($signatureFile, $signature, LOCK_EX) === false) {
            throw new FormError('The registration service could not prepare signature verification.');
        }
        @chmod($challengeFile, 0600);
        @chmod($signatureFile, 0600);

        $verification = runGpg(
            ['--status-fd=2', '--verify', $signatureFile, $challengeFile],
            '',
            $home
        );
        if ($verification['exit_code'] !== 0) {
            return false;
        }

        foreach (preg_split('/\r?\n/', $verification['output']) as $line) {
            if (strpos($line, '[GNUPG:] VALIDSIG ') !== 0) {
                continue;
            }
            $fields = preg_split('/\s+/', trim($line));
            $signingFingerprint = strtoupper($fields[2] ?? '');
            $primaryFingerprint = strtoupper($fields[11] ?? '');
            if (in_array($signingFingerprint, $key['all'], true)
                || in_array($primaryFingerprint, $key['all'], true)) {
                return true;
            }
        }
        return false;
    });
}

function moneroRpc(string $method, array $params): array
{
    if (!extension_loaded('curl')) {
        throw new FormError('The PHP cURL extension is required for Monero payment verification.');
    }

    $url = getenv('HEATMISER_MONERO_RPC_URL');
    $username = getenv('HEATMISER_MONERO_RPC_USER');
    $password = getenv('HEATMISER_MONERO_RPC_PASSWORD');
    if ($url === false || $url === '' || $username === false || $username === ''
        || $password === false || $password === '') {
        throw new FormError('Monero payment verification is not configured on this server.');
    }

    $parts = parse_url($url);
    if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])
        || isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment'])) {
        throw new FormError('The configured Monero wallet RPC URL is invalid.');
    }
    $scheme = strtolower($parts['scheme']);
    $host = strtolower(trim($parts['host'], '[]'));
    $isLoopback = in_array($host, ['localhost', '127.0.0.1', '::1'], true);
    if (($scheme !== 'https' && !($scheme === 'http' && $isLoopback))
        || !isset($parts['path']) || $parts['path'] !== '/json_rpc') {
        throw new FormError('Use HTTPS for remote Monero RPC, or a loopback-only HTTP wallet RPC URL ending in /json_rpc.');
    }

    $requestId = bin2hex(random_bytes(8));
    $body = json_encode([
        'jsonrpc' => '2.0',
        'id' => $requestId,
        'method' => $method,
        'params' => $params,
    ], JSON_THROW_ON_ERROR);
    $curl = curl_init($url);
    if ($curl === false) {
        throw new FormError('The server could not initialize Monero wallet RPC.');
    }
    curl_setopt_array($curl, [
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => $body,
        CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'Accept: application/json'],
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CONNECTTIMEOUT => 5,
        CURLOPT_TIMEOUT => 20,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
        CURLOPT_HTTPAUTH => CURLAUTH_DIGEST,
        CURLOPT_USERPWD => $username . ':' . $password,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
    ]);
    $response = curl_exec($curl);
    $curlError = curl_error($curl);
    $httpStatus = (int)curl_getinfo($curl, CURLINFO_HTTP_CODE);
    curl_close($curl);

    if (!is_string($response) || $httpStatus !== 200) {
        error_log('Heatmiser registration: Monero wallet RPC request failed: ' . ($curlError !== '' ? $curlError : 'HTTP ' . $httpStatus));
        throw new FormError('The Monero wallet service is unavailable. Try again later.');
    }
    try {
        $decoded = json_decode($response, true, 32, JSON_THROW_ON_ERROR);
    } catch (JsonException $error) {
        error_log('Heatmiser registration: Monero wallet RPC returned invalid JSON.');
        throw new FormError('The Monero wallet service returned an invalid response.');
    }
    if (!is_array($decoded) || (string)($decoded['id'] ?? '') !== $requestId
        || isset($decoded['error']) || !is_array($decoded['result'] ?? null)) {
        error_log('Heatmiser registration: Monero wallet RPC returned an error or unexpected response.');
        throw new FormError('The Monero wallet service could not process the request.');
    }
    return $decoded['result'];
}

function createMoneroAddress(string $fingerprint): array
{
    $result = moneroRpc('create_address', [
        'account_index' => 0,
        'label' => 'activation-' . strtolower(substr($fingerprint, 0, 12)),
    ]);
    $address = $result['address'] ?? null;
    $addressIndex = $result['address_index'] ?? null;
    if (!is_string($address)
        || preg_match('/\A8[1-9A-HJ-NP-Za-km-z]{94}\z/', $address) !== 1
        || !is_int($addressIndex) || $addressIndex < 1) {
        error_log('Heatmiser registration: Monero wallet RPC returned an invalid mainnet payment address.');
        throw new FormError('The Monero wallet service did not return a valid mainnet subaddress.');
    }
    return ['address' => $address, 'address_index' => $addressIndex];
}

function atomicToXmr(int $amount): string
{
    $fraction = rtrim(str_pad((string)($amount % 1000000000000), 12, '0', STR_PAD_LEFT), '0');
    return (string)intdiv($amount, 1000000000000) . ($fraction === '' ? '' : '.' . $fraction);
}

function refreshPayment(PDO $pdo, array $account): array
{
    $tier = accountSubscriptionTier($account);
    if ($tier === null) {
        throw new FormError('The account subscription details could not be verified.');
    }
    $requiredAmount = subscriptionFeeAtomic($tier);
    if ($requiredAmount === null) {
        throw new FormError('The account subscription details could not be verified.');
    }
    $confirmedAmount = 0;
    if ($account['payment_status'] !== 'paid') {
        $addressIndex = filter_var($account['xmr_address_index'] ?? null, FILTER_VALIDATE_INT);
        if (!is_string($account['xmr_address'] ?? null) || $addressIndex === false || $addressIndex < 1) {
            throw new FormError('This account has no Monero payment address.');
        }
        $result = moneroRpc('get_transfers', [
            'in' => true,
            'account_index' => 0,
            'subaddr_indices' => [$addressIndex],
        ]);
        $incoming = $result['in'] ?? [];
        if (!is_array($incoming)) {
            throw new FormError('The Monero wallet service returned invalid transfer data.');
        }
        foreach ($incoming as $transfer) {
            if (!is_array($transfer)) {
                continue;
            }
            $subaddress = $transfer['subaddr_index'] ?? [];
            $amount = $transfer['amount'] ?? null;
            if (!is_array($subaddress)
                || (int)($subaddress['major'] ?? -1) !== 0
                || (int)($subaddress['minor'] ?? -1) !== $addressIndex
                || (isset($transfer['address']) && $transfer['address'] !== $account['xmr_address'])
                || (isset($transfer['type']) && $transfer['type'] !== 'in')
                || !is_int($amount) || $amount < 0
                || (int)($transfer['confirmations'] ?? 0) < REQUIRED_CONFIRMATIONS
                || !empty($transfer['double_spend_seen'])) {
                continue;
            }
            $confirmedAmount = $amount > PHP_INT_MAX - $confirmedAmount
                ? PHP_INT_MAX
                : $confirmedAmount + $amount;
        }

        if ($confirmedAmount >= $requiredAmount) {
            $statement = $pdo->prepare(
                "UPDATE accounts SET payment_status = 'paid', paid_at = CURRENT_TIMESTAMP
                 WHERE id = :id AND payment_status <> 'paid'"
            );
            $statement->execute([':id' => $account['id']]);
        }
    } else {
        $confirmedAmount = $requiredAmount;
    }

    return [
        'paid' => $account['payment_status'] === 'paid' || $confirmedAmount >= $requiredAmount,
        'confirmed_xmr' => atomicToXmr($confirmedAmount),
        'fee_xmr' => atomicToXmr($requiredAmount),
        'required_confirmations' => REQUIRED_CONFIRMATIONS,
    ];
}

function database(): PDO
{
    if (!extension_loaded('pdo_sqlite')) {
        throw new FormError('PDO SQLite is required to store accounts.');
    }
    $configuredDirectory = getenv('HEATMISER_DATA_DIR');
    $directory = $configuredDirectory !== false && $configuredDirectory !== ''
        ? $configuredDirectory
        : dirname(__DIR__) . DIRECTORY_SEPARATOR . 'heatmiserhub-data';
    if (!is_dir($directory) && !mkdir($directory, 0700, true) && !is_dir($directory)) {
        throw new RuntimeException('Could not create the account data directory.');
    }
    @chmod($directory, 0700);

    $path = rtrim($directory, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'accounts.sqlite';
    $pdo = new PDO('sqlite:' . $path, null, null, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
    $pdo->exec('PRAGMA busy_timeout = 5000');
    $pdo->exec(
        'CREATE TABLE IF NOT EXISTS accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fingerprint TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            public_key TEXT NOT NULL,
            payment_status TEXT NOT NULL DEFAULT \'pending\',
            fee_atomic INTEGER NOT NULL DEFAULT 75000000000,
            subscription_tier TEXT NOT NULL DEFAULT \'red\',
            xmr_address TEXT,
            xmr_address_index INTEGER,
            paid_at TEXT,
            role TEXT NOT NULL DEFAULT \'customer\',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )'
    );
    $existingColumns = [];
    foreach ($pdo->query('PRAGMA table_info(accounts)') as $column) {
        $existingColumns[$column['name']] = true;
    }
    $migrations = [
        'payment_status' => "TEXT NOT NULL DEFAULT 'pending'",
        'fee_atomic' => 'INTEGER NOT NULL DEFAULT 75000000000',
        'subscription_tier' => "TEXT NOT NULL DEFAULT 'red'",
        'xmr_address' => 'TEXT',
        'xmr_address_index' => 'INTEGER',
        'paid_at' => 'TEXT',
        'role' => "TEXT NOT NULL DEFAULT 'customer'",
    ];
    foreach ($migrations as $column => $definition) {
        if (!isset($existingColumns[$column])) {
            $pdo->exec('ALTER TABLE accounts ADD COLUMN ' . $column . ' ' . $definition);
        }
    }
    $pdo->exec('CREATE UNIQUE INDEX IF NOT EXISTS accounts_xmr_address_unique ON accounts (xmr_address) WHERE xmr_address IS NOT NULL');
    @chmod($path, 0600);
    return $pdo;
}

header('Cache-Control: no-store, private');
header('X-Content-Type-Options: nosniff');

if ($currentAction === 'download-challenge') {
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
        throw new FormError('Download the challenge using its link.');
    }
    requireSiteAccess();
    $pending = $_SESSION['pending_registration'] ?? null;
    if (!is_array($pending) || ($pending['expires_at'] ?? 0) < time()) {
        throw new FormError('The verification challenge expired. Start the registration again.');
    }
    header('Content-Type: text/plain; charset=utf-8');
    header('Content-Disposition: attachment; filename="heatmiser-gpg-challenge.txt"');
    echo $pending['challenge'];
    exit;
}

if ($currentAction === 'challenge') {
    requirePost();
    requireCsrfToken();
    requireSiteAccess();
    $captchaExpires = filter_var($_SESSION['captcha_passed_until'] ?? null, FILTER_VALIDATE_INT);
    if ($captchaExpires === false || $captchaExpires < time()) {
        unset($_SESSION['captcha_passed_until'], $_SESSION['site_access_until']);
        throw new FormError('Complete the CAPTCHA again before creating an account.');
    }

    $publicKey = postString('public_key', 65536);
    $subscriptionTier = postString('subscription_tier', 16);
    $feeAtomic = subscriptionFeeAtomic($subscriptionTier);
    if ($feeAtomic === null) {
        throw new FormError('Choose a valid subscription tier.');
    }
    $password = postString('password', 72);
    if (preg_match('/^.{12,}$/us', $password) !== 1 || strpos($password, "\0") !== false) {
        throw new FormError('Use a password with 12 to 72 characters.');
    }
    if (strpos($publicKey, '-----BEGIN PGP PUBLIC KEY BLOCK-----') === false) {
        throw new FormError('Provide an ASCII-armored OpenPGP public key.');
    }

    $key = withGpgHome(function (string $home) use ($publicKey): array {
        return importAndInspectKey($publicKey, $home);
    });
    $passwordHash = password_hash($password, PASSWORD_DEFAULT);
    if (!is_string($passwordHash)) {
        throw new RuntimeException('Password hashing failed.');
    }
    unset($_SESSION['captcha_passed_until']);
    $_SESSION['pending_registration'] = [
        'public_key' => $publicKey,
        'fingerprint' => $key['primary'],
        'subscription_tier' => $subscriptionTier,
        'password_hash' => $passwordHash,
        'challenge' => "Heatmiser Goods account ownership proof\nChallenge: " . bin2hex(random_bytes(32)) . "\n",
        'expires_at' => time() + 600,
        'attempts' => 0,
    ];
    redirectTo('index.php?step=sign#account');
}

if ($currentAction === 'complete') {
    requirePost();
    requireCsrfToken();
    requireSiteAccess();
    $pending = $_SESSION['pending_registration'] ?? null;
    if (!is_array($pending) || ($pending['expires_at'] ?? 0) < time()) {
        unset($_SESSION['pending_registration']);
        throw new FormError('The verification challenge expired. Start registration again.');
    }
    if (($pending['attempts'] ?? 0) >= 5) {
        unset($_SESSION['pending_registration']);
        throw new FormError('Too many signature attempts. Start registration again.');
    }
    if (empty($pending['ownership_verified'])) {
        $signature = postString('signature', 32768);
        if (strpos($signature, '-----BEGIN PGP SIGNATURE-----') === false
            || !verifyOwnership($pending['public_key'], $pending['challenge'], $signature)) {
            $_SESSION['pending_registration']['attempts']++;
            throw new FormError('Signature verification failed. Sign the downloaded challenge with the private key matching your public key.');
        }
        $_SESSION['pending_registration']['ownership_verified'] = true;
        $pending['ownership_verified'] = true;
    }
    $subscriptionTier = $pending['subscription_tier'] ?? null;
    if (!is_string($subscriptionTier)) {
        throw new FormError('Choose a valid subscription tier and restart registration.');
    }
    $feeAtomic = subscriptionFeeAtomic($subscriptionTier);
    if ($feeAtomic === null) {
        throw new FormError('Choose a valid subscription tier and restart registration.');
    }

    $pdo = database();
    $existing = $pdo->prepare('SELECT id FROM accounts WHERE fingerprint = :fingerprint');
    $existing->execute([':fingerprint' => $pending['fingerprint']]);
    if ($existing->fetch() !== false) {
        throw new FormError('An account already exists for that GPG public key.');
    }

    $paymentAddress = createMoneroAddress($pending['fingerprint']);
    try {
        $statement = $pdo->prepare(
            'INSERT INTO accounts (
                fingerprint, password_hash, public_key, payment_status,
                fee_atomic, subscription_tier, xmr_address, xmr_address_index
             ) VALUES (
                :fingerprint, :password_hash, :public_key, \'pending\',
                :fee_atomic, :subscription_tier, :xmr_address, :xmr_address_index
             )'
        );
        $statement->execute([
            ':fingerprint' => $pending['fingerprint'],
            ':password_hash' => $pending['password_hash'],
            ':public_key' => $pending['public_key'],
            ':fee_atomic' => $feeAtomic,
            ':subscription_tier' => $subscriptionTier,
            ':xmr_address' => $paymentAddress['address'],
            ':xmr_address_index' => $paymentAddress['address_index'],
        ]);
    } catch (PDOException $error) {
        if (($error->errorInfo[1] ?? null) === 19) {
            throw new FormError('An account already exists for that GPG public key.');
        }
        throw $error;
    }

    $accountId = (int)$pdo->lastInsertId();
    $_SESSION['payment_account_id'] = $accountId;
    $_SESSION['payment_info'] = [
        'fingerprint' => $pending['fingerprint'],
        'payment_address' => $paymentAddress['address'],
        'subscription_tier' => $subscriptionTier,
        'fee_xmr' => atomicToXmr($feeAtomic),
        'paid' => false,
    ];
    unset($_SESSION['pending_registration']);
    session_regenerate_id(true);
    redirectTo('index.php?step=payment#account');
}

if ($currentAction === 'payment-status') {
    requirePost();
    requireCsrfToken();
    requireSiteAccess();
    $accountId = filter_var($_SESSION['payment_account_id'] ?? null, FILTER_VALIDATE_INT);
    if ($accountId === false || $accountId < 1) {
        throw new FormError('Complete GPG verification before checking payment.');
    }
    $pdo = database();
    $statement = $pdo->prepare('SELECT * FROM accounts WHERE id = :id');
    $statement->execute([':id' => $accountId]);
    $account = $statement->fetch();
    if (!is_array($account)) {
        unset($_SESSION['payment_account_id'], $_SESSION['payment_info']);
        throw new FormError('The pending account could not be found.');
    }
    $payment = refreshPayment($pdo, $account);
    $_SESSION['payment_info']['paid'] = $payment['paid'];
    $_SESSION['payment_info']['confirmed_xmr'] = $payment['confirmed_xmr'];
    $_SESSION['payment_info']['fee_xmr'] = $payment['fee_xmr'];
    $_SESSION['form_message'] = $payment['paid']
        ? 'Monero payment confirmed. Your account is activated.'
        : 'Payment has not reached the required amount and confirmations yet.';
    redirectTo('index.php?step=payment#account');
}

if ($currentAction === 'signin') {
    requirePost();
    requireCsrfToken();
    requireSiteAccess();
    $fingerprint = preg_replace('/\s+/', '', postString('fingerprint', 128));
    $password = postString('password', 72);
    if (!is_string($fingerprint) || preg_match('/\A(?:[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})\z/', $fingerprint) !== 1) {
        throw new FormError('Enter the full primary fingerprint of your GPG public key.');
    }

    $pdo = database();
    $statement = $pdo->prepare('SELECT * FROM accounts WHERE fingerprint = :fingerprint');
    $statement->execute([':fingerprint' => strtoupper($fingerprint)]);
    $account = $statement->fetch();
    if (!is_array($account) || !password_verify($password, $account['password_hash'])) {
        throw new FormError('The GPG fingerprint or password is incorrect.');
    }

    $subscriptionTier = accountSubscriptionTier($account);
    if ($subscriptionTier === null) {
        throw new FormError('The account subscription details could not be verified.');
    }
    $payment = refreshPayment($pdo, $account);
    if (!$payment['paid']) {
        throw new FormError('Your subscription fee must receive 5 confirmations before sign-in.');
    }
    $isAdmin = in_array(strtoupper((string)$account['fingerprint']), configuredAdminFingerprints(), true);
    $roleStatement = $pdo->prepare('UPDATE accounts SET role = :role WHERE id = :id');
    $roleStatement->execute([
        ':role' => $isAdmin ? 'admin' : 'customer',
        ':id' => (int)$account['id'],
    ]);
    unset($_SESSION['payment_account_id'], $_SESSION['pending_registration']);
    session_regenerate_id(true);
    $_SESSION['account_id'] = (int)$account['id'];
    $_SESSION['account_subscription_tier'] = $subscriptionTier;
    $_SESSION['account_role'] = $isAdmin ? 'admin' : 'customer';
    $_SESSION['account_fingerprint'] = strtoupper((string)$account['fingerprint']);
    redirectTo('index.php?signin=success#signin');
}

throw new FormError('Unknown registration action.');
