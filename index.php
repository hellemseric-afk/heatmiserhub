<?php
declare(strict_types=1);

require_once __DIR__ . DIRECTORY_SEPARATOR . 'session.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'products.php';
startHeatmiserSession();
header('Cache-Control: no-store, private');
header('X-Content-Type-Options: nosniff');

if (isset($_GET['refresh_captcha'])) {
    unset($_SESSION['site_access_until'], $_SESSION['captcha_passed_until']);
    $_SESSION['captcha_answer'] = newCaptchaAnswer();
    $_SESSION['captcha_expires_at'] = time() + 300;
}

$captchaMessage = '';
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && ($_POST['form_action'] ?? '') === 'captcha') {
    $providedToken = $_POST['csrf_token'] ?? '';
    $expectedToken = $_SESSION['csrf_token'] ?? '';
    $answer = $_POST['captcha_answer'] ?? '';
    $expectedAnswer = $_SESSION['captcha_answer'] ?? '';
    if (!is_string($providedToken) || !is_string($expectedToken)
        || !hash_equals($expectedToken, $providedToken)) {
        $captchaMessage = 'The form expired. Try the new CAPTCHA image.';
    } elseif (!is_string($answer) || !is_string($expectedAnswer)
        || ($_SESSION['captcha_expires_at'] ?? 0) < time()
        || !hash_equals($expectedAnswer, strtoupper(trim($answer)))) {
        $captchaMessage = 'That answer was not accepted. Try the new image.';
    } else {
        unset($_SESSION['captcha_answer'], $_SESSION['captcha_expires_at']);
        $_SESSION['site_access_until'] = time() + 3600;
        $_SESSION['captcha_passed_until'] = time() + 3600;
        header('Location: index.php', true, 303);
        exit;
    }

    $_SESSION['captcha_answer'] = newCaptchaAnswer();
    $_SESSION['captcha_expires_at'] = time() + 300;
}

$siteAccessUntil = filter_var($_SESSION['site_access_until'] ?? null, FILTER_VALIDATE_INT);
if ($siteAccessUntil === false || $siteAccessUntil < time()) {
    unset($_SESSION['site_access_until'], $_SESSION['captcha_passed_until']);
    if (!is_string($_SESSION['captcha_answer'] ?? null)
        || ($_SESSION['captcha_expires_at'] ?? 0) < time()) {
        $_SESSION['captcha_answer'] = newCaptchaAnswer();
        $_SESSION['captcha_expires_at'] = time() + 300;
    }
    ?>
	<!doctype html>
	<html lang="en">
	<head>
		<meta charset="utf-8">
		<meta name="viewport" content="width=device-width, initial-scale=1">
		<title>Heatmiser Goods — Human verification</title>
		<style>
			:root { color-scheme:light; --ink:#192522; --muted:#66736d; --paper:#f5f6f1; --green:#245c47; --line:#dce2da; }
			* { box-sizing:border-box; }
			body { margin:0; padding:1.25rem; background:var(--paper); color:var(--ink); font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; }
			main { max-width:540px; margin:12vh auto; padding:2rem; border:1px solid var(--line); border-radius:14px; background:white; }
			h1 { margin-top:0; }
			img { display:block; width:100%; max-width:340px; height:auto; border:1px solid var(--line); }
			label { display:block; margin:.9rem 0 .35rem; font-weight:650; }
			input { width:100%; padding:.75rem; border:1px solid #bdc9bf; border-radius:8px; font:inherit; }
			button { margin-top:1rem; padding:.75rem 1rem; border:0; border-radius:8px; background:var(--green); color:white; font:inherit; font-weight:700; }
			.error { color:#8d2222; font-weight:650; }
			.muted { color:var(--muted); }
		</style>
	</head>
	<body>
		<main>
			<h1>Human verification</h1>
			<p>Solve this self-hosted CAPTCHA to continue to the store. The code is case-insensitive and expires after five minutes.</p>
			<?php if (!extension_loaded('gd')): ?>
				<p class="error">CAPTCHA is unavailable: the server needs PHP GD enabled.</p>
			<?php else: ?>
				<form action="index.php" method="post">
					<input type="hidden" name="form_action" value="captcha">
					<input type="hidden" name="csrf_token" value="<?= htmlEscape($_SESSION['csrf_token']) ?>">
					<img src="captcha-image.php" alt="CAPTCHA image showing eight distorted characters">
					<p class="muted"><a href="index.php?refresh_captcha=1">Get a new CAPTCHA image</a></p>
					<label for="captcha-answer">Enter the eight characters shown</label>
					<input id="captcha-answer" name="captcha_answer" type="text" inputmode="text" autocomplete="off" minlength="8" maxlength="8" required autofocus>
					<?php if ($captchaMessage !== ''): ?>
						<p class="error" role="alert"><?= htmlEscape($captchaMessage) ?></p>
					<?php endif; ?>
					<button type="submit">Verify and continue</button>
				</form>
			<?php endif; ?>
		</main>
	</body>
	</html>
	<?php
    exit;
}

$pendingRegistration = $_SESSION['pending_registration'] ?? null;
if (!is_array($pendingRegistration) || ($pendingRegistration['expires_at'] ?? 0) < time()) {
    unset($_SESSION['pending_registration']);
    $pendingRegistration = null;
}
$paymentInfo = $_SESSION['payment_info'] ?? null;
$formMessage = $_SESSION['form_message'] ?? '';
unset($_SESSION['form_message']);
$signinMessage = $_GET['signin'] ?? '';
$featuredGoods = featuredGoodsDatabase()->query(
    'SELECT name, description, price_cents, icon FROM featured_goods ORDER BY id'
)->fetchAll();
?>
<!doctype html>
<html lang="en">
<head>
	<meta charset="utf-8">
	<meta name="viewport" content="width=device-width, initial-scale=1">
	<title>Heatmiser Goods — Store</title>
	<style>
		:root { color-scheme:light; --ink:#192522; --muted:#66736d; --paper:#f5f6f1; --green:#245c47; --line:#dce2da; }
		* { box-sizing:border-box; }
		body { margin:0; background:var(--paper); color:var(--ink); font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; }
		header { display:flex; justify-content:space-between; align-items:center; gap:1rem; padding:1.2rem max(5vw,1.25rem); background:white; border-bottom:1px solid var(--line); }
		.brand { color:var(--ink); text-decoration:none; font-weight:800; letter-spacing:.04em; }
		nav { display:flex; gap:1.2rem; flex-wrap:wrap; }
		nav a { color:var(--green); text-decoration:none; font-weight:650; }
		main { max-width:1100px; margin:auto; padding:3rem 1.25rem; }
		.hero { padding:2.5rem; border-radius:20px; color:white; background:var(--green); }
		.hero h1 { max-width:650px; margin:.2rem 0 .8rem; font-size:clamp(2rem,5vw,3.8rem); line-height:1.08; }
		.hero p { max-width:620px; color:#e0ede5; }
		h2 { margin:2.5rem 0 1rem; }
		.products { display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:1rem; }
		.card, .panel { padding:1.25rem; border:1px solid var(--line); border-radius:14px; background:white; }
		.product-art { display:grid; min-height:130px; place-items:center; border-radius:10px; background:#e9eee7; font-size:2.5rem; }
		.card h3 { margin:.8rem 0 .2rem; }
		.price { color:var(--green); font-weight:750; }
		.columns { display:grid; grid-template-columns:repeat(auto-fit,minmax(280px,1fr)); gap:1rem; align-items:start; }
		label { display:block; margin:.9rem 0 .35rem; font-weight:650; }
		input, textarea, select { width:100%; padding:.75rem; border:1px solid #bdc9bf; border-radius:8px; background:white; font:inherit; }
		textarea { min-height:105px; resize:vertical; }
		button, .button { display:inline-block; margin-top:1rem; padding:.75rem 1rem; border:0; border-radius:8px; background:var(--green); color:white; font:inherit; font-weight:700; text-decoration:none; cursor:pointer; }
		.note { padding:.85rem 1rem; border-left:4px solid #d5a23c; background:#fff7e5; color:#554522; }
		.address, pre { overflow-wrap:anywhere; padding:.8rem; border-radius:8px; background:#f0f3ef; font-family:ui-monospace,monospace; white-space:pre-wrap; }
		.muted, small { color:var(--muted); }
		.error { padding:.8rem 1rem; border-left:4px solid #a82828; background:#fbeaea; color:#752020; }
		.success { padding:.8rem 1rem; border-left:4px solid var(--green); background:#e4efe7; }
		footer { padding:1.5rem; text-align:center; color:var(--muted); }
		@media (max-width:620px) { header { align-items:flex-start; flex-direction:column; } }
	</style>
</head>
<body>
	<header>
		<a class="brand" href="index.php">HEATMISER GOODS</a>
		<nav aria-label="Main navigation"><a href="#shop">Shop</a><a href="white.html">White catalog</a><a href="red.html">Red catalog</a><a href="black.html">Black catalog</a><a href="#account">Create account</a><a href="#signin">Sign in</a><a href="#access-fee">Access fee</a></nav>
	</header>
	<main id="home">
		<section class="hero">
			<p>THOUGHTFULLY MADE · INDEPENDENTLY SOURCED</p>
			<h1>Useful things for everyday life.</h1>
			<p>Browse the White everyday essentials, affordable Red collection, or luxury Black collection. Choose a subscription tier and activate it with Monero.</p>
		</section>

		<section id="shop">
			<h2>Featured goods</h2>
			<div class="products">
				<?php foreach ($featuredGoods as $product): ?>
					<article class="card">
						<div class="product-art" aria-hidden="true"><?= htmlEscape((string)$product['icon']) ?></div>
						<h3><?= htmlEscape((string)$product['name']) ?></h3>
						<p class="muted"><?= htmlEscape((string)$product['description']) ?></p>
						<p class="price">$<?= number_format(((int)$product['price_cents']) / 100, 2) ?></p>
					</article>
				<?php endforeach; ?>
			</div>
		</section>

		<?php if ($formMessage !== ''): ?>
			<p class="error" role="alert"><?= htmlEscape((string)$formMessage) ?></p>
		<?php endif; ?>
		<?php if ($signinMessage === 'success'): ?>
			<p class="success" role="status">Sign-in successful. Your account is activated.</p>
		<?php endif; ?>

		<section id="account">
			<h2>Create an account</h2>
			<div class="columns">
				<div class="panel">
					<p>Your GPG public key identifies your account. Choose a password too, then sign a one-time challenge with the matching private key to prove you control it. Your private key never leaves your device.</p>
					<form action="register.php?action=challenge" method="post">
						<input type="hidden" name="csrf_token" value="<?= htmlEscape($_SESSION['csrf_token']) ?>">
						<label for="subscription-tier">Subscription tier</label>
						<select id="subscription-tier" name="subscription_tier" required>
							<option value="red">Red — 0.075 XMR · affordable items</option>
							<option value="black">Black — 0.155 XMR · luxury items, includes Red</option>
							<option value="white">White — 0.03 XMR · everyday essentials only</option>
						</select>
						<label for="public-key">GPG public key (ASCII-armored)</label>
						<textarea id="public-key" name="public_key" placeholder="-----BEGIN PGP PUBLIC KEY BLOCK-----" maxlength="65536" required></textarea>
						<label for="password">Create password</label>
						<input id="password" name="password" type="password" autocomplete="new-password" minlength="12" maxlength="72" required>
						<small>Use a unique password with 12–72 characters.</small><br>
						<button type="submit">Start key verification</button>
					</form>

					<?php if ($pendingRegistration !== null): ?>
						<section aria-labelledby="proof-title">
							<h3 id="proof-title">Sign your one-time challenge</h3>
							<?php if (!empty($pendingRegistration['ownership_verified'])): ?>
								<p>Your GPG signature has been verified. Continue to request the Monero payment address.</p>
							<?php else: ?>
								<p>Download the challenge file and sign it locally with GPG. Do not upload your private key.</p>
								<p><a href="register.php?action=download-challenge">Download challenge file</a></p>
								<pre><?= htmlEscape((string)$pendingRegistration['challenge']) ?></pre>
							<?php endif; ?>
							<form action="register.php?action=complete" method="post">
								<input type="hidden" name="csrf_token" value="<?= htmlEscape($_SESSION['csrf_token']) ?>">
								<?php if (empty($pendingRegistration['ownership_verified'])): ?>
									<label for="signature">ASCII-armored detached signature</label>
									<textarea id="signature" name="signature" placeholder="-----BEGIN PGP SIGNATURE-----" maxlength="32768" required></textarea>
								<?php endif; ?>
								<button type="submit">Verify signature and continue</button>
							</form>
						</section>
					<?php endif; ?>

					<?php if (is_array($paymentInfo)): ?>
						<section aria-labelledby="payment-title">
							<h3 id="payment-title">Activate your <?= htmlEscape(($paymentInfo['subscription_tier'] ?? 'red') === 'black' ? 'Black' : (($paymentInfo['subscription_tier'] ?? 'red') === 'white' ? 'White' : 'Red')) ?> subscription</h3>
							<p>Send <strong><?= htmlEscape((string)($paymentInfo['fee_xmr'] ?? '0.075')) ?> XMR</strong> to the unique address below. Overpayments are not automatically refunded. Sign-in is enabled after at least 5 confirmations.</p>
							<p>GPG fingerprint: <code><?= htmlEscape((string)$paymentInfo['fingerprint']) ?></code></p>
							<p class="address"><?= htmlEscape((string)$paymentInfo['payment_address']) ?></p>
							<form action="register.php?action=payment-status" method="post">
								<input type="hidden" name="csrf_token" value="<?= htmlEscape($_SESSION['csrf_token']) ?>">
								<button type="submit">Check payment status</button>
							</form>
							<?php if (!empty($paymentInfo['paid'])): ?>
								<p class="success">Payment confirmed. Your account is activated; you can now sign in.</p>
							<?php elseif (isset($paymentInfo['confirmed_xmr'])): ?>
								<p class="muted">Confirmed amount: <?= htmlEscape((string)$paymentInfo['confirmed_xmr']) ?> / <?= htmlEscape((string)($paymentInfo['fee_xmr'] ?? '0.075')) ?> XMR.</p>
							<?php endif; ?>
						</section>
					<?php endif; ?>
				</div>
				<aside class="note"><strong>Server requirements</strong><br>Registration requires 64-bit PHP 8.1+ with GD, PDO SQLite, and cURL, GnuPG, HTTPS in production, and a private <code>monero-wallet-rpc</code> endpoint configured via <code>HEATMISER_MONERO_RPC_URL</code>, <code>HEATMISER_MONERO_RPC_USER</code>, and <code>HEATMISER_MONERO_RPC_PASSWORD</code>. Set <code>HEATMISER_DATA_DIR</code> outside the web root and configure comma-separated <code>HEATMISER_ADMIN_FINGERPRINTS</code> for accounts allowed to manage featured goods. Never expose wallet RPC publicly or upload your GPG private key.</aside>
			</div>
		</section>

		<section id="signin">
			<h2>Sign in</h2>
			<div class="panel">
				<p>Use the primary fingerprint of your GPG key and the password you set during registration. Accounts can sign in after their selected subscription fee is verified with 5 confirmations.</p>
				<form action="register.php?action=signin" method="post">
					<input type="hidden" name="csrf_token" value="<?= htmlEscape($_SESSION['csrf_token']) ?>">
					<label for="signin-fingerprint">GPG public-key fingerprint</label>
					<input id="signin-fingerprint" name="fingerprint" type="text" autocomplete="username" maxlength="128" required>
					<label for="signin-password">Password</label>
					<input id="signin-password" name="password" type="password" autocomplete="current-password" maxlength="72" required>
					<button type="submit">Sign in</button>
				</form>
			</div>
		</section>

		<section id="access-fee">
			<h2>Access fee</h2>
			<div class="panel">
				<p>White costs 0.03 XMR and grants access only to the White catalog. Red costs 0.075 XMR and grants access only to the Red catalog. Black costs 0.155 XMR and grants access to both Red and Black catalogs. Each account receives a unique Monero mainnet payment address after GPG key ownership is verified, and access is enabled only after the selected tier's payment receives at least 5 confirmations.</p>
				<p class="muted">Catalog listings are fictional samples for demonstration and are not currently for sale.</p>
				<p class="muted">Never send funds to an address that is not displayed for your registration. Payment verification remains unavailable until the server administrator configures the private Monero wallet RPC.</p>
			</div>
		</section>
	</main>
	<footer>Heatmiser Goods · GPG and Monero registration demo · <a href="admin.php">Manage featured goods</a></footer>
</body>
</html>
