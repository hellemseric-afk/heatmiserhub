<?php
declare(strict_types=1);

require_once __DIR__ . DIRECTORY_SEPARATOR . 'session.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'products.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'admin-roles.php';
startHeatmiserSession();
header('Cache-Control: no-store, private');
header('X-Content-Type-Options: nosniff');

final class AdminFormError extends RuntimeException
{
}

function adminPostString(string $key, int $maxLength): string
{
    $value = $_POST[$key] ?? null;
    if (!is_string($value)) {
        throw new AdminFormError('Complete all required fields.');
    }
    $value = trim($value);
    if ($value === '' || strlen($value) > $maxLength) {
        throw new AdminFormError('A required field is missing or too long.');
    }
    return $value;
}

function adminPriceInCents(string $price): int
{
    if (preg_match('/^([0-9]{1,6})(?:\.([0-9]{1,2}))?$/', $price, $matches) !== 1) {
        throw new AdminFormError('Enter a price with up to six digits and two decimal places.');
    }
    $fraction = str_pad($matches[2] ?? '', 2, '0');
    return ((int)$matches[1] * 100) + (int)$fraction;
}

function requireAdminCsrfToken(): void
{
    $provided = $_POST['csrf_token'] ?? '';
    $expected = $_SESSION['csrf_token'] ?? '';
    if (!is_string($provided) || !is_string($expected) || !hash_equals($expected, $provided)) {
        throw new AdminFormError('The form expired. Reload the page and try again.');
    }
}

$accountId = filter_var($_SESSION['account_id'] ?? null, FILTER_VALIDATE_INT);
$accountFingerprint = $_SESSION['account_fingerprint'] ?? '';
$adminFingerprints = [];
$roleConfigurationError = false;
try {
    $adminFingerprints = configuredAdminFingerprints();
} catch (Throwable $error) {
    error_log('Heatmiser admin role configuration error: ' . $error->getMessage());
    $roleConfigurationError = true;
}
$isAdmin = !$roleConfigurationError
    && $accountId !== false
    && $accountId !== null
    && $accountId > 0
    && ($_SESSION['account_role'] ?? '') === 'admin'
    && is_string($accountFingerprint)
    && in_array(strtoupper($accountFingerprint), $adminFingerprints, true);
$message = '';

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    try {
        requireAdminCsrfToken();
        $action = $_POST['form_action'] ?? '';
        if ($action === 'logout') {
            unset($_SESSION['account_id'], $_SESSION['account_role'], $_SESSION['account_fingerprint'], $_SESSION['account_subscription_tier']);
            $isAdmin = false;
            $message = 'Signed out.';
        } else {
            if (!$isAdmin) {
                throw new AdminFormError('Sign in to manage featured goods.');
            }

            $pdo = featuredGoodsDatabase();
            if ($action === 'save') {
                $name = adminPostString('name', 200);
                $description = adminPostString('description', 1000);
                $icon = adminPostString('icon', 32);
                $priceCents = adminPriceInCents(adminPostString('price', 16));
                $idInput = $_POST['id'] ?? null;

                if ($idInput === null || $idInput === '') {
                    $statement = $pdo->prepare(
                        'INSERT INTO featured_goods (name, description, price_cents, icon)
                         VALUES (:name, :description, :price_cents, :icon)'
                    );
                    $message = 'Featured good added.';
                } else {
                    $id = filter_var($idInput, FILTER_VALIDATE_INT);
                    if ($id === false || $id === null) {
                        throw new AdminFormError('Invalid featured good.');
                    }
                    if ($id < 1) {
                        throw new AdminFormError('Invalid featured good.');
                    }
                    $statement = $pdo->prepare(
                        'UPDATE featured_goods
                         SET name = :name, description = :description, price_cents = :price_cents, icon = :icon
                         WHERE id = :id'
                    );
                    $statement->bindValue(':id', $id, PDO::PARAM_INT);
                    $message = 'Featured good updated.';
                }
                $statement->bindValue(':name', $name);
                $statement->bindValue(':description', $description);
                $statement->bindValue(':price_cents', $priceCents, PDO::PARAM_INT);
                $statement->bindValue(':icon', $icon);
                $statement->execute();
            } elseif ($action === 'delete') {
                $id = filter_var($_POST['id'] ?? null, FILTER_VALIDATE_INT);
                if ($id === false || $id === null || $id < 1) {
                    throw new AdminFormError('Invalid featured good.');
                }
                $statement = $pdo->prepare('DELETE FROM featured_goods WHERE id = :id');
                $statement->execute([':id' => $id]);
                if ($statement->rowCount() !== 1) {
                    throw new AdminFormError('That featured good no longer exists.');
                }
                $message = 'Featured good deleted.';
            } else {
                throw new AdminFormError('Unknown admin action.');
            }
        }
    } catch (AdminFormError $error) {
        $message = $error->getMessage();
    } catch (Throwable $error) {
        error_log('Heatmiser featured goods admin error: ' . get_class($error) . ': ' . $error->getMessage());
        $message = 'The change could not be saved. Check the server configuration and logs.';
    }

    $_SESSION['admin_message'] = $message;
    header('Location: admin.php', true, 303);
    exit;
}

if (is_string($_SESSION['admin_message'] ?? null)) {
    $message = $_SESSION['admin_message'];
    unset($_SESSION['admin_message']);
}

$goods = [];
if ($isAdmin) {
    try {
        $goods = featuredGoodsDatabase()->query(
            'SELECT id, name, description, price_cents, icon FROM featured_goods ORDER BY id'
        )->fetchAll();
    } catch (Throwable $error) {
        error_log('Heatmiser featured goods admin error: ' . get_class($error) . ': ' . $error->getMessage());
        $message = 'Featured goods could not be loaded. Check the server configuration and logs.';
    }
}
?>
<!doctype html>
<html lang="en">
<head>
	<meta charset="utf-8">
	<meta name="viewport" content="width=device-width, initial-scale=1">
	<title>Manage featured goods — Heatmiser Goods</title>
	<style>
		:root { color-scheme:light; --ink:#192522; --muted:#66736d; --paper:#f5f6f1; --green:#245c47; --line:#dce2da; }
		* { box-sizing:border-box; }
		body { margin:0; background:var(--paper); color:var(--ink); font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; }
		header { padding:1.2rem max(5vw,1.25rem); background:white; border-bottom:1px solid var(--line); }
		header a { color:var(--green); font-weight:700; }
		main { max-width:900px; margin:auto; padding:2rem 1.25rem; }
		.panel, .goods-item { margin:1rem 0; padding:1.25rem; border:1px solid var(--line); border-radius:14px; background:white; }
		label { display:block; margin:.9rem 0 .35rem; font-weight:650; }
		input, textarea { width:100%; padding:.75rem; border:1px solid #bdc9bf; border-radius:8px; background:white; font:inherit; }
		textarea { min-height:90px; resize:vertical; }
		button { margin:.75rem .5rem 0 0; padding:.7rem 1rem; border:0; border-radius:8px; background:var(--green); color:white; font:inherit; font-weight:700; cursor:pointer; }
		.delete { background:#8d2222; }
		.message { padding:.8rem 1rem; border-left:4px solid var(--green); background:#e4efe7; }
		.muted { color:var(--muted); }
		.form-grid { display:grid; grid-template-columns:1fr 2fr 1fr; gap:0 1rem; }
		@media (max-width:620px) { .form-grid { grid-template-columns:1fr; } }
	</style>
</head>
<body>
	<header><a href="index.php">← Return to Heatmiser Goods</a></header>
	<main>
		<h1>Manage featured goods</h1>
		<?php if ($message !== ''): ?>
			<p class="message" role="status"><?= htmlEscape($message) ?></p>
		<?php endif; ?>
		<?php if ($roleConfigurationError): ?>
			<section class="panel">
				<p>Admin access is unavailable because <code>HEATMISER_ADMIN_FINGERPRINTS</code> is invalid. Configure a comma-separated list of valid GPG fingerprints for PHP-FPM.</p>
			</section>
		<?php elseif (!$isAdmin): ?>
			<section class="panel">
				<p>Sign in with an account whose GPG fingerprint is listed in the server's <code>HEATMISER_ADMIN_FINGERPRINTS</code> setting to manage featured goods.</p>
				<p><a href="index.php#signin">Go to sign in</a></p>
			</section>
		<?php else: ?>
			<form method="post" action="admin.php">
				<input type="hidden" name="csrf_token" value="<?= htmlEscape($_SESSION['csrf_token']) ?>">
				<input type="hidden" name="form_action" value="logout">
				<button type="submit">Sign out</button>
			</form>

			<h2>Add featured good</h2>
			<section class="panel">
				<form method="post" action="admin.php">
					<input type="hidden" name="csrf_token" value="<?= htmlEscape($_SESSION['csrf_token']) ?>">
					<input type="hidden" name="form_action" value="save">
					<div class="form-grid">
						<div><label for="new-icon">Icon</label><input id="new-icon" name="icon" maxlength="32" required></div>
						<div><label for="new-name">Name</label><input id="new-name" name="name" maxlength="200" required></div>
						<div><label for="new-price">Price (USD)</label><input id="new-price" name="price" inputmode="decimal" placeholder="18.00" pattern="[0-9]{1,6}(\.[0-9]{1,2})?" required></div>
					</div>
					<label for="new-description">Description</label>
					<textarea id="new-description" name="description" maxlength="1000" required></textarea>
					<button type="submit">Add good</button>
				</form>
			</section>

			<h2>Current featured goods</h2>
			<?php if ($goods === []): ?>
				<p class="muted">No featured goods yet. Add one above.</p>
			<?php endif; ?>
			<?php foreach ($goods as $product): ?>
				<section class="goods-item">
					<form method="post" action="admin.php">
						<input type="hidden" name="csrf_token" value="<?= htmlEscape($_SESSION['csrf_token']) ?>">
						<input type="hidden" name="form_action" value="save">
						<input type="hidden" name="id" value="<?= (int)$product['id'] ?>">
						<div class="form-grid">
							<div><label for="icon-<?= (int)$product['id'] ?>">Icon</label><input id="icon-<?= (int)$product['id'] ?>" name="icon" maxlength="32" value="<?= htmlEscape((string)$product['icon']) ?>" required></div>
							<div><label for="name-<?= (int)$product['id'] ?>">Name</label><input id="name-<?= (int)$product['id'] ?>" name="name" maxlength="200" value="<?= htmlEscape((string)$product['name']) ?>" required></div>
							<div><label for="price-<?= (int)$product['id'] ?>">Price (USD)</label><input id="price-<?= (int)$product['id'] ?>" name="price" inputmode="decimal" pattern="[0-9]{1,6}(\.[0-9]{1,2})?" value="<?= number_format(((int)$product['price_cents']) / 100, 2, '.', '') ?>" required></div>
						</div>
						<label for="description-<?= (int)$product['id'] ?>">Description</label>
						<textarea id="description-<?= (int)$product['id'] ?>" name="description" maxlength="1000" required><?= htmlEscape((string)$product['description']) ?></textarea>
						<button type="submit">Save changes</button>
					</form>
					<form method="post" action="admin.php">
						<input type="hidden" name="csrf_token" value="<?= htmlEscape($_SESSION['csrf_token']) ?>">
						<input type="hidden" name="form_action" value="delete">
						<input type="hidden" name="id" value="<?= (int)$product['id'] ?>">
						<button class="delete" type="submit">Delete good</button>
					</form>
				</section>
			<?php endforeach; ?>
		<?php endif; ?>
	</main>
</body>
</html>
