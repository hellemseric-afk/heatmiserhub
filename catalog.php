<?php
declare(strict_types=1);

require_once __DIR__ . DIRECTORY_SEPARATOR . 'session.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'subscriptions.php';
startHeatmiserSession();
header('Cache-Control: no-store, private');
header('X-Content-Type-Options: nosniff');

$catalog = $_GET['catalog'] ?? '';
if (!is_string($catalog) || !in_array($catalog, ['white', 'red', 'black'], true)) {
    http_response_code(404);
    exit('Catalog not found.');
}

$accountId = filter_var($_SESSION['account_id'] ?? null, FILTER_VALIDATE_INT);
$tier = $_SESSION['account_subscription_tier'] ?? null;
$authenticated = $accountId !== false && $accountId !== null && $accountId > 0
    && is_string($tier) && in_array($tier, ['white', 'red', 'black'], true);
$allowed = $authenticated && subscriptionCanAccessCatalog($tier, $catalog);
if (!$allowed) {
    http_response_code(403);
}

$catalogs = [
    'white' => [
        'title' => 'White Collection',
        'description' => 'Simple, lower-cost everyday essentials.',
        'items' => [
            ['Everyday Pencil Set', 'A set of smooth-writing pencils for notes and lists.', '$2.00'],
            ['Pocket Note Pad', 'A compact pad for quick reminders and sketches.', '$3.00'],
            ['Reusable Canvas Pouch', 'A lightweight pouch for small daily essentials.', '$7.00'],
        ],
    ],
    'red' => [
        'title' => 'Red Collection',
        'description' => 'Affordable, practical goods for everyday use.',
        'items' => [
            ['Everyday Cotton Tote', 'A reusable carry-all for daily errands.', '$8.00'],
            ['Pocket Notebook Set', 'Three compact notebooks with recycled-paper pages.', '$6.00'],
            ['Stoneware Tea Mug', 'A simple, sturdy mug for your favorite warm drink.', '$14.00'],
        ],
    ],
    'black' => [
        'title' => 'Black Collection',
        'description' => 'Fictional luxury samples with elevated materials and finish.',
        'items' => [
            ['Atelier Desk Lamp', 'A sculptural brass-finish lamp for a reading corner.', '$285.00'],
            ['Cashmere Weekend Throw', 'A soft, oversized throw in a neutral woven pattern.', '$420.00'],
            ['Mechanical Dress Watch', 'A demo listing for a hand-finished mechanical timepiece.', '$1,200.00'],
        ],
    ],
];
$page = $catalogs[$catalog];
?>
<!doctype html>
<html lang="en">
<head>
	<meta charset="utf-8">
	<meta name="viewport" content="width=device-width, initial-scale=1">
	<title>Heatmiser Goods — <?= htmlEscape($page['title']) ?></title>
	<style>
		:root { color-scheme:light; --ink:#192522; --muted:#66736d; --paper:#f5f6f1; --green:#245c47; --line:#dce2da; }
		* { box-sizing:border-box; }
		body { margin:0; background:var(--paper); color:var(--ink); font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; }
		header { display:flex; justify-content:space-between; align-items:center; gap:1rem; padding:1.2rem max(5vw,1.25rem); background:white; border-bottom:1px solid var(--line); }
		a { color:var(--green); }
		.brand { color:var(--ink); text-decoration:none; font-weight:800; letter-spacing:.04em; }
		nav { display:flex; gap:1.2rem; flex-wrap:wrap; }
		nav a { text-decoration:none; font-weight:650; }
		main { max-width:1100px; margin:auto; padding:3rem 1.25rem; }
		h1 { margin:.2rem 0 .8rem; font-size:clamp(2rem,5vw,3.8rem); line-height:1.08; }
		.products { display:grid; grid-template-columns:repeat(auto-fit,minmax(230px,1fr)); gap:1rem; margin-top:2rem; }
		.card { padding:1.25rem; border:1px solid var(--line); border-radius:14px; background:white; }
		.price { color:var(--green); font-weight:750; }
		.notice { padding:.85rem 1rem; border-left:4px solid #d5a23c; background:#fff7e5; color:#554522; }
		.muted { color:var(--muted); }
		@media (max-width:620px) { header { align-items:flex-start; flex-direction:column; } }
	</style>
</head>
<body>
	<header>
		<a class="brand" href="index.php">HEATMISER GOODS</a>
		<nav aria-label="Catalog navigation"><a href="white.html">White catalog</a><a href="red.html">Red catalog</a><a href="black.html">Black catalog</a><a href="index.php#signin">Sign in</a></nav>
	</header>
	<main>
		<?php if (!$allowed): ?>
			<h1>Subscription access required</h1>
			<p><?= $authenticated && $catalog === 'black'
				? 'The Black catalog is available to Black subscribers. Black includes Red catalog access.'
				: ($authenticated && $catalog === 'white'
					? 'The White catalog is available only to White subscribers.'
					: ($authenticated && $catalog === 'red' && $tier === 'white'
						? 'The Red catalog is available to Red and Black subscribers.'
						: 'Sign in with an active subscription to view this catalog.')) ?></p>
			<p><a href="index.php#signin">Go to sign in</a></p>
		<?php else: ?>
			<h1><?= htmlEscape($page['title']) ?></h1>
			<p><?= htmlEscape($page['description']) ?></p>
			<p class="notice">Fictional demo catalog — these sample listings are for display only and are not for sale.</p>
			<div class="products">
				<?php foreach ($page['items'] as $item): ?>
					<article class="card">
						<h2><?= htmlEscape($item[0]) ?></h2>
						<p><?= htmlEscape($item[1]) ?></p>
						<p class="price"><?= htmlEscape($item[2]) ?></p>
					</article>
				<?php endforeach; ?>
			</div>
		<?php endif; ?>
		<?php if ($catalog === 'white'): ?>
			<section aria-labelledby="subscription-tiers">
				<h2 id="subscription-tiers">Subscription tiers</h2>
				<div class="products">
					<article class="card">
						<h3>White — 0.03 XMR</h3>
						<p>Access to the White everyday essentials catalog only.</p>
					</article>
					<article class="card">
						<h3>Red — 0.075 XMR</h3>
						<p>Access to the affordable Red catalog only.</p>
					</article>
					<article class="card">
						<h3>Black — 0.155 XMR</h3>
						<p>Access to both the Red and luxury Black catalogs.</p>
					</article>
				</div>
			</section>
		<?php endif; ?>
	</main>
</body>
</html>
