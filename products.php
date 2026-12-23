<?php
declare(strict_types=1);

function featuredGoodsDatabase(): PDO
{
    if (!extension_loaded('pdo_sqlite')) {
        throw new RuntimeException('PDO SQLite is required to store featured goods.');
    }

    $configuredDirectory = getenv('HEATMISER_DATA_DIR');
    $directory = $configuredDirectory !== false && $configuredDirectory !== ''
        ? $configuredDirectory
        : dirname(__DIR__) . DIRECTORY_SEPARATOR . 'heatmiserhub-data';
    if (!is_dir($directory) && !mkdir($directory, 0700, true) && !is_dir($directory)) {
        throw new RuntimeException('Could not create the featured goods data directory.');
    }
    @chmod($directory, 0700);

    $path = rtrim($directory, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'featured-goods.sqlite';
    $pdo = new PDO('sqlite:' . $path, null, null, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
    $pdo->exec('PRAGMA busy_timeout = 5000');
    $pdo->exec(
        'CREATE TABLE IF NOT EXISTS featured_goods (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT NOT NULL,
            price_cents INTEGER NOT NULL,
            icon TEXT NOT NULL
        )'
    );
    $pdo->exec(
        'CREATE TABLE IF NOT EXISTS featured_goods_settings (
            setting TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )'
    );
    @chmod($path, 0600);

    $pdo->beginTransaction();
    try {
        $seeded = $pdo->query("SELECT value FROM featured_goods_settings WHERE setting = 'seeded'")->fetchColumn();
        if ($seeded === false) {
            $insert = $pdo->prepare(
                'INSERT INTO featured_goods (name, description, price_cents, icon)
                 VALUES (:name, :description, :price_cents, :icon)'
            );
            foreach ([
                ['Field Notes Mug', 'A sturdy ceramic mug for slow mornings.', 1800, '☕'],
                ['Trail Journal', 'Recycled-paper notebook with a cloth cover.', 1200, '📓'],
                ['Market Tote', 'Reusable cotton carry-all, made for daily errands.', 2400, '👜'],
            ] as $product) {
                $insert->execute([
                    ':name' => $product[0],
                    ':description' => $product[1],
                    ':price_cents' => $product[2],
                    ':icon' => $product[3],
                ]);
            }
            $pdo->exec("INSERT INTO featured_goods_settings (setting, value) VALUES ('seeded', '1')");
        }
        $pdo->commit();
    } catch (Throwable $error) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $error;
    }

    return $pdo;
}
