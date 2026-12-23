<?php
declare(strict_types=1);

function configuredAdminFingerprints(): array
{
    $configured = getenv('HEATMISER_ADMIN_FINGERPRINTS');
    if ($configured === false || trim($configured) === '') {
        return [];
    }

    $fingerprints = [];
    foreach (explode(',', $configured) as $fingerprint) {
        $fingerprint = strtoupper(trim($fingerprint));
        if (preg_match('/\A(?:[A-F0-9]{40}|[A-F0-9]{64})\z/', $fingerprint) !== 1) {
            throw new RuntimeException('HEATMISER_ADMIN_FINGERPRINTS must contain comma-separated GPG fingerprints.');
        }
        $fingerprints[] = $fingerprint;
    }

    return array_values(array_unique($fingerprints));
}
