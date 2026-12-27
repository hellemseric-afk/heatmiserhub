<?php
declare(strict_types=1);

const WHITE_SUBSCRIPTION_FEE_ATOMIC = 30000000000;
const RED_SUBSCRIPTION_FEE_ATOMIC = 75000000000;
const BLACK_SUBSCRIPTION_FEE_ATOMIC = 155000000000;

function subscriptionFeeAtomic(string $tier): ?int
{
    if ($tier === 'white') {
        return WHITE_SUBSCRIPTION_FEE_ATOMIC;
    }
    if ($tier === 'red') {
        return RED_SUBSCRIPTION_FEE_ATOMIC;
    }
    if ($tier === 'black') {
        return BLACK_SUBSCRIPTION_FEE_ATOMIC;
    }
    return null;
}

function accountSubscriptionTier(array $account): ?string
{
    $tier = $account['subscription_tier'] ?? null;
    $fee = filter_var($account['fee_atomic'] ?? null, FILTER_VALIDATE_INT);
    if (!is_string($tier) || $fee === false) {
        return null;
    }

    $expectedFee = subscriptionFeeAtomic($tier);
    return $expectedFee !== null && $fee === $expectedFee ? $tier : null;
}

function subscriptionCanAccessCatalog(string $tier, string $catalog): bool
{
    if ($catalog === 'white') {
        return $tier === 'white';
    }
    if ($catalog === 'red') {
        return $tier === 'red' || $tier === 'black';
    }
    return $catalog === 'black' && $tier === 'black';
}
