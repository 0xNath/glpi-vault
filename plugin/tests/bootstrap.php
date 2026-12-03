<?php

declare(strict_types=1);

/**
 * Minimal standalone test harness for glpi-vault (no Composer dependency required).
 *
 * @license GPL-3.0-or-later
 */

spl_autoload_register(static function (string $class): void {
    $prefix = 'GlpiPlugin\\Vault\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $file = dirname(__DIR__) . '/src/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
    if (is_file($file)) {
        require_once $file;
    }
});

$GLOBALS['__vault_tests_passed'] = 0;
$GLOBALS['__vault_tests_failed'] = 0;

function vault_test(string $name, callable $fn): void
{
    try {
        $fn();
        $GLOBALS['__vault_tests_passed']++;
        echo "  [PASS] {$name}\n";
    } catch (\Throwable $e) {
        $GLOBALS['__vault_tests_failed']++;
        fwrite(STDERR, "  [FAIL] {$name}: {$e->getMessage()} ({$e->getFile()}:{$e->getLine()})\n");
    }
}

function assert_true(bool $cond, string $msg = 'Expected true'): void
{
    if (!$cond) {
        throw new \RuntimeException($msg);
    }
}

function assert_false(bool $cond, string $msg = 'Expected false'): void
{
    if ($cond) {
        throw new \RuntimeException($msg);
    }
}

function assert_same(mixed $expected, mixed $actual, string $msg = ''): void
{
    if ($expected !== $actual) {
        $prefix = $msg !== '' ? "{$msg}: " : '';
        throw new \RuntimeException(
            $prefix . 'Expected ' . var_export($expected, true) . ', got ' . var_export($actual, true)
        );
    }
}

function assert_not_same(mixed $unexpected, mixed $actual, string $msg = ''): void
{
    if ($unexpected === $actual) {
        $prefix = $msg !== '' ? "{$msg}: " : '';
        throw new \RuntimeException($prefix . 'Did not expect ' . var_export($unexpected, true));
    }
}

/**
 * @param class-string<\Throwable> $exceptionClass
 */
function assert_throws(string $exceptionClass, callable $fn, ?int $expectedCode = null, string $msg = ''): \Throwable
{
    try {
        $fn();
    } catch (\Throwable $e) {
        if (!$e instanceof $exceptionClass) {
            throw new \RuntimeException(
                ($msg !== '' ? "{$msg}: " : '') . "Expected {$exceptionClass}, got " . $e::class . ": {$e->getMessage()}"
            );
        }
        if ($expectedCode !== null && (int) $e->getCode() !== $expectedCode) {
            throw new \RuntimeException(
                ($msg !== '' ? "{$msg}: " : '') . "Expected code {$expectedCode}, got {$e->getCode()} ({$e->getMessage()})"
            );
        }
        return $e;
    }

    throw new \RuntimeException(($msg !== '' ? "{$msg}: " : '') . "Expected {$exceptionClass} to be thrown, but none was.");
}

function vault_test_summary(string $suite): void
{
    $passed = (int) $GLOBALS['__vault_tests_passed'];
    $failed = (int) $GLOBALS['__vault_tests_failed'];
    echo "{$suite}: {$passed} passed, {$failed} failed\n";
    if ($failed > 0) {
        exit(1);
    }
}
