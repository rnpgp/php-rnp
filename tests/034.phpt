--TEST--
verification output limit
--EXTENSIONS--
rnp
--SKIPIF--
<?php
try {
    $ffi = rnp_ffi_create('GPG', 'GPG');
    rnp_op_verify($ffi, '', 0, 1);
    rnp_ffi_destroy($ffi);
} catch (Throwable $e) {
    die("skip needs librnp 0.19.0 with the output limit\n");
}
--FILE--
<?php

// Counts the passed checks and throws at the first failed one, so that the
// expected output stays short and a failure still names the check.
function check(bool $condition, string $label): void
{
	$GLOBALS['checks'] = ($GLOBALS['checks'] ?? 0) + 1;
	if (!$condition) {
		throw new Exception("failed after {$GLOBALS['checks']} checks: $label");
	}
}

function report(string $label): void
{
	echo "$label: {$GLOBALS['checks']} checks\n";
	$GLOBALS['checks'] = 0;
}

function verify(string $message, int $output_limit = 0)
{
	return rnp_op_verify($GLOBALS['ffi'], $message, 0, $output_limit);
}

$ffi = rnp_ffi_create('GPG', 'GPG');
$key = rnp_op_generate_key($ffi, 'limit <limit@example.com>', 'ED25519');
$message = rnp_op_sign($ffi, str_repeat('x', 1000), array($key),
                       array('compression_alg' => 'ZIP', 'compression_level' => 6));
check(is_string($message), 'sign: compressed message');

check(verify($message, 100000) !== false, 'limit: below the limit');
check(verify($message) !== false, 'limit: default limit');
check(verify($message, 0) !== false, 'limit: zero disables the limit');
check(verify($message, 10) === false, 'limit: above the limit fails');

report('output limit');
rnp_ffi_destroy($ffi);
echo "done\n";
?>
--EXPECT--
output limit: 5 checks
done
