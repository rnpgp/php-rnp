--TEST--
human-readable entropy encoding
--EXTENSIONS--
rnp
--SKIPIF--
<?php
try {
    $ffi = rnp_ffi_create('GPG', 'GPG');
    rnp_entropy_encode_human_readable($ffi);
    rnp_ffi_destroy($ffi);
} catch (Throwable $e) {
    die("skip needs librnp 0.19.0 with entropy encoding\n");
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

$ffi = rnp_ffi_create('GPG', 'GPG');

$encoding = rnp_entropy_encode_human_readable($ffi);
check(is_array($encoding) && isset($encoding['structured'], $encoding['flat']), 'encode: structured and flat');
check(strlen($encoding['flat']) === 64, 'encode: 256 bits of entropy');
check(str_contains($encoding['structured'], ' '), 'encode: grouped structured form');
check(rnp_entropy_decode_human_readable($encoding['structured']) === $encoding['flat'], 'decode: round trip');
check(rnp_entropy_encoding_validate($encoding['structured']), 'validate: checksum');

// a tampered encoding is rejected
$tampered = $encoding['structured'];
$tampered[1] = $tampered[1] === '0' ? '1' : '0';
check(!rnp_entropy_decode_human_readable($tampered), 'decode: tampered form rejected');
check(!rnp_entropy_encoding_validate($tampered), 'validate: tampered form rejected');

// custom parameters
$alphabet = '0123456789HKNPWX';
$custom = array('alphabet' => $alphabet, 'entropy_bits' => 256, 'group_size' => 4,
                'checksum_bits' => 16, 'checksum_id' => '!', 'separator' => '-');
$encoding = rnp_entropy_encode_human_readable($ffi, $custom);
check(strlen($encoding['flat']) === 64, 'custom: 256 bits of entropy');
$allowed = str_split($alphabet);
$chars_ok = true;
foreach (str_split($encoding['flat']) as $char) {
    $chars_ok = $chars_ok && in_array($char, $allowed, true);
}
check($chars_ok, 'custom: alphabet respected');
check(rnp_entropy_decode_human_readable($encoding['structured'], $custom) === $encoding['flat'],
      'custom: round trip');

// groups may be entered out of order while the group identifiers are present
$encoding = rnp_entropy_encode_human_readable($ffi);
$groups = explode(' ', $encoding['structured']);
check(count($groups) > 3, 'reorder: enough groups');
$tmp = $groups[1];
$groups[1] = $groups[2];
$groups[2] = $tmp;
check(rnp_entropy_decode_human_readable(implode(' ', $groups)) === $encoding['flat'],
      'reorder: groups decode in any order');

// invalid parameters
check(!rnp_entropy_encode_human_readable($ffi, array('alphabet' => 'ABC')), 'params: alphabet of size 3 rejected');
check(!rnp_entropy_encode_human_readable($ffi, array('entropy_bits' => 512, 'checksum_bits' => 512)),
      'params: oversized checksum rejected');

report('entropy encoding');
rnp_ffi_destroy($ffi);
echo "done\n";
?>
--EXPECT--
entropy encoding: 14 checks
done
