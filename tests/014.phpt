--TEST--
key export test
--EXTENSIONS--
rnp
--CAPTURE_STDIO--
STDIN STDOUT
--FILE--
<?php
require_once "testkeys.inc";

$ffi = rnp_ffi_create('GPG', 'GPG');

//non-existent key fingerprint
var_dump(rnp_key_export($ffi, '0000000000000000000000000000000000000000', 0));

rnp_load_keys($ffi, 'GPG', $keyring1_pubring, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS);

$exported = rnp_key_export($ffi, 'E95A3CBF583AA80A2CCC53AA7BC6709B15C23A4A', RNP_KEY_EXPORT_ARMORED | RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS);

// librnp main preserves the raw packet bytes of the fixture keyring; earlier
// libraries re-serialize the packets with new-format headers. Accept either
// exact armored encoding, with line endings normalized as run-tests does.
$hash = hash('sha256', str_replace("\r\n", "\n", $exported));
$expected = array(
	'fb2333a2ab24fe0a0b7ccf1122caeba0c39f4e6e17a3f0bc98b78c590ac1051a', // re-serialized packets
	'c54c0484884e918210231d68c81bcbbfca5778297eb99e74e544b7c575dd2d5b', // raw packet bytes
);
$ok = in_array($hash, $expected, true);
var_dump($ok);
if (!$ok) {
	echo $hash."\n";
}

rnp_ffi_destroy($ffi);
?>
--EXPECT--
bool(false)
bool(true)
