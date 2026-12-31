--TEST--
autocrypt key export test
--EXTENSIONS--
rnp
--CAPTURE_STDIO--
STDIN STDOUT
--FILE--
<?php
require_once "testkeys.inc";

$ffi = rnp_ffi_create('GPG', 'GPG');

//non-existent key fingerprint
var_dump(rnp_key_export_autocrypt($ffi, '0000000000000000000000000000000000000000', '', '', 0));

rnp_load_keys($ffi, 'GPG', $keyring1_pubring, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS);

$exported = rnp_key_export_autocrypt($ffi, 'E95A3CBF583AA80A2CCC53AA7BC6709B15C23A4A', '', "key0-uid0", RNP_KEY_EXPORT_BASE64);

// librnp main preserves the raw packet bytes of the fixture keyring; earlier
// libraries re-serialize the packets with new-format headers. Accept either
// exact encoding.
$hash = hash('sha256', str_replace("\r\n", "\n", $exported));
$expected = array(
	'ea7172621e4bf5b7c98349867c5df57eea8202972aa7073c943cd2e12d15c47e', // re-serialized packets
	'bf41640caeff4f2e90fbaf470b0f0ef7f28b89f9bd6cccca20bb46db4445c98a', // raw packet bytes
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
