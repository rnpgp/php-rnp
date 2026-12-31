--TEST--
Load/save keys test
--EXTENSIONS--
rnp
--FILE--
<?php

require_once "testkeys.inc";

$ffi = rnp_ffi_create('GPG', 'GPG');
var_dump(rnp_load_keys($ffi, 'GPG', $keyring1_pubring, RNP_LOAD_SAVE_PUBLIC_KEYS));
$output = '';
var_dump(rnp_save_keys($ffi, 'GPG', $output, RNP_LOAD_SAVE_PUBLIC_KEYS));
rnp_ffi_destroy($ffi);
// librnp main preserves the raw packet bytes of the fixture keyring (3491
// bytes); earlier libraries re-serialize the packets (3492 bytes).
$length = strlen($output);
if ($length === 3491 || $length === 3492) {
	echo "valid length\n";
} else {
	echo $length."\n";
}
$ffi = rnp_ffi_create('GPG', 'GPG');
var_dump(rnp_load_keys($ffi, 'GPG', $output, RNP_LOAD_SAVE_PUBLIC_KEYS));
?>
--EXPECT--
bool(true)
bool(true)
valid length
bool(true)
