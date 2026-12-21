--TEST--
security profile enumeration, FIPS query, and action flags
--EXTENSIONS--
rnp
--SKIPIF--
<?php
$ffi = rnp_ffi_create('GPG', 'GPG');
$supported = rnp_get_security_rule_count($ffi) !== false;
rnp_ffi_destroy($ffi);
if (!$supported) die('skip requires librnp 0.19.0 or newer');
?>
--FILE--
<?php

$ffi = rnp_ffi_create('GPG', 'GPG');

$count = rnp_get_security_rule_count($ffi);
var_dump(is_int($count) && $count > 0);

$ok = true;
$sha1_insecure = false;
for ($i = 0; $i < $count; $i++) {
    $rule = rnp_get_security_rule_at($ffi, $i);
    if (!is_array($rule) || !array_key_exists('type', $rule)
        || !array_key_exists('name', $rule) || !array_key_exists('level', $rule)
        || !array_key_exists('from', $rule) || !array_key_exists('flags', $rule)) {
        $ok = false;
        continue;
    }
    if ($rule['type'] === RNP_FEATURE_HASH_ALG && $rule['name'] === 'SHA1'
        && $rule['level'] === RNP_SECURITY_INSECURE) {
        $sha1_insecure = true;
    }
}
var_dump($ok);
var_dump($sha1_insecure);

var_dump(rnp_get_security_rule_at($ffi, $count));
var_dump(rnp_get_security_rule_at($ffi, -1));

$rule = rnp_get_security_rule($ffi, RNP_FEATURE_HASH_ALG, 'SHA1', 1700000000, RNP_SECURITY_VERIFY_DATA);
var_dump($rule['level'] === RNP_SECURITY_INSECURE);

var_dump(is_bool(rnp_is_fips_mode_enabled($ffi)));

var_dump(RNP_SECURITY_SIGN_KEY === (1 << 3));
var_dump(RNP_SECURITY_SIGN_DATA === (1 << 4));
var_dump(RNP_SECURITY_ENCRYPT === (1 << 5));
var_dump(RNP_SECURITY_DECRYPT === (1 << 6));
var_dump(RNP_SECURITY_GENERATE_KEY === (1 << 7));

rnp_ffi_destroy($ffi);
?>
--EXPECT--
bool(true)
bool(true)
bool(true)
bool(false)
bool(false)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
