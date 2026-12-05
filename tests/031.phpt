--TEST--
import of the armored export of a version 6 key
--EXTENSIONS--
rnp
--SKIPIF--
<?php
$algs = json_decode(rnp_supported_features('public key algorithm'), true);
if (!in_array('ML-DSA-65+ED25519', $algs) || !in_array('ML-KEM-768+X25519', $algs)) {
    die("skip needs librnp with post-quantum cryptography\n");
}
--XFAIL--
librnp omits the armor trailer together with the CRC24 footer and cannot read back the armored version 6 key it wrote (rnp commit 610ec098). Remove this section once librnp writes the trailer.
--FILE--
<?php
require_once "pqckeys.inc";

$primary_fp = 'A3E2E14B6A493FF930FB27321F125E9A6880338BE9FB7DA3AE065EA65793242F';
$subkey_fp = '7DAE8FBCE23022607167AF72A002E774E0CA379A2D7AE072384E1E8FDE3265E4';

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
rnp_import_keys($ffi, $pqc_sample_sk, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS);

// RFC 9580, section 6.1: no CRC24 footer for version 6 keys, and the armor
// trailer is still required
$public = rnp_key_export($ffi, $primary_fp, RNP_KEY_EXPORT_ARMORED | RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS);
check(str_starts_with($public, "-----BEGIN PGP PUBLIC KEY BLOCK-----\r\n"), 'armored export: header');
check(preg_match('/^=[A-Z0-9+\/]{4}\r?$/m', $public) === 0, 'armored export: no CRC24 footer');
check(str_ends_with($public, "-----END PGP PUBLIC KEY BLOCK-----\r\n"), 'armored export: trailer');

$secret = rnp_key_export($ffi, $primary_fp, RNP_KEY_EXPORT_ARMORED | RNP_KEY_EXPORT_SECRET | RNP_KEY_EXPORT_SUBKEYS);
check(str_ends_with($secret, "-----END PGP PRIVATE KEY BLOCK-----\r\n"), 'armored export: secret key trailer');

$other = rnp_ffi_create('GPG', 'GPG');
$imported = json_decode(rnp_import_keys($other, $public, RNP_LOAD_SAVE_PUBLIC_KEYS), true);
check(is_array($imported) && count($imported['keys']) === 2, 'armored public key import');
check(rnp_key_get_info($other, $primary_fp)['alg'] === 'ML-DSA-65+ED25519', 'armored public key import: primary key');
check(rnp_key_get_info($other, $subkey_fp)['alg'] === 'ML-KEM-768+X25519', 'armored public key import: subkey');

$imported = json_decode(rnp_import_keys($other, $secret, RNP_LOAD_SAVE_SECRET_KEYS), true);
check(is_array($imported) && count($imported['keys']) === 2, 'armored secret key import');
check(rnp_key_get_info($other, $subkey_fp)['have_secret'], 'armored secret key import: subkey secret part');
report('armored version 6 key');

rnp_ffi_destroy($other);
rnp_ffi_destroy($ffi);
echo "done\n";
?>
--EXPECT--
armored version 6 key: 9 checks
done
