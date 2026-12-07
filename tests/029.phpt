--TEST--
post-quantum composite algorithms and version 6 keys of librnp 0.19.0
--EXTENSIONS--
rnp
--SKIPIF--
<?php
// The composite algorithms other than ML-KEM-768+X25519 need librnp 0.19.0
// with post-quantum cryptography and the crypto refresh enabled.
$algs = json_decode(rnp_supported_features('public key algorithm'), true);
if (!in_array('ML-KEM-768+ECDH-P384', $algs) || !in_array('SLH-DSA-SHAKE-128f', $algs)) {
    die("skip needs librnp 0.19.0 with post-quantum cryptography and the crypto refresh\n");
}
// version 6 keys need rnp_op_generate_set_v6_key in the librnp build
$probe = rnp_ffi_create('GPG', 'GPG');
try {
    $generated = rnp_op_generate_key($probe, 'skip probe', 'ED25519', 'X25519', array('v6' => true));
} catch (Throwable $e) {
    $generated = false;
}
rnp_ffi_destroy($probe);
if ($generated === false) {
    die("skip needs a librnp build with the crypto refresh\n");
}
--FILE--
<?php
require_once "pqckeys.inc";

// Public key algorithm code points of librnp 0.19.0 (PGP_PKA_* in repgp_def.h).
// RFC 9980 assigns the values 30 to 36 only; the values 37 to 44 belong to
// the Internet-Draft draft-ietf-openpgp-nist-bp-comp, which is not part of
// RFC 9980. librnp 0.18.1 used other names and the provisional values 105
// to 119.
$code_points = array(
    'ED25519' => 27,
    'ML-DSA-65+ED25519' => 30,
    'ML-DSA-87+ED448' => 31,
    'SLH-DSA-SHAKE-128s' => 32,
    'SLH-DSA-SHAKE-128f' => 33,
    'SLH-DSA-SHAKE-256s' => 34,
    'ML-KEM-768+X25519' => 35,
    'ML-KEM-1024+X448' => 36,
    'ML-KEM-768+ECDH-P384' => 37,
    'ML-KEM-1024+ECDH-P521' => 38,
    'ML-KEM-768+ECDH-BP384' => 39,
    'ML-KEM-1024+ECDH-BP512' => 40,
    'ML-DSA-65+ECDSA-P384' => 41,
    'ML-DSA-87+ECDSA-P521' => 42,
    'ML-DSA-65+ECDSA-BP384' => 43,
    'ML-DSA-87+ECDSA-BP512' => 44,
);

// Names of librnp 0.18.1 that librnp 0.19.0 does not have.
$removed = array(
    'ML-KEM-768+ECDH-P256', 'ML-KEM-1024+ECDH-P384', 'ML-KEM-768+ECDH-BP256',
    'ML-KEM-1024+ECDH-BP384', 'ML-DSA-65+ECDSA-P256', 'ML-DSA-87+ECDSA-P384',
    'ML-DSA-65+ECDSA-BP256', 'ML-DSA-87+ECDSA-BP384', 'SLH-DSA-SHA2', 'SLH-DSA-SHAKE',
);

// (signing primary key algorithm, encryption subkey algorithm) pairs, as in
// test_ffi_pqc_gen_enc_sign of librnp.
$pairs = array(
    array('ML-DSA-65+ED25519', 'ML-KEM-768+X25519'),
    array('ML-DSA-87+ED448', 'ML-KEM-1024+X448'),
    array('ML-DSA-65+ECDSA-P384', 'ML-KEM-768+ECDH-P384'),
    array('ML-DSA-87+ECDSA-P521', 'ML-KEM-1024+ECDH-P521'),
    array('ML-DSA-65+ECDSA-BP384', 'ML-KEM-768+ECDH-BP384'),
    array('ML-DSA-87+ECDSA-BP512', 'ML-KEM-1024+ECDH-BP512'),
    array('SLH-DSA-SHAKE-128f', 'ML-KEM-768+X25519'),
    array('SLH-DSA-SHAKE-128s', 'ML-KEM-768+X25519'),
    array('SLH-DSA-SHAKE-256s', 'ML-KEM-1024+X448'),
);

$plaintext = 'post-quantum test data';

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

function packets(string $data): array
{
	$dump = rnp_dump_packets_to_json($data, 0);
	$packets = is_array($dump) ? $dump : json_decode((string) $dump, true);
	if (!is_array($packets)) {
		throw new Exception("packet dump failed");
	}
	return $packets;
}

function packet_of(array $packets, string $tag): array
{
	foreach ($packets as $packet) {
		if ($packet['header']['tag.str'] === $tag) {
			return $packet;
		}
	}
	throw new Exception("packet not found: $tag");
}

function check_key_structure(RnpFFI $ffi, string $fp, string $primary, string $subkey, int $version, string $label): void
{
	global $code_points;

	$info = rnp_key_get_info($ffi, $fp);
	check($info['alg'] === $primary, "$label: primary key algorithm");
	check($info['is_primary'] && $info['is_valid'] && $info['have_secret'], "$label: primary key with secret part");
	check(count($info['subkeys']) === 1, "$label: one subkey");
	check(rnp_key_get_info($ffi, $info['subkeys'][0])['alg'] === $subkey, "$label: subkey algorithm");

	// version 4 keys may use ML-KEM-768+X25519 as the only composite, so the
	// other pairs are generated as version 6 keys
	$exported = rnp_key_export($ffi, $fp, RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS);
	$packets = packets($exported);
	$key_packet = packet_of($packets, 'Public Key');
	$subkey_packet = packet_of($packets, 'Public Subkey');
	check($key_packet['version'] === $version, "$label: key packet version");
	check($key_packet['algorithm'] === $code_points[$primary], "$label: key packet algorithm code point");
	check($subkey_packet['version'] === $version, "$label: subkey packet version");
	check($subkey_packet['algorithm'] === $code_points[$subkey], "$label: subkey packet algorithm code point");
	// the self-signatures are made with the primary key algorithm
	$signatures = 0;
	foreach ($packets as $packet) {
		if ($packet['header']['tag.str'] !== 'Signature') {
			continue;
		}
		$signatures++;
		check($packet['version'] === $version && $packet['algorithm'] === $code_points[$primary],
		      "$label: self-signature $signatures");
	}
	check($signatures === 3 || ($version === 4 && $signatures === 2), "$label: self-signature count");
}

function check_sign_verify(RnpFFI $ffi, string $fp, string $primary, string $label): void
{
	global $code_points, $plaintext;

	$signature = rnp_op_sign_detached($ffi, $plaintext, array($fp));
	check($signature !== false, "$label: detached signature");
	$packet = packet_of(packets($signature), 'Signature');
	check($packet['algorithm'] === $code_points[$primary], "$label: detached signature algorithm code point");
	$verify = rnp_op_verify_detached($ffi, $plaintext, $signature);
	check($verify['verification_status'] === 'Success', "$label: detached signature verification");

	$signed = rnp_op_sign($ffi, $plaintext, array($fp));
	check($signed !== false, "$label: signature");
	$verify = rnp_op_verify($ffi, $signed);
	check($verify['verification_status'] === 'Success' && count($verify['signatures']) === 1, "$label: signature verification");
}

function check_encrypt_decrypt(RnpFFI $ffi, string $fp, string $subkey, array $options, int $pkesk_version, string $label): void
{
	global $code_points, $plaintext;

	$encrypted = rnp_op_encrypt($ffi, $plaintext, array($fp), $options);
	check($encrypted !== false, "$label: encryption");
	$pkesk = packet_of(packets($encrypted), 'Public-Key Encrypted Session Key');
	check($pkesk['version'] === $pkesk_version, "$label: PKESK version");
	check($pkesk['algorithm'] === $code_points[$subkey], "$label: PKESK algorithm code point");
	check(rnp_decrypt($ffi, $encrypted) === $plaintext, "$label: decryption");
}

function password_callback(string $key_fp, string $pgp_context, string &$password)
{
	$password = 'password';
	return true;
}

// algorithm names

$features = json_decode(rnp_supported_features('public key algorithm'), true);
foreach ($code_points as $alg => $code) {
	check(in_array($alg, $features, true), "algorithm name $alg");
}
foreach ($removed as $alg) {
	check(!in_array($alg, $features, true), "removed algorithm name $alg");
}
report('algorithm names');

$ffi = rnp_ffi_create('GPG', 'GPG');
foreach ($removed as $alg) {
	check(rnp_op_generate_key($ffi, 'removed', $alg) === false, "removed algorithm name $alg rejected");
}
report('removed algorithm names rejected');
rnp_ffi_destroy($ffi);

// version 4 keys may use ML-KEM-768+X25519 as the only post-quantum composite

$ffi = rnp_ffi_create('GPG', 'GPG');
$fp = rnp_op_generate_key($ffi, 'v4 pqc', 'ED25519', 'ML-KEM-768+X25519');
check($fp !== false, 'version 4 key generation');
check_key_structure($ffi, $fp, 'ED25519', 'ML-KEM-768+X25519', 4, 'version 4 key');
check_sign_verify($ffi, $fp, 'ED25519', 'version 4 key');
check_encrypt_decrypt($ffi, $fp, 'ML-KEM-768+X25519', array(), 3, 'version 4 key');

// the key survives a binary export and import
$public = rnp_key_export($ffi, $fp, RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS);
$secret = rnp_key_export($ffi, $fp, RNP_KEY_EXPORT_SECRET | RNP_KEY_EXPORT_SUBKEYS);
$other = rnp_ffi_create('GPG', 'GPG');
check(rnp_import_keys($other, $public, RNP_LOAD_SAVE_PUBLIC_KEYS) !== false, 'version 4 key public import');
check(rnp_import_keys($other, $secret, RNP_LOAD_SAVE_SECRET_KEYS) !== false, 'version 4 key secret import');
check(rnp_key_get_info($other, $fp)['have_secret'], 'version 4 key imported with secret part');
check_key_structure($other, $fp, 'ED25519', 'ML-KEM-768+X25519', 4, 'imported version 4 key');
check_sign_verify($other, $fp, 'ED25519', 'imported version 4 key');
check_encrypt_decrypt($other, $fp, 'ML-KEM-768+X25519', array(), 3, 'imported version 4 key');
report('version 4 key and its import');
rnp_ffi_destroy($other);
rnp_ffi_destroy($ffi);

// version 6 keys with every composite pair

foreach ($pairs as list($primary, $subkey)) {
	$label = "$primary + $subkey";
	$features = json_decode(rnp_supported_features('public key algorithm'), true);
	if (!in_array($primary, $features, true) || !in_array($subkey, $features, true)) {
		echo "skip $label: the crypto backend does not support the algorithms\n";
		continue;
	}
	$ffi = rnp_ffi_create('GPG', 'GPG');
	$fp = rnp_op_generate_key($ffi, 'v6 pqc', $primary, $subkey, array('v6' => true));
	check($fp !== false, "$label: key generation");
	check_key_structure($ffi, $fp, $primary, $subkey, 6, $label);
	check_sign_verify($ffi, $fp, $primary, $label);
	// without the option the PKESK version stays at 3
	check_encrypt_decrypt($ffi, $fp, $subkey, array(), 3, $label);
	check_encrypt_decrypt($ffi, $fp, $subkey, array('pkesk_v6' => true), 6, "$label with pkesk_v6");

	// binary export and import
	$public = rnp_key_export($ffi, $fp, RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS);
	$secret = rnp_key_export($ffi, $fp, RNP_KEY_EXPORT_SECRET | RNP_KEY_EXPORT_SUBKEYS);
	$other = rnp_ffi_create('GPG', 'GPG');
	$imported = json_decode(rnp_import_keys($other, $public, RNP_LOAD_SAVE_PUBLIC_KEYS), true);
	check(count($imported['keys']) === 2 && $imported['keys'][0]['public'] === 'new' &&
	      $imported['keys'][0]['secret'] === 'none', "$label: public import");
	check(rnp_import_keys($other, $secret, RNP_LOAD_SAVE_SECRET_KEYS) !== false, "$label: secret import");
	check_key_structure($other, $fp, $primary, $subkey, 6, "imported $label");
	check_sign_verify($other, $fp, $primary, "imported $label");
	check_encrypt_decrypt($other, $fp, $subkey, array('pkesk_v6' => true), 6, "imported $label with pkesk_v6");
	rnp_ffi_destroy($other);

	// armored export. The CRC24 footer and the armor trailer of version 6
	// keys are the subject of 031.phpt.
	$armored = rnp_key_export($ffi, $fp, RNP_KEY_EXPORT_ARMORED | RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS);
	check(str_starts_with($armored, "-----BEGIN PGP PUBLIC KEY BLOCK-----\r\n"), "$label: armored export header");
	report($label);
	rnp_ffi_destroy($ffi);
}

// password-based encryption with a version 6 SKESK packet
$ffi = rnp_ffi_create('GPG', 'GPG');
$encrypted = rnp_op_encrypt($ffi, $plaintext, array(),
                            array('password' => 'password', 'aead' => 'OCB', 'skesk_v6' => true));
check($encrypted !== false, 'skesk_v6: encryption');
$skesk = packet_of(packets($encrypted), 'Symmetric-Key Encrypted Session Key');
check($skesk['version'] === 6, 'skesk_v6: SKESK version');
check(rnp_ffi_set_pass_provider($ffi, 'password_callback'), 'skesk_v6: password provider');
check(rnp_decrypt($ffi, $encrypted) === $plaintext, 'skesk_v6: decryption');
report('skesk_v6');
rnp_ffi_destroy($ffi);

// The prefer_pqc option reaches librnp. Its effect on the subkey selection
// cannot be observed here, because rnp_op_generate_key() cannot add a second
// subkey to a key.
$ffi = rnp_ffi_create('GPG', 'GPG');
$fp = rnp_op_generate_key($ffi, 'prefer pqc', 'ML-DSA-65+ED25519', 'ML-KEM-768+X25519', array('v6' => true));
check($fp !== false, 'prefer_pqc: key generation');
check_encrypt_decrypt($ffi, $fp, 'ML-KEM-768+X25519', array('prefer_pqc' => true), 3, 'prefer_pqc');
report('prefer_pqc');
rnp_ffi_destroy($ffi);
echo "done\n";
?>
--EXPECT--
algorithm names: 26 checks
removed algorithm names rejected: 10 checks
version 4 key and its import: 44 checks
ML-DSA-65+ED25519 + ML-KEM-768+X25519: 50 checks
ML-DSA-87+ED448 + ML-KEM-1024+X448: 50 checks
ML-DSA-65+ECDSA-P384 + ML-KEM-768+ECDH-P384: 50 checks
ML-DSA-87+ECDSA-P521 + ML-KEM-1024+ECDH-P521: 50 checks
ML-DSA-65+ECDSA-BP384 + ML-KEM-768+ECDH-BP384: 50 checks
ML-DSA-87+ECDSA-BP512 + ML-KEM-1024+ECDH-BP512: 50 checks
SLH-DSA-SHAKE-128f + ML-KEM-768+X25519: 50 checks
SLH-DSA-SHAKE-128s + ML-KEM-768+X25519: 50 checks
SLH-DSA-SHAKE-256s + ML-KEM-1024+X448: 50 checks
skesk_v6: 4 checks
prefer_pqc: 5 checks
done
