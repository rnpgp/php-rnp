--TEST--
import of the version 6 ML-DSA-65 + Ed25519 sample key of draft-ietf-openpgp-pqc
--EXTENSIONS--
rnp
--SKIPIF--
<?php
$algs = json_decode(rnp_supported_features('public key algorithm'), true);
if (!in_array('ML-DSA-65+ED25519', $algs) || !in_array('ML-KEM-768+X25519', $algs)) {
    die("skip needs librnp with post-quantum cryptography\n");
}
--FILE--
<?php
require_once "pqckeys.inc";

$primary_fp = 'A3E2E14B6A493FF930FB27321F125E9A6880338BE9FB7DA3AE065EA65793242F';
$subkey_fp = '7DAE8FBCE23022607167AF72A002E774E0CA379A2D7AE072384E1E8FDE3265E4';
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

$ffi = rnp_ffi_create('GPG', 'GPG');

// public key
$imported = json_decode(rnp_import_keys($ffi, $pqc_sample_pk, RNP_LOAD_SAVE_PUBLIC_KEYS), true);
check(count($imported['keys']) === 2, 'public key import: two keys');
check($imported['keys'][0]['public'] === 'new' && $imported['keys'][0]['secret'] === 'none' &&
      strtolower($imported['keys'][0]['fingerprint']) === strtolower($primary_fp), 'public key import: primary key');

$info = rnp_key_get_info($ffi, $primary_fp);
check($info['alg'] === 'ML-DSA-65+ED25519' && $info['is_primary'] && !$info['is_sub'], 'public key import: primary key algorithm');
$uid = $info['uids'][0] ?? null;
check((is_array($uid) ? ($uid['data'] ?? null) : $uid) === 'PQC user (Test Key) <pqc-test-key@example.com>', 'public key import: userid');
check(!$info['have_secret'] && $info['have_public'], 'public key import: public part only');
check($info['subkeys'] === array($subkey_fp), 'public key import: one subkey');
$subkey = rnp_key_get_info($ffi, $subkey_fp);
check($subkey['alg'] === 'ML-KEM-768+X25519' && $subkey['is_sub'], 'public key import: subkey algorithm');

$packets = packets(rnp_key_export($ffi, $primary_fp, RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS));
check(count($packets) === 6, 'public key export: six packets');
check(packet_of($packets, 'Public Key')['version'] === 6, 'public key export: key version 6');
check(packet_of($packets, 'Public Key')['algorithm'] === 30, 'public key export: key algorithm code point');
check(packet_of($packets, 'Public Subkey')['version'] === 6, 'public key export: subkey version 6');
check(packet_of($packets, 'Public Subkey')['algorithm'] === 35, 'public key export: subkey algorithm code point');
$signatures = 0;
foreach ($packets as $packet) {
	if ($packet['header']['tag.str'] !== 'Signature') {
		continue;
	}
	$signatures++;
	check($packet['version'] === 6 && $packet['algorithm'] === 30, "public key export: signature $signatures");
}
check($signatures === 3, 'public key export: three self-signatures');

// the sample detached signature of the text "Testing\n"
$packet = packet_of(packets($pqc_sample_signature), 'Signature');
check($packet['version'] === 6 && $packet['algorithm'] === 30, 'sample signature: version and algorithm code point');
$verify = rnp_op_verify_detached($ffi, "Testing\n", $pqc_sample_signature);
check($verify['verification_status'] === 'Success', 'sample signature: verification');

// secret key
$imported = json_decode(rnp_import_keys($ffi, $pqc_sample_sk, RNP_LOAD_SAVE_SECRET_KEYS), true);
check(count($imported['keys']) === 2 && $imported['keys'][0]['secret'] === 'new' &&
      $imported['keys'][1]['secret'] === 'new', 'secret key import');
check(rnp_key_get_info($ffi, $primary_fp)['have_secret'], 'secret key import: secret part present');
check(rnp_key_get_info($ffi, $subkey_fp)['have_secret'], 'secret key import: subkey secret part present');

// the sample message is encrypted to the ML-KEM-768+X25519 subkey with a
// version 6 PKESK
$packet = packet_of(packets($pqc_sample_message), 'Public-Key Encrypted Session Key');
check($packet['version'] === 6 && $packet['algorithm'] === 35, 'sample message: PKESK version and algorithm code point');
check(rnp_decrypt($ffi, $pqc_sample_message) === "Testing\n", 'sample message: decryption');

// the imported secret key signs and encrypts
$signed = rnp_op_sign($ffi, $plaintext, array($primary_fp));
check($signed !== false, 'signing with the sample key');
$verify = rnp_op_verify($ffi, $signed);
check($verify['verification_status'] === 'Success' && count($verify['signatures']) === 1 &&
      $verify['signatures'][0]['signing_key'] === $primary_fp, 'signing with the sample key: verification');

$signature = rnp_op_sign_detached($ffi, $plaintext, array($primary_fp));
$verify = rnp_op_verify_detached($ffi, $plaintext, $signature);
check($verify['verification_status'] === 'Success', 'detached signature with the sample key');

// a version 6 PKESK to the sample key
$encrypted = rnp_op_encrypt($ffi, $plaintext, array($primary_fp), array('pkesk_v6' => true));
check($encrypted !== false, 'encryption to the sample key');
$packet = packet_of(packets($encrypted), 'Public-Key Encrypted Session Key');
check($packet['version'] === 6 && $packet['algorithm'] === 35, 'encryption to the sample key: PKESK');
check(rnp_decrypt($ffi, $encrypted) === $plaintext, 'decryption with the sample key');

// the exported key imports into another keyring, where it verifies and decrypts
$public = rnp_key_export($ffi, $primary_fp, RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS);
$secret = rnp_key_export($ffi, $primary_fp, RNP_KEY_EXPORT_SECRET | RNP_KEY_EXPORT_SUBKEYS);
$other = rnp_ffi_create('GPG', 'GPG');
check(rnp_import_keys($other, $public, RNP_LOAD_SAVE_PUBLIC_KEYS) !== false, 're-import of the exported public key');
check(rnp_import_keys($other, $secret, RNP_LOAD_SAVE_SECRET_KEYS) !== false, 're-import of the exported secret key');
check(rnp_key_get_info($other, $subkey_fp)['alg'] === 'ML-KEM-768+X25519', 're-import: subkey');
$verify = rnp_op_verify($other, $signed);
check($verify['verification_status'] === 'Success', 're-import: verification of the signature');
check(rnp_decrypt($other, $encrypted) === $plaintext, 're-import: decryption');
report('sample key');

rnp_ffi_destroy($other);
rnp_ffi_destroy($ffi);
echo "done\n";
?>
--EXPECT--
sample key: 34 checks
done
