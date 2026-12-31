--TEST--
backup archive create and load
--EXTENSIONS--
rnp
--SKIPIF--
<?php
try {
    $ffi = rnp_ffi_create('GPG', 'GPG');
    rnp_backup_archive_create($ffi, array(), '', '');
    rnp_ffi_destroy($ffi);
} catch (Throwable $e) {
    if (str_contains($e->getMessage(), 'needs a librnp build')) {
        die("skip needs librnp 0.19.0 with backup archives\n");
    }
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

// allow RSA encryption so the generated RSA subkeys are usable as recipients
rnp_add_security_rule($ffi, RNP_FEATURE_PK_ALG, 'RSA', RNP_SECURITY_OVERRIDE, 0, RNP_SECURITY_DEFAULT);

// the primary of a generated pair signs, its subkey encrypts
$backup_key = rnp_op_generate_key($ffi, 'backed-up <bu@example.com>', 'RSA', 'RSA', array('bits' => 2048));
$envelope = rnp_op_generate_key($ffi, 'envelope <env@example.com>', 'RSA', 'RSA', array('bits' => 2048));
$envelope_info = rnp_key_get_info($ffi, $envelope);
$envelope_sub = $envelope_info['subkeys'][0];

$archive = rnp_backup_archive_create($ffi, array($backup_key), $envelope, $envelope_sub);
check(is_string($archive) && strlen($archive) > 0, 'create: archive string');
check(!str_starts_with($archive, '-----BEGIN PGP MESSAGE-----'), 'create: binary by default');

$archive2 = rnp_backup_archive_create($ffi, array($backup_key), $envelope, $envelope_sub,
                                      array('hash' => 'SHA512', 'cipher' => 'AES256', 'aead' => 'OCB'));
check(is_string($archive2) && strlen($archive2) > 0, 'create: explicit parameters');

$other = rnp_ffi_create('GPG', 'GPG');
// the envelope keys of the loader: the secret encryption key and the public signing key
$imported = json_decode(rnp_import_keys($other, rnp_key_export($ffi, $envelope,
    RNP_KEY_EXPORT_SECRET | RNP_KEY_EXPORT_SUBKEYS), RNP_LOAD_SAVE_SECRET_KEYS), true);
check(count($imported['keys']) === 2, 'load: envelope secret key import');
$imported = json_decode(rnp_import_keys($other, rnp_key_export($ffi, $envelope,
    RNP_KEY_EXPORT_PUBLIC | RNP_KEY_EXPORT_SUBKEYS), RNP_LOAD_SAVE_PUBLIC_KEYS), true);
check(count($imported['keys']) === 2, 'load: envelope public key import');
check(rnp_key_get_info($other, $envelope_sub)['have_secret'], 'load: decryption key has the secret part');

check(rnp_backup_archive_load($other, $archive, $envelope_sub, $envelope), 'load: archive');
$recovered = rnp_key_get_info($other, $backup_key);
check($recovered['have_secret'] && $recovered['is_primary'], 'load: recovered the backed-up key');
check(rnp_backup_archive_load($other, $archive2, $envelope_sub, $envelope), 'load: archive with explicit parameters');

// the recovered key signs, and the signature verifies
$message = rnp_op_sign($other, 'backup data', array($backup_key));
$verify = rnp_op_verify($other, $message);
check(count($verify['signatures']) === 1 && $verify['signatures'][0]['verification_status'] === 'Success',
      'load: recovered key signs');

// an archive signed with another key is rejected and imports nothing
$other_signer = rnp_op_generate_key($ffi, 'other <other@example.com>', 'RSA');
$archive3 = rnp_backup_archive_create($ffi, array($backup_key), $other_signer, $envelope_sub);
check(is_string($archive3), 'create: archive with another signer');
check(!rnp_backup_archive_load($other, $archive3, $envelope_sub, $other_signer), 'load: wrong signer rejected');
check(rnp_key_get_info($other, $other_signer) === false, 'load: wrong signer key not imported');

// a missing key is reported
check(rnp_backup_archive_create($ffi, array('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'), $envelope, $envelope_sub) === false,
      'create: missing backup key');

report('backup archive');
rnp_ffi_destroy($other);
rnp_ffi_destroy($ffi);
echo "done\n";
?>
--EXPECT--
backup archive: 14 checks
done
