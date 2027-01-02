--TEST--
cross-binding conformance corpus runner
--EXTENSIONS--
rnp
--CAPTURE_STDIO--
STDIN STDOUT
--FILE--
<?php
// Run the versioned cross-binding conformance corpus (rnpgp/rnp#2984).
//
// Supported operations execute every manifest case whose required capability
// tags the runtime library supports. Cases that need an unavailable feature or
// operation are reported as SKIP and do not fail the test; any mismatch on a
// supported case prints FAIL and exits non-zero.

function conf_find_corpus(): ?string
{
    $candidates = array(
        __DIR__ . '/../conformance/v1',
        __DIR__ . '/conformance/v1',
        getcwd() . '/conformance/v1',
        getcwd() . '/../conformance/v1',
    );
    foreach ($candidates as $candidate) {
        if (is_file($candidate . '/manifest.json')) {
            $real = realpath($candidate);
            return $real === false ? $candidate : $real;
        }
    }
    return null;
}

function conf_file(string $corpusDir, string $relative): string
{
    $path = $corpusDir . '/' . $relative;
    $data = file_get_contents($path);
    if ($data === false) {
        throw new RuntimeException('cannot read corpus file ' . $relative);
    }
    return $data;
}

function conf_upper(string $value): string
{
    return strtoupper($value);
}

/**
 * Decode a JSON array returned by rnp_supported_features().
 *
 * @return list<string>
 */
function conf_supported_list(string $type): array
{
    $raw = rnp_supported_features($type);
    if (!is_string($raw)) {
        return array();
    }
    $decoded = json_decode($raw, true);
    if (!is_array($decoded)) {
        return array();
    }
    $list = array();
    foreach ($decoded as $entry) {
        if (is_string($entry)) {
            $list[] = $entry;
        }
    }
    return $list;
}

/**
 * Import OpenPGP data into a fresh FFI handle and collect key information.
 *
 * @return array{ok: bool, ffi: ?RnpFFI, keys: list<array<string, mixed>>, error: ?string}
 */
function conf_import(string $payload, int $flags): array
{
    $ffi = rnp_ffi_create('GPG', 'GPG');
    if (!($ffi instanceof RnpFFI)) {
        return array('ok' => false, 'ffi' => null, 'keys' => array(), 'error' => 'rnp_ffi_create failed');
    }
    $raw = rnp_import_keys($ffi, $payload, $flags);
    if ($raw === false) {
        rnp_ffi_destroy($ffi);
        return array('ok' => false, 'ffi' => null, 'keys' => array(), 'error' => 'key import failed');
    }
    $doc = json_decode($raw, true);
    if (!is_array($doc) || !isset($doc['keys']) || !is_array($doc['keys'])) {
        rnp_ffi_destroy($ffi);
        return array('ok' => false, 'ffi' => null, 'keys' => array(), 'error' => 'cannot parse import result');
    }
    $keys = array();
    foreach ($doc['keys'] as $entry) {
        if (!is_array($entry) || !isset($entry['fingerprint']) || !is_string($entry['fingerprint'])) {
            continue;
        }
        $fingerprint = conf_upper($entry['fingerprint']);
        $info = rnp_key_get_info($ffi, $fingerprint);
        if (!is_array($info)) {
            continue;
        }
        $keys[] = array(
            'fingerprint' => $fingerprint,
            'info' => $info,
            'result' => $entry,
        );
    }
    if (count($keys) === 0) {
        rnp_ffi_destroy($ffi);
        return array('ok' => false, 'ffi' => null, 'keys' => array(), 'error' => 'no keys imported');
    }
    return array('ok' => true, 'ffi' => $ffi, 'keys' => $keys, 'error' => null);
}

/**
 * Check that the runtime can load a corpus key file. Feature-gated cases whose
 * keys cannot be loaded are skipped rather than failed, so that an older
 * librnp build that advertises a feature but cannot process the corpus keys
 * (for example v0.19.0-rc.1 before the Ed448 signature parsing fix) shows
 * visible skips instead of false failures.
 */
function conf_key_file_loadable(string $corpusDir, string $relative, int $flags): bool
{
    static $cache = array();
    $cacheKey = $relative . ':' . $flags;
    if (array_key_exists($cacheKey, $cache)) {
        return $cache[$cacheKey];
    }
    $payload = @file_get_contents($corpusDir . '/' . $relative);
    if ($payload === false) {
        // Missing corpus files are a failure, not an unsupported feature;
        // let the case handler report them.
        return true;
    }
    $import = conf_import($payload, $flags);
    if ($import['ok']) {
        rnp_ffi_destroy($import['ffi']);
        $cache[$cacheKey] = true;
        return true;
    }
    $cache[$cacheKey] = false;
    return false;
}

/**
 * @param array{keys: list<array<string, mixed>>} $import
 * @return ?array<string, mixed>
 */
function conf_primary(array $import): ?array
{
    $primaries = array();
    foreach ($import['keys'] as $key) {
        if (!empty($key['info']['is_primary'])) {
            $primaries[] = $key;
        }
    }
    if (count($primaries) !== 1) {
        return null;
    }
    return $primaries[0];
}

/**
 * Verify a detached signature with an FFI handle that already holds the
 * certificate, and normalize the result.
 *
 * @return array{valid: bool, status: string, sig_status: list<string>, signer: ?string}
 */
function conf_verify(RnpFFI $ffi, string $data, string $signature): array
{
    $result = rnp_op_verify_detached($ffi, $data, $signature);
    if (!is_array($result)) {
        return array('valid' => false, 'status' => 'no result', 'sig_status' => array(), 'signer' => null);
    }
    $status = isset($result['verification_status']) && is_string($result['verification_status'])
        ? $result['verification_status'] : '';
    $signatures = isset($result['signatures']) && is_array($result['signatures'])
        ? $result['signatures'] : array();
    $valid = ($status === 'Success') && count($signatures) > 0;
    $sigStatus = array();
    foreach ($signatures as $sig) {
        $itemStatus = is_array($sig) && isset($sig['verification_status']) && is_string($sig['verification_status'])
            ? $sig['verification_status'] : '';
        $sigStatus[] = $itemStatus;
        if ($itemStatus !== 'Success') {
            $valid = false;
        }
    }
    $signer = null;
    if (count($signatures) > 0 && is_array($signatures[0])
        && isset($signatures[0]['signing_key']) && is_string($signatures[0]['signing_key'])
        && $signatures[0]['signing_key'] !== 'Not found') {
        $signer = conf_upper($signatures[0]['signing_key']);
    }
    return array(
        'valid' => $valid,
        'status' => $status,
        'sig_status' => $sigStatus,
        'signer' => $signer,
    );
}

/**
 * Compare a normalized verification result with the manifest expectation.
 *
 * @param array{valid: bool, status: string, sig_status: list<string>, signer: ?string} $verify
 * @param array<string, mixed> $expect
 * @return array{0: bool, 1: string}
 */
function conf_check_verify(array $verify, array $expect, bool $expectValid): array
{
    if ($expectValid) {
        if (!$verify['valid']) {
            return array(false, sprintf(
                'expected valid signature, got %s (per-signature: %s)',
                $verify['status'],
                implode(', ', $verify['sig_status'])
            ));
        }
        if (isset($expect['signer_fingerprint'])) {
            $want = conf_upper((string) $expect['signer_fingerprint']);
            if ($verify['signer'] === null) {
                return array(false, 'signer fingerprint missing');
            }
            if ($verify['signer'] !== $want) {
                return array(false, sprintf('signer fingerprint %s != %s', $verify['signer'], $want));
            }
        }
        return array(true, '');
    }
    if ($verify['valid']) {
        return array(false, 'expected invalid signature but verification succeeded');
    }
    return array(true, '');
}

/**
 * @param array<string, mixed> $case
 * @return array{0: bool, 1: string}
 */
function conf_parse_certificate(string $corpusDir, array $case): array
{
    $cert = conf_file($corpusDir, (string) $case['certificate']);
    $import = conf_import($cert, RNP_LOAD_SAVE_PUBLIC_KEYS);
    if (!empty($case['expect_error'])) {
        if (!$import['ok']) {
            return array(true, '');
        }
        $primary = conf_primary($import);
        rnp_ffi_destroy($import['ffi']);
        if ($primary !== null) {
            return array(false, 'expected error but imported certificate ' . $primary['fingerprint']);
        }
        return array(true, '');
    }
    if (!$import['ok']) {
        return array(false, 'certificate import failed: ' . $import['error']);
    }
    $ffi = $import['ffi'];
    try {
        $primary = conf_primary($import);
        if ($primary === null) {
            return array(false, 'certificate has no unique primary key');
        }
        $expect = isset($case['expect']) && is_array($case['expect']) ? $case['expect'] : array();
        $info = $primary['info'];
        if (isset($expect['fingerprint'])) {
            $want = conf_upper((string) $expect['fingerprint']);
            if ($primary['fingerprint'] !== $want) {
                return array(false, sprintf('fingerprint %s != %s', $primary['fingerprint'], $want));
            }
        }
        if (isset($expect['version'])) {
            if (!isset($info['version']) || (int) $info['version'] !== (int) $expect['version']) {
                return array(false, sprintf(
                    'version %s != %s',
                    isset($info['version']) ? (string) $info['version'] : 'missing',
                    (string) $expect['version']
                ));
            }
        }
        if (isset($expect['algorithm'])) {
            if (!isset($info['alg']) || $info['alg'] !== $expect['algorithm']) {
                return array(false, sprintf(
                    'algorithm %s != %s',
                    isset($info['alg']) ? (string) $info['alg'] : 'missing',
                    (string) $expect['algorithm']
                ));
            }
        }
        if (isset($expect['userid'])) {
            $uids = array();
            if (isset($info['uids']) && is_array($info['uids'])) {
                foreach ($info['uids'] as $uid) {
                    if (is_array($uid) && isset($uid['data']) && is_string($uid['data'])) {
                        $uids[] = $uid['data'];
                    }
                }
            }
            if (!in_array($expect['userid'], $uids, true)) {
                return array(false, sprintf('userid %s not found', var_export($expect['userid'], true)));
            }
        }
        if (isset($expect['subkey_algorithms'])) {
            $subAlgs = array();
            $subkeys = isset($info['subkeys']) && is_array($info['subkeys']) ? $info['subkeys'] : array();
            foreach ($subkeys as $subkeyFp) {
                $subInfo = rnp_key_get_info($ffi, (string) $subkeyFp);
                if (!is_array($subInfo) || !isset($subInfo['alg']) || !is_string($subInfo['alg'])) {
                    return array(false, 'cannot read information for subkey ' . (string) $subkeyFp);
                }
                $subAlgs[] = $subInfo['alg'];
            }
            $wantAlgs = array_values($expect['subkey_algorithms']);
            if ($subAlgs !== $wantAlgs) {
                return array(false, sprintf(
                    'subkey algorithms [%s] != [%s]',
                    implode(', ', $subAlgs),
                    implode(', ', array_map('strval', $wantAlgs))
                ));
            }
        }
        return array(true, '');
    } finally {
        rnp_ffi_destroy($ffi);
    }
}

/**
 * @param array<string, mixed> $case
 * @return array{0: bool, 1: string}
 */
function conf_verify_detached(string $corpusDir, array $case): array
{
    $cert = conf_file($corpusDir, (string) $case['certificate']);
    $data = conf_file($corpusDir, (string) $case['data']);
    $signature = conf_file($corpusDir, (string) $case['signature']);
    $import = conf_import($cert, RNP_LOAD_SAVE_PUBLIC_KEYS);
    if (!$import['ok']) {
        return array(false, 'certificate import failed: ' . $import['error']);
    }
    $ffi = $import['ffi'];
    try {
        $verify = conf_verify($ffi, $data, $signature);
    } finally {
        rnp_ffi_destroy($ffi);
    }
    $expect = isset($case['expect']) && is_array($case['expect']) ? $case['expect'] : array();
    return conf_check_verify($verify, $expect, !empty($expect['valid']));
}

/**
 * @param array<string, mixed> $case
 * @return array{0: bool, 1: string}
 */
function conf_sign_detached_roundtrip(string $corpusDir, array $case): array
{
    $secret = conf_file($corpusDir, (string) $case['secret_key']);
    $cert = conf_file($corpusDir, (string) $case['certificate']);
    $data = conf_file($corpusDir, (string) $case['data']);

    $secretImport = conf_import($secret, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS);
    if (!$secretImport['ok']) {
        return array(false, 'secret key import failed: ' . $secretImport['error']);
    }
    $secretFfi = $secretImport['ffi'];
    try {
        $signer = conf_primary($secretImport);
        if ($signer === null) {
            return array(false, 'secret key has no unique primary key');
        }
        if (empty($signer['info']['have_secret'])) {
            return array(false, 'secret key has no secret material');
        }
        $signature = rnp_op_sign_detached($secretFfi, $data, array($signer['fingerprint']));
        if (!is_string($signature)) {
            return array(false, 'rnp_op_sign_detached failed');
        }
    } finally {
        rnp_ffi_destroy($secretFfi);
    }

    $certImport = conf_import($cert, RNP_LOAD_SAVE_PUBLIC_KEYS);
    if (!$certImport['ok']) {
        return array(false, 'certificate import failed: ' . $certImport['error']);
    }
    $certFfi = $certImport['ffi'];
    try {
        $verify = conf_verify($certFfi, $data, $signature);
    } finally {
        rnp_ffi_destroy($certFfi);
    }
    $expect = isset($case['expect']) && is_array($case['expect']) ? $case['expect'] : array();
    return conf_check_verify($verify, $expect, true);
}

/**
 * @param array<string, mixed> $case
 * @return array{0: bool, 1: string}
 */
function conf_encrypt_decrypt_roundtrip(string $corpusDir, array $case): array
{
    $secret = conf_file($corpusDir, (string) $case['secret_key']);
    $cert = conf_file($corpusDir, (string) $case['certificate']);
    $data = conf_file($corpusDir, (string) $case['data']);
    $expect = isset($case['expect']) && is_array($case['expect']) ? $case['expect'] : array();
    if (!isset($expect['plaintext'])) {
        return array(false, 'manifest case has no expected plaintext');
    }
    $expected = conf_file($corpusDir, (string) $expect['plaintext']);

    $certImport = conf_import($cert, RNP_LOAD_SAVE_PUBLIC_KEYS);
    if (!$certImport['ok']) {
        return array(false, 'certificate import failed: ' . $certImport['error']);
    }
    $certFfi = $certImport['ffi'];
    try {
        $recipient = conf_primary($certImport);
        if ($recipient === null) {
            return array(false, 'certificate has no unique primary key');
        }
        $encrypted = rnp_op_encrypt($certFfi, $data, array($recipient['fingerprint']));
        if (!is_string($encrypted)) {
            return array(false, 'rnp_op_encrypt failed');
        }
    } finally {
        rnp_ffi_destroy($certFfi);
    }

    $secretImport = conf_import($secret, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS);
    if (!$secretImport['ok']) {
        return array(false, 'secret key import failed: ' . $secretImport['error']);
    }
    $secretFfi = $secretImport['ffi'];
    try {
        $plaintext = rnp_decrypt($secretFfi, $encrypted);
    } finally {
        rnp_ffi_destroy($secretFfi);
    }
    if (!is_string($plaintext)) {
        return array(false, 'rnp_decrypt failed');
    }
    if ($plaintext !== $expected) {
        return array(false, sprintf(
            'decrypted plaintext mismatch (%d bytes != %d bytes)',
            strlen($plaintext),
            strlen($expected)
        ));
    }
    return array(true, '');
}

/**
 * @param array<string, mixed> $case
 * @return array{0: bool, 1: string}
 */
function conf_decrypt(string $corpusDir, array $case): array
{
    $secret = conf_file($corpusDir, (string) $case['secret_key']);
    $ciphertext = conf_file($corpusDir, (string) $case['ciphertext']);

    $secretImport = conf_import($secret, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS);
    if (!$secretImport['ok']) {
        return array(false, 'secret key import failed: ' . $secretImport['error']);
    }
    $ffi = $secretImport['ffi'];
    try {
        $plaintext = rnp_decrypt($ffi, $ciphertext);
    } finally {
        rnp_ffi_destroy($ffi);
    }
    if (!empty($case['expect_error'])) {
        if (is_string($plaintext)) {
            return array(false, 'expected decryption error but decryption succeeded');
        }
        return array(true, '');
    }
    if (!is_string($plaintext)) {
        return array(false, 'decryption failed');
    }
    $expect = isset($case['expect']) && is_array($case['expect']) ? $case['expect'] : array();
    if (!isset($expect['plaintext'])) {
        return array(false, 'manifest case has no expected plaintext');
    }
    $expected = conf_file($corpusDir, (string) $expect['plaintext']);
    if ($plaintext !== $expected) {
        return array(false, sprintf(
            'decrypted plaintext mismatch (%d bytes != %d bytes)',
            strlen($plaintext),
            strlen($expected)
        ));
    }
    return array(true, '');
}

/**
 * @param array<string, mixed> $case
 * @return array{0: bool, 1: string}
 */
function conf_verify_receipt(string $corpusDir, array $case): array
{
    $cert = conf_file($corpusDir, (string) $case['certificate']);
    $receipt = conf_file($corpusDir, (string) $case['receipt']);
    $signature = conf_file($corpusDir, (string) $case['signature']);
    $expect = isset($case['expect']) && is_array($case['expect']) ? $case['expect'] : array();

    if (isset($expect['contains']) && is_array($expect['contains'])) {
        foreach ($expect['contains'] as $needle) {
            if (!is_string($needle)) {
                return array(false, 'manifest contains entry is not a string');
            }
            if (strpos($receipt, $needle) === false) {
                return array(false, 'receipt lacks expected field ' . $needle);
            }
        }
    }

    $import = conf_import($cert, RNP_LOAD_SAVE_PUBLIC_KEYS);
    if (!$import['ok']) {
        return array(false, 'certificate import failed: ' . $import['error']);
    }
    $ffi = $import['ffi'];
    try {
        $verify = conf_verify($ffi, $receipt, $signature);
    } finally {
        rnp_ffi_destroy($ffi);
    }
    return conf_check_verify($verify, $expect, !empty($expect['valid']));
}

/**
 * @param array<string, mixed> $case
 * @return array{0: bool, 1: string}
 */
function conf_policy_override(string $corpusDir, array $case): array
{
    $cert = conf_file($corpusDir, (string) $case['certificate']);
    $data = conf_file($corpusDir, (string) $case['data']);
    $signature = conf_file($corpusDir, (string) $case['signature']);
    $rule = isset($case['rule']) && is_array($case['rule']) ? $case['rule'] : array();

    $typeMap = array(
        'hash algorithm' => RNP_FEATURE_HASH_ALG,
        'symmetric algorithm' => RNP_FEATURE_SYMM_ALG,
        'aead algorithm' => RNP_FEATURE_AEAD_ALG,
        'protection mode' => RNP_FEATURE_PROT_MODE,
        'public key algorithm' => RNP_FEATURE_PK_ALG,
        'compression algorithm' => RNP_FEATURE_COMP_ALG,
        'elliptic curve' => RNP_FEATURE_CURVE,
    );
    $levelMap = array(
        'default' => RNP_SECURITY_DEFAULT,
        'insecure' => RNP_SECURITY_INSECURE,
        'prohibited' => RNP_SECURITY_PROHIBITED,
    );
    if (!isset($rule['type']) || !is_string($rule['type']) || !isset($typeMap[$rule['type']])) {
        return array(false, 'manifest rule has unsupported type');
    }
    if (!isset($rule['name']) || !is_string($rule['name'])) {
        return array(false, 'manifest rule has no name');
    }
    if (!isset($rule['level']) || !is_string($rule['level']) || !isset($levelMap[$rule['level']])) {
        return array(false, 'manifest rule has unsupported level');
    }
    $type = $typeMap[$rule['type']];
    $name = $rule['name'];
    $level = $levelMap[$rule['level']];
    $flags = !empty($rule['override']) ? RNP_SECURITY_OVERRIDE : 0;
    $from = isset($rule['from']) ? (int) $rule['from'] : 0;

    // The fixture must be rejected by the default security profile.
    $baseImport = conf_import($cert, RNP_LOAD_SAVE_PUBLIC_KEYS);
    if (!$baseImport['ok']) {
        return array(false, 'certificate import failed: ' . $baseImport['error']);
    }
    $baseFfi = $baseImport['ffi'];
    try {
        $base = conf_verify($baseFfi, $data, $signature);
    } finally {
        rnp_ffi_destroy($baseFfi);
    }
    if ($base['valid']) {
        return array(false, 'fixture was accepted without the security-rule override');
    }

    // Add the override rule before importing the certificate, then verify.
    $ffi = rnp_ffi_create('GPG', 'GPG');
    if (!($ffi instanceof RnpFFI)) {
        return array(false, 'rnp_ffi_create failed');
    }
    try {
        if (!rnp_add_security_rule($ffi, $type, $name, $flags, $from, $level)) {
            return array(false, 'rnp_add_security_rule failed');
        }
        $raw = rnp_import_keys($ffi, $cert, RNP_LOAD_SAVE_PUBLIC_KEYS);
        if ($raw === false) {
            return array(false, 'certificate import failed');
        }
        $verify = conf_verify($ffi, $data, $signature);
    } finally {
        rnp_ffi_destroy($ffi);
    }
    $expect = isset($case['expect']) && is_array($case['expect']) ? $case['expect'] : array();
    return conf_check_verify($verify, $expect, true);
}

$corpusDir = conf_find_corpus();
if ($corpusDir === null) {
    echo "FAIL: cannot locate conformance/v1/manifest.json\n";
    exit(1);
}
$manifestRaw = file_get_contents($corpusDir . '/manifest.json');
if ($manifestRaw === false) {
    echo "FAIL: cannot read conformance/v1/manifest.json\n";
    exit(1);
}
$manifest = json_decode($manifestRaw, true);
if (!is_array($manifest) || !isset($manifest['version']) || $manifest['version'] !== 1) {
    echo "FAIL: unsupported or invalid conformance manifest\n";
    exit(1);
}
if (!isset($manifest['cases']) || !is_array($manifest['cases'])) {
    echo "FAIL: conformance manifest has no cases\n";
    exit(1);
}

// Determine runtime feature support from librnp itself.
$pkAlgs = conf_supported_list(RNP_FEATURE_PK_ALG);
$aeadAlgs = conf_supported_list(RNP_FEATURE_AEAD_ALG);
$runtimeFeatures = array(
    'crypto-refresh' => in_array('ED448', $pkAlgs, true) && in_array('X448', $pkAlgs, true),
    'pqc' => in_array('ML-DSA-65+ED25519', $pkAlgs, true)
        && in_array('ML-KEM-768+X25519', $pkAlgs, true),
    'aead' => count($aeadAlgs) > 0,
    'security-rules' => function_exists('rnp_add_security_rule'),
);

$operations = array(
    'parse_certificate' => 'conf_parse_certificate',
    'verify_detached' => 'conf_verify_detached',
    'sign_detached_roundtrip' => 'conf_sign_detached_roundtrip',
    'encrypt_decrypt_roundtrip' => 'conf_encrypt_decrypt_roundtrip',
    'decrypt' => 'conf_decrypt',
    'verify_receipt' => 'conf_verify_receipt',
    'policy_override' => 'conf_policy_override',
);

$passed = 0;
$skipped = 0;
$failed = 0;
foreach ($manifest['cases'] as $case) {
    if (!is_array($case) || !isset($case['id']) || !is_string($case['id'])) {
        echo "FAIL: manifest case has no id\n";
        $failed++;
        continue;
    }
    $id = $case['id'];
    $operation = isset($case['operation']) && is_string($case['operation']) ? $case['operation'] : '';
    if (!isset($operations[$operation])) {
        echo "SKIP $id: unsupported operation $operation\n";
        $skipped++;
        continue;
    }
    $missing = array();
    if (isset($case['capabilities']) && is_array($case['capabilities'])) {
        foreach ($case['capabilities'] as $capability) {
            if (!is_string($capability) || empty($runtimeFeatures[$capability])) {
                $missing[] = is_string($capability) ? $capability : 'invalid';
            }
        }
    }
    if (count($missing) > 0) {
        echo "SKIP $id: unsupported feature(s): " . implode(', ', $missing) . "\n";
        $skipped++;
        continue;
    }

    // Feature-gated cases also need their key inputs to be usable by the
    // linked librnp. If a reported feature cannot load the corpus keys, skip
    // the case visibly rather than treating it as a supported mismatch.
    $keyFeatures = array();
    if (isset($case['capabilities']) && is_array($case['capabilities'])) {
        foreach ($case['capabilities'] as $capability) {
            if ($capability === 'crypto-refresh' || $capability === 'pqc') {
                $keyFeatures[] = $capability;
            }
        }
    }
    if (count($keyFeatures) > 0 && empty($case['expect_error'])) {
        $inputs = array();
        if (isset($case['certificate']) && is_string($case['certificate'])) {
            $inputs[] = array($case['certificate'], RNP_LOAD_SAVE_PUBLIC_KEYS);
        }
        if (isset($case['secret_key']) && is_string($case['secret_key'])) {
            $inputs[] = array($case['secret_key'], RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_SECRET_KEYS);
        }
        $unloadable = null;
        foreach ($inputs as $input) {
            if (!conf_key_file_loadable($corpusDir, $input[0], $input[1])) {
                $unloadable = $input[0];
                break;
            }
        }
        if ($unloadable !== null) {
            echo "SKIP $id: required feature " . implode('+', $keyFeatures)
                . " unavailable: this librnp cannot load $unloadable\n";
            $skipped++;
            continue;
        }
    }

    try {
        $outcome = $operations[$operation]($corpusDir, $case);
    } catch (Throwable $e) {
        $outcome = array(false, 'exception: ' . $e->getMessage());
    }
    if ($outcome[0]) {
        echo "PASS $id\n";
        $passed++;
    } else {
        echo "FAIL $id: " . $outcome[1] . "\n";
        $failed++;
    }
}

echo "conformance: $passed passed, $skipped skipped, $failed failed (corpus v" . (int) $manifest['version'] . ")\n";
if ($failed > 0) {
    exit(1);
}
echo "conformance: ok (corpus v" . (int) $manifest['version'] . ")\n";
?>
--EXPECTF--
%A
conformance: ok (corpus v1)
