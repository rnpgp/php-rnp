--TEST--
GCM AEAD encryption
--EXTENSIONS--
rnp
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
$encrypted = rnp_op_encrypt($ffi, 'secret data', array(),
                            array('password' => 'test123', 'aead' => 'GCM'));
check(is_string($encrypted), 'encrypt: GCM message');

// AEAD algorithm 3 is GCM: a version 5 SKESK and an AEAD Encrypted Data packet
$packets = rnp_dump_packets_to_json($encrypted, 0);
check($packets[0]['header']['tag.str'] === 'Symmetric-Key Encrypted Session Key', 'packets: SKESK');
check($packets[0]['version'] === 5, 'packets: SKESK version 5');
check($packets[0]['aead algorithm'] === 3, 'packets: SKESK AEAD algorithm 3');
check($packets[1]['header']['tag.str'] === 'AEAD Encrypted Data Packet', 'packets: AEAD data packet');
check($packets[1]['aead algorithm'] === 3, 'packets: data packet AEAD algorithm 3');

rnp_ffi_set_pass_provider($ffi, function (string $key_fp, string $pgp_context, string &$password) {
    $password = 'test123';
    return true;
});
check(rnp_decrypt($ffi, $encrypted) === 'secret data', 'decrypt: round trip');

report('GCM');
rnp_ffi_destroy($ffi);
echo "done\n";
?>
--EXPECT--
GCM: 7 checks
done
