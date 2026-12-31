<?php

/** @generate-class-entries */

function rnp_backend_string(): string
{
    return '';
}

function rnp_backend_version(): string
{
    return '';
}

function rnp_supported_features(string $type): string|false
{
    return false;
}

function rnp_version_string(): string
{
    return '';
}

function rnp_version_string_full(): string
{
    return '';
}

final class RnpFFI
{
}

function rnp_ffi_create(string $pub_format, string $sec_format): RnpFFI|false
{
    return false;
}

function rnp_ffi_destroy(RnpFFI $ffi): void
{
}

function rnp_load_keys(RnpFFI $ffi, string $format, string $input, int $flags): bool
{
    return false;
}

function rnp_load_keys_from_path(RnpFFI $ffi, string $format, string $input_path, int $flags): bool
{
    return false;
}

function rnp_save_keys(RnpFFI $ffi, string $format, string &$output, int $flags): bool
{
    return false;
}

function rnp_save_keys_to_path(RnpFFI $ffi, string $format, string $output_path, int $flags): bool
{
    return false;
}

function rnp_dump_packets(string $input, int $flags): string|false
{
    return false;
}

function rnp_dump_packets_to_json(string $input, int $flags): array|false
{
    return false;
}

function rnp_op_generate_key(
    RnpFFI $ffi,
    string $userid,
    string $key_alg,
    ?string $sub_alg = null,
    array $options = []
): string|false {
    return false;
}

function rnp_ffi_set_pass_provider(RnpFFI $ffi, callable $password_callback): bool
{
    return false;
}

function rnp_op_sign(RnpFFI $ffi, string $data, array $keys_fp, array $options = []): string|false
{
    return false;
}

function rnp_op_sign_cleartext(RnpFFI $ffi, string $data, array $keys_fp, array $options = []): string|false
{
    return false;
}

function rnp_op_sign_detached(RnpFFI $ffi, string $data, array $keys_fp, array $options = []): string|false
{
    return false;
}

function rnp_op_verify(RnpFFI $ffi, string $data, int $flags = 0, int $output_limit = 0): array|false
{
    return false;
}

function rnp_op_verify_detached(
    RnpFFI $ffi,
    string $data,
    string $signature,
    int $flags = 0,
    int $output_limit = 0
): array|false {
    return false;
}

function rnp_backup_archive_create(
    RnpFFI $ffi,
    array $keys_fp,
    string $signing_key_fp,
    string $encryption_key_fp,
    array $options = []
): string|false {
    return false;
}

function rnp_backup_archive_load(
    RnpFFI $ffi,
    string $input,
    string $decryption_key_fp,
    string $signing_key_public_fp
): bool {
    return false;
}

function rnp_entropy_encode_human_readable(RnpFFI $ffi, array $options = []): array|false
{
    return false;
}

function rnp_entropy_decode_human_readable(string $structured_form, array $options = []): string|false
{
    return false;
}

function rnp_entropy_encoding_validate(string $structured_form, array $options = []): bool
{
    return false;
}

function rnp_op_encrypt(RnpFFI $ffi, string $message, array $recipient_keys_fp, array $options = []): string|false
{
    return false;
}

function rnp_decrypt(RnpFFI $ffi, string $input): string|false
{
    return false;
}

function rnp_locate_key(RnpFFI $ffi, string $identifier_type, string $identifier): string|false
{
    return false;
}

function rnp_list_keys(RnpFFI $ffi, string $identifier_type): array|false
{
    return false;
}

function rnp_key_get_info(RnpFFI $ffi, string $key_fp): array|false
{
    return false;
}

function rnp_key_export(RnpFFI $ffi, string $key_fp, int $flags): string|false
{
    return false;
}

function rnp_key_export_autocrypt(RnpFFI $ffi, string $key_fp, string $subkey_fp, string $uid, int $flags): string|false
{
    return false;
}

function rnp_import_keys(RnpFFI $ffi, string $input, int $flags): string|false
{
    return false;
}

function rnp_key_remove(RnpFFI $ffi, string $key_fp, int $flags): bool
{
    return false;
}

function rnp_key_revoke(RnpFFI $ffi, string $key_fp, int $flags, array $options = []): bool
{
    return false;
}

function rnp_key_export_revocation(RnpFFI $ffi, string $key_fp, int $flags, array $options = []): string|false
{
    return false;
}

function rnp_import_signatures(RnpFFI $ffi, string $input, int $flags): string|false
{
    return false;
}

function rnp_key_get_signatures(RnpFFI $ffi, string $key_fp): array|false
{
    return false;
}

function rnp_uid_get_signatures(RnpFFI $ffi, string $key_fp, string $uid): array|false
{
    return false;
}

final class RnpKeySignature
{
}

function rnp_key_certification_create(
    RnpFFI $ffi,
    string $signer_fp,
    string $target_key_fp,
    string $uid,
    ?string $type = null,
    array $options = []
): RnpKeySignature|false {
    return false;
}

function rnp_key_direct_signature_create(
    RnpFFI $ffi,
    string $signer_fp,
    ?string $target_key_fp = null,
    array $options = []
): RnpKeySignature|false {
    return false;
}

function rnp_key_revocation_signature_create(
    RnpFFI $ffi,
    string $signer_fp,
    ?string $target_key_fp = null,
    array $options = []
): RnpKeySignature|false {
    return false;
}

function rnp_key_signature_sign(RnpKeySignature $sig): bool
{
    return false;
}

function rnp_key_remove_signatures(RnpFFI $ffi, string $key_fp, int $flags): bool
{
    return false;
}

function rnp_add_security_rule(
    RnpFFI $ffi,
    string $type,
    string $name,
    int $flags,
    int $from,
    int $level
): bool {
    return false;
}

function rnp_get_security_rule(
    RnpFFI $ffi,
    string $type,
    string $name,
    int $time,
    int $flags = 0
): array|false {
    return false;
}

function rnp_remove_security_rule(
    RnpFFI $ffi,
    ?string $type,
    ?string $name,
    int $level,
    int $flags,
    int $from
): int|false {
    return false;
}

function rnp_get_security_rule_count(RnpFFI $ffi): int|false
{
    return false;
}

function rnp_get_security_rule_at(RnpFFI $ffi, int $index): array|false
{
    return false;
}

function rnp_is_fips_mode_enabled(RnpFFI $ffi): ?bool
{
    return null;
}

function rnp_set_timestamp(RnpFFI $ffi, int $timestamp): bool
{
    return false;
}

function rnp_request_password(RnpFFI $ffi, ?string $key_fp, string $context): string|false
{
    return false;
}

function rnp_key_protect(RnpFFI $ffi, string $key_fp, string $password, array $options = []): bool
{
    return false;
}

function rnp_key_unprotect(RnpFFI $ffi, string $key_fp, ?string $password = null): bool
{
    return false;
}

function rnp_key_lock(RnpFFI $ffi, string $key_fp): bool
{
    return false;
}

function rnp_key_unlock(RnpFFI $ffi, string $key_fp, ?string $password = null): bool
{
    return false;
}

function rnp_key_set_expiration(RnpFFI $ffi, string $key_fp, int $expiration): bool
{
    return false;
}

function rnp_key_add_uid(RnpFFI $ffi, string $key_fp, string $uid, array $options = []): bool
{
    return false;
}

function rnp_uid_get_info(RnpFFI $ffi, string $key_fp, string $uid): array|false
{
    return false;
}

function rnp_uid_remove(RnpFFI $ffi, string $key_fp, string $uid): bool
{
    return false;
}

function rnp_enarmor(string $data, ?string $type = null): string|false
{
    return false;
}

function rnp_dearmor(string $data): string|false
{
    return false;
}

function rnp_key_to_json(RnpFFI $ffi, string $key_fp, int $flags = 0): array|false
{
    return false;
}

function rnp_key_packets_to_json(RnpFFI $ffi, string $key_fp, bool $secret = false, int $flags = 0): array|false
{
    return false;
}

function rnp_calculate_iterations(string $hash, int $msec): int|false
{
    return false;
}
