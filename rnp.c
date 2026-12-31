/*-
 * Copyright (c) 2017-2022, Ribose Inc.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR
 * CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/* rnp extension for PHP */

#ifdef HAVE_CONFIG_H
# include "config.h"
#endif

#include "php.h"
#include "ext/standard/info.h"
#include "ext/json/php_json.h"
#include "php_rnp.h"
#include "rnp_arginfo.h"
#include <rnp/rnp.h>
#include <rnp/rnp_err.h>
#include <string.h>

#ifdef PHP_WIN32
# include <windows.h>
#else
# include <dlfcn.h>
#endif

/* Security-rule action flags added in librnp 0.19.0; define them locally so
 * the extension still builds against 0.18.1 headers. */
#ifndef RNP_SECURITY_SIGN_KEY
# define RNP_SECURITY_SIGN_KEY (1U << 3)
# define RNP_SECURITY_SIGN_DATA (1U << 4)
# define RNP_SECURITY_ENCRYPT (1U << 5)
# define RNP_SECURITY_DECRYPT (1U << 6)
# define RNP_SECURITY_GENERATE_KEY (1U << 7)
#endif

/* Security-rule enumeration and the FIPS query were added in librnp 0.19.0.
 * Resolve them at runtime so the extension keeps loading with 0.18.1. */
typedef rnp_result_t (*rnp_get_security_rule_count_fn)(rnp_ffi_t, size_t *);
typedef rnp_result_t (*rnp_get_security_rule_at_fn)(rnp_ffi_t,
                                                    size_t,
                                                    char **,
                                                    char **,
                                                    uint32_t *,
                                                    uint64_t *,
                                                    uint32_t *);
typedef rnp_result_t (*rnp_is_fips_mode_enabled_fn)(rnp_ffi_t, size_t *);

static void *rnp_lookup_optional_symbol(const char *name)
{
#ifdef PHP_WIN32
	HMODULE mod = NULL;

	if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
	                        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
	                        (LPCSTR)(void *)&rnp_version_string, &mod)) {
		return NULL;
	}
	return (void *)GetProcAddress(mod, name);
#else
	return dlsym(RTLD_DEFAULT, name);
#endif
}

static const char *rnp_rule_type_to_feature(const char *type)
{
	if (!type) {
		return "";
	}
	if (strcmp(type, "hash") == 0) {
		return RNP_FEATURE_HASH_ALG;
	}
	if (strcmp(type, "symmetric") == 0) {
		return RNP_FEATURE_SYMM_ALG;
	}
	if (strcmp(type, "public-key") == 0) {
		return RNP_FEATURE_PK_ALG;
	}
	return type;
}

/* For compatibility with older PHP versions */
#ifndef ZEND_PARSE_PARAMETERS_NONE
#define ZEND_PARSE_PARAMETERS_NONE() \
	ZEND_PARSE_PARAMETERS_START(0, 0) \
	ZEND_PARSE_PARAMETERS_END()
#endif


PHP_FUNCTION(rnp_backend_string)
{
	zend_string *retval;
	const char *backend;

	ZEND_PARSE_PARAMETERS_NONE();

	backend = rnp_backend_string();
	retval = zend_string_init(backend, strlen(backend), 0);

	RETURN_STR(retval);
}

PHP_FUNCTION(rnp_backend_version)
{
	zend_string *retval;
	const char *version;

	ZEND_PARSE_PARAMETERS_NONE();

	version = rnp_backend_version();
	retval = zend_string_init(version, strlen(version), 0);

	RETURN_STR(retval);
}

PHP_FUNCTION(rnp_supported_features)
{
	zend_string *retval;
	zend_string *type;
	char *result;

	ZEND_PARSE_PARAMETERS_START(1,1);
		Z_PARAM_STR(type)
	ZEND_PARSE_PARAMETERS_END();

	if (rnp_supported_features(ZSTR_VAL(type), &result) != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	retval = zend_string_init(result, strlen(result), 0);
	rnp_buffer_destroy(result);

	RETURN_STR(retval);
}

PHP_FUNCTION(rnp_version_string)
{
	zend_string *retval;
	const char *version;

	ZEND_PARSE_PARAMETERS_NONE();

	version = rnp_version_string();
	retval = zend_string_init(version, strlen(version), 0);

	RETURN_STR(retval);
}

PHP_FUNCTION(rnp_version_string_full)
{
	zend_string *retval;
	const char *version;

	ZEND_PARSE_PARAMETERS_NONE();

	version = rnp_version_string_full();
	retval = zend_string_init(version, strlen(version), 0);

	RETURN_STR(retval);
}

PHP_FUNCTION(rnp_ffi_create)
{
	zend_string *pub_format;
	zend_string *sec_format;
	rnp_ffi_t ffi;
	php_rnp_ffi_t *pffi;

	ZEND_PARSE_PARAMETERS_START(2, 2);
		Z_PARAM_STR(pub_format)
		Z_PARAM_STR(sec_format)
	ZEND_PARSE_PARAMETERS_END();

	if (rnp_ffi_create(&ffi, ZSTR_VAL(pub_format), ZSTR_VAL(sec_format)) != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	object_init_ex(return_value, rnp_ffi_t_ce);
	pffi = Z_FFI_P(return_value);
	pffi->ffi = ffi;
}

PHP_FUNCTION(rnp_ffi_destroy)
{
	zval *zffi;
	php_rnp_ffi_t *pffi;

	ZEND_PARSE_PARAMETERS_START(1, 1);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce);
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);
	if (!pffi->ffi) {
		zend_throw_error(NULL, "%s(): Attempt to destroy already destroyed FFI object!", get_active_function_name());
		RETURN_THROWS();
	}

	rnp_ffi_destroy(pffi->ffi);
	pffi->ffi = NULL;
}

PHP_FUNCTION(rnp_load_keys)
{
	zval *zffi;
	zend_string *format;
	zend_string *input;
	zend_long flags;

	php_rnp_ffi_t *pffi;
	rnp_result_t ret;
	rnp_input_t mem_input;

	ZEND_PARSE_PARAMETERS_START(4, 4);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(format)
		Z_PARAM_STR(input)
		Z_PARAM_LONG(flags)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_input_from_memory(&mem_input, (uint8_t *)ZSTR_VAL(input), ZSTR_LEN(input), false);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	ret = rnp_load_keys(pffi->ffi, ZSTR_VAL(format), mem_input, flags);

	(void) rnp_input_destroy(mem_input);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	RETURN_TRUE;
}

PHP_FUNCTION(rnp_load_keys_from_path)
{
	zval *zffi;
	zend_string *format;
	zend_string *input_path;
	zend_long flags;

	php_rnp_ffi_t *pffi;
	rnp_result_t ret;
	rnp_input_t path_input;

	ZEND_PARSE_PARAMETERS_START(4, 4);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(format)
		Z_PARAM_PATH_STR(input_path)
		Z_PARAM_LONG(flags)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_input_from_path(&path_input, ZSTR_VAL(input_path));

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	ret = rnp_load_keys(pffi->ffi, ZSTR_VAL(format), path_input, flags);

	(void) rnp_input_destroy(path_input);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	RETURN_TRUE;
}

PHP_FUNCTION(rnp_save_keys)
{
	zval *zffi;
	zend_string *format;
	zval *output_ref;
	zend_long flags;

	php_rnp_ffi_t *pffi;
	rnp_result_t ret;
	rnp_output_t mem_output;

	ZEND_PARSE_PARAMETERS_START(4, 4);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(format)
		Z_PARAM_ZVAL(output_ref)
		Z_PARAM_LONG(flags)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_output_to_memory(&mem_output, 0);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	ret = rnp_save_keys(pffi->ffi, ZSTR_VAL(format), mem_output, flags);

	if (ret == RNP_SUCCESS) {
		uint8_t *buf;
		size_t len;
		ret = rnp_output_memory_get_buf(mem_output, &buf, &len, false);

		if (ret == RNP_SUCCESS) {
			ZEND_TRY_ASSIGN_REF_STRINGL(output_ref, (char *)buf, len);
		}
	}

	(void) rnp_output_destroy(mem_output);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	RETURN_TRUE;
}

PHP_FUNCTION(rnp_save_keys_to_path)
{
	zval *zffi;
	zend_string *format;
	zend_string *output_path;
	zend_long flags;

	php_rnp_ffi_t *pffi;
	rnp_result_t ret;
	rnp_output_t path_output;

	ZEND_PARSE_PARAMETERS_START(4, 4);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(format)
		Z_PARAM_PATH_STR(output_path)
		Z_PARAM_LONG(flags)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_output_to_path(&path_output, ZSTR_VAL(output_path));

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	ret = rnp_save_keys(pffi->ffi, ZSTR_VAL(format), path_output, flags);

	(void) rnp_output_destroy(path_output);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	RETURN_TRUE;
}

PHP_FUNCTION(rnp_dump_packets)
{
	zend_string *input;
	zend_long flags;

	rnp_result_t ret;
	rnp_input_t mem_input;
	rnp_output_t mem_output;

	ZEND_PARSE_PARAMETERS_START(2, 2);
		Z_PARAM_STR(input)
		Z_PARAM_LONG(flags)
	ZEND_PARSE_PARAMETERS_END();

	ret = rnp_input_from_memory(&mem_input, (uint8_t *)ZSTR_VAL(input), ZSTR_LEN(input), false);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	ret = rnp_output_to_memory(&mem_output, 0);

	if (ret != RNP_SUCCESS) {
		rnp_input_destroy(mem_input);
		RETURN_FALSE;
	}

	ret = rnp_dump_packets_to_output(mem_input, mem_output, flags);

	if (ret == RNP_SUCCESS) {
		uint8_t *buf;
		size_t len;
		ret = rnp_output_memory_get_buf(mem_output, &buf, &len, false);

		if (ret == RNP_SUCCESS) {
			ZVAL_STRINGL(return_value, (char *)buf, len);
		}
	}

	(void) rnp_input_destroy(mem_input);
	(void) rnp_output_destroy(mem_output);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}
}

PHP_FUNCTION(rnp_dump_packets_to_json)
{
	zend_string *input;
	zend_long flags;

	rnp_result_t ret;
	rnp_input_t mem_input;
	char *result;

	ZEND_PARSE_PARAMETERS_START(2, 2);
		Z_PARAM_STR(input)
		Z_PARAM_LONG(flags)
	ZEND_PARSE_PARAMETERS_END();

	ret = rnp_input_from_memory(&mem_input, (uint8_t *)ZSTR_VAL(input), ZSTR_LEN(input), false);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	ret = rnp_dump_packets_to_json(mem_input, flags, &result);

	if (ret == RNP_SUCCESS) {
		if (php_json_decode(return_value, result, strlen(result), true, 512) == FAILURE) {
			ret = RNP_ERROR_GENERIC;
		}
		rnp_buffer_clear(result, strlen(result));
		rnp_buffer_destroy(result);
	}

	(void) rnp_input_destroy(mem_input);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}
}

PHP_FUNCTION(rnp_enarmor)
{
	zend_string *data;
	zend_string *type = NULL;

	rnp_result_t ret;
	rnp_input_t mem_input = NULL;
	rnp_output_t mem_output = NULL;
	uint8_t *buf;
	size_t buf_len;

	ZEND_PARSE_PARAMETERS_START(1, 2);
		Z_PARAM_STR(data)
		Z_PARAM_OPTIONAL
		Z_PARAM_STR_OR_NULL(type)
	ZEND_PARSE_PARAMETERS_END();

	ret = rnp_input_from_memory(&mem_input, (uint8_t *)ZSTR_VAL(data), ZSTR_LEN(data), false);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	ret = rnp_output_to_memory(&mem_output, 0);

	if (ret != RNP_SUCCESS) {
		goto done;
	}

	ret = rnp_enarmor(mem_input, mem_output, type ? ZSTR_VAL(type) : NULL);

	if (ret == RNP_SUCCESS) {
		ret = rnp_output_memory_get_buf(mem_output, &buf, &buf_len, false);

		if (ret == RNP_SUCCESS) {
			ZVAL_STRINGL(return_value, (char *)buf, buf_len);
		}
	}

done:
	(void) rnp_input_destroy(mem_input);
	(void) rnp_output_destroy(mem_output);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}
}

PHP_FUNCTION(rnp_dearmor)
{
	zend_string *data;

	rnp_result_t ret;
	rnp_input_t mem_input = NULL;
	rnp_output_t mem_output = NULL;
	uint8_t *buf;
	size_t buf_len;

	ZEND_PARSE_PARAMETERS_START(1, 1);
		Z_PARAM_STR(data)
	ZEND_PARSE_PARAMETERS_END();

	ret = rnp_input_from_memory(&mem_input, (uint8_t *)ZSTR_VAL(data), ZSTR_LEN(data), false);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	ret = rnp_output_to_memory(&mem_output, 0);

	if (ret != RNP_SUCCESS) {
		goto done;
	}

	ret = rnp_dearmor(mem_input, mem_output);

	if (ret == RNP_SUCCESS) {
		ret = rnp_output_memory_get_buf(mem_output, &buf, &buf_len, false);

		if (ret == RNP_SUCCESS) {
			ZVAL_STRINGL(return_value, (char *)buf, buf_len);
		}
	}

done:
	(void) rnp_input_destroy(mem_input);
	(void) rnp_output_destroy(mem_output);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}
}

PHP_FUNCTION(rnp_calculate_iterations)
{
	zend_string *hash;
	zend_long msec;
	size_t iterations = 0;

	ZEND_PARSE_PARAMETERS_START(2, 2);
		Z_PARAM_STR(hash)
		Z_PARAM_LONG(msec)
	ZEND_PARSE_PARAMETERS_END();

	if (rnp_calculate_iterations(ZSTR_VAL(hash), (size_t)msec, &iterations) != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	RETURN_LONG((zend_long)iterations);
}

/* Report an option that the librnp the extension was built with does not support. */
static void
php_rnp_unsupported_option(const char *option, const char *needs)
{
	zend_throw_error(NULL, "%s(): option \"%s\" needs a librnp build with %s",
	                 get_active_function_name(), option, needs);
}

PHP_FUNCTION(rnp_op_generate_key)
{
	zval *zffi;
	zend_string *userid;
	zend_string *key_alg;
	zend_string *sub_alg;
	zval *options = NULL;

	rnp_op_generate_t op = NULL;
	rnp_op_generate_t subop = NULL;
	rnp_key_handle_t  primary = NULL;
	rnp_key_handle_t  subkey = NULL;
	rnp_result_t      ret = RNP_ERROR_KEY_GENERATION;
	php_rnp_ffi_t    *pffi;
	char             *primary_fprint = NULL;
	bool              gen_subkey = false;
	bool              have_options = false;
	bool              request_password = false;
	const char       *password = NULL;

	ZEND_PARSE_PARAMETERS_START(3, 5);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(userid)
		Z_PARAM_STR(key_alg)
		Z_PARAM_OPTIONAL
		Z_PARAM_STR(sub_alg)
		Z_PARAM_ARRAY(options)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	if ((ret = rnp_op_generate_create(&op, pffi->ffi, ZSTR_VAL(key_alg)))) {
		RETURN_FALSE;
	}
	if ((ret = rnp_op_generate_set_userid(op, ZSTR_VAL(userid)))) {
		goto done;
	}

	if (ZEND_NUM_ARGS() > 3) {
		gen_subkey = true;
	}
	if (ZEND_NUM_ARGS() > 4 && options && Z_TYPE_P(options) == IS_ARRAY) {
		zval *data;

		have_options = true;

		if ((data = zend_hash_str_find(Z_ARRVAL_P(options), "bits", sizeof("bits") - 1)) != NULL &&
		        Z_TYPE_P(data) == IS_LONG) {
			if ((ret = rnp_op_generate_set_bits(op, Z_LVAL_P(data)))) {
				goto done;
			}
		}
		if ((data = zend_hash_str_find(Z_ARRVAL_P(options), "hash", sizeof("hash") - 1)) != NULL &&
		        Z_TYPE_P(data) == IS_STRING) {
			if ((ret = rnp_op_generate_set_hash(op, Z_STRVAL_P(data)))) {
				goto done;
			}
		}
		if ((data = zend_hash_str_find(Z_ARRVAL_P(options), "dsa_qbits", sizeof("dsa_qbits") - 1)) != NULL &&
		        Z_TYPE_P(data) == IS_LONG) {
			if ((ret = rnp_op_generate_set_dsa_qbits(op, Z_LVAL_P(data)))) {
				goto done;
			}
		}
		if ((data = zend_hash_str_find(Z_ARRVAL_P(options), "curve", sizeof("curve") - 1)) != NULL &&
		        Z_TYPE_P(data) == IS_STRING) {
			if ((ret = rnp_op_generate_set_curve(op, Z_STRVAL_P(data)))) {
				goto done;
			}
		}
		if ((data = zend_hash_str_find(Z_ARRVAL_P(options), "request_password", sizeof("request_password") - 1)) != NULL &&
		        Z_TYPE_P(data) == IS_TRUE) {
			request_password = true;
			if ((ret = rnp_op_generate_set_request_password(op, true))) {
				goto done;
			}
		}
		if ((data = zend_hash_str_find(Z_ARRVAL_P(options), "password", sizeof("password") - 1)) != NULL &&
		        Z_TYPE_P(data) == IS_STRING) {
			password = Z_STRVAL_P(data);
		}
		if ((data = zend_hash_str_find(Z_ARRVAL_P(options), "expiration", sizeof("expiration") - 1)) != NULL &&
		        Z_TYPE_P(data) == IS_LONG) {
			if ((ret = rnp_op_generate_set_expiration(op, Z_LVAL_P(data)))) {
				goto done;
			}
		}
		/* Version 6 keys (RFC 9580) instead of the default version 4. A subkey
		 * inherits the version of its primary key. */
		if ((data = zend_hash_str_find(Z_ARRVAL_P(options), "v6", sizeof("v6") - 1)) != NULL &&
			Z_TYPE_P(data) == IS_TRUE) {
#ifdef HAVE_RNP_OP_GENERATE_SET_V6_KEY
			if ((ret = rnp_op_generate_set_v6_key(op))) {
				goto done;
			}
#else
			php_rnp_unsupported_option("v6", "the crypto refresh");
			ret = RNP_ERROR_NOT_SUPPORTED;
			goto done;
#endif
		}
	}

	if ((ret = rnp_op_generate_execute(op))) {
		goto done;
	}
	if ((ret = rnp_op_generate_get_key(op, &primary))) {
		goto done;
	}
	if (!gen_subkey) {
		goto done;
	}
	if ((ret = rnp_op_generate_subkey_create(&subop, pffi->ffi, primary, ZSTR_VAL(sub_alg)))) {
		goto done;
	}

	if (have_options) {
		zval *data;

		if ((data = zend_hash_str_find(Z_ARRVAL_P(options), "sub_bits", sizeof("sub_bits") - 1)) != NULL &&
		        Z_TYPE_P(data) == IS_LONG) {
			if ((ret = rnp_op_generate_set_bits(subop, Z_LVAL_P(data)))) {
				goto done;
			}
		}
		if ((data = zend_hash_str_find(Z_ARRVAL_P(options), "sub_hash", sizeof("sub_hash") - 1)) != NULL &&
		        Z_TYPE_P(data) == IS_STRING) {
			if ((ret = rnp_op_generate_set_hash(subop, Z_STRVAL_P(data)))) {
				goto done;
			}
		}
		if ((data = zend_hash_str_find(Z_ARRVAL_P(options), "sub_curve", sizeof("sub_curve") - 1)) != NULL &&
		        Z_TYPE_P(data) == IS_STRING) {
			if ((ret = rnp_op_generate_set_curve(subop, Z_STRVAL_P(data)))) {
				goto done;
			}
		}
		if ((data = zend_hash_str_find(Z_ARRVAL_P(options), "expiration", sizeof("expiration") - 1)) != NULL &&
		        Z_TYPE_P(data) == IS_LONG) {
			if ((ret = rnp_op_generate_set_expiration(subop, Z_LVAL_P(data)))) {
				goto done;
			}
		}
		if (request_password) {
			if ((ret = rnp_op_generate_set_request_password(subop, true))) {
				goto done;
			}
		}
	}

	if (password && (ret = rnp_op_generate_set_protection_password(subop, password))) {
		goto done;
	}
	if ((ret = rnp_op_generate_execute(subop))) {
		goto done;
	}
	if ((ret = rnp_op_generate_get_key(subop, &subkey))) {
		goto done;
	}
done:
	if (!ret && password) {
		ret = rnp_key_protect(primary, password, NULL, NULL, NULL, 0);
	}
	if (ret && primary) {
		rnp_key_remove(primary, RNP_KEY_REMOVE_PUBLIC | RNP_KEY_REMOVE_SECRET);
	}
	if (ret && subkey) {
		rnp_key_remove(subkey, RNP_KEY_REMOVE_PUBLIC | RNP_KEY_REMOVE_SECRET);
	}
	rnp_op_generate_destroy(op);
	rnp_op_generate_destroy(subop);
	rnp_key_handle_destroy(subkey);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	if ((ret = rnp_key_get_fprint(primary, &primary_fprint))) {
		rnp_key_handle_destroy(primary);
		RETURN_FALSE;
	}

	ZVAL_STRINGL(return_value, primary_fprint, strlen(primary_fprint));

	rnp_buffer_destroy(primary_fprint);
	rnp_key_handle_destroy(primary);
}

static bool php_rnp_password_callback(rnp_ffi_t        ffi,
				      void *           app_ctx,
				      rnp_key_handle_t key,
				      const char *     pgp_context,
				      char             buf[],
				      size_t           buf_len)
{
	php_rnp_ffi_t *pffi = (php_rnp_ffi_t*) app_ctx;
	char *key_fp = "";
	rnp_result_t ret;
	size_t pass_len;

	zval retval;
	zval passwordval;
	zval args[3];

	if (!pffi->pass_provider_is_set) {
		return false;
	}

	ZVAL_NULL(&retval);
	ZVAL_STRINGL(&passwordval, buf, buf_len);

	if (key) {
		ret = rnp_key_get_fprint(key, &key_fp);

		if (ret != RNP_SUCCESS) {
			zval_ptr_dtor(&passwordval);
			return false;
		}
	}

	ZVAL_STRING(&args[0], key_fp);
	ZVAL_STRING(&args[1], pgp_context);
	ZVAL_NEW_REF(&args[2], &passwordval);

	pffi->fci.retval = &retval;
	pffi->fci.param_count = 3;
	pffi->fci.params = args;

	ret = RNP_ERROR_GENERIC;

	if (zend_call_function(&pffi->fci, &pffi->fci_cache) != FAILURE &&
	    Z_TYPE_P(Z_REFVAL_P(&args[2])) == IS_STRING) {
		pass_len = Z_STRLEN_P(Z_REFVAL_P(&args[2]));
		if (pass_len < buf_len) {
			memcpy(buf, Z_STRVAL_P(Z_REFVAL_P(&args[2])), pass_len + 1);
			ret = RNP_SUCCESS;
		}
	}

	zval_ptr_dtor(&retval);
	/* passwordval is moved into the args[2] reference by ZVAL_NEW_REF
	 * (ZVAL_COPY_VALUE semantics), so it must not be destroyed separately */
	zval_ptr_dtor_str(&args[0]);
	zval_ptr_dtor_str(&args[1]);
	zval_ptr_dtor(&args[2]);

	if (key) {
		rnp_buffer_destroy(key_fp);
	}

	return (ret == RNP_SUCCESS);
}

PHP_FUNCTION(rnp_ffi_set_pass_provider)
{
	zval *zffi;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;

	ZEND_PARSE_PARAMETERS_START(2, 2);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_FUNC(Z_FFI_P(zffi)->fci, Z_FFI_P(zffi)->fci_cache)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);
	ret = rnp_ffi_set_pass_provider(pffi->ffi, php_rnp_password_callback, pffi);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	pffi->pass_provider_is_set = true;
	RETURN_TRUE;
}

PHP_FUNCTION(rnp_op_sign)
{
	zval *zffi;
	zend_string *data;
	zval *keysfp;
	zval *options = NULL;
	zval *current_keyfp;

	rnp_result_t   ret = RNP_ERROR_SIGNING_FAILED;
	php_rnp_ffi_t *pffi;
	rnp_input_t mem_input = NULL;
	rnp_output_t mem_output = NULL;
	rnp_op_sign_t sign = NULL;
	uint8_t *sig_buf;
	size_t   sig_len;

	ZEND_PARSE_PARAMETERS_START(3, 4);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(data)
		Z_PARAM_ARRAY(keysfp)
		Z_PARAM_OPTIONAL
		Z_PARAM_ARRAY(options)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_input_from_memory(&mem_input, (uint8_t *)ZSTR_VAL(data), ZSTR_LEN(data), false);
	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	ret = rnp_output_to_memory(&mem_output, 0);
	if (ret != RNP_SUCCESS) {
		goto done;
	}

	if ((ret = rnp_op_sign_create(&sign, pffi->ffi, mem_input, mem_output))) {
		goto done;
	}

	/* apply options*/
	if (ZEND_NUM_ARGS() > 3 && options && Z_TYPE_P(options) == IS_ARRAY) {
		zval *opt;
		const char *compression_alg = NULL;
		int compression_level = 0;

		/* Set compression parameters (only relevant for embedded signature) */
		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "compression_alg", sizeof("compression_alg") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_STRING) {
			compression_alg = Z_STRVAL_P(opt);
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "compression_level", sizeof("compression_level") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_LONG) {
			compression_level = Z_LVAL_P(opt);
		}

		if (compression_alg && compression_level) {
			if ((ret = rnp_op_sign_set_compression(sign, compression_alg, compression_level))) {
				goto done;
			}
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "armor", sizeof("armor")  - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_TRUE) {
			if ((ret = rnp_op_sign_set_armor(sign, true))) {
				goto done;
			}
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "hash", sizeof("hash") - 1)) != NULL &&
		        Z_TYPE_P(opt) == IS_STRING) {
			if ((ret = rnp_op_sign_set_hash(sign, Z_STRVAL_P(opt)))) {
				goto done;
			}
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "creation_time", sizeof("creation_time") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_LONG) {
			if ((ret = rnp_op_sign_set_creation_time(sign, Z_LVAL_P(opt)))) {
				goto done;
			}
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "expiration_time", sizeof("expiration_time") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_LONG) {
			if ((ret = rnp_op_sign_set_expiration_time(sign, Z_LVAL_P(opt)))) {
				goto done;
			}
		}
		/* signature file name and file modification time (embedded signature only) */
		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "file_name", sizeof("file_name") - 1)) != NULL &&
		        Z_TYPE_P(opt) == IS_STRING) {
			if ((ret = rnp_op_sign_set_file_name(sign, Z_STRVAL_P(opt)))) {
				goto done;
			}
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "file_mtime", sizeof("file_mtime") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_LONG) {
			if ((ret = rnp_op_sign_set_file_mtime(sign, Z_LVAL_P(opt)))) {
				goto done;
			}
		}
	}

	/* iterate over keysfp array */
	if (zend_hash_num_elements(Z_ARRVAL_P(keysfp)) == 0) {
		ret = RNP_ERROR_SIGNING_FAILED;
		goto done;
	}
	zend_hash_internal_pointer_reset(Z_ARRVAL_P(keysfp));
	while ((current_keyfp = zend_hash_get_current_data(Z_ARRVAL_P(keysfp)))) {
		zend_hash_move_forward(Z_ARRVAL_P(keysfp));

		rnp_key_handle_t kh = NULL;

		if (Z_TYPE_P(current_keyfp) != IS_STRING) {
			continue;
		}

		ret = rnp_locate_key(pffi->ffi, "fingerprint", Z_STRVAL_P(current_keyfp), &kh);

		if (ret == RNP_SUCCESS) {
			ret = rnp_op_sign_add_signature(sign, kh, NULL);
		}

		rnp_key_handle_destroy(kh);

		if (ret != RNP_SUCCESS) {
			goto done;
		}
	}

	if ((ret = rnp_op_sign_execute(sign)) != RNP_SUCCESS) {
		goto done;
	}

	/* return signature as a PHP string */
	ret = rnp_output_memory_get_buf(mem_output, &sig_buf, &sig_len, false);

	if (ret == RNP_SUCCESS) {
		ZVAL_STRINGL(return_value, (char *)sig_buf, sig_len);
	}

done:
	(void) rnp_op_sign_destroy(sign);
	(void) rnp_input_destroy(mem_input);
	(void) rnp_output_destroy(mem_output);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}
}

PHP_FUNCTION(rnp_op_sign_cleartext)
{
	zval *zffi;
	zend_string *data;
	zval *keysfp;
	zval *options = NULL;
	zval *current_keyfp;

	rnp_result_t   ret = RNP_ERROR_SIGNING_FAILED;
	php_rnp_ffi_t *pffi;
	rnp_input_t mem_input = NULL;
	rnp_output_t mem_output = NULL;
	rnp_op_sign_t sign = NULL;
	uint8_t *sig_buf;
	size_t   sig_len;

	ZEND_PARSE_PARAMETERS_START(3, 4);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(data)
		Z_PARAM_ARRAY(keysfp)
		Z_PARAM_OPTIONAL
		Z_PARAM_ARRAY(options)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_input_from_memory(&mem_input, (uint8_t *)ZSTR_VAL(data), ZSTR_LEN(data), false);
	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	ret = rnp_output_to_memory(&mem_output, 0);
	if (ret != RNP_SUCCESS) {
		goto done;
	}

	if ((ret = rnp_op_sign_cleartext_create(&sign, pffi->ffi, mem_input, mem_output))) {
		goto done;
	}

	/* apply options*/
	if (ZEND_NUM_ARGS() > 3 && options && Z_TYPE_P(options) == IS_ARRAY) {
		zval *opt;

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "armor", sizeof("armor")  - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_TRUE) {
			if ((ret = rnp_op_sign_set_armor(sign, true))) {
				goto done;
			}
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "hash", sizeof("hash") - 1)) != NULL &&
		        Z_TYPE_P(opt) == IS_STRING) {
			if ((ret = rnp_op_sign_set_hash(sign, Z_STRVAL_P(opt)))) {
				goto done;
			}
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "creation_time", sizeof("creation_time") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_LONG) {
			if ((ret = rnp_op_sign_set_creation_time(sign, Z_LVAL_P(opt)))) {
				goto done;
			}
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "expiration_time", sizeof("expiration_time") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_LONG) {
			if ((ret = rnp_op_sign_set_expiration_time(sign, Z_LVAL_P(opt)))) {
				goto done;
			}
		}
	}

	/* iterate over keysfp array */
	if (zend_hash_num_elements(Z_ARRVAL_P(keysfp)) == 0) {
		ret = RNP_ERROR_SIGNING_FAILED;
		goto done;
	}
	zend_hash_internal_pointer_reset(Z_ARRVAL_P(keysfp));
	while ((current_keyfp = zend_hash_get_current_data(Z_ARRVAL_P(keysfp)))) {
		zend_hash_move_forward(Z_ARRVAL_P(keysfp));

		rnp_key_handle_t kh = NULL;

		if (Z_TYPE_P(current_keyfp) != IS_STRING) {
			continue;
		}

		ret = rnp_locate_key(pffi->ffi, "fingerprint", Z_STRVAL_P(current_keyfp), &kh);

		if (ret == RNP_SUCCESS) {
			ret = rnp_op_sign_add_signature(sign, kh, NULL);
		}

		rnp_key_handle_destroy(kh);

		if (ret != RNP_SUCCESS) {
			goto done;
		}
	}

	if ((ret = rnp_op_sign_execute(sign)) != RNP_SUCCESS) {
		goto done;
	}

	/* return signature as a PHP string */
	ret = rnp_output_memory_get_buf(mem_output, &sig_buf, &sig_len, false);

	if (ret == RNP_SUCCESS) {
		ZVAL_STRINGL(return_value, (char *)sig_buf, sig_len);
	}

done:
	(void) rnp_op_sign_destroy(sign);
	(void) rnp_input_destroy(mem_input);
	(void) rnp_output_destroy(mem_output);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}
}

PHP_FUNCTION(rnp_op_sign_detached)
{
	zval *zffi;
	zend_string *data;
	zval *keysfp;
	zval *options = NULL;
	zval *current_keyfp;

	rnp_result_t   ret = RNP_ERROR_SIGNING_FAILED;
	php_rnp_ffi_t *pffi;
	rnp_input_t mem_input = NULL;
	rnp_output_t mem_output = NULL;
	rnp_op_sign_t sign = NULL;
	uint8_t *sig_buf;
	size_t   sig_len;

	ZEND_PARSE_PARAMETERS_START(3, 4);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(data)
		Z_PARAM_ARRAY(keysfp)
		Z_PARAM_OPTIONAL
		Z_PARAM_ARRAY(options)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_input_from_memory(&mem_input, (uint8_t *)ZSTR_VAL(data), ZSTR_LEN(data), false);
	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	ret = rnp_output_to_memory(&mem_output, 0);
	if (ret != RNP_SUCCESS) {
		goto done;
	}

	if ((ret = rnp_op_sign_detached_create(&sign, pffi->ffi, mem_input, mem_output))) {
		goto done;
	}

	/* apply options*/
	if (ZEND_NUM_ARGS() > 3 && options && Z_TYPE_P(options) == IS_ARRAY) {
		zval *opt;

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "armor", sizeof("armor")  - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_TRUE) {
			if ((ret = rnp_op_sign_set_armor(sign, true))) {
				goto done;
			}
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "hash", sizeof("hash") - 1)) != NULL &&
		        Z_TYPE_P(opt) == IS_STRING) {
			if ((ret = rnp_op_sign_set_hash(sign, Z_STRVAL_P(opt)))) {
				goto done;
			}
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "creation_time", sizeof("creation_time") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_LONG) {
			if ((ret = rnp_op_sign_set_creation_time(sign, Z_LVAL_P(opt)))) {
				goto done;
			}
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "expiration_time", sizeof("expiration_time") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_LONG) {
			if ((ret = rnp_op_sign_set_expiration_time(sign, Z_LVAL_P(opt)))) {
				goto done;
			}
		}
	}

	/* iterate over keysfp array */
	if (zend_hash_num_elements(Z_ARRVAL_P(keysfp)) == 0) {
		ret = RNP_ERROR_SIGNING_FAILED;
		goto done;
	}
	ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(keysfp), current_keyfp) {
		ZVAL_DEREF(current_keyfp);

		rnp_key_handle_t kh = NULL;

		if (Z_TYPE_P(current_keyfp) != IS_STRING) {
			continue;
		}

		ret = rnp_locate_key(pffi->ffi, "fingerprint", Z_STRVAL_P(current_keyfp), &kh);

		if (ret == RNP_SUCCESS) {
			ret = rnp_op_sign_add_signature(sign, kh, NULL);
		}

		rnp_key_handle_destroy(kh);

		if (ret != RNP_SUCCESS) {
			goto done;
		}
	} ZEND_HASH_FOREACH_END();


	if ((ret = rnp_op_sign_execute(sign)) != RNP_SUCCESS) {
		goto done;
	}

	/* return signature data as a PHP string */
	ret = rnp_output_memory_get_buf(mem_output, &sig_buf, &sig_len, false);

	if (ret == RNP_SUCCESS) {
		ZVAL_STRINGL(return_value, (char *)sig_buf, sig_len);
	}

done:
	(void) rnp_op_sign_destroy(sign);
	(void) rnp_input_destroy(mem_input);
	(void) rnp_output_destroy(mem_output);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}
}

static void php_rnp_fill_signature_errors(zval *sig_array, rnp_signature_handle_t sig)
{
	zval errors;
	size_t count = 0;
	size_t i;

	array_init(&errors);

	if (rnp_signature_error_count(sig, &count) == RNP_SUCCESS) {
		for (i = 0; i < count; i++) {
			rnp_result_t sigerr = RNP_SUCCESS;

			if (rnp_signature_error_at(sig, i, &sigerr) == RNP_SUCCESS) {
				add_next_index_string(&errors, rnp_result_to_string(sigerr));
			}
		}
	}

	add_assoc_zval(sig_array, "errors", &errors);
}

static void php_rnp_fill_signature_subpackets(zval *sig_array, rnp_signature_handle_t sig)
{
	zval subpackets;
	size_t count = 0;
	size_t i;

	array_init(&subpackets);

	if (rnp_signature_subpacket_count(sig, &count) == RNP_SUCCESS) {
		for (i = 0; i < count; i++) {
			rnp_sig_subpacket_t subpkt = NULL;
			zval subpkt_array;
			uint8_t type = 0;
			bool hashed = false;
			bool critical = false;
			uint8_t *data = NULL;
			size_t data_len = 0;

			if (rnp_signature_subpacket_at(sig, i, &subpkt) != RNP_SUCCESS || !subpkt) {
				continue;
			}

			array_init(&subpkt_array);

			if (rnp_signature_subpacket_info(subpkt, &type, &hashed, &critical) == RNP_SUCCESS) {
				add_assoc_long(&subpkt_array, "type", (zend_long)type);
				add_assoc_bool(&subpkt_array, "hashed", hashed);
				add_assoc_bool(&subpkt_array, "critical", critical);
			}

			if (rnp_signature_subpacket_data(subpkt, &data, &data_len) == RNP_SUCCESS && data) {
				add_assoc_stringl(&subpkt_array, "data", (char *)data, data_len);
				rnp_buffer_destroy(data);
			}

			add_next_index_zval(&subpackets, &subpkt_array);

			(void) rnp_signature_subpacket_destroy(subpkt);
		}
	}

	add_assoc_zval(sig_array, "subpackets", &subpackets);
}

static void php_rnp_add_signature_pref_list(zval *sig_array,
					    const char *name,
					    size_t name_len,
					    rnp_signature_handle_t sig,
					    rnp_result_t (*count_fn)(rnp_signature_handle_t, size_t *),
					    rnp_result_t (*at_fn)(rnp_signature_handle_t, size_t, char **))
{
	zval pref_list;
	size_t count = 0;
	size_t i;

	array_init(&pref_list);

	if (count_fn(sig, &count) == RNP_SUCCESS) {
		for (i = 0; i < count; i++) {
			char *alg = NULL;

			if (at_fn(sig, i, &alg) == RNP_SUCCESS && alg) {
				add_next_index_string(&pref_list, alg);
				rnp_buffer_destroy(alg);
			}
		}
	}

	add_assoc_zval_ex(sig_array, name, name_len, &pref_list);
}

static rnp_result_t php_rnp_fill_signature_info(zval *sig_array,
						rnp_signature_handle_t sig,
						bool with_validity,
						bool with_export)
{
	rnp_result_t ret;
	char *strval = NULL;
	char *strval2 = NULL;
	uint32_t val32;
	uint8_t val8;
	uint8_t val8_2;
	bool boolval;

	if ((ret = rnp_signature_get_type(sig, &strval))) {
		return ret;
	}
	add_assoc_string(sig_array, "signature_type", strval);
	rnp_buffer_destroy(strval);

	if ((ret = rnp_signature_get_alg(sig, &strval))) {
		return ret;
	}
	add_assoc_string(sig_array, "alg", strval);
	rnp_buffer_destroy(strval);

	if ((ret = rnp_signature_get_hash_alg(sig, &strval))) {
		return ret;
	}
	add_assoc_string(sig_array, "hash", strval);
	rnp_buffer_destroy(strval);

	strval = NULL;
	if ((ret = rnp_signature_get_keyid(sig, &strval))) {
		return ret;
	}
	add_assoc_string(sig_array, "keyid", strval ? strval : "");
	if (strval) {
		rnp_buffer_destroy(strval);
	}

	strval = NULL;
	if ((ret = rnp_signature_get_key_fprint(sig, &strval))) {
		return ret;
	}
	add_assoc_string(sig_array, "key_fprint", strval ? strval : "");
	if (strval) {
		rnp_buffer_destroy(strval);
	}

	if ((ret = rnp_signature_get_creation(sig, &val32))) {
		return ret;
	}
	add_assoc_long(sig_array, "creation_time", (zend_long)val32);

	if ((ret = rnp_signature_get_expiration(sig, &val32))) {
		return ret;
	}
	add_assoc_long(sig_array, "expiration_time", (zend_long)val32);

	if ((ret = rnp_signature_get_features(sig, &val32))) {
		return ret;
	}
	add_assoc_long(sig_array, "features", (zend_long)val32);

	if ((ret = rnp_signature_get_key_flags(sig, &val32))) {
		return ret;
	}
	add_assoc_long(sig_array, "key_flags", (zend_long)val32);

	if ((ret = rnp_signature_get_key_expiration(sig, &val32))) {
		return ret;
	}
	add_assoc_long(sig_array, "key_expiration", (zend_long)val32);

	if ((ret = rnp_signature_get_primary_uid(sig, &boolval))) {
		return ret;
	}
	add_assoc_bool(sig_array, "primary_uid", boolval);

	if ((ret = rnp_signature_get_trust_level(sig, &val8, &val8_2))) {
		return ret;
	}
	add_assoc_long(sig_array, "trust_level", (zend_long)val8);
	add_assoc_long(sig_array, "trust_amount", (zend_long)val8_2);

	strval = NULL;
	if ((ret = rnp_signature_get_revoker(sig, &strval))) {
		return ret;
	}
	add_assoc_string(sig_array, "revoker", strval ? strval : "");
	if (strval) {
		rnp_buffer_destroy(strval);
	}

	strval = NULL;
	strval2 = NULL;
	if ((ret = rnp_signature_get_revocation_reason(sig, &strval, &strval2))) {
		return ret;
	}
	add_assoc_string(sig_array, "revocation_code", strval ? strval : "");
	if (strval) {
		rnp_buffer_destroy(strval);
	}
	add_assoc_string(sig_array, "revocation_reason", strval2 ? strval2 : "");
	if (strval2) {
		rnp_buffer_destroy(strval2);
	}

	strval = NULL;
	if ((ret = rnp_signature_get_key_server(sig, &strval))) {
		return ret;
	}
	add_assoc_string(sig_array, "key_server", strval ? strval : "");
	if (strval) {
		rnp_buffer_destroy(strval);
	}

	if ((ret = rnp_signature_get_key_server_prefs(sig, &val32))) {
		return ret;
	}
	add_assoc_long(sig_array, "key_server_prefs", (zend_long)val32);

	php_rnp_add_signature_pref_list(sig_array, "preferred_algs", sizeof("preferred_algs") - 1,
					sig, rnp_signature_get_preferred_alg_count,
					rnp_signature_get_preferred_alg);
	php_rnp_add_signature_pref_list(sig_array, "preferred_hashes", sizeof("preferred_hashes") - 1,
					sig, rnp_signature_get_preferred_hash_count,
					rnp_signature_get_preferred_hash);
	php_rnp_add_signature_pref_list(sig_array, "preferred_zalgs", sizeof("preferred_zalgs") - 1,
					sig, rnp_signature_get_preferred_zalg_count,
					rnp_signature_get_preferred_zalg);

	if (with_validity) {
		add_assoc_string(sig_array, "validity_status",
				 rnp_result_to_string(rnp_signature_is_valid(sig, 0)));
	}

	php_rnp_fill_signature_errors(sig_array, sig);
	php_rnp_fill_signature_subpackets(sig_array, sig);

	if (with_export) {
		rnp_output_t mem_output = NULL;
		uint8_t *buf = NULL;
		size_t buf_len = 0;
		char *json = NULL;

		if (rnp_output_to_memory(&mem_output, 0) == RNP_SUCCESS) {
			if (rnp_signature_export(sig, mem_output, 0) == RNP_SUCCESS &&
			    rnp_output_memory_get_buf(mem_output, &buf, &buf_len, false) == RNP_SUCCESS) {
				add_assoc_stringl(sig_array, "data", (char *)buf, buf_len);
			}
			(void) rnp_output_destroy(mem_output);
		}

		if (rnp_signature_packet_to_json(sig, 0, &json) == RNP_SUCCESS && json) {
			zval json_zv;

			if (php_json_decode(&json_zv, json, strlen(json), true, 512) == SUCCESS) {
				add_assoc_zval(sig_array, "json", &json_zv);
			}
			rnp_buffer_clear(json, strlen(json));
			rnp_buffer_destroy(json);
		}
	}

	return RNP_SUCCESS;
}

static void php_rnp_fill_recipient_info(zval *recipient_array, rnp_recipient_handle_t recipient)
{
	char *strval = NULL;

	if (rnp_recipient_get_keyid(recipient, &strval) == RNP_SUCCESS && strval) {
		add_assoc_string(recipient_array, "keyid", strval);
		rnp_buffer_destroy(strval);
		strval = NULL;
	}
	if (rnp_recipient_get_alg(recipient, &strval) == RNP_SUCCESS && strval) {
		add_assoc_string(recipient_array, "alg", strval);
		rnp_buffer_destroy(strval);
	}
}

static void php_rnp_fill_symenc_info(zval *symenc_array, rnp_symenc_handle_t symenc)
{
	char *strval = NULL;
	uint32_t iterations = 0;

	if (rnp_symenc_get_cipher(symenc, &strval) == RNP_SUCCESS && strval) {
		add_assoc_string(symenc_array, "cipher", strval);
		rnp_buffer_destroy(strval);
		strval = NULL;
	}
	if (rnp_symenc_get_aead_alg(symenc, &strval) == RNP_SUCCESS && strval) {
		add_assoc_string(symenc_array, "aead_alg", strval);
		rnp_buffer_destroy(strval);
		strval = NULL;
	}
	if (rnp_symenc_get_hash_alg(symenc, &strval) == RNP_SUCCESS && strval) {
		add_assoc_string(symenc_array, "hash_alg", strval);
		rnp_buffer_destroy(strval);
		strval = NULL;
	}
	if (rnp_symenc_get_s2k_type(symenc, &strval) == RNP_SUCCESS && strval) {
		add_assoc_string(symenc_array, "s2k_type", strval);
		rnp_buffer_destroy(strval);
	}
	if (rnp_symenc_get_s2k_iterations(symenc, &iterations) == RNP_SUCCESS) {
		add_assoc_long(symenc_array, "s2k_iterations", (zend_long)iterations);
	}
}

static rnp_result_t php_rnp_fill_verify_retval(zval *return_value,
					       rnp_op_verify_t verify,
					       rnp_result_t verify_result,
					       bool file_info)
{
	zval signatures;
	zval recipients;
	zval symencs;
	rnp_result_t ret = RNP_ERROR_VERIFICATION_FAILED;
	char *prt_mode = NULL;
	char *prt_cipher = NULL;
	bool valid_intgr = false;
	size_t sigcount = 0;
	size_t count = 0;
	size_t i;

	if ((ret = rnp_op_verify_get_signature_count(verify, &sigcount)) || !sigcount) {
		ret = RNP_ERROR_NO_SIGNATURES_FOUND;
		goto done;
	}

	array_init(return_value);
	add_assoc_string(return_value, "verification_status", rnp_result_to_string(verify_result));

	if (file_info) {
		char *file_name = NULL;
		uint32_t file_mtime = 0;

		if ((ret = rnp_op_verify_get_file_info(verify, &file_name, &file_mtime))) {
			goto done;
		}

		add_assoc_string(return_value, "file_name", file_name ? file_name : "");
		rnp_buffer_destroy(file_name);
		add_assoc_long(return_value, "file_mtime", file_mtime);
	}

	if ((ret = rnp_op_verify_get_protection_info(verify, &prt_mode, &prt_cipher, &valid_intgr))) {
		goto done;
	}
	add_assoc_string(return_value, "mode", prt_mode);
	rnp_buffer_destroy(prt_mode);
	add_assoc_string(return_value, "cipher", prt_cipher);
	rnp_buffer_destroy(prt_cipher);
	add_assoc_bool(return_value, "valid_integrity", valid_intgr);

	array_init_size(&signatures, sigcount);

	for (i = 0; i < sigcount; i++) {
		rnp_op_verify_signature_t sig = NULL;
		char *key_fp = NULL;
		rnp_key_handle_t key = NULL;
		rnp_signature_handle_t sighnd = NULL;
		zval sig_array_item;

		array_init(&sig_array_item);
		add_index_zval(&signatures, i, &sig_array_item);

		if ((ret = rnp_op_verify_get_signature_at(verify, i, &sig))) {
			goto done;
		}
		add_assoc_string(&sig_array_item, "verification_status", rnp_result_to_string(rnp_op_verify_signature_get_status(sig)));

		if ((ret = rnp_op_verify_signature_get_key(sig, &key))) {
			add_assoc_string(&sig_array_item, "signing_key", "Not found");
			goto skip_key;
		}
		if ((ret = rnp_key_get_fprint(key, &key_fp))) {
			rnp_key_handle_destroy(key);
			goto done;
		}
		add_assoc_string(&sig_array_item, "signing_key", key_fp);
		rnp_key_handle_destroy(key);
		rnp_buffer_destroy(key_fp);
skip_key:
		if ((ret = rnp_op_verify_signature_get_handle(sig, &sighnd))) {
			goto done;
		}

		ret = php_rnp_fill_signature_info(&sig_array_item, sighnd, false, false);
		rnp_signature_handle_destroy(sighnd);

		if (ret != RNP_SUCCESS) {
			goto done;
		}
	}

	add_assoc_zval(return_value, "signatures", &signatures);

	/* recipients of the encrypted message, if any */
	array_init(&recipients);
	if (rnp_op_verify_get_recipient_count(verify, &count) == RNP_SUCCESS) {
		for (i = 0; i < count; i++) {
			rnp_recipient_handle_t recipient = NULL;
			zval recipient_array;

			if (rnp_op_verify_get_recipient_at(verify, i, &recipient) != RNP_SUCCESS ||
			    !recipient) {
				continue;
			}

			array_init(&recipient_array);
			php_rnp_fill_recipient_info(&recipient_array, recipient);
			add_next_index_zval(&recipients, &recipient_array);
		}
	}
	add_assoc_zval(return_value, "recipients", &recipients);

	{
		rnp_recipient_handle_t used_recipient = NULL;
		zval used_recipient_array;

		if (rnp_op_verify_get_used_recipient(verify, &used_recipient) == RNP_SUCCESS &&
		    used_recipient) {
			array_init(&used_recipient_array);
			php_rnp_fill_recipient_info(&used_recipient_array, used_recipient);
			add_assoc_zval(return_value, "used_recipient", &used_recipient_array);
		} else {
			add_assoc_null(return_value, "used_recipient");
		}
	}

	/* password(s) the message was encrypted to, if any */
	array_init(&symencs);
	if (rnp_op_verify_get_symenc_count(verify, &count) == RNP_SUCCESS) {
		for (i = 0; i < count; i++) {
			rnp_symenc_handle_t symenc = NULL;
			zval symenc_array;

			if (rnp_op_verify_get_symenc_at(verify, i, &symenc) != RNP_SUCCESS || !symenc) {
				continue;
			}

			array_init(&symenc_array);
			php_rnp_fill_symenc_info(&symenc_array, symenc);
			add_next_index_zval(&symencs, &symenc_array);
		}
	}
	add_assoc_zval(return_value, "symencs", &symencs);

	{
		rnp_symenc_handle_t used_symenc = NULL;
		zval used_symenc_array;

		if (rnp_op_verify_get_used_symenc(verify, &used_symenc) == RNP_SUCCESS && used_symenc) {
			array_init(&used_symenc_array);
			php_rnp_fill_symenc_info(&used_symenc_array, used_symenc);
			add_assoc_zval(return_value, "used_symenc", &used_symenc_array);
		} else {
			add_assoc_null(return_value, "used_symenc");
		}
	}

done:
	return ret;
}

PHP_FUNCTION(rnp_op_verify)
{
	zval *zffi;
	zend_string *data;
	zend_long flags = 0;
	zend_long output_limit = 0;

	rnp_result_t ret = RNP_ERROR_VERIFICATION_FAILED;
	rnp_result_t verify_result = RNP_ERROR_VERIFICATION_FAILED;
	php_rnp_ffi_t *pffi;
	rnp_input_t mem_input = NULL;
	rnp_output_t null_output = NULL;
	rnp_op_verify_t verify = NULL;

	ZEND_PARSE_PARAMETERS_START(2, 4);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(data)
		Z_PARAM_OPTIONAL
		Z_PARAM_LONG(flags)
		Z_PARAM_LONG(output_limit)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_input_from_memory(&mem_input, (uint8_t *)ZSTR_VAL(data), ZSTR_LEN(data), false);
	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	ret = rnp_output_to_null(&null_output);
	if (ret != RNP_SUCCESS) {
		goto done;
	}

	if ((ret = rnp_op_verify_create(&verify, pffi->ffi, mem_input, null_output))) {
		goto done;
	}

	if ((ret = rnp_op_verify_set_flags(verify, (uint32_t)flags))) {
		goto done;
	}

	if (output_limit) {
#ifdef HAVE_RNP_OP_VERIFY_SET_OUTPUT_LIMIT
		if ((ret = rnp_op_verify_set_output_limit(verify, (uint64_t)output_limit))) {
			goto done;
		}
#else
		php_rnp_unsupported_option("output_limit", "librnp 0.19.0");
		ret = RNP_ERROR_NOT_SUPPORTED;
		goto done;
#endif
	}

	verify_result = rnp_op_verify_execute(verify);

	ret = php_rnp_fill_verify_retval(return_value, verify, verify_result, true);
done:
	(void) rnp_op_verify_destroy(verify);
	(void) rnp_input_destroy(mem_input);
	(void) rnp_output_destroy(null_output);

	if (ret != RNP_SUCCESS) {
		zval_ptr_dtor(return_value);
		RETURN_FALSE;
	}
}

PHP_FUNCTION(rnp_op_verify_detached)
{
	zval *zffi;
	zend_string *data;
	zend_string *signature;
	zend_long flags = 0;
	zend_long output_limit = 0;

	rnp_result_t   ret = RNP_ERROR_VERIFICATION_FAILED;
	rnp_result_t verify_result = RNP_ERROR_VERIFICATION_FAILED;
	php_rnp_ffi_t *pffi;
	rnp_input_t mem_data_input = NULL;
	rnp_input_t mem_sig_input = NULL;
	rnp_op_verify_t verify = NULL;

	ZEND_PARSE_PARAMETERS_START(3, 5);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(data)
		Z_PARAM_STR(signature)
		Z_PARAM_OPTIONAL
		Z_PARAM_LONG(flags)
		Z_PARAM_LONG(output_limit)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_input_from_memory(&mem_data_input, (uint8_t *)ZSTR_VAL(data), ZSTR_LEN(data), false);
	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	ret = rnp_input_from_memory(&mem_sig_input, (uint8_t *)ZSTR_VAL(signature), ZSTR_LEN(signature), false);
	if (ret != RNP_SUCCESS) {
		goto done;
	}

	if ((ret = rnp_op_verify_detached_create(&verify, pffi->ffi, mem_data_input, mem_sig_input))) {
		goto done;
	}

	if ((ret = rnp_op_verify_set_flags(verify, (uint32_t)flags))) {
		goto done;
	}

	if (output_limit) {
#ifdef HAVE_RNP_OP_VERIFY_SET_OUTPUT_LIMIT
		if ((ret = rnp_op_verify_set_output_limit(verify, (uint64_t)output_limit))) {
			goto done;
		}
#else
		php_rnp_unsupported_option("output_limit", "librnp 0.19.0");
		ret = RNP_ERROR_NOT_SUPPORTED;
		goto done;
#endif
	}

	verify_result = rnp_op_verify_execute(verify);

	ret = php_rnp_fill_verify_retval(return_value, verify, verify_result, false);
done:
	(void) rnp_op_verify_destroy(verify);
	(void) rnp_input_destroy(mem_data_input);
	(void) rnp_input_destroy(mem_sig_input);

	if (ret != RNP_SUCCESS) {
		zval_ptr_dtor(return_value);
		RETURN_FALSE;
	}
}

#if defined(HAVE_RNP_ENTROPY_ENCODE_HUMAN_READABLE) ||                                   \
  defined(HAVE_RNP_ENTROPY_DECODE_HUMAN_READABLE) || defined(HAVE_RNP_ENTROPY_ENCODING_VALIDATE)
/* Fill the parameters of the human-readable entropy encoding from an options
 * array. Fields that are not given select the library defaults. */
static void
php_rnp_fill_entropy_params(zval *options, rnp_entropy_encoding_params_t *params)
{
	zval *opt;

	memset(params, 0, sizeof(*params));

	if (!options || Z_TYPE_P(options) != IS_ARRAY) {
		return;
	}

	if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "alphabet", sizeof("alphabet") - 1)) != NULL &&
	    Z_TYPE_P(opt) == IS_STRING) {
		params->alphabet = Z_STRVAL_P(opt);
	}
	if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "entropy_bits", sizeof("entropy_bits") - 1)) != NULL &&
	    Z_TYPE_P(opt) == IS_LONG) {
		params->entropy_bits = (size_t) Z_LVAL_P(opt);
	}
	if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "group_size", sizeof("group_size") - 1)) != NULL &&
	    Z_TYPE_P(opt) == IS_LONG) {
		params->group_size = (size_t) Z_LVAL_P(opt);
	}
	if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "disable_group_ids", sizeof("disable_group_ids") - 1)) != NULL &&
	    Z_TYPE_P(opt) == IS_TRUE) {
		params->disable_group_ids = true;
	}
	if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "disable_checksum", sizeof("disable_checksum") - 1)) != NULL &&
	    Z_TYPE_P(opt) == IS_TRUE) {
		params->disable_checksum = true;
	}
	if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "checksum_bits", sizeof("checksum_bits") - 1)) != NULL &&
	    Z_TYPE_P(opt) == IS_LONG) {
		params->checksum_bits = (size_t) Z_LVAL_P(opt);
	}
	if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "checksum_id", sizeof("checksum_id") - 1)) != NULL &&
	    Z_TYPE_P(opt) == IS_STRING && Z_STRLEN_P(opt) > 0) {
		params->checksum_id = Z_STRVAL_P(opt)[0];
	}
	if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "separator", sizeof("separator") - 1)) != NULL &&
	    Z_TYPE_P(opt) == IS_STRING) {
		params->separator = Z_STRVAL_P(opt);
	}
}
#endif

PHP_FUNCTION(rnp_backup_archive_create)
{
#ifdef HAVE_RNP_BACKUP_ARCHIVE_CREATE
	zval *zffi;
	zval *keysfp;
	zend_string *signing_key_fp;
	zend_string *encryption_key_fp;
	zval *options = NULL;
	zval *val;
	zval *opt;

	rnp_result_t                ret = RNP_ERROR_GENERIC;
	php_rnp_ffi_t              *pffi;
	rnp_key_handle_t            signing_key = NULL;
	rnp_key_handle_t            encryption_key = NULL;
	rnp_key_handle_t           *keys = NULL;
	size_t                      key_count = 0;
	size_t                      i = 0;
	rnp_output_t                output = NULL;
	uint8_t                    *buf = NULL;
	size_t                      buf_len = 0;
	rnp_backup_archive_params_t params;

	ZEND_PARSE_PARAMETERS_START(4, 5);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_ARRAY(keysfp)
		Z_PARAM_STR(signing_key_fp)
		Z_PARAM_STR(encryption_key_fp)
		Z_PARAM_OPTIONAL
		Z_PARAM_ARRAY(options)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);
	memset(&params, 0, sizeof(params));

	key_count = zend_hash_num_elements(Z_ARRVAL_P(keysfp));
	if (!key_count) {
		zend_throw_error(NULL, "%s(): at least one key is required",
		                 get_active_function_name());
		RETURN_FALSE;
	}

	keys = ecalloc(key_count, sizeof(*keys));

	ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(keysfp), val) {
		if (Z_TYPE_P(val) != IS_STRING) {
			ret = RNP_ERROR_BAD_PARAMETERS;
			goto done;
		}
		if ((ret = rnp_locate_key(pffi->ffi, "fingerprint", Z_STRVAL_P(val), &keys[i]))) {
			goto done;
		}
		if (!keys[i]) {
			ret = RNP_ERROR_KEY_NOT_FOUND;
			goto done;
		}
		i++;
	}
	ZEND_HASH_FOREACH_END();

	if ((ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(signing_key_fp), &signing_key))) {
		goto done;
	}
	if (!signing_key) {
		ret = RNP_ERROR_KEY_NOT_FOUND;
		goto done;
	}
	if ((ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(encryption_key_fp), &encryption_key))) {
		goto done;
	}
	if (!encryption_key) {
		ret = RNP_ERROR_KEY_NOT_FOUND;
		goto done;
	}

	if (options && Z_TYPE_P(options) == IS_ARRAY) {
		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "hash", sizeof("hash") - 1)) != NULL &&
		    Z_TYPE_P(opt) == IS_STRING) {
			params.hash = Z_STRVAL_P(opt);
		}
		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "cipher", sizeof("cipher") - 1)) != NULL &&
		    Z_TYPE_P(opt) == IS_STRING) {
			params.cipher = Z_STRVAL_P(opt);
		}
		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "aead", sizeof("aead") - 1)) != NULL &&
		    Z_TYPE_P(opt) == IS_STRING) {
			params.aead = Z_STRVAL_P(opt);
		}
	}

	if ((ret = rnp_output_to_memory(&output, 0))) {
		goto done;
	}

	if ((ret = rnp_backup_archive_create(pffi->ffi, keys, key_count, signing_key,
	                                     encryption_key, &params, output))) {
		goto done;
	}

	if ((ret = rnp_output_memory_get_buf(output, &buf, &buf_len, false))) {
		goto done;
	}

	ZVAL_STRINGL(return_value, (char *) buf, buf_len);
done:
	for (i = 0; i < key_count; i++) {
		if (keys[i]) {
			(void) rnp_key_handle_destroy(keys[i]);
		}
	}
	efree(keys);
	if (signing_key) {
		(void) rnp_key_handle_destroy(signing_key);
	}
	if (encryption_key) {
		(void) rnp_key_handle_destroy(encryption_key);
	}
	(void) rnp_output_destroy(output);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}
#else
	zend_throw_error(NULL,
	                 "%s(): needs a librnp build with backup archive support",
	                 get_active_function_name());
	RETURN_FALSE;
#endif
}

PHP_FUNCTION(rnp_backup_archive_load)
{
#ifdef HAVE_RNP_BACKUP_ARCHIVE_LOAD
	zval *zffi;
	zend_string *input;
	zend_string *decryption_key_fp;
	zend_string *signing_key_public_fp;

	rnp_result_t     ret = RNP_ERROR_GENERIC;
	php_rnp_ffi_t   *pffi;
	rnp_key_handle_t decryption_key = NULL;
	rnp_key_handle_t signing_key_public = NULL;
	rnp_input_t      mem_input = NULL;

	ZEND_PARSE_PARAMETERS_START(4, 4);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(input)
		Z_PARAM_STR(decryption_key_fp)
		Z_PARAM_STR(signing_key_public_fp)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	if ((ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(decryption_key_fp), &decryption_key))) {
		goto done;
	}
	if (!decryption_key) {
		ret = RNP_ERROR_KEY_NOT_FOUND;
		goto done;
	}
	if ((ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(signing_key_public_fp), &signing_key_public))) {
		goto done;
	}
	if (!signing_key_public) {
		ret = RNP_ERROR_KEY_NOT_FOUND;
		goto done;
	}

	if ((ret = rnp_input_from_memory(&mem_input, (uint8_t *) ZSTR_VAL(input), ZSTR_LEN(input), false))) {
		goto done;
	}

	ret = rnp_backup_archive_load(pffi->ffi, mem_input, decryption_key, signing_key_public);
done:
	if (decryption_key) {
		(void) rnp_key_handle_destroy(decryption_key);
	}
	if (signing_key_public) {
		(void) rnp_key_handle_destroy(signing_key_public);
	}
	(void) rnp_input_destroy(mem_input);

	RETURN_BOOL(ret == RNP_SUCCESS);
#else
	zend_throw_error(NULL,
	                 "%s(): needs a librnp build with backup archive support",
	                 get_active_function_name());
	RETURN_FALSE;
#endif
}

PHP_FUNCTION(rnp_entropy_encode_human_readable)
{
#ifdef HAVE_RNP_ENTROPY_ENCODE_HUMAN_READABLE
	zval *zffi;
	zval *options = NULL;

	rnp_result_t                  ret;
	php_rnp_ffi_t                *pffi;
	rnp_entropy_encoding_params_t params;
	char                         *structured = NULL;
	char                         *flat = NULL;

	ZEND_PARSE_PARAMETERS_START(1, 2);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_OPTIONAL
		Z_PARAM_ARRAY(options)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);
	php_rnp_fill_entropy_params(options, &params);

	ret = rnp_entropy_encode_human_readable(pffi->ffi, &params, &structured, &flat);
	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	array_init(return_value);
	add_assoc_string(return_value, "structured", structured ? structured : "");
	add_assoc_string(return_value, "flat", flat ? flat : "");
	rnp_buffer_destroy(structured);
	rnp_buffer_destroy(flat);
#else
	zend_throw_error(NULL,
	                 "%s(): needs a librnp build with entropy encoding support",
	                 get_active_function_name());
	RETURN_FALSE;
#endif
}

PHP_FUNCTION(rnp_entropy_decode_human_readable)
{
#ifdef HAVE_RNP_ENTROPY_DECODE_HUMAN_READABLE
	zend_string *structured_form;
	zval *options = NULL;

	rnp_entropy_encoding_params_t params;
	char                         *flat = NULL;

	ZEND_PARSE_PARAMETERS_START(1, 2);
		Z_PARAM_STR(structured_form)
		Z_PARAM_OPTIONAL
		Z_PARAM_ARRAY(options)
	ZEND_PARSE_PARAMETERS_END();

	php_rnp_fill_entropy_params(options, &params);

	if (rnp_entropy_decode_human_readable(ZSTR_VAL(structured_form), &params, &flat) !=
	    RNP_SUCCESS) {
		RETURN_FALSE;
	}

	RETVAL_STRING(flat ? flat : "");
	rnp_buffer_destroy(flat);
#else
	zend_throw_error(NULL,
	                 "%s(): needs a librnp build with entropy encoding support",
	                 get_active_function_name());
	RETURN_FALSE;
#endif
}

PHP_FUNCTION(rnp_entropy_encoding_validate)
{
#ifdef HAVE_RNP_ENTROPY_ENCODING_VALIDATE
	zend_string *structured_form;
	zval *options = NULL;

	rnp_entropy_encoding_params_t params;

	ZEND_PARSE_PARAMETERS_START(1, 2);
		Z_PARAM_STR(structured_form)
		Z_PARAM_OPTIONAL
		Z_PARAM_ARRAY(options)
	ZEND_PARSE_PARAMETERS_END();

	php_rnp_fill_entropy_params(options, &params);

	RETURN_BOOL(rnp_entropy_encoding_validate(ZSTR_VAL(structured_form), &params) ==
	            RNP_SUCCESS);
#else
	zend_throw_error(NULL,
	                 "%s(): needs a librnp build with entropy encoding support",
	                 get_active_function_name());
	RETURN_FALSE;
#endif
}

PHP_FUNCTION(rnp_op_encrypt)
{
	zval *zffi;
	zend_string *message;
	zval *keysfp;
	zval *options = NULL;
	zval *current_keyfp;

	rnp_result_t   ret = RNP_ERROR_GENERIC;
	php_rnp_ffi_t *pffi;
	rnp_input_t mem_input = NULL;
	rnp_output_t mem_output = NULL;
	rnp_op_encrypt_t encrypt = NULL;
	uint8_t *encrypted_buf;
	size_t   encrypted_len;
	bool add_signature = false;
	const char *password = NULL;

	ZEND_PARSE_PARAMETERS_START(3, 4);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(message)
		Z_PARAM_ARRAY(keysfp)
		Z_PARAM_OPTIONAL
		Z_PARAM_ARRAY(options)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_input_from_memory(&mem_input, (uint8_t *)ZSTR_VAL(message), ZSTR_LEN(message), false);
	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	ret = rnp_output_to_memory(&mem_output, 0);
	if (ret != RNP_SUCCESS) {
		goto done;
	}

	if ((ret = rnp_op_encrypt_create(&encrypt, pffi->ffi, mem_input, mem_output))) {
		goto done;
	}
	/* apply options*/
	if (ZEND_NUM_ARGS() > 3 && options && Z_TYPE_P(options) == IS_ARRAY) {
		zval *opt;
		const char *compression_alg = NULL;
		const char *cipher = NULL;
		int compression_level = 0;

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "compression_alg", sizeof("compression_alg") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_STRING) {
			compression_alg = Z_STRVAL_P(opt);
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "compression_level", sizeof("compression_level") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_LONG) {
			compression_level = Z_LVAL_P(opt);
		}

		if (compression_alg && compression_level) {
			if ((ret = rnp_op_encrypt_set_compression(encrypt, compression_alg, compression_level))) {
				goto done;
			}
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "armor", sizeof("armor")  - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_TRUE) {
			if ((ret = rnp_op_encrypt_set_armor(encrypt, true))) {
				goto done;
			}
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "add_signature", sizeof("add_signature")  - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_TRUE) {
			add_signature = true;
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "hash", sizeof("hash") - 1)) != NULL &&
		        Z_TYPE_P(opt) == IS_STRING) {
			if ((ret = rnp_op_encrypt_set_hash(encrypt, Z_STRVAL_P(opt)))) {
				goto done;
			}
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "creation_time", sizeof("creation_time") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_LONG) {
			if ((ret = rnp_op_encrypt_set_creation_time(encrypt, Z_LVAL_P(opt)))) {
				goto done;
			}
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "expiration_time", sizeof("expiration_time") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_LONG) {
			if ((ret = rnp_op_encrypt_set_expiration_time(encrypt, Z_LVAL_P(opt)))) {
				goto done;
			}
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "cipher", sizeof("cipher") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_STRING) {
			cipher = Z_STRVAL_P(opt);
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "password", sizeof("password") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_STRING) {
			if ((ret = rnp_op_encrypt_add_password(encrypt, Z_STRVAL_P(opt), NULL, 0, cipher))) {
				goto done;
			}
			password = Z_STRVAL_P(opt);
		}

		if (cipher != NULL) {
			if ((ret = rnp_op_encrypt_set_cipher(encrypt, cipher))) {
				goto done;
			}
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "aead", sizeof("aead") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_STRING) {
			if ((ret = rnp_op_encrypt_set_aead(encrypt, Z_STRVAL_P(opt)))) {
				goto done;
			}
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "aead_bits", sizeof("aead_bits") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_LONG) {
			if ((ret = rnp_op_encrypt_set_aead_bits(encrypt, Z_LVAL_P(opt)))) {
				goto done;
			}
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "flags", sizeof("flags") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_LONG) {
			if ((ret = rnp_op_encrypt_set_flags(encrypt, Z_LVAL_P(opt)))) {
				goto done;
			}
		}

		/* Version 6 Public-Key Encrypted Session Key packets, which produce a
		 * version 2 SEIPD packet where the recipients allow it (RFC 9580). */
		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "pkesk_v6", sizeof("pkesk_v6") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_TRUE) {
#ifdef HAVE_RNP_OP_ENCRYPT_ENABLE_PKESK_V6
			if ((ret = rnp_op_encrypt_enable_pkesk_v6(encrypt))) {
				goto done;
			}
#else
			php_rnp_unsupported_option("pkesk_v6", "the crypto refresh");
			ret = RNP_ERROR_NOT_SUPPORTED;
			goto done;
#endif
		}

		/* Version 6 Symmetric-Key Encrypted Session Key packets, which produce a
		 * version 2 SEIPD packet where an AEAD algorithm is chosen (RFC 9580). */
		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "skesk_v6", sizeof("skesk_v6") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_TRUE) {
#ifdef HAVE_RNP_OP_ENCRYPT_ENABLE_SKESK_V6
			if ((ret = rnp_op_encrypt_enable_skesk_v6(encrypt))) {
				goto done;
			}
#else
			php_rnp_unsupported_option("skesk_v6", "the crypto refresh");
			ret = RNP_ERROR_NOT_SUPPORTED;
			goto done;
#endif
		}

		/* Prefer post-quantum encryption subkeys over classical ones. This must
		 * precede the addition of the recipients, which selects the subkeys. */
		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "prefer_pqc", sizeof("prefer_pqc") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_TRUE) {
#ifdef HAVE_RNP_OP_ENCRYPT_PREFER_PQC_ENC_SUBKEY
			if ((ret = rnp_op_encrypt_prefer_pqc_enc_subkey(encrypt))) {
				goto done;
			}
#else
			php_rnp_unsupported_option("prefer_pqc", "post-quantum cryptography");
			ret = RNP_ERROR_NOT_SUPPORTED;
			goto done;
#endif
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "file_name", sizeof("file_name") - 1)) != NULL &&
		        Z_TYPE_P(opt) == IS_STRING) {
			if ((ret = rnp_op_encrypt_set_file_name(encrypt, Z_STRVAL_P(opt)))) {
				goto done;
			}
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "file_mtime", sizeof("file_mtime") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_LONG) {
			if ((ret = rnp_op_encrypt_set_file_mtime(encrypt, Z_LVAL_P(opt)))) {
				goto done;
			}
		}
	}

	/* iterate over keysfp array */
	if (zend_hash_num_elements(Z_ARRVAL_P(keysfp)) == 0) {
		if (password) {
			/* Array with recipient keys is empty, but password is set,
			 * so encryption operation still can be executed.
			 * */
			goto skip_recipients;
		}
		ret = RNP_ERROR_BAD_PARAMETERS;
		goto done;
	}
	ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(keysfp), current_keyfp) {
		ZVAL_DEREF(current_keyfp);

		rnp_key_handle_t kh = NULL;

		if (Z_TYPE_P(current_keyfp) != IS_STRING) {
			continue;
		}

		ret = rnp_locate_key(pffi->ffi, "fingerprint", Z_STRVAL_P(current_keyfp), &kh);

		if (ret == RNP_SUCCESS) {
			ret = rnp_op_encrypt_add_recipient(encrypt, kh);
		}

		if (ret == RNP_SUCCESS && add_signature) {
			ret = rnp_op_encrypt_add_signature(encrypt, kh, NULL);
		}

		rnp_key_handle_destroy(kh);

		if (ret != RNP_SUCCESS) {
			goto done;
		}
	} ZEND_HASH_FOREACH_END();

skip_recipients:

	if ((ret = rnp_op_encrypt_execute(encrypt)) != RNP_SUCCESS) {
		goto done;
	}

	/* return encrypted data as a PHP string */
	ret = rnp_output_memory_get_buf(mem_output, &encrypted_buf, &encrypted_len, false);

	if (ret == RNP_SUCCESS) {
		ZVAL_STRINGL(return_value, (char *)encrypted_buf, encrypted_len);
	}

done:
	(void) rnp_op_encrypt_destroy(encrypt);
	(void) rnp_input_destroy(mem_input);
	(void) rnp_output_destroy(mem_output);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}
}

PHP_FUNCTION(rnp_decrypt)
{
	zval *zffi;
	zend_string *input;

	rnp_result_t   ret = RNP_ERROR_DECRYPT_FAILED;
	php_rnp_ffi_t *pffi;
	rnp_input_t mem_input = NULL;
	rnp_output_t mem_output = NULL;

	uint8_t *decrypted_buf;
	size_t   decrypted_len;

	ZEND_PARSE_PARAMETERS_START(2, 2);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(input)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_input_from_memory(&mem_input, (uint8_t *)ZSTR_VAL(input), ZSTR_LEN(input), false);
	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	ret = rnp_output_to_memory(&mem_output, 0);
	if (ret != RNP_SUCCESS) {
		goto done;
	}

	if ((ret = rnp_decrypt(pffi->ffi, mem_input, mem_output)) != RNP_SUCCESS) {
		goto done;
	}

	/* return decrypted data as a PHP string */
	ret = rnp_output_memory_get_buf(mem_output, &decrypted_buf, &decrypted_len, false);

	if (ret == RNP_SUCCESS) {
		ZVAL_STRINGL(return_value, (char *)decrypted_buf, decrypted_len);
	}
done:
	(void) rnp_input_destroy(mem_input);
	(void) rnp_output_destroy(mem_output);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}
}

PHP_FUNCTION(rnp_locate_key)
{
	zval *zffi;
	zend_string *identifier_type;
	zend_string *identifier;

	rnp_result_t     ret;
	php_rnp_ffi_t   *pffi;
	rnp_key_handle_t kh = NULL;
	char            *fprint = NULL;

	ZEND_PARSE_PARAMETERS_START(3, 3);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(identifier_type)
		Z_PARAM_STR(identifier)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, ZSTR_VAL(identifier_type), ZSTR_VAL(identifier), &kh);

	if (ret != RNP_SUCCESS || !kh) {
		RETURN_FALSE;
	}

	if ((ret = rnp_key_get_fprint(kh, &fprint))) {
		rnp_key_handle_destroy(kh);
		RETURN_FALSE;
	}

	ZVAL_STRINGL(return_value, fprint, strlen(fprint));

	rnp_buffer_destroy(fprint);
	rnp_key_handle_destroy(kh);
}

PHP_FUNCTION(rnp_list_keys)
{
	zval *zffi;
	zend_string *identifier_type;

	rnp_result_t              ret;
	php_rnp_ffi_t            *pffi;
	rnp_key_handle_t          kh = NULL;
	rnp_identifier_iterator_t it = NULL;
	char                     *fprint = NULL;
	const char               *identifier = NULL;

	ZEND_PARSE_PARAMETERS_START(2, 2);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(identifier_type)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_identifier_iterator_create(pffi->ffi, &it, ZSTR_VAL(identifier_type));

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	array_init(return_value);

	while ((ret = rnp_identifier_iterator_next(it, &identifier)) == RNP_SUCCESS) {
		if (!identifier) {
			break;
		}

		ret = rnp_locate_key(pffi->ffi, ZSTR_VAL(identifier_type), identifier, &kh);

		if (ret != RNP_SUCCESS || !kh) {
			goto done;
		}

		ret = rnp_key_get_fprint(kh, &fprint);

		if (ret != RNP_SUCCESS) {
			rnp_key_handle_destroy(kh);
			goto done;
		}

		add_assoc_string(return_value, identifier, fprint);

		rnp_buffer_destroy(fprint);
		rnp_key_handle_destroy(kh);
	}

done:
	rnp_identifier_iterator_destroy(it);
	if (ret != RNP_SUCCESS) {
		zval_ptr_dtor(return_value);
		RETURN_FALSE;
	}
}

static rnp_result_t php_rnp_fill_uid_info(zval *uid_array, rnp_uid_handle_t uidh)
{
	rnp_result_t ret;
	void *data = NULL;
	size_t data_len = 0;
	uint32_t val32;
	bool boolval;
	size_t sigcount = 0;

	if ((ret = rnp_uid_get_data(uidh, &data, &data_len))) {
		return ret;
	}
	add_assoc_stringl(uid_array, "data", (char *)data, data_len);
	rnp_buffer_destroy(data);

	if ((ret = rnp_uid_get_type(uidh, &val32))) {
		return ret;
	}
	add_assoc_long(uid_array, "type", (zend_long)val32);

	if ((ret = rnp_uid_is_primary(uidh, &boolval))) {
		return ret;
	}
	add_assoc_bool(uid_array, "is_primary", boolval);

	if ((ret = rnp_uid_is_valid(uidh, &boolval))) {
		return ret;
	}
	add_assoc_bool(uid_array, "is_valid", boolval);

	if ((ret = rnp_uid_is_revoked(uidh, &boolval))) {
		return ret;
	}
	add_assoc_bool(uid_array, "is_revoked", boolval);

	if ((ret = rnp_uid_get_signature_count(uidh, &sigcount))) {
		return ret;
	}
	add_assoc_long(uid_array, "signature_count", (zend_long)sigcount);

	return RNP_SUCCESS;
}

PHP_FUNCTION(rnp_key_get_info)
{
	zval *zffi;
	zend_string *key_fp;

	rnp_result_t              ret;
	php_rnp_ffi_t            *pffi;
	rnp_key_handle_t          kh = NULL;
	bool                      boolval = false;
	char                     *strval = NULL;
	char                     *fprint = NULL;
	uint32_t                  val32;
	uint64_t                  val64;
	zval subkeys;
	zval uids;

	ZEND_PARSE_PARAMETERS_START(2, 2);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(key_fp)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(key_fp), &kh);

	if (ret != RNP_SUCCESS || !kh) {
		RETURN_FALSE;
	}

	array_init(return_value);

	if ((ret = rnp_key_is_primary(kh, &boolval))) {
		goto done;
	}
	if (boolval) {
		size_t count = 0;
		size_t i;

		/* uid-s*/
		ret = rnp_key_get_uid_count(kh, &count);
		if (ret != RNP_SUCCESS) {
			goto done;
		}
		array_init_size(&uids, count);

		for (i = 0; i < count; i++) {
			rnp_uid_handle_t uidh = NULL;
			zval uid_array;

			ret = rnp_key_get_uid_handle_at(kh, i, &uidh);

			if (ret != RNP_SUCCESS || !uidh) {
				continue;
			}

			array_init(&uid_array);
			ret = php_rnp_fill_uid_info(&uid_array, uidh);
			(void) rnp_uid_handle_destroy(uidh);

			if (ret != RNP_SUCCESS) {
				zval_ptr_dtor(&uid_array);
				continue;
			}

			add_index_zval(&uids, i, &uid_array);
		}

		add_assoc_zval(return_value, "uids", &uids);

		/* subkeys */
		ret = rnp_key_get_subkey_count(kh, &count);
		if (ret != RNP_SUCCESS) {
			goto done;
		}
		array_init_size(&subkeys, count);

		for (i = 0; i < count; i++) {
			rnp_key_handle_t sub_kh = NULL;

			ret = rnp_key_get_subkey_at(kh, i, &sub_kh);

			if (ret != RNP_SUCCESS) {
				continue;
			}

			ret = rnp_key_get_fprint(sub_kh, &fprint);

			if (ret != RNP_SUCCESS) {
				rnp_key_handle_destroy(sub_kh);
				continue;
			}

			add_index_string(&subkeys, i, fprint);

			rnp_key_handle_destroy(sub_kh);
			rnp_buffer_destroy(fprint);
		}

		add_assoc_zval(return_value, "subkeys", &subkeys);
	}

	add_assoc_bool(return_value, "is_primary", boolval);


	if ((ret = rnp_key_is_sub(kh, &boolval))) {
		goto done;
	}
	add_assoc_bool(return_value, "is_sub", boolval);

	if ((ret = rnp_key_is_valid(kh, &boolval))) {
		goto done;
	}
	add_assoc_bool(return_value, "is_valid", boolval);

	if ((ret = rnp_key_is_revoked(kh, &boolval))) {
		goto done;
	}
	add_assoc_bool(return_value, "is_revoked", boolval);
	if (boolval) {
		if ((ret = rnp_key_is_superseded(kh, &boolval))) {
			goto done;
		}
		add_assoc_bool(return_value, "is_superseded", boolval);

		if ((ret = rnp_key_is_compromised(kh, &boolval))) {
			goto done;
		}
		add_assoc_bool(return_value, "is_compromised", boolval);

		if ((ret = rnp_key_is_retired(kh, &boolval))) {
			goto done;
		}
		add_assoc_bool(return_value, "is_retired", boolval);
	}

	if ((ret = rnp_key_is_expired(kh, &boolval))) {
		goto done;
	}
	add_assoc_bool(return_value, "is_expired", boolval);

	if ((ret = rnp_key_have_secret(kh, &boolval))) {
		goto done;
	}
	add_assoc_bool(return_value, "have_secret", boolval);
	if (boolval) {
		if ((ret = rnp_key_is_locked(kh, &boolval))) {
			goto done;
		}
		add_assoc_bool(return_value, "is_locked", boolval);

		if ((ret = rnp_key_is_protected(kh, &boolval))) {
			goto done;
		}
		add_assoc_bool(return_value, "is_protected", boolval);
	}

	if ((ret = rnp_key_have_public(kh, &boolval))) {
		goto done;
	}
	add_assoc_bool(return_value, "have_public", boolval);

#if defined(SIZEOF_ZEND_LONG) && SIZEOF_ZEND_LONG >= 8
	if ((ret = rnp_key_valid_till64(kh, &val64))) {
		goto done;
	}
	add_assoc_long(return_value, "valid_till", (zend_long)val64);
#else
	if ((ret = rnp_key_valid_till(kh, &val32))) {
		goto done;
	}
	add_assoc_long(return_value, "valid_till", (zend_long)val32);
#endif

	if ((ret = rnp_key_get_expiration(kh, &val32))) {
		goto done;
	}
	add_assoc_long(return_value, "expiration", (zend_long)val32);

	if ((ret = rnp_key_get_bits(kh, &val32))) {
		goto done;
	}
	add_assoc_long(return_value, "bits", (zend_long)val32);

	if ((ret = rnp_key_get_alg(kh, &strval))) {
		goto done;
	}
	add_assoc_string(return_value, "alg", strval);
	rnp_buffer_destroy(strval);

	if ((ret = rnp_key_get_version(kh, &val32))) {
		goto done;
	}
	add_assoc_long(return_value, "version", (zend_long)val32);

	{
		size_t revoker_count = 0;
		size_t i;
		zval revokers;

		array_init(&revokers);

		if ((ret = rnp_key_get_revoker_count(kh, &revoker_count))) {
			zval_ptr_dtor(&revokers);
			goto done;
		}

		for (i = 0; i < revoker_count; i++) {
			char *revoker = NULL;

			if (rnp_key_get_revoker_at(kh, i, &revoker) == RNP_SUCCESS && revoker) {
				add_next_index_string(&revokers, revoker);
				rnp_buffer_destroy(revoker);
			}
		}

		add_assoc_zval(return_value, "revokers", &revokers);
	}
done:
	if (ret != RNP_SUCCESS) {
		zval_ptr_dtor(return_value);
		RETURN_FALSE;
	}
}

PHP_FUNCTION(rnp_key_export)
{
	zval *zffi;
	zend_string *key_fp;
	zend_long flags;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;
	rnp_output_t mem_output = NULL;
	rnp_key_handle_t kh = NULL;

	uint8_t *exported_buf;
	size_t   exported_len;

	ZEND_PARSE_PARAMETERS_START(3, 3);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(key_fp)
		Z_PARAM_LONG(flags)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(key_fp), &kh);

	if (ret != RNP_SUCCESS || !kh) {
		RETURN_FALSE;
	}

	ret = rnp_output_to_memory(&mem_output, 0);
	if (ret != RNP_SUCCESS) {
		goto done;
	}

	ret = rnp_key_export(kh, mem_output, flags);

	if (ret != RNP_SUCCESS) {
		goto done;
	}

	ret = rnp_output_memory_get_buf(mem_output, &exported_buf, &exported_len, false);

	if (ret == RNP_SUCCESS) {
		ZVAL_STRINGL(return_value, (char *)exported_buf, exported_len);
	}
done:
	(void) rnp_key_handle_destroy(kh);
	(void) rnp_output_destroy(mem_output);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}
}

PHP_FUNCTION(rnp_key_export_autocrypt)
{
	zval *zffi;
	zend_string *key_fp;
	zend_string *subkey_fp;
	zend_string *uid;
	zend_long flags;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;
	rnp_output_t mem_output = NULL;
	rnp_key_handle_t kh = NULL;
	rnp_key_handle_t subkh = NULL;
	const char *uid_str = NULL;

	uint8_t *exported_buf;
	size_t   exported_len;

	ZEND_PARSE_PARAMETERS_START(5, 5);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(key_fp)
		Z_PARAM_STR(subkey_fp)
		Z_PARAM_STR(uid)
		Z_PARAM_LONG(flags)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(key_fp), &kh);

	if (ret != RNP_SUCCESS || !kh) {
		RETURN_FALSE;
	}

	ret = rnp_output_to_memory(&mem_output, 0);
	if (ret != RNP_SUCCESS) {
		goto done;
	}

	if (ZSTR_LEN(subkey_fp) > 0) {
		ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(subkey_fp), &subkh);
		if (ret != RNP_SUCCESS) {
			goto done;
		}
	}

	if (ZSTR_LEN(uid) > 0) {
		uid_str = ZSTR_VAL(uid);
	}

	ret = rnp_key_export_autocrypt(kh, subkh, uid_str, mem_output, flags);

	if (ret != RNP_SUCCESS) {
		goto done;
	}

	ret = rnp_output_memory_get_buf(mem_output, &exported_buf, &exported_len, false);

	if (ret == RNP_SUCCESS) {
		ZVAL_STRINGL(return_value, (char *)exported_buf, exported_len);
	}
done:
	(void) rnp_key_handle_destroy(kh);
	(void) rnp_key_handle_destroy(subkh);
	(void) rnp_output_destroy(mem_output);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}
}

PHP_FUNCTION(rnp_import_keys)
{
	zval *zffi;
	zend_string *input;
	zend_long flags;

	php_rnp_ffi_t *pffi;
	rnp_result_t ret;
	rnp_input_t mem_input;
	char *results = NULL;

	ZEND_PARSE_PARAMETERS_START(3, 3);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(input)
		Z_PARAM_LONG(flags)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_input_from_memory(&mem_input, (uint8_t *)ZSTR_VAL(input), ZSTR_LEN(input), false);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	ret = rnp_import_keys(pffi->ffi, mem_input, flags, &results);

	if (ret == RNP_SUCCESS) {
		ZVAL_STRING(return_value, results);
		rnp_buffer_destroy(results);
	}

	(void) rnp_input_destroy(mem_input);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}
}

PHP_FUNCTION(rnp_key_remove)
{
	zval *zffi;
	zend_string *key_fp;
	zend_long flags;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;
	rnp_key_handle_t kh = NULL;


	ZEND_PARSE_PARAMETERS_START(3, 3);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(key_fp)
		Z_PARAM_LONG(flags)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(key_fp), &kh);

	if (ret != RNP_SUCCESS || !kh) {
		RETURN_FALSE;
	}

	ret = rnp_key_remove(kh, flags);

	(void) rnp_key_handle_destroy(kh);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	RETURN_TRUE;
}

PHP_FUNCTION(rnp_key_revoke)
{
	zval *zffi;
	zend_string *key_fp;
	zend_long flags;
	zval *options = NULL;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;
	rnp_key_handle_t kh = NULL;
	const char *hash = NULL;
	const char *code = NULL;
	const char *reason = NULL;

	ZEND_PARSE_PARAMETERS_START(3, 4);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(key_fp)
		Z_PARAM_LONG(flags)
		Z_PARAM_OPTIONAL
		Z_PARAM_ARRAY(options)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(key_fp), &kh);

	if (ret != RNP_SUCCESS || !kh) {
		RETURN_FALSE;
	}

	/* apply options*/
	if (ZEND_NUM_ARGS() > 3 && options && Z_TYPE_P(options) == IS_ARRAY) {
		zval *opt;

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "hash", sizeof("hash") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_STRING) {
			hash = Z_STRVAL_P(opt);
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "code", sizeof("code") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_STRING) {
			code = Z_STRVAL_P(opt);
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "reason", sizeof("reason") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_STRING) {
			reason = Z_STRVAL_P(opt);
		}
	}

	ret = rnp_key_revoke(kh, flags, hash, code, reason);

	(void) rnp_key_handle_destroy(kh);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	RETURN_TRUE;
}

PHP_FUNCTION(rnp_key_export_revocation)
{
	zval *zffi;
	zend_string *key_fp;
	zend_long flags;
	zval *options = NULL;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;
	rnp_key_handle_t kh = NULL;
	rnp_output_t mem_output = NULL;
	const char *hash = NULL;
	const char *code = NULL;
	const char *reason = NULL;

	uint8_t *exported_buf;
	size_t   exported_len;

	ZEND_PARSE_PARAMETERS_START(3, 4);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(key_fp)
		Z_PARAM_LONG(flags)
		Z_PARAM_OPTIONAL
		Z_PARAM_ARRAY(options)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(key_fp), &kh);

	if (ret != RNP_SUCCESS || !kh) {
		RETURN_FALSE;
	}

	ret = rnp_output_to_memory(&mem_output, 0);
	if (ret != RNP_SUCCESS) {
		goto done;
	}

	/* apply options*/
	if (ZEND_NUM_ARGS() > 3 && options && Z_TYPE_P(options) == IS_ARRAY) {
		zval *opt;

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "hash", sizeof("hash") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_STRING) {
			hash = Z_STRVAL_P(opt);
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "code", sizeof("code") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_STRING) {
			code = Z_STRVAL_P(opt);
		}

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "reason", sizeof("reason") - 1)) != NULL &&
			Z_TYPE_P(opt) == IS_STRING) {
			reason = Z_STRVAL_P(opt);
		}
	}

	ret = rnp_key_export_revocation(kh, mem_output, flags, hash, code, reason);

	if (ret != RNP_SUCCESS) {
		goto done;
	}

	ret = rnp_output_memory_get_buf(mem_output, &exported_buf, &exported_len, false);

	if (ret == RNP_SUCCESS) {
		ZVAL_STRINGL(return_value, (char *)exported_buf, exported_len);
	}
done:
	(void) rnp_key_handle_destroy(kh);
	(void) rnp_output_destroy(mem_output);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}
}

PHP_FUNCTION(rnp_import_signatures)
{
	zval *zffi;
	zend_string *input;
	zend_long flags;

	php_rnp_ffi_t *pffi;
	rnp_result_t ret;
	rnp_input_t mem_input;
	char *results = NULL;

	ZEND_PARSE_PARAMETERS_START(3, 3);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(input)
		Z_PARAM_LONG(flags)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_input_from_memory(&mem_input, (uint8_t *)ZSTR_VAL(input), ZSTR_LEN(input), false);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	ret = rnp_import_signatures(pffi->ffi, mem_input, flags, &results);

	if (ret == RNP_SUCCESS) {
		ZVAL_STRING(return_value, results);
		rnp_buffer_destroy(results);
	}

	(void) rnp_input_destroy(mem_input);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}
}

PHP_FUNCTION(rnp_key_get_signatures)
{
	zval *zffi;
	zend_string *key_fp;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;
	rnp_key_handle_t kh = NULL;
	size_t count = 0;
	size_t i;

	ZEND_PARSE_PARAMETERS_START(2, 2);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(key_fp)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(key_fp), &kh);

	if (ret != RNP_SUCCESS || !kh) {
		RETURN_FALSE;
	}

	array_init(return_value);

	if ((ret = rnp_key_get_signature_count(kh, &count))) {
		goto done;
	}

	for (i = 0; i < count; i++) {
		rnp_signature_handle_t sig = NULL;
		zval sig_array_item;

		if ((ret = rnp_key_get_signature_at(kh, i, &sig))) {
			goto done;
		}

		array_init(&sig_array_item);
		ret = php_rnp_fill_signature_info(&sig_array_item, sig, true, true);
		(void) rnp_signature_handle_destroy(sig);

		if (ret != RNP_SUCCESS) {
			zval_ptr_dtor(&sig_array_item);
			goto done;
		}

		add_next_index_zval(return_value, &sig_array_item);
	}

done:
	(void) rnp_key_handle_destroy(kh);

	if (ret != RNP_SUCCESS) {
		zval_ptr_dtor(return_value);
		RETURN_FALSE;
	}
}

static rnp_result_t php_rnp_locate_uid_handle(rnp_key_handle_t key,
					      const char *uid,
					      rnp_uid_handle_t *uidh)
{
	rnp_result_t ret;
	size_t count = 0;
	size_t i;

	*uidh = NULL;

	if ((ret = rnp_key_get_uid_count(key, &count))) {
		return ret;
	}

	for (i = 0; i < count; i++) {
		char *uid_str = NULL;

		if (rnp_key_get_uid_at(key, i, &uid_str) != RNP_SUCCESS || !uid_str) {
			continue;
		}

		if (!strcmp(uid_str, uid)) {
			rnp_buffer_destroy(uid_str);
			return rnp_key_get_uid_handle_at(key, i, uidh);
		}

		rnp_buffer_destroy(uid_str);
	}

	return RNP_ERROR_NOT_FOUND;
}

PHP_FUNCTION(rnp_uid_get_signatures)
{
	zval *zffi;
	zend_string *key_fp;
	zend_string *uid;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;
	rnp_key_handle_t kh = NULL;
	rnp_uid_handle_t uidh = NULL;
	size_t count = 0;
	size_t i;

	ZEND_PARSE_PARAMETERS_START(3, 3);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(key_fp)
		Z_PARAM_STR(uid)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(key_fp), &kh);

	if (ret != RNP_SUCCESS || !kh) {
		RETURN_FALSE;
	}

	ret = php_rnp_locate_uid_handle(kh, ZSTR_VAL(uid), &uidh);

	if (ret != RNP_SUCCESS || !uidh) {
		rnp_key_handle_destroy(kh);
		RETURN_FALSE;
	}

	array_init(return_value);

	if ((ret = rnp_uid_get_signature_count(uidh, &count))) {
		goto done;
	}

	for (i = 0; i < count; i++) {
		rnp_signature_handle_t sig = NULL;
		zval sig_array_item;

		if ((ret = rnp_uid_get_signature_at(uidh, i, &sig))) {
			goto done;
		}

		array_init(&sig_array_item);
		ret = php_rnp_fill_signature_info(&sig_array_item, sig, true, true);
		(void) rnp_signature_handle_destroy(sig);

		if (ret != RNP_SUCCESS) {
			zval_ptr_dtor(&sig_array_item);
			goto done;
		}

		add_next_index_zval(return_value, &sig_array_item);
	}

done:
	(void) rnp_uid_handle_destroy(uidh);
	(void) rnp_key_handle_destroy(kh);

	if (ret != RNP_SUCCESS) {
		zval_ptr_dtor(return_value);
		RETURN_FALSE;
	}
}

static rnp_result_t php_rnp_key_signature_add_pref_list(rnp_signature_handle_t sig,
							zval *options,
							const char *name,
							size_t name_len,
							rnp_result_t (*add_fn)(rnp_signature_handle_t,
									       const char *))
{
	zval *list;
	zval *item;
	rnp_result_t ret;

	if ((list = zend_hash_str_find(Z_ARRVAL_P(options), name, name_len)) == NULL ||
	    Z_TYPE_P(list) != IS_ARRAY) {
		return RNP_SUCCESS;
	}
	ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(list), item) {
		ZVAL_DEREF(item);

		if (Z_TYPE_P(item) != IS_STRING) {
			continue;
		}

		if ((ret = add_fn(sig, Z_STRVAL_P(item)))) {
			return ret;
		}
	} ZEND_HASH_FOREACH_END();

	return RNP_SUCCESS;
}

static rnp_result_t php_rnp_key_signature_apply_options(rnp_signature_handle_t sig,
							php_rnp_ffi_t *pffi,
							zval *options)
{
	rnp_result_t ret;
	zval *opt;
	zval *opt2;
	const char *revocation_code = NULL;
	const char *revocation_reason = NULL;
	bool have_trust_level = false;
	bool have_trust_amount = false;
	uint8_t trust_level = 0;
	uint8_t trust_amount = 0;

	if (!options || Z_TYPE_P(options) != IS_ARRAY) {
		return RNP_SUCCESS;
	}

	if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "hash", sizeof("hash") - 1)) != NULL &&
	    Z_TYPE_P(opt) == IS_STRING) {
		if ((ret = rnp_key_signature_set_hash(sig, Z_STRVAL_P(opt)))) {
			return ret;
		}
	}

	if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "creation_time", sizeof("creation_time") - 1)) != NULL &&
	    Z_TYPE_P(opt) == IS_LONG) {
		if ((ret = rnp_key_signature_set_creation(sig, (uint32_t)Z_LVAL_P(opt)))) {
			return ret;
		}
	}

	if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "key_flags", sizeof("key_flags") - 1)) != NULL &&
	    Z_TYPE_P(opt) == IS_LONG) {
		if ((ret = rnp_key_signature_set_key_flags(sig, (uint32_t)Z_LVAL_P(opt)))) {
			return ret;
		}
	}

	if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "key_expiration", sizeof("key_expiration") - 1)) != NULL &&
	    Z_TYPE_P(opt) == IS_LONG) {
		if ((ret = rnp_key_signature_set_key_expiration(sig, (uint32_t)Z_LVAL_P(opt)))) {
			return ret;
		}
	}

	if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "features", sizeof("features") - 1)) != NULL &&
	    Z_TYPE_P(opt) == IS_LONG) {
		if ((ret = rnp_key_signature_set_features(sig, (uint32_t)Z_LVAL_P(opt)))) {
			return ret;
		}
	}

	if ((ret = php_rnp_key_signature_add_pref_list(sig, options, "preferred_algs",
						       sizeof("preferred_algs") - 1,
						       rnp_key_signature_add_preferred_alg))) {
		return ret;
	}

	if ((ret = php_rnp_key_signature_add_pref_list(sig, options, "preferred_hashes",
						       sizeof("preferred_hashes") - 1,
						       rnp_key_signature_add_preferred_hash))) {
		return ret;
	}

	if ((ret = php_rnp_key_signature_add_pref_list(sig, options, "preferred_zalgs",
						       sizeof("preferred_zalgs") - 1,
						       rnp_key_signature_add_preferred_zalg))) {
		return ret;
	}

	if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "primary_uid", sizeof("primary_uid") - 1)) != NULL &&
	    (Z_TYPE_P(opt) == IS_TRUE || Z_TYPE_P(opt) == IS_FALSE)) {
		if ((ret = rnp_key_signature_set_primary_uid(sig, Z_TYPE_P(opt) == IS_TRUE))) {
			return ret;
		}
	}

	if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "key_server", sizeof("key_server") - 1)) != NULL &&
	    Z_TYPE_P(opt) == IS_STRING) {
		if ((ret = rnp_key_signature_set_key_server(sig, Z_STRVAL_P(opt)))) {
			return ret;
		}
	}

	if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "key_server_prefs", sizeof("key_server_prefs") - 1)) != NULL &&
	    Z_TYPE_P(opt) == IS_LONG) {
		if ((ret = rnp_key_signature_set_key_server_prefs(sig, (uint32_t)Z_LVAL_P(opt)))) {
			return ret;
		}
	}

	if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "revocation_code", sizeof("revocation_code") - 1)) != NULL &&
	    Z_TYPE_P(opt) == IS_STRING) {
		revocation_code = Z_STRVAL_P(opt);
	}
	if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "revocation_reason", sizeof("revocation_reason") - 1)) != NULL &&
	    Z_TYPE_P(opt) == IS_STRING) {
		revocation_reason = Z_STRVAL_P(opt);
	}
	if (revocation_code || revocation_reason) {
		if ((ret = rnp_key_signature_set_revocation_reason(sig, revocation_code, revocation_reason))) {
			return ret;
		}
	}

	if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "revoker", sizeof("revoker") - 1)) != NULL &&
	    Z_TYPE_P(opt) == IS_STRING) {
		rnp_key_handle_t revoker = NULL;
		uint32_t revoker_flags = 0;

		if ((opt2 = zend_hash_str_find(Z_ARRVAL_P(options), "revoker_sensitive", sizeof("revoker_sensitive") - 1)) != NULL &&
		    Z_TYPE_P(opt2) == IS_TRUE) {
			revoker_flags |= RNP_REVOKER_SENSITIVE;
		}

		ret = rnp_locate_key(pffi->ffi, "fingerprint", Z_STRVAL_P(opt), &revoker);
		if (ret == RNP_SUCCESS) {
			ret = rnp_key_signature_set_revoker(sig, revoker, revoker_flags);
		}
		(void) rnp_key_handle_destroy(revoker);

		if (ret != RNP_SUCCESS) {
			return ret;
		}
	}

	if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "trust_level", sizeof("trust_level") - 1)) != NULL &&
	    Z_TYPE_P(opt) == IS_LONG) {
		have_trust_level = true;
		trust_level = (uint8_t)Z_LVAL_P(opt);
	}
	if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "trust_amount", sizeof("trust_amount") - 1)) != NULL &&
	    Z_TYPE_P(opt) == IS_LONG) {
		have_trust_amount = true;
		trust_amount = (uint8_t)Z_LVAL_P(opt);
	}
	if (have_trust_level || have_trust_amount) {
		if ((ret = rnp_key_signature_set_trust_level(sig, trust_level, trust_amount))) {
			return ret;
		}
	}

	return RNP_SUCCESS;
}

PHP_FUNCTION(rnp_key_certification_create)
{
	zval *zffi;
	zend_string *signer_fp;
	zend_string *target_fp;
	zend_string *uid;
	zend_string *type = NULL;
	zval *options = NULL;

	rnp_result_t ret;
	php_rnp_ffi_t *pffi;
	rnp_key_handle_t signer = NULL;
	rnp_key_handle_t target = NULL;
	rnp_uid_handle_t uidh = NULL;
	rnp_signature_handle_t sig = NULL;

	ZEND_PARSE_PARAMETERS_START(4, 6);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(signer_fp)
		Z_PARAM_STR(target_fp)
		Z_PARAM_STR(uid)
		Z_PARAM_OPTIONAL
		Z_PARAM_STR_OR_NULL(type)
		Z_PARAM_ARRAY(options)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(signer_fp), &signer);
	if (ret != RNP_SUCCESS || !signer) {
		RETURN_FALSE;
	}

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(target_fp), &target);
	if (ret != RNP_SUCCESS || !target) {
		rnp_key_handle_destroy(signer);
		RETURN_FALSE;
	}

	ret = php_rnp_locate_uid_handle(target, ZSTR_VAL(uid), &uidh);
	if (ret == RNP_SUCCESS) {
		ret = rnp_key_certification_create(signer, uidh, type ? ZSTR_VAL(type) : NULL, &sig);
		(void) rnp_uid_handle_destroy(uidh);
	}

	if (ret == RNP_SUCCESS) {
		ret = php_rnp_key_signature_apply_options(sig, pffi, options);
	}

	if (ret != RNP_SUCCESS) {
		if (sig) {
			(void) rnp_signature_handle_destroy(sig);
		}
		rnp_key_handle_destroy(signer);
		rnp_key_handle_destroy(target);
		RETURN_FALSE;
	}

	object_init_ex(return_value, rnp_key_signature_t_ce);
	Z_KEYSIG_P(return_value)->sig = sig;

	rnp_key_handle_destroy(signer);
	rnp_key_handle_destroy(target);
}

PHP_FUNCTION(rnp_key_direct_signature_create)
{
	zval *zffi;
	zend_string *signer_fp;
	zend_string *target_fp = NULL;
	zval *options = NULL;

	rnp_result_t ret;
	php_rnp_ffi_t *pffi;
	rnp_key_handle_t signer = NULL;
	rnp_key_handle_t target = NULL;
	rnp_signature_handle_t sig = NULL;

	ZEND_PARSE_PARAMETERS_START(2, 4);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(signer_fp)
		Z_PARAM_OPTIONAL
		Z_PARAM_STR_OR_NULL(target_fp)
		Z_PARAM_ARRAY(options)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(signer_fp), &signer);
	if (ret != RNP_SUCCESS || !signer) {
		RETURN_FALSE;
	}

	if (target_fp && ZSTR_LEN(target_fp)) {
		ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(target_fp), &target);
		if (ret != RNP_SUCCESS || !target) {
			rnp_key_handle_destroy(signer);
			RETURN_FALSE;
		}
	}

	ret = rnp_key_direct_signature_create(signer, target, &sig);

	if (ret == RNP_SUCCESS) {
		ret = php_rnp_key_signature_apply_options(sig, pffi, options);
	}

	if (ret != RNP_SUCCESS) {
		if (sig) {
			(void) rnp_signature_handle_destroy(sig);
		}
		rnp_key_handle_destroy(signer);
		rnp_key_handle_destroy(target);
		RETURN_FALSE;
	}

	object_init_ex(return_value, rnp_key_signature_t_ce);
	Z_KEYSIG_P(return_value)->sig = sig;

	rnp_key_handle_destroy(signer);
	rnp_key_handle_destroy(target);
}

PHP_FUNCTION(rnp_key_revocation_signature_create)
{
	zval *zffi;
	zend_string *signer_fp;
	zend_string *target_fp = NULL;
	zval *options = NULL;

	rnp_result_t ret;
	php_rnp_ffi_t *pffi;
	rnp_key_handle_t signer = NULL;
	rnp_key_handle_t target = NULL;
	rnp_signature_handle_t sig = NULL;

	ZEND_PARSE_PARAMETERS_START(2, 4);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(signer_fp)
		Z_PARAM_OPTIONAL
		Z_PARAM_STR_OR_NULL(target_fp)
		Z_PARAM_ARRAY(options)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(signer_fp), &signer);
	if (ret != RNP_SUCCESS || !signer) {
		RETURN_FALSE;
	}

	if (target_fp && ZSTR_LEN(target_fp)) {
		ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(target_fp), &target);
		if (ret != RNP_SUCCESS || !target) {
			rnp_key_handle_destroy(signer);
			RETURN_FALSE;
		}
	}

	ret = rnp_key_revocation_signature_create(signer, target, &sig);

	if (ret == RNP_SUCCESS) {
		ret = php_rnp_key_signature_apply_options(sig, pffi, options);
	}

	if (ret != RNP_SUCCESS) {
		if (sig) {
			(void) rnp_signature_handle_destroy(sig);
		}
		rnp_key_handle_destroy(signer);
		rnp_key_handle_destroy(target);
		RETURN_FALSE;
	}

	object_init_ex(return_value, rnp_key_signature_t_ce);
	Z_KEYSIG_P(return_value)->sig = sig;

	rnp_key_handle_destroy(signer);
	rnp_key_handle_destroy(target);
}

PHP_FUNCTION(rnp_key_signature_sign)
{
	zval *zsig;
	php_rnp_key_signature_t *psig;
	rnp_result_t ret;

	ZEND_PARSE_PARAMETERS_START(1, 1);
		Z_PARAM_OBJECT_OF_CLASS(zsig, rnp_key_signature_t_ce)
	ZEND_PARSE_PARAMETERS_END();

	psig = Z_KEYSIG_P(zsig);
	if (!psig->sig) {
		zend_throw_error(NULL, "%s(): Attempt to sign already signed signature!", get_active_function_name());
		RETURN_THROWS();
	}

	ret = rnp_key_signature_sign(psig->sig);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	(void) rnp_signature_handle_destroy(psig->sig);
	psig->sig = NULL;

	RETURN_TRUE;
}

PHP_FUNCTION(rnp_key_remove_signatures)
{
	zval *zffi;
	zend_string *key_fp;
	zend_long flags;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;
	rnp_key_handle_t kh = NULL;

	ZEND_PARSE_PARAMETERS_START(3, 3);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(key_fp)
		Z_PARAM_LONG(flags)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(key_fp), &kh);

	if (ret != RNP_SUCCESS || !kh) {
		RETURN_FALSE;
	}

	ret = rnp_key_remove_signatures(kh, (uint32_t)flags, NULL, NULL);

	(void) rnp_key_handle_destroy(kh);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	RETURN_TRUE;
}

PHP_FUNCTION(rnp_add_security_rule)
{
	zval *zffi;
	zend_string *type;
	zend_string *name;
	zend_long flags;
	zend_long from;
	zend_long level;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;

	ZEND_PARSE_PARAMETERS_START(6, 6);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(type)
		Z_PARAM_STR(name)
		Z_PARAM_LONG(flags)
		Z_PARAM_LONG(from)
		Z_PARAM_LONG(level)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_add_security_rule(pffi->ffi, ZSTR_VAL(type), ZSTR_VAL(name),
				    (uint32_t)flags, (uint64_t)from, (uint32_t)level);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	RETURN_TRUE;
}

PHP_FUNCTION(rnp_get_security_rule)
{
	zval *zffi;
	zend_string *type;
	zend_string *name;
	zend_long time;
	zend_long usage = 0;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;
	uint32_t flags;
	uint64_t from = 0;
	uint32_t level = 0;

	ZEND_PARSE_PARAMETERS_START(4, 5);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(type)
		Z_PARAM_STR(name)
		Z_PARAM_LONG(time)
		Z_PARAM_OPTIONAL
		Z_PARAM_LONG(usage)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);
	flags = (uint32_t)usage;

	ret = rnp_get_security_rule(pffi->ffi, ZSTR_VAL(type), ZSTR_VAL(name),
				    (uint64_t)time, &flags, &from, &level);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	array_init(return_value);
	add_assoc_long(return_value, "flags", (zend_long)flags);
	add_assoc_long(return_value, "from", (zend_long)from);
	add_assoc_long(return_value, "level", (zend_long)level);
}

PHP_FUNCTION(rnp_remove_security_rule)
{
	zval *zffi;
	zend_string *type = NULL;
	zend_string *name = NULL;
	zend_long level;
	zend_long flags;
	zend_long from;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;
	size_t removed = 0;

	ZEND_PARSE_PARAMETERS_START(6, 6);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR_OR_NULL(type)
		Z_PARAM_STR_OR_NULL(name)
		Z_PARAM_LONG(level)
		Z_PARAM_LONG(flags)
		Z_PARAM_LONG(from)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_remove_security_rule(pffi->ffi, type ? ZSTR_VAL(type) : NULL,
				       name ? ZSTR_VAL(name) : NULL, (uint32_t)level,
				       (uint32_t)flags, (uint64_t)from, &removed);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	RETURN_LONG((zend_long)removed);
}

PHP_FUNCTION(rnp_get_security_rule_count)
{
	zval *zffi;
	rnp_result_t ret;
	php_rnp_ffi_t *pffi;
	size_t count = 0;
	rnp_get_security_rule_count_fn fn;

	ZEND_PARSE_PARAMETERS_START(1, 1)
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
	ZEND_PARSE_PARAMETERS_END();

	fn = (rnp_get_security_rule_count_fn)rnp_lookup_optional_symbol(
	    "rnp_get_security_rule_count");
	if (!fn) {
		RETURN_FALSE;
	}

	pffi = Z_FFI_P(zffi);
	ret = fn(pffi->ffi, &count);
	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	RETURN_LONG((zend_long)count);
}

PHP_FUNCTION(rnp_get_security_rule_at)
{
	zval *zffi;
	zend_long index;
	rnp_result_t ret;
	php_rnp_ffi_t *pffi;
	char *type = NULL;
	char *name = NULL;
	uint32_t level = 0;
	uint64_t from = 0;
	uint32_t flags = 0;
	rnp_get_security_rule_at_fn fn;

	ZEND_PARSE_PARAMETERS_START(2, 2)
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_LONG(index)
	ZEND_PARSE_PARAMETERS_END();

	fn = (rnp_get_security_rule_at_fn)rnp_lookup_optional_symbol(
	    "rnp_get_security_rule_at");
	if (!fn || index < 0) {
		RETURN_FALSE;
	}

	pffi = Z_FFI_P(zffi);
	ret = fn(pffi->ffi, (size_t)index, &type, &name, &level, &from, &flags);
	if (ret != RNP_SUCCESS) {
		if (type) {
			rnp_buffer_destroy(type);
		}
		if (name) {
			rnp_buffer_destroy(name);
		}
		RETURN_FALSE;
	}

	array_init(return_value);
	add_assoc_string(return_value, "type", rnp_rule_type_to_feature(type));
	add_assoc_string(return_value, "name", name ? name : "");
	add_assoc_long(return_value, "level", (zend_long)level);
	add_assoc_long(return_value, "from", (zend_long)from);
	add_assoc_long(return_value, "flags", (zend_long)flags);
	rnp_buffer_destroy(type);
	rnp_buffer_destroy(name);
}

PHP_FUNCTION(rnp_is_fips_mode_enabled)
{
	zval *zffi;
	rnp_result_t ret;
	php_rnp_ffi_t *pffi;
	size_t enabled = 0;
	rnp_is_fips_mode_enabled_fn fn;

	ZEND_PARSE_PARAMETERS_START(1, 1)
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
	ZEND_PARSE_PARAMETERS_END();

	fn = (rnp_is_fips_mode_enabled_fn)rnp_lookup_optional_symbol(
	    "rnp_is_fips_mode_enabled");
	if (!fn) {
		RETURN_NULL();
	}

	pffi = Z_FFI_P(zffi);
	ret = fn(pffi->ffi, &enabled);
	if (ret != RNP_SUCCESS) {
		RETURN_NULL();
	}

	RETURN_BOOL(enabled != 0);
}

PHP_FUNCTION(rnp_set_timestamp)
{
	zval *zffi;
	zend_long timestamp;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;

	ZEND_PARSE_PARAMETERS_START(2, 2);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_LONG(timestamp)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_set_timestamp(pffi->ffi, (uint64_t)timestamp);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	RETURN_TRUE;
}

PHP_FUNCTION(rnp_request_password)
{
	zval *zffi;
	zend_string *key_fp = NULL;
	zend_string *context;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;
	rnp_key_handle_t kh = NULL;
	char *password = NULL;

	ZEND_PARSE_PARAMETERS_START(3, 3);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR_OR_NULL(key_fp)
		Z_PARAM_STR(context)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	if (key_fp && ZSTR_LEN(key_fp)) {
		ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(key_fp), &kh);

		if (ret != RNP_SUCCESS || !kh) {
			RETURN_FALSE;
		}
	}

	ret = rnp_request_password(pffi->ffi, kh, ZSTR_VAL(context), &password);

	(void) rnp_key_handle_destroy(kh);

	if (ret != RNP_SUCCESS || !password) {
		RETURN_FALSE;
	}

	RETVAL_STRING(password);

	rnp_buffer_clear(password, strlen(password));
	rnp_buffer_destroy(password);
}

PHP_FUNCTION(rnp_key_protect)
{
	zval *zffi;
	zend_string *key_fp;
	zend_string *password;
	zval *options = NULL;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;
	rnp_key_handle_t kh = NULL;
	const char *cipher = NULL;
	const char *cipher_mode = NULL;
	const char *hash = NULL;
	size_t iterations = 0;

	ZEND_PARSE_PARAMETERS_START(3, 4);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(key_fp)
		Z_PARAM_STR(password)
		Z_PARAM_OPTIONAL
		Z_PARAM_ARRAY(options)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(key_fp), &kh);

	if (ret != RNP_SUCCESS || !kh) {
		RETURN_FALSE;
	}

	/* apply options */
	if (ZEND_NUM_ARGS() > 3 && options && Z_TYPE_P(options) == IS_ARRAY) {
		zval *opt;

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "cipher", sizeof("cipher") - 1)) != NULL &&
		    Z_TYPE_P(opt) == IS_STRING) {
			cipher = Z_STRVAL_P(opt);
		}
		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "mode", sizeof("mode") - 1)) != NULL &&
		    Z_TYPE_P(opt) == IS_STRING) {
			cipher_mode = Z_STRVAL_P(opt);
		}
		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "hash", sizeof("hash") - 1)) != NULL &&
		    Z_TYPE_P(opt) == IS_STRING) {
			hash = Z_STRVAL_P(opt);
		}
		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "iterations", sizeof("iterations") - 1)) != NULL &&
		    Z_TYPE_P(opt) == IS_LONG) {
			iterations = (size_t)Z_LVAL_P(opt);
		}
	}

	ret = rnp_key_protect(kh, ZSTR_VAL(password), cipher, cipher_mode, hash, iterations);

	(void) rnp_key_handle_destroy(kh);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	RETURN_TRUE;
}

PHP_FUNCTION(rnp_key_unprotect)
{
	zval *zffi;
	zend_string *key_fp;
	zend_string *password = NULL;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;
	rnp_key_handle_t kh = NULL;

	ZEND_PARSE_PARAMETERS_START(2, 3);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(key_fp)
		Z_PARAM_OPTIONAL
		Z_PARAM_STR_OR_NULL(password)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(key_fp), &kh);

	if (ret != RNP_SUCCESS || !kh) {
		RETURN_FALSE;
	}

	ret = rnp_key_unprotect(kh, password ? ZSTR_VAL(password) : NULL);

	(void) rnp_key_handle_destroy(kh);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	RETURN_TRUE;
}

PHP_FUNCTION(rnp_key_lock)
{
	zval *zffi;
	zend_string *key_fp;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;
	rnp_key_handle_t kh = NULL;

	ZEND_PARSE_PARAMETERS_START(2, 2);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(key_fp)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(key_fp), &kh);

	if (ret != RNP_SUCCESS || !kh) {
		RETURN_FALSE;
	}

	ret = rnp_key_lock(kh);

	(void) rnp_key_handle_destroy(kh);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	RETURN_TRUE;
}

PHP_FUNCTION(rnp_key_unlock)
{
	zval *zffi;
	zend_string *key_fp;
	zend_string *password = NULL;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;
	rnp_key_handle_t kh = NULL;

	ZEND_PARSE_PARAMETERS_START(2, 3);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(key_fp)
		Z_PARAM_OPTIONAL
		Z_PARAM_STR_OR_NULL(password)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(key_fp), &kh);

	if (ret != RNP_SUCCESS || !kh) {
		RETURN_FALSE;
	}

	ret = rnp_key_unlock(kh, password ? ZSTR_VAL(password) : NULL);

	(void) rnp_key_handle_destroy(kh);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	RETURN_TRUE;
}

PHP_FUNCTION(rnp_key_set_expiration)
{
	zval *zffi;
	zend_string *key_fp;
	zend_long expiration;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;
	rnp_key_handle_t kh = NULL;

	ZEND_PARSE_PARAMETERS_START(3, 3);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(key_fp)
		Z_PARAM_LONG(expiration)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(key_fp), &kh);

	if (ret != RNP_SUCCESS || !kh) {
		RETURN_FALSE;
	}

	ret = rnp_key_set_expiration(kh, (uint32_t)expiration);

	(void) rnp_key_handle_destroy(kh);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	RETURN_TRUE;
}

PHP_FUNCTION(rnp_key_add_uid)
{
	zval *zffi;
	zend_string *key_fp;
	zend_string *uid;
	zval *options = NULL;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;
	rnp_key_handle_t kh = NULL;
	const char *hash = NULL;
	uint32_t expiration = 0;
	uint8_t key_flags = 0;
	bool primary = false;

	ZEND_PARSE_PARAMETERS_START(3, 4);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(key_fp)
		Z_PARAM_STR(uid)
		Z_PARAM_OPTIONAL
		Z_PARAM_ARRAY(options)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(key_fp), &kh);

	if (ret != RNP_SUCCESS || !kh) {
		RETURN_FALSE;
	}

	/* apply options */
	if (ZEND_NUM_ARGS() > 3 && options && Z_TYPE_P(options) == IS_ARRAY) {
		zval *opt;

		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "hash", sizeof("hash") - 1)) != NULL &&
		    Z_TYPE_P(opt) == IS_STRING) {
			hash = Z_STRVAL_P(opt);
		}
		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "expiration", sizeof("expiration") - 1)) != NULL &&
		    Z_TYPE_P(opt) == IS_LONG) {
			expiration = (uint32_t)Z_LVAL_P(opt);
		}
		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "key_flags", sizeof("key_flags") - 1)) != NULL &&
		    Z_TYPE_P(opt) == IS_LONG) {
			key_flags = (uint8_t)Z_LVAL_P(opt);
		}
		if ((opt = zend_hash_str_find(Z_ARRVAL_P(options), "primary", sizeof("primary") - 1)) != NULL &&
		    Z_TYPE_P(opt) == IS_TRUE) {
			primary = true;
		}
	}

	ret = rnp_key_add_uid(kh, ZSTR_VAL(uid), hash, expiration, key_flags, primary);

	(void) rnp_key_handle_destroy(kh);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	RETURN_TRUE;
}

PHP_FUNCTION(rnp_uid_get_info)
{
	zval *zffi;
	zend_string *key_fp;
	zend_string *uid;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;
	rnp_key_handle_t kh = NULL;
	rnp_uid_handle_t uidh = NULL;
	rnp_signature_handle_t revsig = NULL;

	ZEND_PARSE_PARAMETERS_START(3, 3);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(key_fp)
		Z_PARAM_STR(uid)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(key_fp), &kh);

	if (ret != RNP_SUCCESS || !kh) {
		RETURN_FALSE;
	}

	ret = php_rnp_locate_uid_handle(kh, ZSTR_VAL(uid), &uidh);

	if (ret != RNP_SUCCESS || !uidh) {
		rnp_key_handle_destroy(kh);
		RETURN_FALSE;
	}

	array_init(return_value);

	if ((ret = php_rnp_fill_uid_info(return_value, uidh))) {
		goto done;
	}

	if (rnp_uid_get_revocation_signature(uidh, &revsig) == RNP_SUCCESS && revsig) {
		zval revsig_array;

		array_init(&revsig_array);
		if (php_rnp_fill_signature_info(&revsig_array, revsig, true, true) == RNP_SUCCESS) {
			add_assoc_zval(return_value, "revocation_signature", &revsig_array);
		} else {
			zval_ptr_dtor(&revsig_array);
			add_assoc_null(return_value, "revocation_signature");
		}
		(void) rnp_signature_handle_destroy(revsig);
	} else {
		add_assoc_null(return_value, "revocation_signature");
	}

done:
	(void) rnp_uid_handle_destroy(uidh);
	(void) rnp_key_handle_destroy(kh);

	if (ret != RNP_SUCCESS) {
		zval_ptr_dtor(return_value);
		RETURN_FALSE;
	}
}

PHP_FUNCTION(rnp_uid_remove)
{
	zval *zffi;
	zend_string *key_fp;
	zend_string *uid;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;
	rnp_key_handle_t kh = NULL;
	rnp_uid_handle_t uidh = NULL;

	ZEND_PARSE_PARAMETERS_START(3, 3);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(key_fp)
		Z_PARAM_STR(uid)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(key_fp), &kh);

	if (ret != RNP_SUCCESS || !kh) {
		RETURN_FALSE;
	}

	ret = php_rnp_locate_uid_handle(kh, ZSTR_VAL(uid), &uidh);

	if (ret != RNP_SUCCESS || !uidh) {
		rnp_key_handle_destroy(kh);
		RETURN_FALSE;
	}

	ret = rnp_uid_remove(kh, uidh);

	(void) rnp_uid_handle_destroy(uidh);
	(void) rnp_key_handle_destroy(kh);

	if (ret != RNP_SUCCESS) {
		RETURN_FALSE;
	}

	RETURN_TRUE;
}

PHP_FUNCTION(rnp_key_to_json)
{
	zval *zffi;
	zend_string *key_fp;
	zend_long flags = 0;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;
	rnp_key_handle_t kh = NULL;
	char *json = NULL;

	ZEND_PARSE_PARAMETERS_START(2, 3);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(key_fp)
		Z_PARAM_OPTIONAL
		Z_PARAM_LONG(flags)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(key_fp), &kh);

	if (ret != RNP_SUCCESS || !kh) {
		RETURN_FALSE;
	}

	ret = rnp_key_to_json(kh, (uint32_t)flags, &json);

	(void) rnp_key_handle_destroy(kh);

	if (ret != RNP_SUCCESS || !json) {
		RETURN_FALSE;
	}

	if (php_json_decode(return_value, json, strlen(json), true, 512) == FAILURE) {
		rnp_buffer_clear(json, strlen(json));
		rnp_buffer_destroy(json);
		RETURN_FALSE;
	}

	rnp_buffer_clear(json, strlen(json));
	rnp_buffer_destroy(json);
}

PHP_FUNCTION(rnp_key_packets_to_json)
{
	zval *zffi;
	zend_string *key_fp;
	bool secret = false;
	zend_long flags = 0;

	rnp_result_t   ret;
	php_rnp_ffi_t *pffi;
	rnp_key_handle_t kh = NULL;
	char *json = NULL;

	ZEND_PARSE_PARAMETERS_START(2, 4);
		Z_PARAM_OBJECT_OF_CLASS(zffi, rnp_ffi_t_ce)
		Z_PARAM_STR(key_fp)
		Z_PARAM_OPTIONAL
		Z_PARAM_BOOL(secret)
		Z_PARAM_LONG(flags)
	ZEND_PARSE_PARAMETERS_END();

	pffi = Z_FFI_P(zffi);

	ret = rnp_locate_key(pffi->ffi, "fingerprint", ZSTR_VAL(key_fp), &kh);

	if (ret != RNP_SUCCESS || !kh) {
		RETURN_FALSE;
	}

	ret = rnp_key_packets_to_json(kh, secret, (uint32_t)flags, &json);

	(void) rnp_key_handle_destroy(kh);

	if (ret != RNP_SUCCESS || !json) {
		RETURN_FALSE;
	}

	if (php_json_decode(return_value, json, strlen(json), true, 512) == FAILURE) {
		rnp_buffer_clear(json, strlen(json));
		rnp_buffer_destroy(json);
		RETURN_FALSE;
	}

	rnp_buffer_clear(json, strlen(json));
	rnp_buffer_destroy(json);
}

/* {{{ PHP_RINIT_FUNCTION */
PHP_RINIT_FUNCTION(rnp)
{
#if defined(ZTS) && defined(COMPILE_DL_RNP)
	ZEND_TSRMLS_CACHE_UPDATE();
#endif

	return SUCCESS;
}
/* }}} */

/* {{{ PHP_MINFO_FUNCTION */
PHP_MINFO_FUNCTION(rnp)
{
	char *backend = NULL;

	php_info_print_table_start();
	php_info_print_table_header(2, "rnp support", "enabled");
	php_info_print_table_row(2, "rnp extension version", PHP_RNP_VERSION);
	php_info_print_table_row(2, "rnp library version", rnp_version_string());
	spprintf(&backend, 0, "%s version %s", rnp_backend_string(), rnp_backend_version());
	php_info_print_table_row(2, "rnp backend", backend);
	efree(backend);
	php_info_print_table_end();

}
/* }}} */


zend_class_entry *rnp_ffi_t_ce;
static zend_object_handlers rnp_object_handlers;

zend_class_entry *rnp_key_signature_t_ce;
static zend_object_handlers rnp_key_signature_object_handlers;

static zend_object *rnp_create_object(zend_class_entry *class_type)
{
	php_rnp_ffi_t *intern = zend_object_alloc(sizeof(php_rnp_ffi_t), class_type);
	intern->pass_provider_is_set = false;

	zend_object_std_init(&intern->std, class_type);
	intern->std.handlers = &rnp_object_handlers;

	return &intern->std;
}

static void rnp_free_obj(zend_object *object)
{
	php_rnp_ffi_t *intern = rnp_ffi_t_from_obj(object);
	rnp_ffi_destroy(intern->ffi);
	zend_object_std_dtor(&intern->std);
}

static zend_function *rnp_get_constructor(zend_object *object)
{
	zend_throw_error(NULL, "Cannot directly construct rnp_ffi_t, use rnp_ffi_create() instead");
	return NULL;
}

static zend_object *rnp_key_signature_create_object(zend_class_entry *class_type)
{
	php_rnp_key_signature_t *intern = zend_object_alloc(sizeof(php_rnp_key_signature_t), class_type);
	intern->sig = NULL;

	zend_object_std_init(&intern->std, class_type);
	intern->std.handlers = &rnp_key_signature_object_handlers;

	return &intern->std;
}

static void rnp_key_signature_free_obj(zend_object *object)
{
	php_rnp_key_signature_t *intern = rnp_key_signature_t_from_obj(object);
	if (intern->sig) {
		rnp_signature_handle_destroy(intern->sig);
	}
	zend_object_std_dtor(&intern->std);
}

static zend_function *rnp_key_signature_get_constructor(zend_object *object)
{
	zend_throw_error(NULL, "Cannot directly construct RnpKeySignature, use one of the rnp_key_*_signature_create() functions instead");
	return NULL;
}

PHP_MINIT_FUNCTION(rnp)
{
	rnp_ffi_t_ce = register_class_RnpFFI();
	rnp_ffi_t_ce->create_object = rnp_create_object;

	memcpy(&rnp_object_handlers, &std_object_handlers, sizeof(zend_object_handlers));
	rnp_object_handlers.offset = offsetof(php_rnp_ffi_t, std);
	rnp_object_handlers.clone_obj = NULL;
	rnp_object_handlers.free_obj = rnp_free_obj;
	rnp_object_handlers.get_constructor = rnp_get_constructor;

	rnp_key_signature_t_ce = register_class_RnpKeySignature();
	rnp_key_signature_t_ce->create_object = rnp_key_signature_create_object;

	memcpy(&rnp_key_signature_object_handlers, &std_object_handlers, sizeof(zend_object_handlers));
	rnp_key_signature_object_handlers.offset = offsetof(php_rnp_key_signature_t, std);
	rnp_key_signature_object_handlers.clone_obj = NULL;
	rnp_key_signature_object_handlers.free_obj = rnp_key_signature_free_obj;
	rnp_key_signature_object_handlers.get_constructor = rnp_key_signature_get_constructor;

	REGISTER_LONG_CONSTANT("RNP_LOAD_SAVE_PUBLIC_KEYS", RNP_LOAD_SAVE_PUBLIC_KEYS, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_LOAD_SAVE_SECRET_KEYS", RNP_LOAD_SAVE_SECRET_KEYS, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_LOAD_SAVE_PERMISSIVE", RNP_LOAD_SAVE_PERMISSIVE, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_LOAD_SAVE_SINGLE", RNP_LOAD_SAVE_SINGLE, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_LOAD_SAVE_BASE64", RNP_LOAD_SAVE_BASE64, CONST_CS | CONST_PERSISTENT);

	REGISTER_STRING_CONSTANT("RNP_FEATURE_SYMM_ALG", RNP_FEATURE_SYMM_ALG, CONST_CS | CONST_PERSISTENT);
	REGISTER_STRING_CONSTANT("RNP_FEATURE_AEAD_ALG", RNP_FEATURE_AEAD_ALG, CONST_CS | CONST_PERSISTENT);
	REGISTER_STRING_CONSTANT("RNP_FEATURE_PROT_MODE", RNP_FEATURE_PROT_MODE, CONST_CS | CONST_PERSISTENT);
	REGISTER_STRING_CONSTANT("RNP_FEATURE_PK_ALG", RNP_FEATURE_PK_ALG, CONST_CS | CONST_PERSISTENT);
	REGISTER_STRING_CONSTANT("RNP_FEATURE_HASH_ALG", RNP_FEATURE_HASH_ALG, CONST_CS | CONST_PERSISTENT);
	REGISTER_STRING_CONSTANT("RNP_FEATURE_COMP_ALG", RNP_FEATURE_COMP_ALG, CONST_CS | CONST_PERSISTENT);
	REGISTER_STRING_CONSTANT("RNP_FEATURE_CURVE", RNP_FEATURE_CURVE, CONST_CS | CONST_PERSISTENT);

	REGISTER_LONG_CONSTANT("RNP_DUMP_MPI", RNP_DUMP_MPI, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_DUMP_RAW", RNP_DUMP_RAW, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_DUMP_GRIP", RNP_DUMP_GRIP, CONST_CS | CONST_PERSISTENT);

	REGISTER_LONG_CONSTANT("RNP_JSON_DUMP_MPI", RNP_JSON_DUMP_MPI, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_JSON_DUMP_RAW", RNP_JSON_DUMP_RAW, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_JSON_DUMP_GRIP", RNP_JSON_DUMP_GRIP, CONST_CS | CONST_PERSISTENT);

	REGISTER_LONG_CONSTANT("RNP_JSON_PUBLIC_MPIS", RNP_JSON_PUBLIC_MPIS, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_JSON_SECRET_MPIS", RNP_JSON_SECRET_MPIS, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_JSON_SIGNATURE_MPIS", RNP_JSON_SIGNATURE_MPIS, CONST_CS | CONST_PERSISTENT);

	REGISTER_LONG_CONSTANT("RNP_ENCRYPT_NOWRAP", RNP_ENCRYPT_NOWRAP, CONST_CS | CONST_PERSISTENT);

	REGISTER_STRING_CONSTANT("RNP_KEYSTORE_GPG", RNP_KEYSTORE_GPG, CONST_CS | CONST_PERSISTENT);
	REGISTER_STRING_CONSTANT("RNP_KEYSTORE_KBX", RNP_KEYSTORE_KBX, CONST_CS | CONST_PERSISTENT);
	REGISTER_STRING_CONSTANT("RNP_KEYSTORE_G10", RNP_KEYSTORE_G10, CONST_CS | CONST_PERSISTENT);

	REGISTER_LONG_CONSTANT("RNP_KEY_EXPORT_ARMORED", RNP_KEY_EXPORT_ARMORED, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_KEY_EXPORT_PUBLIC", RNP_KEY_EXPORT_PUBLIC, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_KEY_EXPORT_SECRET", RNP_KEY_EXPORT_SECRET, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_KEY_EXPORT_SUBKEYS", RNP_KEY_EXPORT_SUBKEYS, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_KEY_EXPORT_BASE64", RNP_KEY_EXPORT_BASE64, CONST_CS | CONST_PERSISTENT);

	REGISTER_LONG_CONSTANT("RNP_KEY_REMOVE_PUBLIC", RNP_KEY_REMOVE_PUBLIC, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_KEY_REMOVE_SECRET", RNP_KEY_REMOVE_SECRET, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_KEY_REMOVE_SUBKEYS", RNP_KEY_REMOVE_SUBKEYS, CONST_CS | CONST_PERSISTENT);

	REGISTER_LONG_CONSTANT("RNP_VERIFY_IGNORE_SIGS_ON_DECRYPT", RNP_VERIFY_IGNORE_SIGS_ON_DECRYPT, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_VERIFY_REQUIRE_ALL_SIGS", RNP_VERIFY_REQUIRE_ALL_SIGS, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_VERIFY_ALLOW_HIDDEN_RECIPIENT", RNP_VERIFY_ALLOW_HIDDEN_RECIPIENT, CONST_CS | CONST_PERSISTENT);

	REGISTER_LONG_CONSTANT("RNP_SECURITY_PROHIBITED", RNP_SECURITY_PROHIBITED, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_SECURITY_INSECURE", RNP_SECURITY_INSECURE, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_SECURITY_DEFAULT", RNP_SECURITY_DEFAULT, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_SECURITY_OVERRIDE", RNP_SECURITY_OVERRIDE, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_SECURITY_VERIFY_KEY", RNP_SECURITY_VERIFY_KEY, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_SECURITY_VERIFY_DATA", RNP_SECURITY_VERIFY_DATA, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_SECURITY_SIGN_KEY", RNP_SECURITY_SIGN_KEY, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_SECURITY_SIGN_DATA", RNP_SECURITY_SIGN_DATA, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_SECURITY_ENCRYPT", RNP_SECURITY_ENCRYPT, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_SECURITY_DECRYPT", RNP_SECURITY_DECRYPT, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_SECURITY_GENERATE_KEY", RNP_SECURITY_GENERATE_KEY, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_SECURITY_REMOVE_ALL", RNP_SECURITY_REMOVE_ALL, CONST_CS | CONST_PERSISTENT);

	REGISTER_LONG_CONSTANT("RNP_KEY_USAGE_CERTIFY", RNP_KEY_USAGE_CERTIFY, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_KEY_USAGE_SIGN", RNP_KEY_USAGE_SIGN, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_KEY_USAGE_ENCRYPT_COMMS", RNP_KEY_USAGE_ENCRYPT_COMMS, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_KEY_USAGE_ENCRYPT_STORAGE", RNP_KEY_USAGE_ENCRYPT_STORAGE, CONST_CS | CONST_PERSISTENT);

	REGISTER_LONG_CONSTANT("RNP_KEY_FEATURE_MDC", RNP_KEY_FEATURE_MDC, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_KEY_FEATURE_AEAD", RNP_KEY_FEATURE_AEAD, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_KEY_FEATURE_V5", RNP_KEY_FEATURE_V5, CONST_CS | CONST_PERSISTENT);

	REGISTER_LONG_CONSTANT("RNP_KEY_SERVER_NO_MODIFY", RNP_KEY_SERVER_NO_MODIFY, CONST_CS | CONST_PERSISTENT);

	REGISTER_LONG_CONSTANT("RNP_REVOKER_SENSITIVE", RNP_REVOKER_SENSITIVE, CONST_CS | CONST_PERSISTENT);

	REGISTER_LONG_CONSTANT("RNP_SIGNATURE_REVALIDATE", RNP_SIGNATURE_REVALIDATE, CONST_CS | CONST_PERSISTENT);

	REGISTER_LONG_CONSTANT("RNP_KEY_SIGNATURE_INVALID", RNP_KEY_SIGNATURE_INVALID, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_KEY_SIGNATURE_UNKNOWN_KEY", RNP_KEY_SIGNATURE_UNKNOWN_KEY, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_KEY_SIGNATURE_NON_SELF_SIG", RNP_KEY_SIGNATURE_NON_SELF_SIG, CONST_CS | CONST_PERSISTENT);

	REGISTER_STRING_CONSTANT("RNP_CERTIFICATION_GENERIC", RNP_CERTIFICATION_GENERIC, CONST_CS | CONST_PERSISTENT);
	REGISTER_STRING_CONSTANT("RNP_CERTIFICATION_PERSONA", RNP_CERTIFICATION_PERSONA, CONST_CS | CONST_PERSISTENT);
	REGISTER_STRING_CONSTANT("RNP_CERTIFICATION_CASUAL", RNP_CERTIFICATION_CASUAL, CONST_CS | CONST_PERSISTENT);
	REGISTER_STRING_CONSTANT("RNP_CERTIFICATION_POSITIVE", RNP_CERTIFICATION_POSITIVE, CONST_CS | CONST_PERSISTENT);

	REGISTER_LONG_CONSTANT("RNP_USER_ID", RNP_USER_ID, CONST_CS | CONST_PERSISTENT);
	REGISTER_LONG_CONSTANT("RNP_USER_ATTR", RNP_USER_ATTR, CONST_CS | CONST_PERSISTENT);

	return SUCCESS;
}


/* {{{ rnp_module_entry */
zend_module_entry rnp_module_entry = {
	STANDARD_MODULE_HEADER,
	"rnp",					/* Extension name */
	ext_functions,					/* zend_function_entry */
	PHP_MINIT(rnp),							/* PHP_MINIT - Module initialization */
	NULL,							/* PHP_MSHUTDOWN - Module shutdown */
	PHP_RINIT(rnp),			/* PHP_RINIT - Request initialization */
	NULL,							/* PHP_RSHUTDOWN - Request shutdown */
	PHP_MINFO(rnp),			/* PHP_MINFO - Module info */
	PHP_RNP_VERSION,		/* Version */
	STANDARD_MODULE_PROPERTIES
};
/* }}} */

#ifdef COMPILE_DL_RNP
# ifdef ZTS
ZEND_TSRMLS_CACHE_DEFINE()
# endif
ZEND_GET_MODULE(rnp)
#endif
