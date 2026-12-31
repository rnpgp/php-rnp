/* rnp extension for PHP */

#ifndef PHP_RNP_H
# define PHP_RNP_H

#include "php.h"

/* rnp.h declares the functions for RFC 9580 version 6 keys and post-quantum
 * encryption only for consumers that define these. librnp 0.19.0-rc.1 calls
 * them RNP_EXPERIMENTAL_CRYPTO_REFRESH and RNP_EXPERIMENTAL_PQC; later builds
 * (0.19.0-rc.2 and main) renamed them RNP_CRYPTO_REFRESH and RNP_PQC. A librnp
 * exports the functions only from a build with the crypto refresh or with
 * post-quantum cryptography enabled, so they are called only when config.m4
 * found them (HAVE_RNP_OP_...). */
#define RNP_EXPERIMENTAL_CRYPTO_REFRESH
#define RNP_EXPERIMENTAL_PQC
#define RNP_CRYPTO_REFRESH
#define RNP_PQC

#include <rnp/rnp.h>
#include <rnp/rnp_err.h>

#ifdef PHP_WIN32
# ifdef PHP_RNP_EXPORTS
#  define PHP_RNP_API __declspec(dllexport)
# else
#  define PHP_RNP_API __declspec(dllimport)
# endif
#elif defined(__GNUC__) && __GNUC__ >= 4
# define PHP_RNP_API __attribute__ ((visibility("default")))
#else
# define PHP_RNP_API
#endif

extern zend_module_entry rnp_module_entry;
# define phpext_rnp_ptr &rnp_module_entry

typedef struct php_rnp_ffi
{
	rnp_ffi_t ffi;
	zend_fcall_info fci;
	zend_fcall_info_cache fci_cache;
	bool pass_provider_is_set;
	zend_object std;
} php_rnp_ffi_t;

#define Z_FFI_P(zv) \
    ((php_rnp_ffi_t*)((char*)(Z_OBJ_P(zv)) - offsetof(php_rnp_ffi_t, std)))

static inline php_rnp_ffi_t *rnp_ffi_t_from_obj(zend_object *obj)
{
	return ((php_rnp_ffi_t*)((char*)(obj) - offsetof(php_rnp_ffi_t, std)));
}

PHP_RNP_API extern zend_class_entry *rnp_ffi_t_ce;

typedef struct php_rnp_key_signature
{
	rnp_signature_handle_t sig;
	zend_object std;
} php_rnp_key_signature_t;

#define Z_KEYSIG_P(zv) \
    ((php_rnp_key_signature_t*)((char*)(Z_OBJ_P(zv)) - offsetof(php_rnp_key_signature_t, std)))

static inline php_rnp_key_signature_t *rnp_key_signature_t_from_obj(zend_object *obj)
{
	return ((php_rnp_key_signature_t*)((char*)(obj) - offsetof(php_rnp_key_signature_t, std)));
}

PHP_RNP_API extern zend_class_entry *rnp_key_signature_t_ce;

/* zend_register_internal_class_with_flags() is only available since PHP 8.4;
 * the generated rnp_arginfo.h uses it. Backfill it for older PHP versions.
 */
#if PHP_VERSION_ID < 80400
static zend_always_inline zend_class_entry *zend_register_internal_class_with_flags(
        const zend_class_entry *orig, zend_class_entry *parent, uint32_t flags)
{
    zend_class_entry *ce = zend_register_internal_class_ex(orig, parent);
    if (EXPECTED(ce != NULL)) {
        ce->ce_flags |= flags;
    }
    return ce;
}
#endif

# define PHP_RNP_VERSION "0.4.3"

# if defined(ZTS) && defined(COMPILE_DL_RNP)
ZEND_TSRMLS_CACHE_EXTERN()
# endif

#endif	/* PHP_RNP_H */
