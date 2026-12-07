PHP_ARG_WITH([rnp],
   [for rnp support],
   [AS_HELP_STRING([--with-rnp],
     [Include rnp support])])



if test "$PHP_RNP" != "no"; then

   dnl librnp 0.18.1 is the security baseline (fixes CVE-2025-13470).
   dnl It stays the minimum because librnp main reports its release
   dnl version as 0.18.1 until the 0.19.0 release; the functions that
   dnl only 0.19.0 provides are probed individually below.
   PKG_CHECK_MODULES([LIBRNP], [librnp >= 0.18.1])
   PHP_EVAL_INCLINE($LIBRNP_CFLAGS)
   PHP_EVAL_LIBLINE($LIBRNP_LIBS, RNP_SHARED_LIBADD)

   dnl Functions for RFC 9580 version 6 keys and post-quantum encryption,
   dnl which only a librnp build with the crypto refresh or with
   dnl post-quantum cryptography enabled provides.
   php_rnp_save_ldflags="$LDFLAGS"
   LDFLAGS="$LDFLAGS $LIBRNP_LIBS"
   AC_CHECK_LIB([rnp], [rnp_op_generate_set_v6_key],
     [AC_DEFINE([HAVE_RNP_OP_GENERATE_SET_V6_KEY], 1,
       [ Have rnp_op_generate_set_v6_key ])])
   AC_CHECK_LIB([rnp], [rnp_op_encrypt_enable_pkesk_v6],
     [AC_DEFINE([HAVE_RNP_OP_ENCRYPT_ENABLE_PKESK_V6], 1,
       [ Have rnp_op_encrypt_enable_pkesk_v6 ])])
   AC_CHECK_LIB([rnp], [rnp_op_encrypt_enable_skesk_v6],
     [AC_DEFINE([HAVE_RNP_OP_ENCRYPT_ENABLE_SKESK_V6], 1,
       [ Have rnp_op_encrypt_enable_skesk_v6 ])])
   AC_CHECK_LIB([rnp], [rnp_op_encrypt_prefer_pqc_enc_subkey],
     [AC_DEFINE([HAVE_RNP_OP_ENCRYPT_PREFER_PQC_ENC_SUBKEY], 1,
       [ Have rnp_op_encrypt_prefer_pqc_enc_subkey ])])

   dnl Functions that librnp 0.19.0 added: the decompression limit of
   dnl verification, human-readable entropy encoding and backup archives.
   AC_CHECK_LIB([rnp], [rnp_op_verify_set_output_limit],
     [AC_DEFINE([HAVE_RNP_OP_VERIFY_SET_OUTPUT_LIMIT], 1,
       [ Have rnp_op_verify_set_output_limit ])])
   AC_CHECK_LIB([rnp], [rnp_backup_archive_create],
     [AC_DEFINE([HAVE_RNP_BACKUP_ARCHIVE_CREATE], 1,
       [ Have rnp_backup_archive_create ])])
   AC_CHECK_LIB([rnp], [rnp_backup_archive_load],
     [AC_DEFINE([HAVE_RNP_BACKUP_ARCHIVE_LOAD], 1,
       [ Have rnp_backup_archive_load ])])
   AC_CHECK_LIB([rnp], [rnp_entropy_encode_human_readable],
     [AC_DEFINE([HAVE_RNP_ENTROPY_ENCODE_HUMAN_READABLE], 1,
       [ Have rnp_entropy_encode_human_readable ])])
   AC_CHECK_LIB([rnp], [rnp_entropy_decode_human_readable],
     [AC_DEFINE([HAVE_RNP_ENTROPY_DECODE_HUMAN_READABLE], 1,
       [ Have rnp_entropy_decode_human_readable ])])
   AC_CHECK_LIB([rnp], [rnp_entropy_encoding_validate],
     [AC_DEFINE([HAVE_RNP_ENTROPY_ENCODING_VALIDATE], 1,
       [ Have rnp_entropy_encoding_validate ])])
   LDFLAGS="$php_rnp_save_ldflags"

  PHP_SUBST(RNP_SHARED_LIBADD)

  AC_DEFINE(HAVE_RNP, 1, [ Have rnp support ])

  PHP_NEW_EXTENSION(rnp, rnp.c, $ext_shared)
fi
