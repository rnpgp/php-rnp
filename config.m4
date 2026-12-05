PHP_ARG_WITH([rnp],
   [for rnp support],
   [AS_HELP_STRING([--with-rnp],
     [Include rnp support])])



if test "$PHP_RNP" != "no"; then

   dnl librnp 0.18.1 is the security baseline (fixes CVE-2025-13470)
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
   LDFLAGS="$php_rnp_save_ldflags"

  PHP_SUBST(RNP_SHARED_LIBADD)

  AC_DEFINE(HAVE_RNP, 1, [ Have rnp support ])

  PHP_NEW_EXTENSION(rnp, rnp.c, $ext_shared)
fi
