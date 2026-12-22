#ifndef _WIN_USER_SETTINGS_H_
#define _WIN_USER_SETTINGS_H_

#undef WOLFSSL_AESNI

#undef HAVE_INTEL_RDSEED

#undef USE_INTEL_SPEEDUP

#undef WOLFSSL_AARCH64_BUILD
#define WOLFSSL_AARCH64_BUILD

/* ARMv8 (AArch64) crypto assembly, the MSVC equivalent of `--enable-armasm`.
 * build.rs passes -p:WolfSSLAarch64Asm=true, which assembles
 * wolfcrypt/src/port/arm/armv8-*.asm with armasm64 and adds these same defines
 * to the C compile.  They must be repeated here because build.rs force-includes
 * this header into bindgen (-include user_settings.h): WOLFSSL_ARMASM changes
 * public struct layouts (Poly1305, Aes, wc_Sha256/512), so leaving it out would
 * give Rust a different view of those types than the linked library.
 *
 * settings.h maps _M_ARM64 onto __aarch64__ when WOLFSSL_ARMASM is set, which is
 * what the per-struct guards test.
 *
 * CRYPTO_SHA3/CRYPTO_SHA512 select the optional ARMv8.2 SHA3 and SHA512
 * instructions.  These are compile-time, with no runtime CPU dispatch, so the
 * resulting binary requires a core that implements them. */
#undef WOLFSSL_ARMASM
#define WOLFSSL_ARMASM

#undef WOLFSSL_ARMASM_CRYPTO_SHA3
#define WOLFSSL_ARMASM_CRYPTO_SHA3

#undef WOLFSSL_ARMASM_CRYPTO_SHA512
#define WOLFSSL_ARMASM_CRYPTO_SHA512

/* AES_set_encrypt_key is the base (table) AArch64 key schedule, declared
 * WOLFSSL_LOCAL in aes.h.  On ELF that is hidden visibility and the symbol
 * never leaves libwolfssl, but visibility.h defines WOLFSSL_LOCAL empty on
 * MSVC and armasm64 has no hidden-visibility directive, so the EXPORT in
 * armv8-aes-asm.asm makes it a plain global.  That name is OpenSSL's, so it
 * collides with the BoringSSL one whenever both end up in a link - and
 * wolfssl-sys links Windows with `static:+whole-archive`, which pulls the
 * object in unconditionally.
 *
 * Rename the C side here; the matching EXPORT/PROC rename in the assembly is
 * Rename-AES_set_encrypt_key-on-MSVC-ARM64.patch.  This header is only read
 * for aarch64-pc-windows-msvc, so no other target sees either half.
 *
 * Keep the two in step, and see the patch before enabling opensslextra: its
 * wolfssl/openssl/aes.h defines the same macro name differently. */
#undef AES_set_encrypt_key
#define AES_set_encrypt_key wc_AES_set_encrypt_key

#endif /* _WIN_USER_SETTINGS_H_ */
