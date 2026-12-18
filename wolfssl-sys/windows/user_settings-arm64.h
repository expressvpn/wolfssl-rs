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

#endif /* _WIN_USER_SETTINGS_H_ */
