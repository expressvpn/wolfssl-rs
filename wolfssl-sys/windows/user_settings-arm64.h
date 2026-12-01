#ifndef _WIN_USER_SETTINGS_H_
#define _WIN_USER_SETTINGS_H_

#undef WOLFSSL_AESNI

#undef HAVE_INTEL_RDSEED

#undef USE_INTEL_SPEEDUP

#undef WOLFSSL_AARCH64_BUILD
#define WOLFSSL_AARCH64_BUILD

/* ARMv8 crypto assembly, assembled by the vcxproj when build.rs passes
 * WolfSSLAarch64Asm=true. The vcxproj also defines these for the C compile;
 * they are repeated here so bindgen, which only reads user_settings.h, sees
 * the same struct layouts. AES/PMULL/SHA-256/SHA-512/SHA-3 instructions are
 * picked at run time via IsProcessorFeaturePresent (wolfcrypt/src/cpuid.c). */
#undef WOLFSSL_ARMASM
#define WOLFSSL_ARMASM

#undef WOLFSSL_ARMASM_CRYPTO_SHA3
#define WOLFSSL_ARMASM_CRYPTO_SHA3

#undef WOLFSSL_ARMASM_CRYPTO_SHA512
#define WOLFSSL_ARMASM_CRYPTO_SHA512

#endif /* _WIN_USER_SETTINGS_H_ */
