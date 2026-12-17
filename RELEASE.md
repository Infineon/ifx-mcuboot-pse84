# ifx-mcuboot-pse84

A middleware library for *PSOC&trade; Edge MCU E84 platform that is a fork of the MCUboot project https://github.com/mcu-tools/mcuboot
maintained by Infineon Technologies AG, with additional features and
platform support for Infineon microcontrollers.

### What's Included?
* Image validation with EC256 key.
* Image validation with ML-DSA-87, ML-DSA-65, and ML-DSA-44 post-quantum signatures.
* Configurable image hash algorithm (SHA-256, SHA-384, SHA-512) for ML-DSA.
* Pure ML-DSA (default) or HashML-DSA signature mode; Pure ML-DSA needs Edge Protect Tools 3.0.0 or later.
* Up to 5 images support.
* RAMload to the CM33 SRAM
* Encrypted images with XIP on-the-fly decryption
* HW Security counters
* Dependency check
* Measured boot
* SE RAM App staging


### What Changed?
#### v1.5.0
* Pure ML-DSA (FIPS 204) signature mode, the default for ML-DSA; HashML-DSA stays selectable in Device Configurator. Pure ML-DSA needs Edge Protect Tools 3.0.0 or later
* ML-DSA upgrade images signed with the configured image hash algorithm

#### v1.4.0
* Fault injection hardening: PRNG seeding, bounds checks, random-delay init, return-value init

#### v1.3.0
* ML-DSA-65 and ML-DSA-44 post-quantum signature verification support
* Configurable image hash algorithm (SHA-256/384/512) for ML-DSA pre-hash via Device Configurator
* SHA-384/512 image hashing via MX Crypto hardware (bypassing SE firmware SHA-256-only limitation)
* Image hash algorithm personality parameter (visible only for ML-DSA)
* Minor fixes in personality

#### v1.2.0
* ML-DSA-87 post-quantum signature verification support
* Configurable signature algorithm (ECDSA-P256 / ML-DSA-87) via Device Configurator

#### v1.1.0
* SE RAMApp Staging for EPC4 (CM0 RAMApp) support
* Code execution from CM33 SRAM and external memory (EPC2, EPC4)
* Multi-key multi-image XIP encryption (EPC2, EPC4) support
* Image encryption with SE RT Services API (EPC4)

#### v1.0.0
* Initial release

### Supported Software and Tools
This version of the Retarget IO was validated for compatibility with the following Software and Tools:

| Software and Tools                        | Version |
| :---                                      | :----:  |
| ModusToolbox™ Software Environment        | 3.6.0   |
| GCC Compiler                              | 14.2.1  |
| IAR Compiler                              | 9.50.2  |
| ARM Compiler                              | 6.22    |

Minimum required ModusToolbox™ Software Environment: v3.6.0


---
© Cypress Semiconductor Corporation (an Infineon company) or an affiliate of Cypress Semiconductor Corporation, 2019-2025.
