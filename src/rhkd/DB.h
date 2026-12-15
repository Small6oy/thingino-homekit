// Copyright (c) 2015-2019 The HomeKit ADK Contributors
//
// Licensed under the Apache License, Version 2.0 (the “License”);
// you may not use this file except in compliance with the License.
// See [CONTRIBUTORS.md] for the list of HomeKit ADK project authors.
//
// Modified for rhkd (Thingino HomeKit camera daemon), 2026: camera accessory instead of the ADK sample.

// Basic light bulb database example. This header file, and the corresponding DB.c implementation in the ADK, is
// platform-independent.

#ifndef DB_H
#define DB_H

#ifdef __cplusplus
extern "C" {
#endif

#include "HAP.h"

#if __has_feature(nullability)
#pragma clang assume_nonnull begin
#endif

/**
 * Total number of services and characteristics contained in the accessory.
 */
// The larger of the two databases (each service + its characteristics):
// classic 107 = info 9 + protocol 3 + pairing 5 + camera 8 + camera2 8 + microphone 2 + speaker 3 + echo switch 4 +
//   motion 5 + operating mode 7 + data stream 4 + recording 7 + doorbell 2 + class sensors 8 x 5 (at most);
// HKSV3 (RHKD_MODE=hksv3) 111 = info 9 + protocol 3 + pairing 5 + capabilities 3 + global operating mode 5 +
//   multi-tier 9 + microphone 2 + speaker 3 + echo switch 4 + motion 6 + data stream 4 + recording 3 + buffer 6 +
//   camera key 3 + certificate 4 + doorbell 2 + class sensors 8 x 5.
#define kAttributeCount ((size_t) 111)

/**
 * HomeKit Accessory Information service.
 */
extern const HAPService accessoryInformationService;

/**
 * Characteristics to expose accessory information and configuration (associated with Accessory Information service).
 */
extern const HAPBoolCharacteristic accessoryInformationIdentifyCharacteristic;
extern const HAPStringCharacteristic accessoryInformationManufacturerCharacteristic;
extern const HAPStringCharacteristic accessoryInformationModelCharacteristic;
extern const HAPStringCharacteristic accessoryInformationNameCharacteristic;
extern const HAPStringCharacteristic accessoryInformationSerialNumberCharacteristic;
extern const HAPStringCharacteristic accessoryInformationFirmwareRevisionCharacteristic;
extern const HAPStringCharacteristic accessoryInformationHardwareRevisionCharacteristic;
extern const HAPStringCharacteristic accessoryInformationADKVersionCharacteristic;

/**
 * HAP Protocol Information service.
 */
extern const HAPService hapProtocolInformationService;

/**
 * Pairing service.
 */
extern const HAPService pairingService;

/**
 * Light Bulb service.
 */

/**
 * The 'On' characteristic of the Light Bulb service.
 */

#if __has_feature(nullability)
#pragma clang assume_nonnull end
#endif

#ifdef __cplusplus
}
#endif

#endif
