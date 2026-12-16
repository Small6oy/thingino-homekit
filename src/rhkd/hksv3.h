// SPDX-License-Identifier: GPL-3.0-or-later
// HomeKit Secure Video 3 (iOS/tvOS 27), RHKD_MODE=hksv3: Camera Capabilities, Camera Multi-Tier RTP Stream
// Management (H.265 live view), Camera Buffer Management (verdicts, clip uploads, publishing point), Camera Key
// Management and Camera Client Certificate Management, plus Motion Enabled. Port of umfula src/homekit
// (camera.rs, hksv3.rs). Global Operating Mode is in opmode.c, the slim Camera Recording Management in recording.c.
//
// Instance IDs (classic mode keeps its own; only the stream services' numbers decide which stream a viewer takes,
// and the multi-tier one must be below any legacy stream service):
//   0x13 Camera Capabilities: 0x14 Version, 0x15 Camera Capabilities
//   0x16 Global Operating Mode (opmode.c): 0x17 Streaming Enabled, 0x18 HomeKit Camera Active, 0x19 indicator,
//        0x1A night vision
//   0x26 Multi-Tier RTP Stream Management: 0x27 Streaming Enabled, 0x28 Status Active, 0x29 video tiers,
//        0x2A audio tiers, 0x2B Supported RTP Configuration, 0x2C Setup Endpoints, 0x2D RTP Streaming Control,
//        0x2E Sensor UUID
//   0x55 Motion Enabled (on the motion sensor 0x50)
//   0xC0 Camera Buffer Management: 0xC1 Buffer Upload Command, 0xC2 Buffer Activity Command, 0xC3 Buffer Event
//        Command, 0xC4 Buffer Event Sequence Number, 0xC5 Camera Recording Publishing Point
//   0xC8 Camera Key Management: 0xC9 Camera Key, 0xCA Camera Key ID
//   0xD0 Camera Client Certificate Management: 0xD1 CSR, 0xD2 Certificate, 0xD3 Certificate Status
#ifndef RHKD_HKSV3_H
#define RHKD_HKSV3_H

#include <stdbool.h>
#include <stdint.h>

#include "HAP.h"

// RHKD_MODE=hksv3 (anything else, or unset: classic).
bool hksv3_mode(void);

// Call before the accessory server starts (after opmode_init): loads the switches and provisioning, works out the
// tiers from the video rings, starts the clip uploader.
void hksv3_init(HAPAccessoryServerRef* server, HAPPlatformKeyValueStoreRef kvs);

// A fingerprint of what the database announces from the rings (the tiers), for the DB revision.
uint16_t hksv3_db_fingerprint(void);

// Microphone mute: audio of the multi-tier views.
void hksv3_set_mic_muted(bool muted);
// HomeKit Camera Active changed (HAP run loop): Status Active follows, views end when it is off.
void hksv3_camera_active_changed(bool active);
// Every 2 s from the watchdog (HAP run loop): ends views whose thread stopped, re-checks the certificate's age.
void hksv3_tick(void);
// A HAP session ended: its views end.
void hksv3_session_invalidated(HAPSessionRef* session);
// Motion Enabled: motion is reported only while it is on.
bool hksv3_motion_enabled(void);
// Ends every view (shutdown).
void hksv3_shutdown(void);

extern const HAPService cameraCapabilitiesService;
extern const HAPService multiTierStreamService;
extern const HAPService bufferManagementService;
extern const HAPService cameraKeyService;
extern const HAPService clientCertificateService;
extern const HAPBoolCharacteristic motionEnabledCharacteristic;

int hksv3_status_main(HAPPlatformKeyValueStoreRef kvs);

#endif
