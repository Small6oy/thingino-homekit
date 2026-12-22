// SPDX-License-Identifier: GPL-3.0-or-later
//
// Camera Operating Mode service (HAP 0x21A).
//
// Behaviour follows HAP-NodeJS (src/lib/camera/RecordingManagement.ts, src/lib/controller/CameraController.ts,
// Apache-2.0, Copyright The HAP-NodeJS contributors): HomeKitCameraActive gates streaming and snapshots and is
// mirrored to the sensors' StatusActive; Event/PeriodicSnapshotsActive gate snapshots by request reason.
// The characteristic set and permissions match the Aqara G100 (commercial ADK 6.3), which Home accepts:
// EventSnapshotsActive, PeriodicSnapshotsActive, HomeKitCameraActive, ThirdPartyCameraActive (read-only),
// CameraOperatingModeIndicator and NightVision, none of them timed-write.
//
// Night vision drives raptor's IR-cut daemon (ric): on = "auto", off = "day" (IR LEDs off, filter in).
// The indicator lights the status LED (Thingino's `led` tool) while a live view is running.
//
// Privacy sync (RHKD_PRIVACY_SYNC=true): turning the camera off in Home turns Thingino's privacy mode on (the
// streams are covered and a pan/tilt camera turns its lens away), on again turns it off; privacy switched anywhere
// else (web UI, Home Assistant, MQTT) turns the camera off/on in Home. The camera's state is read from the agent's
// state file every 2 s; at start it wins over the state saved here.

#include "opmode.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "HAPPlatformTimer.h"
#include "HAPUUID.h"
#include "hksv3.h"
#include "rss_ipc.h"

static const HAPLogObject logObject = { .subsystem = "rhkd", .category = "OperatingMode" };

static const HAPUUID kServiceType_CameraOperatingMode = HAPUUIDCreateAppleDefined(0x21A);
static const HAPUUID kCharType_HomeKitCameraActive = HAPUUIDCreateAppleDefined(0x21B);
static const HAPUUID kCharType_ThirdPartyCameraActive = HAPUUIDCreateAppleDefined(0x21C);
static const HAPUUID kCharType_OperatingModeIndicator = HAPUUIDCreateAppleDefined(0x21D);
static const HAPUUID kCharType_EventSnapshotsActive = HAPUUIDCreateAppleDefined(0x223);
static const HAPUUID kCharType_PeriodicSnapshotsActive = HAPUUIDCreateAppleDefined(0x225);
static const HAPUUID kCharType_NightVision = HAPUUIDCreateAppleDefined(0x11B);

#define RIC_SOCK "/var/run/rss/ric.sock"
#define LED_TOOL "/usr/sbin/led"
#define PRIVACY_TOOL "/usr/sbin/privacy"
#define PRIVACY_STATE "/run/agent/raptor-privacy" // written by `agentctl privacy`: "true" / "false"
#define kPrivacyPollMs    2000
#define kPrivacySettleMs 20000 // after we switched privacy: wait this long for the state file to follow

// Saved in the ADK key-value store (app domain 0x00, next to the DB revision at key 0x01).
#define kKVSDomain ((HAPPlatformKeyValueStoreDomain) 0x00)
#define kKVSKey    ((HAPPlatformKeyValueStoreKey) 0x02)
#define kKVSVersion 1

static struct {
    HAPAccessoryServerRef* server;
    HAPPlatformKeyValueStoreRef kvs;
    opmode_changed_fn onChange;
    uint8_t homeKitActive, eventSnapshots, periodicSnapshots, indicator;
    bool nightVision;
    bool streaming;
    HAPPlatformTimerRef retryTimer;
    unsigned retries;
} om = { .homeKitActive = 1, .eventSnapshots = 1, .periodicSnapshots = 1, .indicator = 0, .nightVision = true };

extern const HAPAccessory* AppGetAccessoryInfo(void);

static struct {
    bool enabled;
    const char* tool;
    const char* stateFile;
    HAPPlatformTimerRef timer;
    int expect;            // privacy state we asked for (0/1) until the state file shows it, -1 none
    HAPTime expectUntil;
} ps = { .expect = -1 };

static void PrivacyInit(void);
static void PrivacyFromHome(bool homeKitActive);

// ---------------------------------------------------------------------------------------------------------------------
// Persistence

static void Save(void) {
    uint8_t b[6] = { kKVSVersion, om.homeKitActive, om.eventSnapshots, om.periodicSnapshots, om.indicator,
                     om.nightVision };
    if (HAPPlatformKeyValueStoreSet(om.kvs, kKVSDomain, kKVSKey, b, sizeof b))
        HAPLogError(&logObject, "could not save the operating mode");
}

static void Load(void) {
    uint8_t b[6];
    size_t n = 0;
    bool found = false;
    if (HAPPlatformKeyValueStoreGet(om.kvs, kKVSDomain, kKVSKey, b, sizeof b, &n, &found) || !found ||
        n != sizeof b || b[0] != kKVSVersion)
        return;
    om.homeKitActive = b[1] ? 1 : 0;
    om.eventSnapshots = b[2] ? 1 : 0;
    om.periodicSnapshots = b[3] ? 1 : 0;
    om.indicator = b[4] ? 1 : 0;
    om.nightVision = b[5] != 0;
}

// ---------------------------------------------------------------------------------------------------------------------
// Hardware: night vision (ric) and the status LED

// Returns true when ric accepted the mode.
static bool ApplyNightVision(void) {
    char cmd[64], resp[256];
    snprintf(cmd, sizeof cmd, "{\"cmd\":\"mode\",\"value\":\"%s\"}", om.nightVision ? "auto" : "day");
    if (rss_ctrl_send_command(RIC_SOCK, cmd, resp, sizeof resp, 1000) <= 0 || !strstr(resp, "\"ok\"")) {
        HAPLogError(&logObject, "ric did not accept night vision %s (is ric running?)", om.nightVision ? "auto" : "day");
        return false;
    }
    HAPLogInfo(&logObject, "Night vision %s: ric mode %s.", om.nightVision ? "on" : "off", om.nightVision ? "auto" : "day");
    return true;
}

// At startup ric may not be up yet; keep trying for about a minute when night vision has to be forced off.
static void RetryNightVision(HAPPlatformTimerRef timer HAP_UNUSED, void* _Nullable context HAP_UNUSED) {
    om.retryTimer = 0;
    if (ApplyNightVision() || ++om.retries >= 12)
        return;
    if (HAPPlatformTimerRegister(&om.retryTimer, HAPPlatformClockGetCurrent() + 5000, RetryNightVision, NULL))
        om.retryTimer = 0;
}

// Runs Thingino's `led <color|off>` without waiting on the run loop (double fork, so no zombie).
static void Led(bool on) {
    const char* color = getenv("RHKD_LED_COLOR");
    if (!color || !*color)
        color = "b";
    if (!strcmp(color, "none") || access(LED_TOOL, X_OK))
        return;
    pid_t pid = fork();
    if (pid == 0) {
        if (fork() == 0) {
            execl(LED_TOOL, "led", on ? color : "off", (char*) NULL);
            _exit(127);
        }
        _exit(0);
    }
    if (pid > 0)
        (void) waitpid(pid, NULL, 0);
}

static void UpdateLed(void) {
    Led(om.indicator && om.streaming && om.homeKitActive);
}

// ---------------------------------------------------------------------------------------------------------------------
// Public API

void opmode_init(HAPAccessoryServerRef* server, HAPPlatformKeyValueStoreRef kvs, opmode_changed_fn onChange) {
    om.server = server;
    om.kvs = kvs;
    om.onChange = onChange;
    Load();
    PrivacyInit();
    HAPLogInfo(&logObject, "HomeKit camera %s, event snapshots %s, periodic snapshots %s, indicator %s, night vision %s.",
               om.homeKitActive ? "on" : "off", om.eventSnapshots ? "on" : "off", om.periodicSnapshots ? "on" : "off",
               om.indicator ? "on" : "off", om.nightVision ? "on" : "off");
    // Only force ric when night vision was turned off in Home; otherwise leave raptor.conf's own mode alone.
    if (!om.nightVision && !ApplyNightVision() &&
        HAPPlatformTimerRegister(&om.retryTimer, HAPPlatformClockGetCurrent() + 5000, RetryNightVision, NULL))
        HAPLogError(&logObject, "could not schedule the night vision retry");
}

bool opmode_homekit_active(void) {
    return om.homeKitActive != 0;
}

bool opmode_snapshot_allowed(int reason) {
    if (!om.homeKitActive)
        return false;
    // As HAP-NodeJS: with a snapshot kind disabled, a request must say why, and must not be of that kind.
    if (!om.eventSnapshots && (reason < 0 || reason == 1))
        return false;
    if (!om.periodicSnapshots && (reason < 0 || reason == 0))
        return false;
    return true;
}

void opmode_stream_started(void) {
    om.streaming = true;
    UpdateLed();
}

void opmode_stream_ended(void) {
    if (!om.streaming)
        return;
    om.streaming = false;
    UpdateLed();
}

// ---------------------------------------------------------------------------------------------------------------------
// Characteristic handlers

static HAPError ReadU8(const uint8_t* field, uint8_t* value) {
    *value = *field;
    return kHAPError_None;
}

#define U8_HANDLERS(name, field, after)                                                                        \
    static HAPError Handle##name##Read(                                                                        \
            HAPAccessoryServerRef* server HAP_UNUSED,                                                          \
            const HAPUInt8CharacteristicReadRequest* request HAP_UNUSED,                                       \
            uint8_t* value,                                                                                    \
            void* _Nullable context HAP_UNUSED) {                                                              \
        return ReadU8(&om.field, value);                                                                       \
    }                                                                                                          \
    static HAPError Handle##name##Write(                                                                       \
            HAPAccessoryServerRef* server HAP_UNUSED,                                                          \
            const HAPUInt8CharacteristicWriteRequest* request,                                                 \
            uint8_t value,                                                                                     \
            void* _Nullable context HAP_UNUSED) {                                                              \
        value = value ? 1 : 0;                                                                                 \
        HAPLogInfo(&logObject, #name " <- %u", value);                                                         \
        if (om.field == value)                                                                                 \
            return kHAPError_None;                                                                             \
        om.field = value;                                                                                      \
        Save();                                                                                                \
        after;                                                                                                 \
        HAPAccessoryServerRaiseEvent(om.server, request->characteristic, request->service, request->accessory); \
        return kHAPError_None;                                                                                 \
    }

U8_HANDLERS(HomeKitCameraActive, homeKitActive, {
    UpdateLed();
    PrivacyFromHome(om.homeKitActive != 0);
    if (om.onChange)
        om.onChange(om.homeKitActive != 0);
})
U8_HANDLERS(EventSnapshotsActive, eventSnapshots, {})
U8_HANDLERS(PeriodicSnapshotsActive, periodicSnapshots, {})
U8_HANDLERS(Indicator, indicator, UpdateLed())

static HAPError HandleThirdPartyActiveRead(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPUInt8CharacteristicReadRequest* request HAP_UNUSED,
        uint8_t* value,
        void* _Nullable context HAP_UNUSED) {
    *value = 1; // raptor's RTSP/WebRTC servers stay available whatever HomeKit does
    return kHAPError_None;
}

static HAPError HandleNightVisionRead(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPBoolCharacteristicReadRequest* request HAP_UNUSED,
        bool* value,
        void* _Nullable context HAP_UNUSED) {
    *value = om.nightVision;
    return kHAPError_None;
}

static HAPError HandleNightVisionWrite(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPBoolCharacteristicWriteRequest* request,
        bool value,
        void* _Nullable context HAP_UNUSED) {
    HAPLogInfo(&logObject, "NightVision <- %d", value);
    if (om.nightVision == value)
        return kHAPError_None;
    om.nightVision = value;
    if (om.retryTimer) {
        HAPPlatformTimerDeregister(om.retryTimer);
        om.retryTimer = 0;
    }
    if (!ApplyNightVision()) {
        om.nightVision = !value;
        return kHAPError_Unknown; // ric unreachable: tell Home the change did not happen
    }
    Save();
    HAPAccessoryServerRaiseEvent(om.server, request->characteristic, request->service, request->accessory);
    return kHAPError_None;
}

// ---------------------------------------------------------------------------------------------------------------------
// Attribute database

#define kIID_OperatingMode           ((uint64_t) 0x0060)
#define kIID_EventSnapshotsActive    ((uint64_t) 0x0061)
#define kIID_PeriodicSnapshotsActive ((uint64_t) 0x0062)
#define kIID_HomeKitCameraActive     ((uint64_t) 0x0063)
#define kIID_ThirdPartyCameraActive  ((uint64_t) 0x0064)
#define kIID_OperatingModeIndicator  ((uint64_t) 0x0065)
#define kIID_NightVision             ((uint64_t) 0x0066)

#define PROPS(r, w, ev) \
    { .readable = r, \
      .writable = w, \
      .supportsEventNotification = ev, \
      .hidden = false, \
      .requiresTimedWrite = false, \
      .supportsAuthorizationData = false, \
      .ip = { .controlPoint = false, .supportsWriteResponse = false }, \
      .ble = { .supportsBroadcastNotification = false, \
               .supportsDisconnectedNotification = false, \
               .readableWithoutSecurity = false, \
               .writableWithoutSecurity = false } }

#define U8_CHAR(var, iidv, type, desc, w, rd, wr)                                                              \
    static const HAPUInt8Characteristic var = {                                                                \
        .format = kHAPCharacteristicFormat_UInt8,                                                              \
        .iid = iidv,                                                                                           \
        .characteristicType = &type,                                                                           \
        .debugDescription = desc,                                                                              \
        .properties = PROPS(true, w, true),                                                                    \
        .units = kHAPCharacteristicUnits_None,                                                                 \
        .constraints = { .minimumValue = 0, .maximumValue = 1, .stepValue = 1 },                               \
        .callbacks = { .handleRead = rd, .handleWrite = wr },                                                  \
    };

U8_CHAR(eventSnapshotsCharacteristic, kIID_EventSnapshotsActive, kCharType_EventSnapshotsActive,
        "event-snapshots-active", true, HandleEventSnapshotsActiveRead, HandleEventSnapshotsActiveWrite)
U8_CHAR(periodicSnapshotsCharacteristic, kIID_PeriodicSnapshotsActive, kCharType_PeriodicSnapshotsActive,
        "periodic-snapshots-active", true, HandlePeriodicSnapshotsActiveRead, HandlePeriodicSnapshotsActiveWrite)
U8_CHAR(homeKitActiveCharacteristic, kIID_HomeKitCameraActive, kCharType_HomeKitCameraActive,
        "homekit-camera-active", true, HandleHomeKitCameraActiveRead, HandleHomeKitCameraActiveWrite)
U8_CHAR(thirdPartyActiveCharacteristic, kIID_ThirdPartyCameraActive, kCharType_ThirdPartyCameraActive,
        "third-party-camera-active", false, HandleThirdPartyActiveRead, NULL)
U8_CHAR(indicatorCharacteristic, kIID_OperatingModeIndicator, kCharType_OperatingModeIndicator,
        "camera-operating-mode-indicator", true, HandleIndicatorRead, HandleIndicatorWrite)

static const HAPBoolCharacteristic nightVisionCharacteristic = {
    .format = kHAPCharacteristicFormat_Bool,
    .iid = kIID_NightVision,
    .characteristicType = &kCharType_NightVision,
    .debugDescription = "night-vision",
    .properties = PROPS(true, true, true),
    .callbacks = { .handleRead = HandleNightVisionRead, .handleWrite = HandleNightVisionWrite },
};

const HAPService operatingModeService = {
    .iid = kIID_OperatingMode,
    .serviceType = &kServiceType_CameraOperatingMode,
    .debugDescription = "camera-operating-mode",
    .name = NULL,
    .properties = { .primaryService = false, .hidden = false, .ble = { .supportsConfiguration = false } },
    .linkedServices = NULL,
    .characteristics = (const HAPCharacteristic* const[]) { &eventSnapshotsCharacteristic,
                                                            &periodicSnapshotsCharacteristic,
                                                            &homeKitActiveCharacteristic,
                                                            &thirdPartyActiveCharacteristic,
                                                            &indicatorCharacteristic,
                                                            &nightVisionCharacteristic,
                                                            NULL },
};

// ---------------------------------------------------------------------------------------------------------------------
// HKSV3 (RHKD_MODE=hksv3): Global Operating Mode (0x8032) takes the place of Camera Operating Mode. It carries
// Streaming Enabled (0x8041, in hksv3.c) and the same HomeKit Camera Active, indicator and night vision as above
// (same state, same handlers; events go to the characteristic written).

static const HAPUUID kServiceType_GlobalOperatingMode = HAPUUIDCreateAppleDefined(0x8032);
static const HAPUUID kCharType_StreamingEnabled = HAPUUIDCreateAppleDefined(0x8041);

#define kIID_GlobalOperatingMode     ((uint64_t) 0x0016)
#define kIID_GOMStreamingEnabled     ((uint64_t) 0x0017)
#define kIID_GOMHomeKitCameraActive  ((uint64_t) 0x0018)
#define kIID_GOMIndicator            ((uint64_t) 0x0019)
#define kIID_GOMNightVision          ((uint64_t) 0x001A)

static const HAPBoolCharacteristic gomStreamingEnabledCharacteristic = {
    .format = kHAPCharacteristicFormat_Bool,
    .iid = kIID_GOMStreamingEnabled,
    .characteristicType = &kCharType_StreamingEnabled,
    .debugDescription = "streaming-enabled",
    .properties = { .readable = true,
                    .writable = true,
                    .supportsEventNotification = true,
                    .hidden = false,
                    .requiresTimedWrite = true,
                    .supportsAuthorizationData = false,
                    .ip = { .controlPoint = false, .supportsWriteResponse = false },
                    .ble = { .supportsBroadcastNotification = false,
                             .supportsDisconnectedNotification = false,
                             .readableWithoutSecurity = false,
                             .writableWithoutSecurity = false } },
    .callbacks = { .handleRead = opmode_hksv3_streaming_read, .handleWrite = opmode_hksv3_streaming_write },
};
U8_CHAR(gomHomeKitActiveCharacteristic, kIID_GOMHomeKitCameraActive, kCharType_HomeKitCameraActive,
        "homekit-camera-active", true, HandleHomeKitCameraActiveRead, HandleHomeKitCameraActiveWrite)
U8_CHAR(gomIndicatorCharacteristic, kIID_GOMIndicator, kCharType_OperatingModeIndicator,
        "camera-operating-mode-indicator", true, HandleIndicatorRead, HandleIndicatorWrite)
static const HAPBoolCharacteristic gomNightVisionCharacteristic = {
    .format = kHAPCharacteristicFormat_Bool,
    .iid = kIID_GOMNightVision,
    .characteristicType = &kCharType_NightVision,
    .debugDescription = "night-vision",
    .properties = PROPS(true, true, true),
    .callbacks = { .handleRead = HandleNightVisionRead, .handleWrite = HandleNightVisionWrite },
};

const HAPService globalOperatingModeService = {
    .iid = kIID_GlobalOperatingMode,
    .serviceType = &kServiceType_GlobalOperatingMode,
    .debugDescription = "global-operating-mode",
    .name = NULL,
    .properties = { .primaryService = false, .hidden = false, .ble = { .supportsConfiguration = false } },
    .linkedServices = NULL,
    .characteristics = (const HAPCharacteristic* const[]) { &gomStreamingEnabledCharacteristic,
                                                            &gomHomeKitActiveCharacteristic,
                                                            &gomIndicatorCharacteristic,
                                                            &gomNightVisionCharacteristic,
                                                            NULL },
};

// ---------------------------------------------------------------------------------------------------------------------
// Privacy sync

static bool EnvTrue(const char* name) {
    const char* v = getenv(name);
    return v && (!strcmp(v, "1") || !strcmp(v, "true") || !strcmp(v, "yes") || !strcmp(v, "on"));
}

// -1 unknown (no file yet: nothing switched privacy since boot), 0 off, 1 on.
static int ReadPrivacy(void) {
    char buf[16] = "";
    FILE* f = fopen(ps.stateFile, "r");
    if (!f)
        return -1;
    bool ok = fgets(buf, sizeof buf, f) != NULL;
    fclose(f);
    if (!ok)
        return -1;
    if (!strncmp(buf, "true", 4))
        return 1;
    if (!strncmp(buf, "false", 5))
        return 0;
    return -1;
}

// Runs `privacy on|off` without waiting on the run loop (double fork, so no zombie). It covers the streams and,
// on a pan/tilt camera with a park position, moves the lens; the state file follows within a second or two.
static void RunPrivacy(bool on) {
    if (access(ps.tool, X_OK)) {
        HAPLogError(&logObject, "privacy sync: %s not found", ps.tool);
        return;
    }
    HAPLogInfo(&logObject, "Privacy sync: HomeKit camera %s, camera privacy %s.", on ? "off" : "on", on ? "on" : "off");
    ps.expect = on;
    ps.expectUntil = HAPPlatformClockGetCurrent() + kPrivacySettleMs;
    pid_t pid = fork();
    if (pid == 0) {
        if (fork() == 0) {
            execl(ps.tool, "privacy", on ? "on" : "off", (char*) NULL);
            _exit(127);
        }
        _exit(0);
    }
    if (pid > 0)
        (void) waitpid(pid, NULL, 0);
}

static void PrivacyFromHome(bool homeKitActive) {
    if (ps.enabled)
        RunPrivacy(!homeKitActive);
}

// The camera's privacy changed from somewhere else: follow it in Home, as if Home had written the value.
static void FollowCamera(bool privacy) {
    uint8_t active = privacy ? 0 : 1;
    if (om.homeKitActive == active)
        return;
    HAPLogInfo(&logObject, "Privacy sync: camera privacy turned %s, HomeKit camera %s.", privacy ? "on" : "off",
               active ? "on" : "off");
    om.homeKitActive = active;
    Save();
    UpdateLed();
    if (HAPAccessoryServerGetState(om.server) == kHAPAccessoryServerState_Running) {
        if (hksv3_mode())
            HAPAccessoryServerRaiseEvent(om.server, (const HAPCharacteristic*) &gomHomeKitActiveCharacteristic,
                                         &globalOperatingModeService, AppGetAccessoryInfo());
        else
            HAPAccessoryServerRaiseEvent(om.server, (const HAPCharacteristic*) &homeKitActiveCharacteristic,
                                         &operatingModeService, AppGetAccessoryInfo());
    }
    if (om.onChange)
        om.onChange(active != 0);
}

static void PollPrivacy(HAPPlatformTimerRef timer HAP_UNUSED, void* _Nullable context HAP_UNUSED) {
    ps.timer = 0;
    int p = ReadPrivacy();
    if (ps.expect >= 0 && (p == ps.expect || HAPPlatformClockGetCurrent() >= ps.expectUntil))
        ps.expect = -1;
    // While our own switch is on its way, the file still shows the old state: do not take that as a change.
    if (ps.expect < 0 && p >= 0)
        FollowCamera(p == 1);
    if (HAPPlatformTimerRegister(&ps.timer, HAPPlatformClockGetCurrent() + kPrivacyPollMs, PollPrivacy, NULL))
        ps.timer = 0;
}

static void PrivacyInit(void) {
    ps.enabled = EnvTrue("RHKD_PRIVACY_SYNC");
    if (!ps.enabled)
        return;
    ps.tool = getenv("RHKD_PRIVACY_TOOL") && *getenv("RHKD_PRIVACY_TOOL") ? getenv("RHKD_PRIVACY_TOOL") : PRIVACY_TOOL;
    ps.stateFile =
            getenv("RHKD_PRIVACY_STATE") && *getenv("RHKD_PRIVACY_STATE") ? getenv("RHKD_PRIVACY_STATE") : PRIVACY_STATE;
    int p = ReadPrivacy();
    if (p >= 0) {
        // The camera is the truth: privacy may have been switched while rhkd was not running.
        uint8_t active = p ? 0 : 1;
        if (om.homeKitActive != active) {
            HAPLogInfo(&logObject, "Privacy sync: camera privacy is %s, HomeKit camera %s.", p ? "on" : "off",
                       active ? "on" : "off");
            om.homeKitActive = active;
            Save();
        }
    } else if (!om.homeKitActive) {
        // Nothing switched privacy since boot, but the camera is off in Home: cover it.
        RunPrivacy(true);
    }
    HAPLogInfo(&logObject, "Privacy sync on (%s, %s).", ps.tool, ps.stateFile);
    if (HAPPlatformTimerRegister(&ps.timer, HAPPlatformClockGetCurrent() + kPrivacyPollMs, PollPrivacy, NULL))
        HAPLogError(&logObject, "could not schedule the privacy poll");
}
