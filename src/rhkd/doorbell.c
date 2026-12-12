// SPDX-License-Identifier: GPL-3.0-or-later
// The camera's button handler rings the doorbell with SIGUSR1. The signal stays blocked in every thread and is read
// from a signalfd on the run loop: a handler would interrupt the other threads' system calls, and a poll() failing
// with EINTR ends a Secure Video upload (hds.c).
#include "doorbell.h"

#include <signal.h>
#include <sys/signalfd.h>
#include <unistd.h>

#include "HAP.h"
#include "HAPPlatformFileHandle.h"

static const HAPLogObject logObject = { .subsystem = "rhkd", .category = "Doorbell" };

static int gFd = -1;
static HAPPlatformFileHandleRef gHandle;
static doorbell_pressed_fn gOnPress;

static void SignalSet(sigset_t* set) {
    sigemptyset(set);
    sigaddset(set, SIGUSR1);
}

int doorbell_block_signal(void) {
    sigset_t set;
    SignalSet(&set);
    return pthread_sigmask(SIG_BLOCK, &set, NULL);
}

static void HandleSignal(
        HAPPlatformFileHandleRef fileHandle HAP_UNUSED,
        HAPPlatformFileHandleEvent events HAP_UNUSED,
        void* _Nullable context HAP_UNUSED) {
    struct signalfd_siginfo si;
    while (read(gFd, &si, sizeof si) == (ssize_t) sizeof si)
        if (gOnPress)
            gOnPress();
}

int doorbell_start(doorbell_pressed_fn onPress) {
    gOnPress = onPress;
    if (gFd >= 0)
        return 0;
    sigset_t set;
    SignalSet(&set);
    gFd = signalfd(-1, &set, SFD_NONBLOCK | SFD_CLOEXEC);
    if (gFd < 0)
        return -1;
    if (HAPPlatformFileHandleRegister(
                &gHandle, gFd, (HAPPlatformFileHandleEvent) { .isReadyForReading = true }, HandleSignal, NULL)) {
        HAPLogError(&logObject, "could not watch the doorbell signal");
        close(gFd);
        gFd = -1;
        return -1;
    }
    return 0;
}
