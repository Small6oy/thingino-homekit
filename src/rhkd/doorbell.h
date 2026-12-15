// Doorbell button input: SIGUSR1 (rhkd-setup ring), read on the HAP run loop.
// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef RHKD_DOORBELL_H
#define RHKD_DOORBELL_H

// Called on the HAP run loop for each press.
typedef void (*doorbell_pressed_fn)(void);

// Blocks SIGUSR1 in the calling thread. Call before any thread is created, so every thread inherits the mask and
// the signal never interrupts a system call (or, unhandled, ends the process).
int doorbell_block_signal(void);

// Delivers SIGUSR1 to @onPress through a signalfd on the run loop. Safe to call again (the fd is set up once).
int doorbell_start(doorbell_pressed_fn onPress);
#endif
