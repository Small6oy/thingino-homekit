# db-check

Checks the accessory database rhkd builds, without a camera: `rhkd --check-db` builds the service list as
`RHKD_MODE` and `RHKD_DOORBELL` say (every class sensor slot in use) and fails on an IID used twice or on more
attributes than `kAttributeCount`. `run.sh` runs a cross-built T31 binary under qemu-user in all four combinations.

    ../../build/docker-build.sh   # or any build that leaves build/out/rhkd
    ./run.sh [path/to/rhkd]

rhkd runs the same check at start and stops with a fatal error if it fails.

Results (0.12.0, 2026-12-16): classic 20/21 services, HKSV3 23/24 (doorbell off/on, 8 class sensors), all unique.
With the doorbell on 0xC0/0xC1 in HKSV3 mode (the bug this tool was written for) it fails:
`IID 0xc0 used twice (service "doorbell")`.
