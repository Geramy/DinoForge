# DinoForge — Hardware-Specialized `#![no_std]` Kernel, CRTP Drivers & Forge Compiler

**DinoForge** is the standalone kernel, hardware driver suite, ABI contract, and compile-at-install hardware synthesizer (`forge/manifest`, `forge/probe`, `forge/codegen`) that powers [**DinoForgeOS**](https://github.com/Geramy/DinoForgeOS).

It is designed to be completely self-contained—zero userspace or UI dependencies—and is included in `DinoForgeOS` as a Git submodule at `dinoforge/`.

## Architecture

```mermaid
flowchart TD
    PROBE["forge/probe (PCIe / ACPI / Apple ADT / DTB)"] --> MANIFEST["forge/manifest (Cached machine.toml)"]
    MANIFEST --> CODEGEN["forge/codegen (CRTP DriverEmitter Pipeline)"]
    CODEGEN --> CFG["Generated machine_cfg (Zero-dyn MachineDevices)"]
    CFG --> KERNEL["kernel/core + kernel/arch + kernel/driver-kit"]
    KERNEL --> DRIVERS["drivers/*/src/devices/*.rs (Real-Silicon Leaves)"]
    ABI["runtime/abi + runtime/loom-gfx"] --> KERNEL
```

## Directory Layout

- `boot/` — Pure-Rust UEFI bootloader stub (`x86_64-unknown-uefi`, `aarch64-unknown-uefi`)
- `kernel/` — Arch-neutral `core/`, `hal/`, `driver-kit/` (CRTP base cores), `fs/dino-fs/`, `net/` (VPP + Protocol Studio), and ISA backends `arch/{x86_64,aarch64,riscv64}/`
- `drivers/` — Real-silicon `devices/*.rs` leaves across GPU (`amdgpu`, `apple-m5-gpu`, `adreno810`/`830`, `tegra-gm20b`), NPU (`amd_xdna2`, `apple_ane`, `qcom_hexagon`), Display, Audio, Power, Camera, Storage (`nvme`, `ans2`, `ufs4`, `sdmmc`), Network (`wifi-universal`, `eth-universal`, `qcom-modem`, `nearby-radio`), Bus (`pci`, `iommu`, `usb-xhci`, `usb4`), Input (`touch-hid`, `apple_spi`, `wacom_spen`, `joycon`), and Security (`amd-psp`, `apple-sep`, `tpm2`, `goodix-fp`, `nfc-tap`)
- `runtime/abi/` & `runtime/loom-gfx/` — Shared syscall/boot ABI contract and `#![no_std]` 2D compositor surface rasterizer
- `forge/` — Hardware manifest schema (`manifest`), install-time auto-probe & caching (`probe`), CRTP codegen (`codegen`), and reference machine profiles (`profiles/`)

## Standalone Testing

```bash
RUSTFLAGS="-D warnings" cargo test
```

## Engineering Rules

See [`AGENTS.md`](./AGENTS.md) (and [`CLAUDE.md`](./CLAUDE.md)) before opening a PR. For the full OS (Liquid Glass `loom-ui`, Ring-3 services, apps, Firefox port, and `xtask` builder), see [**Geramy/DinoForgeOS**](https://github.com/Geramy/DinoForgeOS).
