//! Limine entry point and the boot sequence of the bootstrap CPU.

#![allow(unsafe_code)]

use limine::BaseRevision;
use limine::request::{
    BootloaderInfoRequest, DateAtBootRequest, DtbRequest, ExecutableAddressRequest,
    ExecutableCmdlineRequest, ExecutableFileRequest, FirmwareTypeRequest, FramebufferRequest,
    HhdmRequest, MemmapRequest, ModulesRequest, MpRequest, Request, RsdpRequest,
};
use limine::{RequestsEndMarker, RequestsStartMarker};

use urmqtt_arch::features::Features;
use urmqtt_arch::{cpu, time, trap as arch_trap};
use urmqtt_log::{error, info, warn};
use urmqtt_platform::EarlyPlatform;
use urmqtt_sync::sync::SpinLock;

#[cfg(target_arch = "aarch64")]
use crate::boot_aarch64 as arch;
#[cfg(target_arch = "x86_64")]
use crate::boot_x86 as arch;
use crate::cmdline::{BootOptions, TestFault};
use crate::{
    VERSION, console, devices, hardening, irq, layout, memory, power, selftest, smp, tick, trap, vm,
};
pub(crate) use arch::{ARCH, PRIVILEGE_LABEL};

#[used]
// SAFETY: `link_section` only places this static in the Limine request area; `#[used]` keeps it
// and the bootloader scans it before the kernel runs. The type is `#[repr(C)]` per the protocol.
#[unsafe(link_section = ".requests_start_marker")]
static REQUESTS_START: RequestsStartMarker = RequestsStartMarker::new();
#[used]
#[unsafe(link_section = ".requests")]
pub(crate) static BASE_REVISION: BaseRevision = BaseRevision::with_revision(6);
#[used]
#[unsafe(link_section = ".requests")]
pub(crate) static BOOTLOADER: BootloaderInfoRequest = BootloaderInfoRequest::new();
#[used]
#[unsafe(link_section = ".requests")]
pub(crate) static HHDM: HhdmRequest = HhdmRequest::new();
#[used]
// SAFETY: `link_section` only places this static in the Limine request area; `#[used]` keeps it
// and the bootloader scans it before the kernel runs. The type is `#[repr(C)]` per the protocol.
#[unsafe(link_section = ".requests")]
pub(crate) static MEMMAP: MemmapRequest = MemmapRequest::new();
/// Ask Limine for x2APIC on x86 (all CPUs, if the CPU has it).
#[cfg(target_arch = "x86_64")]
const MP_FLAGS: u64 = limine::mp::MP_FLAG_X2APIC;
#[cfg(target_arch = "aarch64")]
const MP_FLAGS: u64 = 0;
#[used]
#[unsafe(link_section = ".requests")]
pub(crate) static MP: MpRequest = MpRequest::new(MP_FLAGS);
#[used]
// SAFETY: `link_section` only places this static in the Limine request area; `#[used]` keeps it
// and the bootloader scans it before the kernel runs. The type is `#[repr(C)]` per the protocol.
#[unsafe(link_section = ".requests")]
static DTB: DtbRequest = DtbRequest::new();
#[used]
#[unsafe(link_section = ".requests")]
static RSDP: RsdpRequest = RsdpRequest::new();
/// Also read by the x86 entry stub when the CPU is below the baseline
/// (`arch-x86_64::entry`), by this symbol: no Rust has run yet then.
#[used]
// SAFETY: `link_section` places the request in `.requests`, as above; `export_name` gives it the
// one symbol the x86 entry stub reads before any Rust runs, and no other item has that name.
#[unsafe(link_section = ".requests")]
#[unsafe(export_name = "urmqtt_limine_framebuffer_request")]
pub(crate) static FRAMEBUFFER: FramebufferRequest = FramebufferRequest::new();
#[used]
#[unsafe(link_section = ".requests")]
pub(crate) static CMDLINE: ExecutableCmdlineRequest = ExecutableCmdlineRequest::new();
#[used]
#[unsafe(link_section = ".requests")]
static DATE_AT_BOOT: DateAtBootRequest = DateAtBootRequest::new();
#[used]
#[unsafe(link_section = ".requests")]
pub(crate) static EXECUTABLE_ADDRESS: ExecutableAddressRequest = ExecutableAddressRequest::new();
/// The installation image (the ESP), loaded by the ISO's install entry (S1b).
#[used]
// SAFETY: `link_section` only places this static in the Limine request area; `#[used]` keeps it
// and the bootloader scans it before the kernel runs. The type is `#[repr(C)]` per the protocol.
#[unsafe(link_section = ".requests")]
static MODULES: ModulesRequest = ModulesRequest::new();
/// BIOS or UEFI (the diagnostic reports it).
#[used]
#[unsafe(link_section = ".requests")]
pub(crate) static FIRMWARE: FirmwareTypeRequest = FirmwareTypeRequest::new();
/// Where the kernel was loaded from: identifies the boot disk (S1).
#[used]
#[unsafe(link_section = ".requests")]
static EXECUTABLE_FILE: ExecutableFileRequest = ExecutableFileRequest::new();

/// Limine "Entropy" response (not yet wrapped by the `limine` crate).
#[repr(C)]
pub struct EntropyRespData {
    pub(crate) value_count: u64,
    pub(crate) values: *const u64,
}
/// Random 64-bit values from the bootloader's best source (EFI RNG, RNDR).
pub(crate) const ENTROPY_VALUES: u64 = 8;
#[used]
// SAFETY: `link_section` only places this static in the Limine request area; `#[used]` keeps it
// and the bootloader scans it before the kernel runs. The type is `#[repr(C)]` per the protocol.
#[unsafe(link_section = ".requests")]
// SAFETY: id and response layout follow the Limine protocol's Entropy feature.
pub(crate) static ENTROPY: Request<EntropyRespData, u64> = unsafe {
    Request::new_raw(
        [0x65ea_8025_5d56_82c5, 0x9117_2407_23f4_93eb],
        0,
        ENTROPY_VALUES,
    )
};

#[used]
#[unsafe(link_section = ".requests_end_marker")]
static REQUESTS_END: RequestsEndMarker = RequestsEndMarker::new();

// Limine enters at the architecture's `_start` (`arch-aarch64::boot`,
// `arch-x86_64::entry`), which enables FP/SIMD, sets up the stack and calls
// `urmqtt_kmain`. What differs per architecture is behind `arch` (the
// `boot_aarch64.rs` / `boot_x86.rs` seams).

/// State carried across the stack switch into [`kmain_stage2`].
struct Stage2 {
    options: BootOptions,
    platform: Option<urmqtt_platform::PlatformInfo>,
    boot_entropy: [u64; ENTROPY_VALUES as usize],
    /// Key material derived from `boot_entropy` (wiped after use).
    seed: hardening::Seed,
    pac_key: Option<(u64, u64)>,
    cpus: u64,
    built: vm::Built,
    early_frames: (u64, u64),
    features: Features,
    /// Read before the bootloader's memory is reclaimed.
    medium: devices::BootMedium,
    /// The installation image, if the bootloader loaded one.
    install_image: Option<crate::install::Image>,
    /// The configuration slot the bootloader loaded (the installer copies it).
    config_slot: Option<&'static [u8]>,
    /// Where the data lives this boot (`storage.mode` and the `live` word),
    /// and, for RAM, the memory plan made before the heap was sized (O3).
    storage: StoragePlan,
    ram_bytes: u64,
}

/// The storage decision of stage 1.
enum StoragePlan {
    Disk,
    Ram(urmqtt_store::ram::Reservation),
    /// `live` on a `storage.mode = "disk"` image.
    LiveRefused,
    /// The RAM store does not fit this machine.
    RamFails(urmqtt_store::ram::ReserveError),
}

static STAGE2: SpinLock<Option<Stage2>> = SpinLock::new(None);

/// The boot CPU's kernel: called once per boot by the image's `urmqtt_kmain`
/// (`urmqtt_kernel::image!`, ADR-335), which the arch `_start` stubs call
/// with the C ABI and no arguments.
pub fn kmain(edition: &'static crate::ext::Edition) -> ! {
    // The image's edition first: the configuration below may hold its keys.
    crate::ext::install(edition);
    // The console first on x86, so that every later failure can say why.
    arch::early_console();
    arch_trap::set_handler(trap::handle);
    arch_trap::install();

    if !BASE_REVISION.is_supported() {
        // No console yet on AArch64; nothing better to do than stop.
        error!("the bootloader does not implement Limine base revision 6");
        cpu::halt();
    }
    let Some(hhdm) = HHDM.response().map(|r| r.offset) else {
        error!("no HHDM response from the bootloader");
        cpu::halt();
    };
    let memmap = MEMMAP.response().map_or(&[][..], |r| r.entries());
    let mem = memory::BootMemory::new(hhdm, memmap);

    // The configuration first (ADR-216): the heap size, the log level and the
    // development switches all come from it. The result is reported once the
    // console exists; until then the built-in defaults are in effect.
    let config_slot = config_module();
    let config_result = match config_slot {
        // With the open edition's empty table this is `urmqtt_config::load`.
        Some(slot) => urmqtt_config::load_ext(slot, edition.config),
        None => Ok(urmqtt_config::load_defaults()),
    };
    if config_result.is_ok() {
        crate::ext::load_config(config_slot);
    }
    urmqtt_log::set_max_level(urmqtt_config::CONFIG.observability.log_level);
    let dev = urmqtt_config::CONFIG.dev();
    let early = discover(&mem);
    // Where every region of the kernel's address space goes this boot
    // (ADR-173), before anything is mapped. The seed also keys the allocator
    // and the stack canary in stage 2.
    let boot_entropy = bootloader_entropy();
    let seed = hardening::Seed::new(&boot_entropy);
    let mut draw = 0u64;
    let placement = layout::randomise(1 << 30, || {
        draw += 1;
        seed.key(hardening::domain::LAYOUT.wrapping_add(draw))
    });
    let mmio_ok = memory::init_early_mmio(&mem);
    // The UART (AArch64) or the time base (x86), mapped in the bootloader's
    // tables; both are replayed into the kernel's.
    let hw = arch::early_hw(early.as_ref(), mmio_ok, dev);
    urmqtt_log::set_clock(uptime_ns);
    urmqtt_log::set_cpu(crate::smp::current);
    if urmqtt_config::CONFIG.observability.keeps_records() {
        // Kept from the start for either log collector, UDP syslog (M16) or
        // log shipping over TLS (ADR-400: v0.6.0 asked for `syslog_udp`
        // only, so `log_tls` alone shipped nothing); sent once the network
        // is up.
        urmqtt_log::enable_records();
    }
    // Kept from the start for the MQTT console (O2): a subscriber sees the
    // boot log, up to the ring's size.
    urmqtt_log::enable_console();
    if let Some(fb) = FRAMEBUFFER
        .response()
        .and_then(|r| r.framebuffers().first().copied())
    {
        console::init_framebuffer(fb);
    }

    let options = BootOptions::parse(CMDLINE.response().map_or("", |r| r.cmdline()), dev);
    power::set_smoke(options.smoke);
    if options.redact {
        hardening::fault_policy::force();
    }
    if let Some(us) = options.slow_log_us {
        urmqtt_log::set_sink_delay_us(us);
    }
    if options.slow_log_us.is_some() || options.log_cost {
        urmqtt_log::set_measure(true);
    }

    let cpus = MP.response().map_or(1, |r| r.cpus().len());
    urmqtt_log::raw(format_args!(
        "URMQTT BOOT {VERSION}{} cpu={cpus} mem={}\n",
        arch::BOOT_TAG,
        mem.ram_bytes() >> 20
    ));
    info!(
        "env={} {}={} bootloader={} {}",
        urmqtt_config::CONFIG.env,
        arch::PRIVILEGE_LABEL,
        cpu::privilege_level(),
        BOOTLOADER.response().map_or("?", |r| r.name()),
        BOOTLOADER.response().map_or("?", |r| r.version()),
    );
    report_config(config_slot.is_some(), &config_result);
    match early {
        Some(e) => {
            info!("platform: discovered via {:?}", e.source);
            info!("platform summary: {e}");
            if e.cpus.len() != cpus {
                warn!(
                    "platform: firmware lists {} CPUs, bootloader started {cpus}",
                    e.cpus.len()
                );
            }
        }
        None => warn!("platform: neither DTB nor ACPI usable"),
    }
    hw.log(early.as_ref());
    // H7 lower bound: the image cannot run before it was built, so an
    // earlier clock (an empty CMOS battery, a broken RTC) is unknown time,
    // and everything that needs the time fails closed.
    crate::diag::note_rtc(
        DATE_AT_BOOT.response().map(|d| d.timestamp.max(0) as u64),
        BUILD_UNIX,
    );
    match DATE_AT_BOOT.response().map(|d| d.timestamp.max(0) as u64) {
        // `black_box`: a build without SOURCE_DATE_EPOCH has a bound of 0.
        Some(t) if t >= core::hint::black_box(BUILD_UNIX) => {
            info!("date at boot: unix {t} (image built at unix {BUILD_UNIX})");
            set_clock_base(t.saturating_mul(1000), Source::Rtc);
        }
        Some(t) => warn!(
            "date at boot: unix {t} is before this image was built (unix {BUILD_UNIX}): \
             wall clock unknown, certificate checks and control messages refused \
             (check the RTC battery or the hypervisor clock)"
        ),
        None => warn!("no date at boot: certificate validity checks will be refused (ADR-009)"),
    }
    if BUILD_UNIX == 0 {
        warn!("no build time in this image (SOURCE_DATE_EPOCH unset): no lower bound on the clock");
    }
    // Installed in every case: without a date it answers "unknown".
    urmqtt_tls::set_clock(now_unix);
    console::log_framebuffer();
    mem.log_summary();
    crate::diag::note_memory(&mem);
    if options.ignored > 0 {
        warn!("ignored {} kernel command line option(s)", options.ignored);
    }

    // Memory management (M2): kernel page tables, frames, stacks, heap.
    let features = arch::cpu_summary();
    // Crypto and checksum backends (ADR-041): detection minus the
    // configured opt-out, sealed before any of them runs.
    // The configuration was validated at build time; a dev command line
    // may take more features out (to compare backends).
    let disabled = urmqtt_dispatch::parse_disable(urmqtt_config::CONFIG.cpu.disable)
        .unwrap_or_default()
        .union(options.cpu_disable);
    match crate::cpu_dispatch::seal(features.dispatch(), disabled) {
        Ok(d) => {
            info!(
                "cpu dispatch: detected {}, disabled {}",
                d.detected, d.disabled
            );
            info!("crypto: {}", d.selection);
        }
        Err(e) => fatal_fmt(format_args!("cpu dispatch: {e:?}")),
    }
    let Some(exe) = EXECUTABLE_ADDRESS.response() else {
        fatal("no executable address response from the bootloader");
    };
    let configured_heap_mb = urmqtt_config::CONFIG.memory.kernel_heap_mb;
    // Live mode (O3): the RAM store comes out of the same RAM as the heap, so
    // the heap shrinks (to a power of two) if both do not fit.
    let ram_bytes = mem.ram_bytes();
    // The diagnostic entry never uses a data store, whatever storage.mode says.
    let storage = match urmqtt_config::CONFIG
        .storage
        .mode
        .backing(options.live && !options.diag)
    {
        Ok(urmqtt_config::Backing::Disk) => StoragePlan::Disk,
        Ok(urmqtt_config::Backing::Ram) if options.diag => StoragePlan::Disk,
        Ok(urmqtt_config::Backing::Ram) => {
            let cfg = &urmqtt_config::CONFIG;
            match urmqtt_store::ram::plan(
                ram_bytes,
                cfg.storage.ram_percent,
                configured_heap_mb,
                cfg.storage.sqlite_heap_mb,
                (cfg.memory.min_free_mb * 2).max(8),
            ) {
                Ok(p) => StoragePlan::Ram(p),
                Err(e) => StoragePlan::RamFails(e),
            }
        }
        Err(urmqtt_config::LiveRefused) => StoragePlan::LiveRefused,
    };
    let heap_mb = match &storage {
        StoragePlan::Ram(p) => p.heap_mb,
        _ => configured_heap_mb,
    };
    let built = match vm::build(
        &mem,
        exe.physical_base,
        exe.virtual_base,
        arch::bti(&features),
        heap_mb,
        arch::heap_tagged(&features),
    ) {
        Ok(b) => b,
        Err(e) => fatal_fmt(format_args!(
            "building the kernel address space failed: {e:?}"
        )),
    };
    info!(
        "vm: kernel tables built ({} table pages), {} MiB free, heap {heap_mb} MiB",
        built.pt_frames,
        (built.free_frames as u64 * 4096) >> 20
    );

    hardening::log_placement(&placement, &seed, exe.virtual_base, dev);
    let pac_key = arch::pac_key(&features);
    let pac_on = pac_key.is_some();
    vm::activate();
    info!("vm: switched to kernel tables {}", arch::ACTIVATED);
    let (main_top, exc_top) = (built.main_top, built.exc_top);
    *STAGE2.lock() = Some(Stage2 {
        options,
        platform: early,
        boot_entropy,
        seed,
        pac_key,
        cpus: cpus as u64,
        built,
        early_frames: mem.early_frames_range().unwrap_or((0, 0)),
        features,
        medium: boot_medium(),
        install_image: install_image(),
        config_slot,
        storage,
        ram_bytes,
    });
    // SAFETY: both stacks were mapped by `vm::build` and are 16-byte aligned
    // at the top; this frame (on the bootloader's stack) is abandoned.
    unsafe { cpu::switch_to(main_top, exc_top, 0, kmain_stage2, pac_on) }
}

/// The memory-tag generator of application processor `id` (ADR-174).
pub(crate) fn arch_mte_init_cpu(id: u64) {
    arch::mte_init_cpu(mte_seed(id));
}

/// A 16-bit seed for a CPU's memory-tag generator.
pub(crate) fn mte_seed(cpu: u64) -> u16 {
    (hardening::mix(time::uptime_ns() ^ cpu.rotate_left(32) ^ 0x4d54_4500) & 0xffff) as u16
}

/// The bootloader's entropy values (zero if none), for the CSPRNG pool.
fn bootloader_entropy() -> [u64; ENTROPY_VALUES as usize] {
    let mut out = [0u64; ENTROPY_VALUES as usize];
    if let Some(r) = ENTROPY.response()
        && !r.values.is_null()
    {
        let n = usize::try_from(r.value_count).unwrap_or(0).min(out.len());
        // SAFETY: Limine provides `value_count` u64s at `values` (HHDM).
        let vals = unsafe { core::slice::from_raw_parts(r.values, n) };
        for (o, v) in out.iter_mut().zip(vals) {
            *o = *v;
        }
    }
    out
}

/// Runs on the kernel's main stack (SP_EL0) with exceptions on SP_EL1.
extern "C" fn kmain_stage2(_arg: u64) -> ! {
    let Some(mut s) = STAGE2.lock().take() else {
        fatal("stage 2 entered without state");
    };
    // First thing: a stack canary that is not the build-time constant. Safe
    // here because this function never returns (ADR-171).
    let mut seed = s.seed;
    hardening::stack_guard::renew(seed.key(hardening::domain::GUARD));
    smp::init_boot_cpu();
    vm::retire_early_frames(s.early_frames);
    if let Err(e) = vm::init_heap(
        s.built.heap_order,
        s.built.heap_meta_words,
        seed.key(hardening::domain::BUDDY),
        seed.key(hardening::domain::CACHE),
    ) {
        fatal_fmt(format_args!("heap init failed: {e:?}"));
    }
    seed.log();
    // Every key is derived: the seed words do not stay in memory.
    seed.wipe();
    s.seed.wipe();
    info!(
        "hardening: heap poison-on-free, double/invalid-free checks, obfuscated free lists, canary gaps"
    );
    info!(
        "vm: running on kernel stacks (main {} KiB{}, exception {} KiB), {}",
        layout::MAIN_STACK_SIZE >> 10,
        // Where the stacks are is what KASLR hides (ADR-173): dev only.
        if urmqtt_config::CONFIG.dev() {
            alloc::format!(" at {:#x}", s.built.main_top)
        } else {
            alloc::string::String::new()
        },
        layout::EXC_STACK_SIZE >> 10,
        arch::protection_summary(&s.features),
    );

    let (mmio_maps, mmio_bytes) = memory::mmio_stats();
    info!("vm: {mmio_maps} MMIO mapping(s), {} KiB", mmio_bytes >> 10);
    if let Err(msg) = selftest::memory() {
        fatal(msg);
    }
    vm::enable_heap_caches();
    // Memory tagging (ADR-174): checking on for this CPU (the others copy
    // its registers when they start), then live allocations are tagged.
    if arch::enable_mte(&s.features, mte_seed(0)) {
        hardening::mte_on();
        #[cfg(target_arch = "aarch64")]
        vm::enable_heap_tagging();
    }
    // Power-on self-test of the backends sealed in stage 1 (X0b), before
    // anything uses them: fail closed.
    match urmqtt_tls::kat::run() {
        Ok(()) if urmqtt_store::crc::kat() => info!(
            "crypto: known-answer tests passed (AES-128-GCM, ChaCha20-Poly1305, SHA-256, HMAC-SHA-256, CRC-32C)"
        ),
        Ok(()) => fatal("crypto: CRC-32C known-answer test failed"),
        Err(name) => fatal_fmt(format_args!("crypto: {name} known-answer test failed")),
    }
    // An edition's line and its `early` hook (ADR-338; nothing for the open edition).
    crate::ext::early();
    // Interrupts and time (M3). Device mappings must precede the lock.
    let (timer_line, controller) = arch::init_interrupts(s.platform.as_ref(), s.cpus);
    info!("{controller}");
    // The boot volume, for the single-disk model (S1, STORAGE-PLAN §2a).
    let medium = s.medium;
    match (medium.optical, medium.disk_guid) {
        (true, _) => info!("boot: from optical media (CD/ISO)"),
        (false, Some(g)) => info!("boot: from a GPT disk, disk GUID {g}"),
        (false, None) => warn!("boot: the bootloader reported no GPT boot disk"),
    }
    devices::set_boot_medium(medium);
    power::set_halt_on_fatal(medium.optical);
    crate::bootslot::announce();
    // Live mode (O3): decided in stage 1, announced and enforced here.
    let live = match &s.storage {
        StoragePlan::Disk => false,
        StoragePlan::Ram(p) => {
            crate::live::announce_plan(s.ram_bytes, p, urmqtt_config::CONFIG.memory.kernel_heap_mb);
            // A fatal error in live mode is cured by a reset (the menu comes
            // back and boots live again), unlike on the install entry.
            power::set_halt_on_fatal(false);
            true
        }
        StoragePlan::LiveRefused => fatal(
            "live mode (RAM, ephemeral) was requested by the boot menu, but this image's storage.mode is \"disk\": \
             rebuild with storage.mode = \"auto\" or \"ram\" in deploy/<env>/config.toml, or choose the Install entry",
        ),
        StoragePlan::RamFails(e) => fatal_fmt(format_args!(
            "live mode: the RAM store does not fit this machine ({e:?}; storage.ram_percent = {}, {} MiB RAM)",
            urmqtt_config::CONFIG.storage.ram_percent,
            s.ram_bytes >> 20
        )),
    };
    if (s.options.diag || s.options.diag_serve) && !urmqtt_config::CONFIG.storage.diagnostic {
        fatal(
            "the diagnostic entry was requested by the boot menu, but this image's storage.diagnostic is false: \
             set storage.diagnostic = true in deploy/<env>/config.toml and rebuild, or choose another entry",
        );
    }
    // The diagnostic shares install mode's probe: every disk is kept as a
    // candidate and none is chosen, opened for writing or formatted.
    devices::set_install_mode(s.options.install || s.options.diag || s.options.diag_serve);
    // PCIe and virtio (M6): all device MMIO must be mapped before the lock.
    if let Some(p) = s.platform.as_ref() {
        match devices::probe(p, &s.boot_entropy, s.cpus) {
            Ok(()) => {}
            Err(devices::ProbeError::NoEntropy)
                if !urmqtt_config::CONFIG.entropy.jitter_fallback =>
            {
                fatal_fmt(format_args!(
                    "no entropy source (virtio-rng, {}) and entropy.fallback = \"none\" forbids the CPU-jitter fallback: refusing to run",
                    devices::HW_RNG
                ))
            }
            Err(devices::ProbeError::NoEntropy) => fatal_fmt(format_args!(
                "no entropy source (virtio-rng, {}, or a jitter fallback that passes its health tests): refusing to run",
                devices::HW_RNG
            )),
            Err(e) => fatal_fmt(format_args!("device probe failed: {e:?}")),
        }
        crate::ext::after_probe();
    }
    s.boot_entropy = [0; ENTROPY_VALUES as usize];
    // The CSPRNG exists: renew the stack canary from it. Still safe: nothing
    // that returns is on the stack below this function.
    let mut canary = [0u8; 8];
    if urmqtt_tls::rng::fill_global(&mut canary).is_ok() {
        hardening::stack_guard::renew(u64::from_le_bytes(canary));
        info!("hardening: stack canary renewed from the CSPRNG (56 bits)");
    }
    urmqtt_mm::keyslab::wipe(&mut canary);

    // Application processors need their stacks mapped before the lock.
    smp::register_ipis();
    let ap_count = (s.cpus as usize).clamp(1, smp::MAX_CPUS) - 1;
    for cpu in 1..=ap_count as u64 {
        if let Err(e) = vm::map_stacks(cpu) {
            fatal_fmt(format_args!("mapping stacks of cpu {cpu} failed: {e:?}"));
        }
    }
    match vm::lock() {
        Ok(bytes) => info!(
            "vm: page tables locked ({} KiB read-only, no writable alias)",
            bytes >> 10
        ),
        Err(e) => fatal_fmt(format_args!("locking page tables failed: {e:?}")),
    }
    if let Err(msg) = selftest::wx_audit() {
        fatal(msg);
    }

    if let Some(fault) = s.options.test_fault {
        run_test_fault(fault, s.features);
    }
    #[cfg(feature = "selftest")]
    if s.options.keyslab_zero {
        crate::hardtest::keyslab_zero();
    }
    if s.options.crypto_bench {
        #[cfg(feature = "selftest")]
        crate::crypto_bench::run();
        #[cfg(not(feature = "selftest"))]
        warn!("crypto-bench: not in this image (built without the selftest feature)");
    }

    // Where a handshake spends its time on this machine (X9), in
    // microseconds, so a real VPS's log shows it. The estimate also sets the
    // watchdog's handshake budget (ADR-071).
    info!(
        "crypto: ecc={} x25519={} (P-256 and X25519 field arithmetic)",
        urmqtt_tls::provider::ecc_backend(),
        urmqtt_tls::provider::x25519_backend()
    );
    let profile = urmqtt_tls::bench::run(uptime_ns);
    info!("crypto-profile: {profile}");
    // A plaintext login with a password costs CPU in the same handler class
    // as a handshake step (P1): the budget covers the dearer of the two.
    // So does a WebSocket password login (ADR-272): its check runs in the
    // step that decides the CONNECT, which counts as a handshake step.
    let passwd_ns = crate::plain::measure().max(crate::websocket::measure());
    let hs_budget = crate::watchdog::calibrate(profile.handshake_ns().max(passwd_ns));
    if passwd_ns > u64::from(hs_budget) * 1_000_000 {
        // ADR-267: a check runs in one handler; dearer than the budget, the
        // watchdog acts (watchdog.action) on every password login.
        warn!(
            "plaintext/websocket: one password check costs {} ms, more than the watchdog's handshake budget of {hs_budget} ms: \
             the watchdog acts on every password login (watchdog.action); hash the passwords with fewer iterations",
            passwd_ns / 1_000_000
        );
    }
    info!(
        "watchdog: handshake budget {hs_budget} ms ({}), other handlers {} ms, stuck-core reset at {} ms",
        if urmqtt_config::CONFIG.watchdog.handshake_budget_ms == 0 {
            "calibrated"
        } else {
            "configured"
        },
        urmqtt_config::CONFIG.watchdog.handler_budget_ms,
        crate::watchdog::STUCK_MS
            .max(u64::from(urmqtt_config::CONFIG.watchdog.handler_budget_ms) * 100)
    );

    crate::watchdog::install_lock_accounting();

    tick_selftest(timer_line);
    // After the tick is running: the test also checks that core 0's tick
    // reads the IOMMU fault logs (ADR-306).
    if s.options.iommu_dma {
        devices::iommu_dma_test();
    }
    if s.options.diag {
        crate::diag::run(&s.options, s.cpus, &s.features, s.medium);
    }
    if s.options.diag_serve {
        crate::diag::run_for_report(&s.options, s.cpus, s.medium);
    }
    if s.options.install {
        crate::install::run(
            s.install_image,
            s.config_slot,
            s.options
                .install_countdown_s
                .unwrap_or(crate::install::COUNTDOWN_S),
            s.options.disk_fault,
        );
    }
    // Serving needs the customer's certificates (ADR-216): fail closed with
    // the way out, before any disk is touched.
    if let Some(missing) = urmqtt_config::CONFIG.missing_to_serve() {
        fatal_fmt(format_args!(
            "refusing to serve: {missing}. This image carries {} configuration; \
             create one with `urmqtt-config pack` (or the builder page) and put it in the \
             image's configuration slot, see docs/DEPLOY.md",
            if urmqtt_config::info().is_some_and(|i| i.empty) {
                "the empty (default)"
            } else {
                "a"
            }
        ));
    }
    if live {
        // No disk is used, written or even opened: the store is RAM.
        if let StoragePlan::Ram(p) = &s.storage
            && let Err(msg) = devices::prepare_ram_disk(p.ram_bytes)
        {
            fatal_fmt(format_args!("storage: {msg}; refusing to serve"));
        }
    } else if let Err(msg) = devices::prepare_boot_disk(s.options.disk_fault) {
        if urmqtt_config::CONFIG.storage.require_data_disk {
            fatal_fmt(format_args!("storage: {msg}; refusing to serve"));
        }
        error!("storage: {msg}; running WITHOUT persistence (dev configuration)");
    }
    if s.options.ab_bad {
        // A broken update, for the A/B smoke scenarios (dev only): the slot
        // step above has counted the trial boot.
        fatal("ab-bad: this kernel does not come up (test=ab-bad)");
    }
    if let Err(msg) = devices::blk_selftest() {
        fatal(msg);
    }
    if let Err(msg) = devices::net_selftest() {
        fatal(msg);
    }
    // Durable storage (M11) opens before the other cores start; the DB
    // core takes the store over afterwards.
    #[cfg(feature = "selftest")]
    if s.options.worker_contain {
        crate::dbsandbox::contain_selftest();
    }
    let restored = crate::db::init(s.options.db_test, s.cpus as usize);
    // The identity lifecycle's sets (H1): from the store, or from the image
    // when there is no durable storage (then the control channel refuses).
    let image_revoked: alloc::vec::Vec<alloc::string::String> = urmqtt_config::CONFIG
        .tls
        .revoked_serials
        .iter()
        .map(|s| (*s).into())
        .collect();
    let allowlist_mode = urmqtt_config::CONFIG.registry.allowlist || s.options.allowlist;
    match restored.as_ref() {
        Some(r) => crate::control::init(&r.revoked, &r.allowlist, &r.accounts, allowlist_mode),
        None => crate::control::init(&image_revoked, &[], &[], allowlist_mode),
    }
    if allowlist_mode && restored.is_none() {
        warn!(
            "registry: allowlist mode without durable storage: the allowlist is empty and cannot change"
        );
    }
    smp_bringup(&mut s);
    if s.options.simd_irq {
        #[cfg(feature = "selftest")]
        if !crate::simd_irq::run() {
            fatal("simd-irq: FP/SIMD state corrupted by interrupts");
        }
        #[cfg(not(feature = "selftest"))]
        warn!("simd-irq: not in this image (built without the selftest feature)");
    }
    // With durable storage and two or more CPUs, the last CPU is the DB
    // core; every other CPU is a data core (M13, ADR-032).
    let cpus = smp::count().max(1);
    let data_cores = if crate::db::active() && cpus >= 2 {
        cpus - 1
    } else {
        cpus
    };
    crate::db::start(cpus, data_cores);
    if matches!(
        s.options.db_test,
        Some(crate::cmdline::DbTest::LogCrash | crate::cmdline::DbTest::ScrubLoad)
    ) {
        crate::db::start_log_crash(cpus);
    }
    crate::mqtt_service::init_tickets(s.options.ticket_rotate_s);
    crate::plain::init();
    crate::websocket::init();
    crate::metrics::init();
    crate::dataplane::init(data_cores);
    crate::mqtt_service::prepare_trust_anchors();
    crate::dataplane::set_heap_reserve(s.options.heap_limit_mb);
    crate::dataplane::set_bench_limits(s.options.bench_limits);
    crate::conn_limit::init(s.options.bench_limits);
    crate::time_sync::set_dev_server(s.options.sntp_server);
    if s.options.db_test == Some(crate::cmdline::DbTest::DpBench) {
        #[cfg(feature = "selftest")]
        {
            if data_cores < 2 {
                fatal(
                    "dp-bench needs at least one worker core besides core 0 (3+ CPUs with storage)",
                );
            }
            #[cfg(all(feature = "memprof", target_arch = "x86_64"))]
            crate::memprof::run(s.options.smoke);
            #[cfg(not(all(feature = "memprof", target_arch = "x86_64")))]
            crate::dpbench::run(data_cores - 1, s.options.smoke);
        }
        #[cfg(not(feature = "selftest"))]
        warn!("dp-bench: not in this image (built without the selftest feature)");
    }
    crate::netproto::prepare(restored.map(alloc::sync::Arc::new));
    // From here on a log call only queues a line in its core's ring; the
    // last CPU (the DB core when there is one, else the last data core)
    // writes the sinks between its handlers (ADR-090). The two test modes
    // whose cores never reach an idle pass keep the synchronous path.
    let queue = !s.options.log_sync
        && !matches!(
            s.options.db_test,
            Some(
                crate::cmdline::DbTest::LogCrash
                    | crate::cmdline::DbTest::ScrubLoad
                    | crate::cmdline::DbTest::DpBench
            )
        );
    urmqtt_log::start(cpus - 1, queue);
    if queue {
        info!(
            "log: asynchronous: cores queue their lines, cpu {} writes the serial port and the screen",
            cpus - 1
        );
    }
    if let Some(ms) = s.options.log_flood_ms {
        crate::logtest::start(ms);
    }
    for cpu in 1..data_cores {
        smp::start_data_core(cpu);
    }
    info!(
        "dataplane: {data_cores} data core(s), each with its own network stack, TLS and broker shard"
    );

    if s.options.db_test == Some(crate::cmdline::DbTest::Watchdog) {
        crate::watchdog::self_test();
    }
    if s.options.db_test == Some(crate::cmdline::DbTest::WatchdogHandshake) {
        crate::watchdog::self_test_handshake();
    }
    if s.options.db_test == Some(crate::cmdline::DbTest::WatchdogStall) {
        crate::watchdog::self_test_stall();
    }
    if s.options.db_test == Some(crate::cmdline::DbTest::WatchdogLockWait) {
        crate::watchdog::self_test_lockwait();
    }
    if live {
        crate::live::banner();
        if !urmqtt_config::CONFIG.control.service_ids.is_empty() {
            warn!(
                "live: the control channel is on, but its replay protection and the revocations it applies \
                 are lost at a reboot (only the image's revocation list is seeded again)"
            );
        }
    }
    #[cfg(feature = "virtio-gpu")]
    crate::gpucon::report();
    crate::vdev::report();
    crate::ext::before_ready();
    urmqtt_log::raw(format_args!("URMQTT READY\n"));
    if let Some(level) = s.options.log_level {
        info!("log: level {level:?} from the command line");
        urmqtt_log::set_level(level);
    }
    if s.options.smoke && !s.options.serve {
        power::off();
    }
    crate::netproto::run(
        0,
        urmqtt_config::CONFIG.dev(),
        crate::netproto::take_restored(),
    )
}

const AP_TIMEOUT_NS: u64 = 2_000_000_000;

/// Starts every application processor, checks IPIs between all pairs and
/// that every core runs its own tick.
fn smp_bringup(s: &mut Stage2) {
    let Some(mp) = MP.response() else {
        info!("smp: no MP response, running on one CPU");
        return;
    };
    // A GICv2 routes by an 8-bit CPU mask; an xAPIC by an 8-bit ID.
    let max = irq::max_cpus().min(smp::MAX_CPUS);
    let started = smp::start_aps(mp.cpus(), smp::bsp_hw_id(mp), s.pac_key, max);
    // The key is now in every core's registers; wipe the copies in memory
    // (volatile: a plain `= None` would only change the discriminant).
    if let Some(k) = s.pac_key.as_mut() {
        // SAFETY: valid, exclusive references to the two key words.
        unsafe { core::ptr::write_volatile(&mut k.0, 0) };
        // SAFETY: as above.
        unsafe { core::ptr::write_volatile(&mut k.1, 0) };
    }
    s.pac_key = None;
    let n = smp::count();
    let up = smp::wait_online(n, AP_TIMEOUT_NS);
    info!("smp: {up}/{n} cpus online ({started} application processors started)");
    if up != n {
        fatal("not every CPU came online");
    }
    let (ok, total) = smp::ipi_selftest();
    if ok != total {
        fatal("IPI ping-pong failed for some CPU pairs");
    }
    // Every core must be ticking on its own timer.
    let before: [u64; smp::MAX_CPUS] = core::array::from_fn(|i| {
        smp::CPUS[i]
            .ticks
            .load(core::sync::atomic::Ordering::Relaxed)
    });
    let until = time::uptime_ns() + 5 * TICK_NS;
    while time::uptime_ns() < until {
        cpu::wait_for_interrupt();
    }
    let ticking = (0..n)
        .filter(|&i| {
            smp::CPUS[i]
                .ticks
                .load(core::sync::atomic::Ordering::Relaxed)
                > before[i]
        })
        .count();
    info!("smp: {ticking}/{n} cpus ticking on their own timer");
    if ticking != n {
        fatal("a CPU's local timer is not ticking");
    }
}

/// Tick period (also the watchdog granularity, PROMPT §4.1).
const TICK_NS: u64 = 10_000_000;
const TICK_SELFTEST: u64 = 50;

/// Runs the periodic tick and reports interrupt latency twice: while the
/// core busy-polls and while it sleeps in `wfi` (ADR-022).
fn tick_selftest(timer_intid: u32) {
    info!(
        "{} {} ms",
        arch::timer_log(timer_intid),
        TICK_NS / 1_000_000
    );
    tick::start(timer_intid, TICK_NS);
    let t0 = time::uptime_ns();
    // SAFETY: vectors, GIC and the tick handler are ready.
    unsafe { cpu::enable_interrupts() };
    for (mode, sleep) in [("busy-poll", false), ("wfi", true)] {
        tick::reset_stats();
        let start = tick::ticks();
        let mut reported = start;
        while tick::ticks() < start + TICK_SELFTEST / 2 {
            if sleep {
                cpu::wait_for_interrupt();
            } else {
                core::hint::spin_loop();
            }
            let t = tick::ticks();
            if t >= reported + 10 {
                reported = t - t % 10;
                info!("tick {reported}");
            }
        }
        let l = tick::latency();
        info!(
            "timer: irq latency ({mode}, {} samples) min={} avg={} p99<={} max={} ns",
            l.samples, l.min_ns, l.avg_ns, l.p99_ns, l.max_ns
        );
    }
    let elapsed = time::uptime_ns() - t0;
    info!(
        "timer: {} ticks in {} ms",
        tick::ticks(),
        elapsed / 1_000_000
    );
    let (spurious, unhandled, last) = irq::stats();
    if unhandled > 0 {
        warn!("irq: {unhandled} interrupt(s) without handler (last: {last}), {spurious} spurious");
    }
}

pub(crate) fn fatal(msg: &str) -> ! {
    error!("fatal: {msg}");
    power::fatal()
}

pub(crate) fn fatal_fmt(args: core::fmt::Arguments<'_>) -> ! {
    error!("fatal: {args}");
    power::fatal()
}

/// The image's build time (`SOURCE_DATE_EPOCH`, the commit time): the
/// wall clock's lower bound (H7). 0 if the build did not set it.
pub(crate) const BUILD_UNIX: u64 = match option_env!("SOURCE_DATE_EPOCH") {
    Some(s) => parse_u64(s),
    None => 0,
};

const fn parse_u64(s: &str) -> u64 {
    let b = s.as_bytes();
    let mut v: u64 = 0;
    let mut i = 0;
    while i < b.len() {
        let d = b[i];
        if d < b'0' || d > b'9' {
            return 0;
        }
        v = v * 10 + (d - b'0') as u64;
        i += 1;
    }
    v
}

use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, Ordering};
pub(crate) use urmqtt_sntp::Source;

/// The wall clock is `CLOCK_BASE_MS` plus the uptime (T1, ADR-100). The base
/// starts as the firmware RTC at boot via Limine (ADR-009, 0 when that is
/// missing or before the build time) and SNTP corrects it.
static CLOCK_BASE_MS: AtomicI64 = AtomicI64::new(0);
/// 0 unknown, 1 rtc, 2 sntp. Written by core 0 only, read by every core.
static CLOCK_SOURCE: AtomicU8 = AtomicU8::new(0);
/// The last SNTP offset against the clock as it was, ms (valid when
/// `OFFSET_VALID`).
static OFFSET_MS: AtomicI64 = AtomicI64::new(0);
static OFFSET_VALID: AtomicBool = AtomicBool::new(false);

fn set_clock_base(base_ms: u64, source: Source) {
    // Relaxed: a reader that sees the new base with the old source, or the
    // other way round, is off by one update for a moment; the source is
    // stored last so "known" never precedes a base.
    CLOCK_BASE_MS.store(
        i64::try_from(base_ms).unwrap_or(i64::MAX),
        Ordering::Relaxed,
    );
    CLOCK_SOURCE.store(source as u8, Ordering::Release);
}

/// Where the wall clock comes from.
pub(crate) fn clock_source() -> Source {
    match CLOCK_SOURCE.load(Ordering::Acquire) {
        1 => Source::Rtc,
        2 => Source::Sntp,
        _ => Source::Unknown,
    }
}

/// The clock's reading in Unix ms whether or not it is known (uptime when
/// it is not): what SNTP measures against.
pub(crate) fn clock_raw_ms() -> i64 {
    let up = i64::try_from(uptime_ns() / 1_000_000).unwrap_or(i64::MAX);
    CLOCK_BASE_MS.load(Ordering::Relaxed).saturating_add(up)
}

/// Moves the clock by `adjust_ms` (core 0, after SNTP agreed and the bounds
/// allowed it) and makes SNTP its source.
pub(crate) fn apply_clock_adjust(adjust_ms: i64) {
    let base = CLOCK_BASE_MS
        .load(Ordering::Relaxed)
        .saturating_add(adjust_ms);
    CLOCK_BASE_MS.store(base, Ordering::Relaxed);
    CLOCK_SOURCE.store(Source::Sntp as u8, Ordering::Release);
}

/// The last SNTP offset measured against a known clock, ms (applied or
/// refused).
pub(crate) fn clock_offset_ms() -> Option<i64> {
    OFFSET_VALID
        .load(Ordering::Acquire)
        .then(|| OFFSET_MS.load(Ordering::Relaxed))
}

/// Records the offset SNTP measured against the clock as it was.
pub(crate) fn note_offset(offset_ms: i64) {
    OFFSET_MS.store(offset_ms, Ordering::Relaxed);
    OFFSET_VALID.store(true, Ordering::Release);
}

/// Wall clock for certificate validity: the RTC at boot plus uptime, as
/// corrected by SNTP.
pub(crate) fn now_unix() -> Option<u64> {
    now_unix_ms().map(|ms| ms / 1000)
}

/// Wall clock in Unix milliseconds (SQLite's `current_timestamp`).
pub(crate) fn now_unix_ms() -> Option<u64> {
    match clock_source() {
        Source::Unknown => None,
        _ => u64::try_from(clock_raw_ms()).ok(),
    }
}

/// Nanoseconds since the counter started (boot).
fn uptime_ns() -> u64 {
    time::uptime_ns()
}

/// The configuration slot: the module whose path ends in `/urmqtt.cfg`
/// (ADR-216). Its contents live in module memory, which stays mapped; only
/// the descriptor is in reclaimable memory, so this runs in stage 1.
fn config_module() -> Option<&'static [u8]> {
    MODULES
        .response()?
        .modules()
        .iter()
        .find(|m| m.path().ends_with("/urmqtt.cfg"))
        .map(|m| m.data())
}

/// Prints the loaded configuration's identity, or stops: a configuration
/// that is present but wrong is never replaced by defaults (fail closed).
fn report_config(module: bool, result: &Result<urmqtt_config::LoadInfo, urmqtt_config::LoadError>) {
    use urmqtt_config::Hex;
    match result {
        Ok(i) => {
            let signed = match i.signer {
                Some(k) => SignerText::By(urmqtt_config::signer_id(&k)),
                None => SignerText::Unsigned,
            };
            info!(
                "config: fingerprint {} ({} bytes, {}), env={}",
                Hex(&i.fingerprint),
                i.blob_len,
                signed,
                urmqtt_config::CONFIG.env,
            );
            // The fingerprint report says so when the image speaks plaintext (P1).
            let pl = &urmqtt_config::CONFIG.plaintext;
            if pl.enabled {
                warn!(
                    "config: plaintext MQTT is ON (port {}, {}, {} account(s), {} network(s) allowed{}): the traffic on that port is not encrypted",
                    pl.port,
                    match pl.auth {
                        urmqtt_config::PlainAuth::Password => "password login",
                        urmqtt_config::PlainAuth::Anonymous => "no login",
                        urmqtt_config::PlainAuth::Ip => "login by address",
                    },
                    pl.users.len(),
                    pl.allow_from.len(),
                    if pl.allow_from_anywhere {
                        ", ANY ADDRESS"
                    } else {
                        ""
                    }
                );
            }
            if !module {
                warn!("config: no configuration module was loaded: built-in defaults");
            } else if i.empty {
                warn!(
                    "config: the configuration slot is empty (all defaults): no certificates, the broker will not serve"
                );
            }
            if urmqtt_config::DEV_KERNEL {
                warn!("config: development kernel: development options are available");
            }
        }
        Err(e) => fatal_fmt(format_args!(
            "configuration refused: {e}. The image's configuration slot (/boot/urmqtt.cfg) is invalid; \
             rebuild it with `urmqtt-config pack`, see docs/DEPLOY.md"
        )),
    }
}

/// How the signature of the configuration is shown.
enum SignerText {
    Unsigned,
    By([u8; 8]),
}

impl core::fmt::Display for SignerText {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unsigned => f.write_str("unsigned"),
            Self::By(k) => write!(f, "signed by key {}", urmqtt_config::Hex(k)),
        }
    }
}

/// The module of the ISO's install entry: `/esp.img` (the EFI system
/// partition; the aarch64 ISO) or `/disk.img` (a finished boot disk image;
/// the universal ISO). Its contents live in module memory, which stays
/// mapped; only the descriptor is in reclaimable memory, so this runs in
/// stage 1.
fn install_image() -> Option<crate::install::Image> {
    use crate::install::Image;
    let r = MODULES.response()?;
    r.modules().iter().find_map(|m| {
        let data = m.data();
        let path = m.path();
        if data.is_empty() {
            None
        } else if path.ends_with("/esp.img") {
            Some(Image::Esp(data))
        } else if path.ends_with("/disk.img") {
            Some(Image::Disk(data))
        } else {
            None
        }
    })
}

/// Offsets in Limine's `struct limine_file` (protocol: `media_type` u32,
/// `unused` u32, `tftp_ip`, `tftp_port`, `partition_index`, `mbr_disk_id`,
/// then the GPT disk and partition UUIDs). The `limine` crate 0.6.5 omits
/// `unused`, so its fields after `media_type` are 4 bytes off (checked
/// against a memory dump under QEMU: its `gpt_disk_uuid` read 4 bytes into
/// the real one). These are read from the raw struct instead.
const FILE_MEDIA_TYPE: usize = 40;
const FILE_GPT_DISK_UUID: usize = 64;
/// The GPT unique GUID of the partition the file came from (A/B slots,
/// ADR-296), right after the disk GUID.
const FILE_GPT_PART_UUID: usize = FILE_GPT_DISK_UUID + 16;
const FILE_STRUCT_MIN: usize = FILE_GPT_PART_UUID + 16;

/// The boot volume Limine reports for the kernel file.
fn boot_medium() -> devices::BootMedium {
    let Some(f) = EXECUTABLE_FILE.response().map(|r| r.executable_file()) else {
        return devices::BootMedium::default();
    };
    // SAFETY: Limine's file structure is at least FILE_STRUCT_MIN bytes in
    // every revision with these fields (revision 0 of the protocol's file
    // has them all), lives in bootloader memory that is still mapped and
    // not reclaimed (stage 1), and is only read.
    let raw = unsafe {
        core::slice::from_raw_parts(core::ptr::from_ref(f).cast::<u8>(), FILE_STRUCT_MIN)
    };
    let media = raw
        .get(FILE_MEDIA_TYPE..FILE_MEDIA_TYPE + 4)
        .and_then(|b| b.try_into().ok())
        .map_or(u32::MAX, u32::from_le_bytes);
    let mut guid = [0u8; 16];
    guid.copy_from_slice(
        raw.get(FILE_GPT_DISK_UUID..FILE_GPT_PART_UUID)
            .unwrap_or(&[0; 16]),
    );
    let mut part = [0u8; 16];
    part.copy_from_slice(
        raw.get(FILE_GPT_PART_UUID..FILE_STRUCT_MIN)
            .unwrap_or(&[0; 16]),
    );
    devices::BootMedium {
        optical: media == limine::file::LIMINE_MEDIA_TYPE_OPTICAL,
        // Already in GPT's on-disk byte order (little-endian fields).
        disk_guid: (guid != [0; 16]).then_some(urmqtt_store::gpt::Guid(guid)),
        part_guid: (part != [0; 16]).then_some(urmqtt_store::gpt::Guid(part)),
    }
}

fn discover(mem: &memory::BootMemory) -> Option<EarlyPlatform> {
    if let Some(fdt) = DTB.response().and_then(|r| mem.fdt(r.dtb_ptr as u64))
        && let Ok(p) = urmqtt_platform::early_from_fdt(&fdt)
    {
        return Some(p);
    }
    let rsdp_va = RSDP.response().map(|r| r.address as u64)?;
    let acpi = urmqtt_platform::acpi::Acpi::new(mem, mem.virt_to_phys(rsdp_va)?).ok()?;
    urmqtt_platform::early_from_acpi(&acpi).ok()
}

fn run_test_fault(fault: TestFault, features: Features) {
    warn!("test mode: triggering {fault:?}");
    if arch::run_fault(fault, &features) {
        return;
    }
    match fault {
        TestFault::BrkResume => {
            trap::brk_resume();
            info!("test: resumed after brk");
        }
        TestFault::Undefined => trap::undefined_instruction(),
        TestFault::Panic => panic!("test panic requested on the command line"),
        TestFault::WriteText => selftest::write_text(),
        TestFault::SealedWrite => selftest::write_sealed(),
        TestFault::ExecHeap => selftest::exec_heap(),
        TestFault::StackOverflow => selftest::stack_overflow(),
        TestFault::NullDeref => trap::probe_read(0x8),
        #[cfg(feature = "selftest")]
        TestFault::HeapDoubleFree
        | TestFault::HeapUaf
        | TestFault::HeapOverflow
        | TestFault::StackSmash
        | TestFault::FaultSecrets
        | TestFault::FaultSecretsOpen
        | TestFault::PanicSecret
        | TestFault::MteUaf
        | TestFault::MteOverflow => crate::hardtest::run(fault),
        // Handled by the architecture's `run_fault`.
        TestFault::DataAbort
        | TestFault::Pac
        | TestFault::Bti
        | TestFault::GeneralProtection
        | TestFault::DoubleFault => {}
    }
}
