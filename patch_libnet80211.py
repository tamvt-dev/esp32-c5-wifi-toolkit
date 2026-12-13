"""
Pre-build script: auto-patch libnet80211.a for ESP32-C5
Patches ieee80211_raw_frame_sanity_check to always return 0.
Uses objdump to find exact file offset — works on RISC-V ELF.
"""
import os
import shutil
import subprocess
Import("env")


def patch_libnet80211():
    toolchain = env.PioPlatform().get_package_dir("toolchain-riscv32-esp")
    bin_dir   = os.path.join(toolchain, "bin")
    AR       = os.path.join(bin_dir, "riscv32-esp-elf-ar.exe")
    OBJDUMP  = os.path.join(bin_dir, "riscv32-esp-elf-objdump.exe")
    NM       = os.path.join(bin_dir, "riscv32-esp-elf-nm.exe")
    if not os.path.exists(AR):
        AR      = os.path.join(bin_dir, "riscv32-esp-elf-ar")
        OBJDUMP = os.path.join(bin_dir, "riscv32-esp-elf-objdump")
        NM      = os.path.join(bin_dir, "riscv32-esp-elf-nm")

    FRAMEWORK_DIR = env.PioPlatform().get_package_dir("framework-arduinoespressif32-libs")
    LIB_PATH_PIO  = os.path.join(FRAMEWORK_DIR, "esp32c5", "lib", "libnet80211.a") if FRAMEWORK_DIR else ""

    # Also check Espressif IDF installation (used when PIO package doesn't exist)
    LIB_PATH_IDF  = r"D:\Espressif\frameworks\esp-idf-v5.5.4\components\esp_wifi\lib\esp32c5\libnet80211.a"

    if os.path.exists(LIB_PATH_PIO):
        LIB_PATH = LIB_PATH_PIO
    elif os.path.exists(LIB_PATH_IDF):
        LIB_PATH = LIB_PATH_IDF
    else:
        # Last resort: scan framework dirs
        import glob as _g
        hits = _g.glob(r"D:\Espressif\**\esp32c5\lib\libnet80211.a", recursive=True)
        if hits:
            LIB_PATH = hits[0]
        else:
            print("[patch_libnet80211] ERROR: libnet80211.a not found")
            return
    print(f"[patch_libnet80211] Using: {LIB_PATH}")

    BACKUP    = LIB_PATH + ".orig"
    WORK_DIR  = os.path.join(env.subst("$PROJECT_DIR"), "patch_work")
    OBJ_NAME  = "ieee80211_output.o"
    OBJ_PATH  = os.path.join(WORK_DIR, OBJ_NAME)
    FUNC_NAME = "ieee80211_raw_frame_sanity_check"

    if not os.path.exists(LIB_PATH):
        print(f"[patch_libnet80211] ERROR: {LIB_PATH} not found")
        return

    # Backup once
    if not os.path.exists(BACKUP):
        shutil.copy2(LIB_PATH, BACKUP)
        print(f"[patch_libnet80211] Backed up -> {BACKUP}")

    os.makedirs(WORK_DIR, exist_ok=True)
    if os.path.exists(OBJ_PATH):
        os.remove(OBJ_PATH)

    # Extract object
    r = subprocess.run([AR, "x", LIB_PATH, OBJ_NAME], cwd=WORK_DIR,
                       capture_output=True, text=True)
    if not os.path.exists(OBJ_PATH):
        print(f"[patch_libnet80211] ERROR: extract failed: {r.stderr}")
        return

    # Use objdump -d to find the function and its file offset
    # objdump disassembly shows: <ieee80211_raw_frame_sanity_check>:
    # and the VMA address. We also get section->file offset from -h
    try:
        # Step 1: get VMA of function via nm
        nm_out = subprocess.check_output([NM, "--defined-only", OBJ_PATH],
                                          stderr=subprocess.DEVNULL).decode()
        sym_vma = None
        for line in nm_out.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[2] == FUNC_NAME and parts[1] in ("T", "t"):
                sym_vma = int(parts[0], 16)
                print(f"[patch_libnet80211] {FUNC_NAME} VMA=0x{sym_vma:X}")
                break

        if sym_vma is None:
            print(f"[patch_libnet80211] ERROR: symbol {FUNC_NAME} not found")
            return

        # Step 2: get section headers via objdump -h
        # With -ffunction-sections, each function has its own section
        # named .text.<funcname> — find that specific section first
        hdr_out = subprocess.check_output([OBJDUMP, "-h", OBJ_PATH],
                                           stderr=subprocess.DEVNULL).decode()

        sec_file_off = None
        sec_vma_base = None
        # First try: find section named exactly .text.<FUNC_NAME>
        target_sec = f".text.{FUNC_NAME}"
        for line in hdr_out.splitlines():
            parts = line.split()
            if len(parts) >= 6:
                try:
                    int(parts[0])  # must start with index number
                    name = parts[1]
                    size = int(parts[2], 16)
                    vma  = int(parts[3], 16)
                    foff = int(parts[5], 16)
                    if name == target_sec and size > 0:
                        sec_file_off = foff
                        sec_vma_base = vma
                        print(f"[patch_libnet80211] Found section '{name}' "
                              f"VMA=0x{vma:X} size=0x{size:X} fileoff=0x{foff:X}")
                        break
                except (ValueError, IndexError):
                    pass

        # Fallback: find any section containing sym_vma
        if sec_file_off is None:
            for line in hdr_out.splitlines():
                parts = line.split()
                if len(parts) >= 6:
                    try:
                        int(parts[0])
                        name = parts[1]
                        size = int(parts[2], 16)
                        vma  = int(parts[3], 16)
                        foff = int(parts[5], 16)
                        if size > 0 and sym_vma >= vma and sym_vma < vma + size:
                            sec_file_off = foff
                            sec_vma_base = vma
                            print(f"[patch_libnet80211] Fallback section '{name}' "
                                  f"VMA=0x{vma:X} size=0x{size:X} fileoff=0x{foff:X}")
                            break
                    except (ValueError, IndexError):
                        pass

        if sec_file_off is None:
            print("[patch_libnet80211] ERROR: could not find section for symbol")
            return

        func_file_off = sec_file_off + (sym_vma - sec_vma_base)
        print(f"[patch_libnet80211] Function file offset: 0x{func_file_off:X}")

    except Exception as e:
        print(f"[patch_libnet80211] ERROR during objdump/nm: {e}")
        return

    # Read and patch
    with open(OBJ_PATH, "rb") as f:
        data = bytearray(f.read())

    # li a0,0 (01 45) ; ret (82 80)
    patch_bytes = bytes([0x01, 0x45, 0x82, 0x80])

    if func_file_off + 4 > len(data):
        print(f"[patch_libnet80211] ERROR: offset 0x{func_file_off:X} out of bounds "
              f"(file size 0x{len(data):X})")
        return

    existing = bytes(data[func_file_off:func_file_off+4])
    if existing == patch_bytes:
        print(f"[patch_libnet80211] Already patched at 0x{func_file_off:X} -- skipping")
        return

    # Patch: li a0,0 ; ret ; c.nop x7
    full_patch = patch_bytes + b"\x01\x00" * 7
    full_patch  = full_patch[:16]
    original    = bytes(data[func_file_off:func_file_off+16])
    data[func_file_off:func_file_off+16] = full_patch

    with open(OBJ_PATH, "wb") as f:
        f.write(data)

    r = subprocess.run([AR, "r", LIB_PATH, OBJ_NAME], cwd=WORK_DIR,
                       capture_output=True, text=True)
    if r.returncode != 0:
        print(f"[patch_libnet80211] ERROR: ar r failed: {r.stderr}")
        return

    print(f"[patch_libnet80211] Patched {FUNC_NAME} at file offset 0x{func_file_off:X}")
    print(f"  original: {original.hex()}")
    print(f"  patched : {full_patch.hex()}")

    # Also weaken the symbol so our C override in main.cpp takes precedence
    OBJCOPY = os.path.join(bin_dir, "riscv32-esp-elf-objcopy.exe")
    if not os.path.exists(OBJCOPY):
        OBJCOPY = os.path.join(bin_dir, "riscv32-esp-elf-objcopy")

    if os.path.exists(OBJCOPY):
        # Weaken symbol in the .o then repack
        r2 = subprocess.run(
            [OBJCOPY, f"--weaken-symbol={FUNC_NAME}", OBJ_PATH],
            capture_output=True, text=True, cwd=WORK_DIR
        )
        if r2.returncode == 0:
            subprocess.run([AR, "r", LIB_PATH, OBJ_NAME], cwd=WORK_DIR,
                           capture_output=True, text=True)
            print(f"[patch_libnet80211] Weakened symbol {FUNC_NAME} — C override will take precedence")


patch_libnet80211()
