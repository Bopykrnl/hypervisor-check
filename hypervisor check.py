

import platform
import subprocess
import json
import ctypes
import struct
import sys

# Force UTF-8 output so Unicode characters print correctly on all terminals
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")


# Known hypervisor CPUID vendor strings (leaf 0x40000000, EBX+ECX+EDX)
_HYPERVISOR_VENDORS = {
    "VMwareVMware": "VMware",
    "Microsoft Hv": "Microsoft Hyper-V",
    "KVMKVMKVM\x00\x00\x00": "KVM",
    "XenVMMXenVMM": "Xen",
    "VBoxVBoxVBox": "Oracle VirtualBox",
    "prl hyperv  ": "Parallels",
    " lrpepyh vr ": "Parallels (legacy)",
    "TCGTCGTCGTCG": "QEMU/TCG",
    "bhyve bhyve ": "bhyve",
    "ACRNACRNACRN": "ACRN",
    "SimpleSvm   ": "SimpleSvm (tandasat AMD hypervisor)",
}


def _cpuid(leaf):
    """
    Execute CPUID instruction via ctypes shellcode (Windows x64 only).
    Returns (eax, ebx, ecx, edx) or None on failure.
    """
    if platform.system() != "Windows" or struct.calcsize("P") != 8:
        return None
    try:
        kernel32 = ctypes.windll.kernel32
        # x86-64 shellcode: void func(DWORD leaf /*rcx*/, DWORD* out /*rdx*/)
        # Saves rbx (callee-saved), moves output ptr to r8 before cpuid
        # clobbers rdx (EDX = cpuid output), then writes via r8.
        shellcode = bytes([
            0x53,                   # push rbx
            0x89, 0xC8,             # mov eax, ecx        (leaf)
            0x31, 0xC9,             # xor ecx, ecx        (subleaf = 0)
            0x49, 0x89, 0xD0,       # mov r8, rdx         (save out ptr; rdx clobbered by cpuid)
            0x0F, 0xA2,             # cpuid
            0x41, 0x89, 0x00,       # mov [r8],    eax
            0x41, 0x89, 0x58, 0x04, # mov [r8+4],  ebx
            0x41, 0x89, 0x48, 0x08, # mov [r8+8],  ecx
            0x41, 0x89, 0x50, 0x0C, # mov [r8+12], edx
            0x5B,                   # pop rbx
            0xC3,                   # ret
        ])
        MEM_COMMIT = 0x1000
        PAGE_EXECUTE_READWRITE = 0x40
        MEM_RELEASE = 0x8000
        # Must set restype to c_void_p or VirtualAlloc's 64-bit pointer gets
        # truncated to 32 bits by the default c_int return type.
        kernel32.VirtualAlloc.restype = ctypes.c_void_p
        kernel32.VirtualAlloc.argtypes = [
            ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.c_ulong
        ]
        kernel32.VirtualFree.restype = ctypes.c_bool
        kernel32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong]
        mem = kernel32.VirtualAlloc(None, len(shellcode), MEM_COMMIT, PAGE_EXECUTE_READWRITE)
        if not mem:
            return None
        try:
            ctypes.memmove(mem, shellcode, len(shellcode))
            fn = ctypes.CFUNCTYPE(None, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32))(mem)
            out = (ctypes.c_uint32 * 4)()
            fn(ctypes.c_uint32(leaf), out)
            return out[0], out[1], out[2], out[3]
        finally:
            kernel32.VirtualFree(ctypes.c_void_p(mem), 0, MEM_RELEASE)
    except Exception:
        return None


def get_hypervisor_vendor_cpuid():
    """Read hypervisor vendor string from CPUID leaf 0x40000000."""
    print("\n" + "=" * 60)
    print("HYPERVISOR VENDOR STRING - CPUID Leaf 0x40000000")
    print("=" * 60)

    regs = _cpuid(0x40000000)
    if regs is None:
        print("[!] CPUID shellcode not supported on this platform")
        return None

    eax, ebx, ecx, edx = regs
    max_leaf = eax

    # Vendor string is packed in EBX, ECX, EDX (little-endian, 4 bytes each)
    raw = struct.pack("<III", ebx, ecx, edx)
    vendor_str = raw.decode("ascii", errors="replace")

    print(f"\n[*] Max hypervisor leaf: 0x{max_leaf:08X}")
    print(f"[*] Raw vendor bytes:    {raw.hex(' ')}")
    print(f"[*] Vendor string:       {repr(vendor_str)}")

    # Only a real hypervisor sets max_leaf >= 0x40000000
    if max_leaf < 0x40000000:
        print("\n[*] No hypervisor vendor leaf present (bare metal or hidden)")
        return None

    name = _HYPERVISOR_VENDORS.get(vendor_str)
    if name:
        print(f"\n[+] KNOWN HYPERVISOR: {name}")
    else:
        name = f"Unknown ({repr(vendor_str)})"
        print(f"\n[?] UNKNOWN HYPERVISOR VENDOR: {repr(vendor_str)}")

    return vendor_str, name


def get_cpuinfo_data():
    """Get CPU information using py-cpuinfo library"""
    try:
        import cpuinfo
        info = cpuinfo.get_cpu_info()
        return info
    except ImportError:
        print("[!] py-cpuinfo library not installed")
        print("    Install with: pip install py-cpuinfo")
        return None


def check_hypervisor_cpuinfo():
    """Check for hypervisor using py-cpuinfo"""
    print("=" * 60)
    print("HYPERVISOR DETECTION - Pure Python Method")
    print("=" * 60)
    
    info = get_cpuinfo_data()
    if not info:
        return None
    
    print(f"\n[*] CPU Information:")
    print(f"  Brand: {info.get('brand_raw', 'Unknown')}")
    print(f"  Vendor: {info.get('vendor_id_raw', 'Unknown')}")
    print(f"  Architecture: {info.get('arch', 'Unknown')}")
    print(f"  Bits: {info.get('bits', 'Unknown')}")
    print(f"  Count: {info.get('count', 'Unknown')} cores")
    
    # Check CPU flags for hypervisor indicator
    flags = info.get('flags', [])
    
    print(f"\n[*] Total CPU Flags: {len(flags)}")
    
    # Check for hypervisor flag
    hypervisor_flag = 'hypervisor' in flags
    
    print(f"\n[*] Hypervisor Flag in CPU Features: {hypervisor_flag}")
    
    if hypervisor_flag:
        print("    ✓ HYPERVISOR DETECTED via CPU flags!")
    else:
        print("    ✗ No hypervisor flag detected")
    
    return hypervisor_flag


def display_all_cpu_flags():
    """Display all CPU feature flags"""
    print("\n" + "=" * 60)
    print("ALL CPU FEATURE FLAGS")
    print("=" * 60)
    
    info = get_cpuinfo_data()
    if not info:
        return
    
    flags = info.get('flags', [])
    
    if flags:
        print(f"\n[*] Found {len(flags)} CPU flags:")
        print()
        
        # Group flags for better readability
        flags_sorted = sorted(flags)
        per_line = 6
        for i in range(0, len(flags_sorted), per_line):
            line_flags = flags_sorted[i:i+per_line]
            print("  " + "  ".join(f"{flag:12s}" for flag in line_flags))
        
        # Highlight important virtualization-related flags
        print("\n[*] Virtualization-Related Flags:")
        virt_flags = ['hypervisor', 'vmx', 'svm', 'smx', 'vme']
        found_virt = [f for f in virt_flags if f in flags]
        
        if found_virt:
            for flag in found_virt:
                print(f"    ✓ {flag.upper()}")
        else:
            print("    ✗ No virtualization flags found")
    else:
        print("\n[!] No CPU flags available")


def check_hypervisor_wmi():
    """Check for hypervisor using Windows WMI"""
    print("\n" + "=" * 60)
    print("HYPERVISOR VENDOR - WMI Detection")
    print("=" * 60)
    
    try:
        # Check system manufacturer and model
        cmd = 'wmic computersystem get manufacturer,model /format:list'
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
        
        if result.returncode == 0:
            output = result.stdout
            
            manufacturer = ""
            model = ""
            
            for line in output.split('\n'):
                if 'Manufacturer=' in line:
                    manufacturer = line.split('=', 1)[1].strip()
                elif 'Model=' in line:
                    model = line.split('=', 1)[1].strip()
            
            print(f"\n[*] System Information:")
            print(f"  Manufacturer: {manufacturer}")
            print(f"  Model: {model}")
            
            # Check for VM indicators
            combined = (manufacturer + " " + model).lower()
            
            vm_vendors = {
                'vmware': 'VMware',
                'virtualbox': 'Oracle VirtualBox',
                'microsoft corporation': 'Microsoft Hyper-V',
                'xen': 'Xen',
                'kvm': 'KVM',
                'qemu': 'QEMU',
                'parallels': 'Parallels',
                'virtual': 'Generic Virtual Machine'
            }
            
            detected_vm = None
            for key, name in vm_vendors.items():
                if key in combined:
                    detected_vm = name
                    break
            
            if detected_vm:
                print(f"\n[*] Hypervisor Vendor: {detected_vm}")
                return detected_vm
            else:
                print(f"\n[*] No hypervisor vendor detected")
                print(f"    System appears to be physical hardware")
                return None
        
    except Exception as e:
        print(f"[!] Error querying WMI: {e}")
    
    return None


def check_hypervisor_bios():
    """Check BIOS information for hypervisor indicators"""
    print("\n" + "=" * 60)
    print("BIOS INFORMATION ANALYSIS")
    print("=" * 60)
    
    try:
        cmd = 'wmic bios get manufacturer,serialnumber,version /format:list'
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
        
        if result.returncode == 0:
            print(f"\n[*] BIOS Details:")
            for line in result.stdout.split('\n'):
                if '=' in line and line.strip():
                    print(f"  {line.strip()}")
        
    except Exception as e:
        print(f"[!] Error querying BIOS: {e}")


def display_active_bits_summary():
    """Display summary of active CPU bits"""
    print("\n" + "=" * 60)
    print("ACTIVE CPU BITS SUMMARY")
    print("=" * 60)
    
    info = get_cpuinfo_data()
    if not info:
        return
    
    flags = info.get('flags', [])
    
    # Categorize important flags
    categories = {
        'Hypervisor & Virtualization': ['hypervisor', 'vmx', 'svm', 'smx', 'vme'],
        'SSE Extensions': ['sse', 'sse2', 'sse3', 'ssse3', 'sse4_1', 'sse4_2', 'sse4a'],
        'AVX Extensions': ['avx', 'avx2', 'avx512f', 'avx512bw', 'avx512cd', 'avx512dq'],
        'Security Features': ['aes', 'rdrand', 'rdseed', 'sha_ni', 'smep', 'smap'],
        'Memory Features': ['pae', 'pse', 'pge', 'nx', 'pdpe1gb'],
        'Other Advanced': ['fma', 'f16c', 'popcnt', 'bmi1', 'bmi2', 'adx']
    }
    
    for category, category_flags in categories.items():
        active = [f.upper() for f in category_flags if f in flags]
        if active:
            print(f"\n[*] {category}:")
            for flag in active:
                print(f"    ✓ {flag}")


def main():
    """Main function"""
    print("\n" + "█" * 60)
    print("█" + " " * 58 + "█")
    print("█" + "  HYPERVISOR & CPU BIT DETECTOR".center(58) + "█")
    print("█" + "  (Pure Python Implementation)".center(58) + "█")
    print("█" + " " * 58 + "█")
    print("█" * 60)
    
    print(f"\nPython Version: {platform.python_version()}")
    print(f"Platform: {platform.system()} {platform.release()}")
    
    # Check using py-cpuinfo
    hypervisor_detected = check_hypervisor_cpuinfo()

    # Pull hypervisor vendor string directly from CPUID
    cpuid_vendor = get_hypervisor_vendor_cpuid()

    # Get vendor from WMI
    vendor = check_hypervisor_wmi()
    
    # Display BIOS info
    check_hypervisor_bios()
    
    # Display all CPU flags
    display_all_cpu_flags()
    
    # Display categorized active bits
    display_active_bits_summary()
    
    # Final summary
    print("\n" + "=" * 60)
    print("FINAL DETECTION SUMMARY")
    print("=" * 60)
    
    if hypervisor_detected or vendor or cpuid_vendor:
        print("\n✓ VIRTUALIZATION DETECTED")
        if cpuid_vendor:
            print(f"  CPUID Vendor String: {cpuid_vendor[0].rstrip(chr(0))}  =>  {cpuid_vendor[1]}")
        if vendor:
            print(f"  WMI Vendor:          {vendor}")
        if hypervisor_detected:
            print(f"  CPU Flag:            HYPERVISOR bit is SET")
    else:
        print("\n✗ NO VIRTUALIZATION DETECTED")
        print("  System appears to be running on physical hardware")
    
    print("\n" + "=" * 60 + "\n")


if __name__ == "__main__":
    main()
