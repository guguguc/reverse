#!/usr/bin/env python3
"""
License Keygen for FEMS Software (File-based license.dat)
Based on reverse engineering analysis of the license validation mechanism.

License File Format (after DES decryption, split by newline):
- Line 0: TypeId (edition bitmask, must AND with software type != 0)
- Line 1: Machine Code hash (stored, used for validation)  
- Line 2: Machine Code (must match MD5 of disk+cpu OR "omnipotent code")
- Line 3: Extra data
- Line 4: Industry code (checked with startsWith)
- Line 5: Expiry date (yyyy-MM-dd format)

The license file is DES encrypted using a key from database (T_OldPropertyCatalog id=1).
"""

import hashlib
import struct
import argparse
import subprocess
import os

try:
    from Crypto.Cipher import DES
except ImportError:
    print("Please install pycryptodome: pip install pycryptodome")
    exit(1)


def get_machine_code_windows():
    """
    Generate machine code the same way the software does:
    1. Get CPU ID (WMI Win32_Processor ProcessorId) - index 3
    2. Get Disk serial (WMI Win32_DiskDrive SerialNumber) - index 1
    3. Concatenate: cpu_id.trim() + disk_serial.trim()
    4. MD5 hash and return hex string
    
    Uses PowerShell to execute the exact same WMI queries as the software.
    """
    import locale
    
    def run_powershell(query, prop):
        command = (
            'Get-WmiObject -Query "{query}" | '
            'Select-Object -First 1 -ExpandProperty {prop}'
        ).format(query=query, prop=prop)
        result = subprocess.run(
            ['powershell', '-NoProfile', '-Command', command],
            capture_output=True, text=True
        )
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip() or "failed to query WMI")
        return result.stdout.strip()
    
    try:
        # Get CPU ID (index 3 in software)
        cpu_id = run_powershell(
            "SELECT ProcessorId FROM Win32_Processor WHERE (ProcessorId IS NOT NULL)",
            "ProcessorId"
        )
        
        # Get Disk serial (index 1 in software)
        disk_serial = run_powershell(
            "SELECT SerialNumber FROM Win32_DiskDrive WHERE (SerialNumber IS NOT NULL) "
            "AND (MediaType LIKE 'Fixed%')",
            "SerialNumber"
        )
        
        # Combine: cpu_id + disk_serial (index 3 + index 1)
        # Based on updateMachineCode: QString(index3).trimmed() + QString(index1).trimmed()
        combined = (cpu_id.strip() + disk_serial.strip())
        print(f"[*] CPU ID (index 3): {cpu_id}")
        print(f"[*] Disk Serial (index 1): {disk_serial}")
        print(f"[*] Combined: {combined}")
        
        # Use system locale encoding (same as QString::toLocal8Bit)
        encoding = locale.getpreferredencoding(False)
        try:
            data = combined.encode(encoding)
        except UnicodeEncodeError:
            data = combined.encode('utf-8')
        
        machine_code = hashlib.md5(data).hexdigest()
        print(f"[*] Encoding: {encoding}")
        print(f"[*] MD5 -> Machine Code: {machine_code}")
        return machine_code
    except Exception as e:
        print(f"Error getting machine code: {e}")
        return None


def pad_pkcs7(data, block_size=8):
    """PKCS7 padding for DES"""
    padding_len = block_size - (len(data) % block_size)
    return data + bytes([padding_len] * padding_len)


def pad_zero(data, block_size=8):
    """Zero padding (used by the software)"""
    remainder = len(data) % block_size
    if remainder == 0:
        return data
    return data + b'\x00' * (block_size - remainder)


def des_encrypt_ecb(plaintext, key):
    """DES encryption in ECB mode (simpler, for testing)"""
    if len(key) < 8:
        key = key.ljust(8, b'\x00')
    key = key[:8]
    
    if isinstance(plaintext, str):
        plaintext = plaintext.encode('gbk')
    plaintext = pad_zero(plaintext)
    
    cipher = DES.new(key, DES.MODE_ECB)
    return cipher.encrypt(plaintext)


def des_encrypt_cbc(plaintext, key):
    """DES encryption in CBC mode with zero IV"""
    if len(key) < 8:
        key = key.ljust(8, b'\x00')
    key = key[:8]
    
    if isinstance(plaintext, str):
        plaintext = plaintext.encode('gbk')
    plaintext = pad_zero(plaintext)
    
    cipher = DES.new(key, DES.MODE_CBC, iv=b'\x00' * 8)
    return cipher.encrypt(plaintext)


def des_decrypt_ecb(ciphertext, key):
    """DES decryption in ECB mode"""
    if len(key) < 8:
        key = key.ljust(8, b'\x00')
    key = key[:8]
    
    cipher = DES.new(key, DES.MODE_ECB)
    return cipher.decrypt(ciphertext)


def des_decrypt_cbc(ciphertext, key):
    """DES decryption in CBC mode with zero IV"""
    if len(key) < 8:
        key = key.ljust(8, b'\x00')
    key = key[:8]
    
    cipher = DES.new(key, DES.MODE_CBC, iv=b'\x00' * 8)
    return cipher.decrypt(ciphertext)


def generate_license(machine_code, type_id=0xFFFFFFFF, industry_code="FEMS", 
                     expiry_date="2099-12-31", des_key=b'12345678', use_cbc=True):
    """
    Generate a license.dat file content.
    
    Args:
        machine_code: MD5 hash of machine identification (32 hex chars)
        type_id: Edition bitmask (0xFFFFFFFF = all editions)
        industry_code: Industry prefix (checked with startsWith)
        expiry_date: License expiry date in yyyy-MM-dd format
        des_key: 8-byte DES encryption key
        use_cbc: Use CBC mode (True) or ECB mode (False)
    
    Returns:
        Encrypted license data
    """
    # Build license content based on reverse engineering:
    # Line 0: TypeId
    # Line 1: Machine code (stored for reference)
    # Line 2: Machine code (validated against system)
    # Line 3: Edition code ("B1" = Professional, "C2" = Ultimate)
    # Line 4: Industry code
    # Line 5: Expiry date
    license_lines = [
        str(type_id),           # Line 0: TypeId (edition mask)
        machine_code,           # Line 1: Machine code (stored)
        machine_code,           # Line 2: Machine code (for validation)
        "C2",                   # Line 3: Edition code (C2 = Ultimate)
        industry_code,          # Line 4: Industry code prefix
        expiry_date,            # Line 5: Expiry date (yyyy-MM-dd)
    ]
    
    license_content = '\n'.join(license_lines)
    print(f"[*] License content (plaintext):")
    print("-" * 40)
    for i, line in enumerate(license_lines):
        print(f"  Line {i}: {line}")
    print("-" * 40)
    print()
    
    # Encrypt with DES
    if use_cbc:
        encrypted = des_encrypt_cbc(license_content, des_key)
    else:
        encrypted = des_encrypt_ecb(license_content, des_key)
    
    return encrypted


def try_decrypt(encrypted_data, key, use_cbc=True):
    """Try to decrypt and check if result looks valid"""
    try:
        if use_cbc:
            decrypted = des_decrypt_cbc(encrypted_data, key)
        else:
            decrypted = des_decrypt_ecb(encrypted_data, key)
        
        # Try to decode as GBK
        decoded = decrypted.decode('gbk', errors='ignore')
        
        # Check if it looks like valid license content
        # Should have newlines and be mostly printable
        if '\n' in decoded:
            lines = decoded.split('\n')
            if len(lines) >= 3:
                # First line should be a number (TypeId)
                try:
                    int(lines[0].strip())
                    return True, decoded
                except:
                    pass
        return False, decoded
    except Exception as e:
        return False, str(e)


def main():
    parser = argparse.ArgumentParser(
        description='FEMS License Keygen (file-based license.dat)',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Generate license with machine code from registration dialog
  python keygen.py -m 0123456789abcdef0123456789abcdef
  
  # Auto-detect machine code (Windows only)
  python keygen.py --auto
  
  # Decrypt existing license to find format/key
  python keygen.py --decrypt license.dat
  
  # Use specific DES key
  python keygen.py -m <machine-code> -k "mykey123"
"""
    )
    parser.add_argument('-m', '--machine-code', 
                        help='Machine code (32 hex chars MD5 hash from registration dialog)')
    parser.add_argument('-t', '--type-id', type=lambda x: int(x, 0), default=2147483647,
                        help='Type ID / Edition mask (default: 2147483647)')
    parser.add_argument('-i', '--industry', default='FEMS',
                        help='Industry code prefix (default: FEMS)')
    parser.add_argument('-e', '--expiry', default='2099-12-31',
                        help='Expiry date in yyyy-MM-dd format (default: 2099-12-31)')
    parser.add_argument('-k', '--key', default='zhiqiyun',
                        help='DES encryption key (8 bytes, default: zhiqiyun)')
    parser.add_argument('-o', '--output', default='license.dat',
                        help='Output license file path (default: license.dat)')
    parser.add_argument('--auto', action='store_true',
                        help='Auto-detect machine code from current system (Windows)')
    parser.add_argument('--decrypt', metavar='FILE',
                        help='Decrypt existing license file to analyze')
    parser.add_argument('--cbc', action='store_true',
                        help='Use CBC mode instead of ECB (default is ECB)')
    
    args = parser.parse_args()
    
    # Handle decryption mode
    if args.decrypt:
        print(f"[*] Attempting to decrypt: {args.decrypt}")
        if not os.path.exists(args.decrypt):
            print(f"[-] File not found: {args.decrypt}")
            return
            
        with open(args.decrypt, 'rb') as f:
            encrypted_data = f.read()
        
        print(f"[*] File size: {len(encrypted_data)} bytes")
        
        # Use the known key (zhiqiyun) with ECB mode
        key = args.key.encode() if isinstance(args.key, str) else args.key
        print(f"[*] Using key: {key.decode()}")
        
        success, result = try_decrypt(encrypted_data, key, use_cbc=False)
        if success:
            print(f"[+] Decrypted successfully (ECB mode):")
            print("-" * 40)
            print(result)
            print("-" * 40)
        else:
            print(f"[-] Decryption failed or produced invalid content")
            print(f"[*] Raw output (first 200 chars):")
            print(result[:200] if len(result) > 200 else result)
        return
    
    # Get machine code
    machine_code = args.machine_code
    if args.auto:
        print("[*] Auto-detecting machine code...")
        import platform
        if platform.system() == 'Windows':
            machine_code = get_machine_code_windows()
        else:
            print("[-] Auto-detection only works on Windows")
            print("[*] Please provide machine code manually with -m option")
            print("[*] You can find it in the software's registration dialog (MachineCode field)")
            return
        
        if machine_code:
            print(f"[+] Detected machine code: {machine_code}")
        else:
            print("[-] Could not auto-detect machine code")
            return
    
    if not machine_code:
        print("[-] Machine code is required.")
        print("[*] Use -m <code> to provide it, or --auto to detect (Windows only)")
        print("[*] You can find the machine code in the software's registration dialog")
        return
    
    # Validate machine code format
    machine_code = machine_code.strip().lower()
    if len(machine_code) != 32 or not all(c in '0123456789abcdef' for c in machine_code):
        print(f"[-] Invalid machine code format. Expected 32 hex characters.")
        print(f"[-] Got: '{machine_code}' (length: {len(machine_code)})")
        return
    
    # Get DES key
    des_key = args.key.encode() if isinstance(args.key, str) else args.key
    use_cbc = args.cbc
    
    print(f"[*] Generating license...")
    print(f"    Machine Code: {machine_code}")
    print(f"    Type ID: {hex(args.type_id)}")
    print(f"    Industry: {args.industry}")
    print(f"    Expiry: {args.expiry}")
    print(f"    DES Key: {des_key}")
    print(f"    Mode: {'CBC' if use_cbc else 'ECB'}")
    print()
    
    # Generate license
    license_data = generate_license(
        machine_code=machine_code,
        type_id=args.type_id,
        industry_code=args.industry,
        expiry_date=args.expiry,
        des_key=des_key,
        use_cbc=use_cbc
    )
    
    # Write to file
    with open(args.output, 'wb') as f:
        f.write(license_data)
    
    print(f"[+] License written to: {args.output}")
    print(f"[+] File size: {len(license_data)} bytes")
    print()
    print("[*] Installation:")
    print(f"    1. Copy '{args.output}' to the software's installation directory")
    print("    2. Or use 'Add License File' button in the registration dialog")
    print()
    print("[!] Important: The DES key must match what the software expects.")
    print("    If registration fails, try:")
    print("    - Different keys with -k option")
    print("    - ECB mode with --ecb flag")
    print("    - Extract key from software's database (T_OldPropertyCatalog id=1)")


if __name__ == '__main__':
    main()
